package ndr

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/suricata"

	"github.com/yaklang/firebreak/internal/geoip"
	"github.com/yaklang/firebreak/internal/ndr/analyze"
	"github.com/yaklang/firebreak/internal/ndr/caphelper"
	"github.com/yaklang/firebreak/internal/ndr/ingest"
	"github.com/yaklang/firebreak/internal/ndr/model"
	"github.com/yaklang/firebreak/internal/ndr/store"
	_ "github.com/yaklang/firebreak/internal/ndr/store/sqlite"
)

const (
	MaxPcapUploadBytes = 200 << 20 // 200 MiB per uploaded PCAP/PCAPNG file
	MaxStoredPcapJobs  = 32
	ingestQueueSize    = 8192
	flushBatchMax      = 256
	flushInterval      = 250 * time.Millisecond
)

// AutoBanHook lets the host console enforce automatic temporary IP bans via
// its own access list subsystem when AutoBanEnabled is active.
type AutoBanHook func(ctx context.Context, alert model.DetectionAlert, minutes int) (banRuleID string, err error)

type Options struct {
	Directory        string
	StoreDSN         string
	Store            store.Store
	ExcludeTCPPorts  []uint16
	AutoBan          AutoBanHook
	ExtraAnalyzers   []analyze.Analyzer
	LiveSecVecSample time.Duration
}

type SensorRuntimeStatus struct {
	Driver               string                  `json:"driver"`
	Config               model.SensorConfig      `json:"config"`
	LiveRunning          bool                    `json:"liveRunning"`
	LiveInterface        string                  `json:"liveInterface,omitempty"`
	EffectiveBPF         string                  `json:"effectiveBpf,omitempty"`
	LiveStartedAtNs      int64                   `json:"liveStartedAtNs,omitempty"`
	LastError            string                  `json:"lastError,omitempty"`
	Interfaces           []NetworkInterface      `json:"interfaces"`
	InterfaceError       string                  `json:"interfaceError,omitempty"`
	ActiveRules          int                     `json:"activeRules"`
	RuleReloads          uint64                  `json:"ruleReloads"`
	QueueDepth           int                     `json:"queueDepth"`
	DroppedTelemetry     uint64                  `json:"droppedTelemetry"`
	LiveFlowsObserved    uint64                  `json:"liveFlowsObserved"`
	LiveEventsObserved   uint64                  `json:"liveEventsObserved"`
	LiveAlertsEmitted    uint64                  `json:"liveAlertsEmitted"`
	SuricataStats        suricata.EngineStats    `json:"suricataStats"`
	Analyzers            []analyze.AnalyzerStats `json:"analyzers"`
	CapturePrivilege     caphelper.ProbeReport   `json:"capturePrivilege"`
	DataSources          []ingest.Descriptor     `json:"dataSources"`
	SupportedSourceKinds []ingest.SourceKind     `json:"supportedSourceKinds"`
}

type ingestEnvelope struct {
	batch store.IngestBatch
	flush chan error
}

type Manager struct {
	rootDir         string
	pcapDir         string
	excludeTCPPorts []uint16
	store           store.Store
	rulesets        *RulesetManager
	orchestrator    *analyze.Orchestrator
	secvecAnalyzer  *analyze.SecVecHTTPAnalyzer
	autoBan         AutoBanHook

	cfgMu       sync.RWMutex
	cfg         model.SensorConfig
	homeMatcher *HomeNetMatcher

	liveMu        sync.Mutex
	liveEngine    *suricata.Engine
	liveRunning   bool
	liveIface     string
	liveBPF       string
	liveStartedNs int64
	lastLiveErr   string

	helperClient *caphelper.Client
	sources      *ingest.Registry
	liveSource   *ingest.LocalHelperSource

	ingestCh chan ingestEnvelope
	pcapJobs chan string

	droppedTelemetry atomic.Uint64
	liveFlowsCount   atomic.Uint64
	liveEventsCount  atomic.Uint64
	liveAlertsCount  atomic.Uint64

	baseCtx    context.Context
	baseCancel context.CancelFunc
	wg         sync.WaitGroup
	closeOnce  sync.Once
}

func Open(ctx context.Context, opts Options) (*Manager, error) {
	root, err := filepath.Abs(opts.Directory)
	if err != nil {
		return nil, err
	}
	pcapDir := filepath.Join(root, "ndr-pcaps")
	if err := os.MkdirAll(pcapDir, 0700); err != nil {
		return nil, err
	}

	st := opts.Store
	if st == nil {
		dsn := strings.TrimSpace(opts.StoreDSN)
		if dsn == "" {
			dsn = "sqlite://" + filepath.Join(root, "ndr.sqlite3")
		}
		st, err = store.Open(ctx, dsn, store.Options{})
		if err != nil {
			return nil, err
		}
	}
	if err := st.Migrate(ctx); err != nil {
		_ = st.Close()
		return nil, err
	}

	cfg, err := st.Config().GetSensorConfig(ctx)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		cfg = model.DefaultSensorConfig()
	}
	hm := NewHomeNetMatcher(cfg.HomeNets)

	sample := opts.LiveSecVecSample
	if sample <= 0 {
		sample = 25 * time.Millisecond
	}
	secvecAn := analyze.NewSecVecHTTPAnalyzer(sample)
	secvecAn.SetEnabled(cfg.EnableSecVec)
	orch := analyze.NewOrchestrator(secvecAn)
	for _, extra := range opts.ExtraAnalyzers {
		orch.Register(extra)
	}

	baseCtx, baseCancel := context.WithCancel(ctx)
	m := &Manager{
		rootDir:         root,
		pcapDir:         pcapDir,
		excludeTCPPorts: opts.ExcludeTCPPorts,
		store:           st,
		orchestrator:    orch,
		secvecAnalyzer:  secvecAn,
		autoBan:         opts.AutoBan,
		cfg:             cfg,
		homeMatcher:     hm,
		ingestCh:        make(chan ingestEnvelope, ingestQueueSize),
		pcapJobs:        make(chan string, 32),
		baseCtx:         baseCtx,
		baseCancel:      baseCancel,
	}

	m.rulesets = newRulesetManager(st, func(next *suricata.CompiledRuleset) error {
		m.liveMu.Lock()
		eng := m.liveEngine
		m.liveMu.Unlock()
		if eng != nil {
			return eng.Reload(next)
		}
		return nil
	})
	if err := m.rulesets.seedBuiltins(ctx, hm.SuricataHomeNetExpr()); err != nil {
		baseCancel()
		_ = st.Close()
		return nil, err
	}
	if err := m.rulesets.CompileAndReload(ctx, hm.SuricataHomeNetExpr()); err != nil {
		baseCancel()
		_ = st.Close()
		return nil, err
	}

	liveEng, err := m.rulesets.NewIsolatedEngine(suricata.WithOnAlert(func(a *suricata.Alert) {
		m.handleSuricataAlert(model.LiveSourceID, a)
	}))
	if err != nil {
		baseCancel()
		_ = m.rulesets.Close()
		_ = st.Close()
		return nil, err
	}
	m.liveEngine = liveEng
	m.helperClient = caphelper.NewClient()
	m.sources = ingest.NewRegistry()
	m.liveSource = ingest.NewLocalHelperSource(m.helperClient)
	m.liveSource.SetOnExit(func(err error) {
		if err == nil {
			return
		}
		m.liveMu.Lock()
		if m.liveRunning {
			m.liveRunning = false
			m.lastLiveErr = err.Error()
		}
		m.liveMu.Unlock()
	})
	m.sources.RegisterSource(m.liveSource)

	m.wg.Add(3)
	go func() { defer m.wg.Done(); m.runIngestWriter() }()
	go func() { defer m.wg.Done(); m.runPcapWorker() }()
	go func() { defer m.wg.Done(); m.runMaintenance() }()

	if cfg.Enabled && cfg.Interface != "" {
		if err := m.restartLiveCapture(cfg); err != nil {
			cfg.Enabled = false
			if reverted, revErr := st.Config().SaveSensorConfig(ctx, cfg); revErr == nil {
				m.cfgMu.Lock()
				m.cfg = reverted
				m.cfgMu.Unlock()
			}
		}
	}
	return m, nil
}

func (m *Manager) Store() store.Store        { return m.store }
func (m *Manager) Rulesets() *RulesetManager { return m.rulesets }

// RegisterAnalyzer mounts an additional threat Analyzer into the live and
// offline replay pipeline without modifying storage or HTTP APIs.
func (m *Manager) RegisterAnalyzer(a analyze.Analyzer) {
	m.orchestrator.Register(a)
}

func (m *Manager) Close() error {
	var closeErr error
	m.closeOnce.Do(func() {
		m.stopLiveCapture()
		m.baseCancel()
		m.wg.Wait()

		m.liveMu.Lock()
		eng := m.liveEngine
		m.liveEngine = nil
		m.liveMu.Unlock()

		var e1, e2, e3, e4 error
		if eng != nil {
			e1 = eng.Close()
		}
		e2 = m.rulesets.Close()
		e3 = m.orchestrator.Close()
		e4 = m.store.Close()
		closeErr = errors.Join(e1, e2, e3, e4)
	})
	return closeErr
}

// Flush blocks until all telemetry currently queued in ingestCh has been committed.
func (m *Manager) Flush(ctx context.Context) error {
	done := make(chan error, 1)
	select {
	case m.ingestCh <- ingestEnvelope{flush: done}:
	case <-ctx.Done():
		return ctx.Err()
	case <-m.baseCtx.Done():
		return m.baseCtx.Err()
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) Status(ctx context.Context) (SensorRuntimeStatus, error) {
	cfg, err := m.store.Config().GetSensorConfig(ctx)
	if err != nil {
		return SensorRuntimeStatus{}, err
	}
	probe := m.helperClient.Probe(ctx)
	ifaces, ifaceErr := listInterfacesFromProbe(probe)
	var ifaceErrMsg string
	if ifaceErr != nil {
		ifaceErrMsg = ifaceErr.Error()
	}
	activeRules, reloads := m.rulesets.ActiveStats()

	m.liveMu.Lock()
	liveRunning := m.liveRunning
	liveIface := m.liveIface
	liveBPF := m.liveBPF
	liveStarted := m.liveStartedNs
	lastErr := m.lastLiveErr
	eng := m.liveEngine
	m.liveMu.Unlock()

	var suriStats suricata.EngineStats
	if eng != nil {
		suriStats = eng.Stats()
	}

	return SensorRuntimeStatus{
		Driver:               m.store.DriverName(),
		Config:               cfg,
		LiveRunning:          liveRunning,
		LiveInterface:        liveIface,
		EffectiveBPF:         liveBPF,
		LiveStartedAtNs:      liveStarted,
		LastError:            lastErr,
		Interfaces:           ifaces,
		InterfaceError:       ifaceErrMsg,
		ActiveRules:          activeRules,
		RuleReloads:          reloads,
		QueueDepth:           len(m.ingestCh),
		DroppedTelemetry:     m.droppedTelemetry.Load(),
		LiveFlowsObserved:    m.liveFlowsCount.Load(),
		LiveEventsObserved:   m.liveEventsCount.Load(),
		LiveAlertsEmitted:    m.liveAlertsCount.Load(),
		SuricataStats:        suriStats,
		Analyzers:            m.orchestrator.Stats(),
		CapturePrivilege:     probe,
		DataSources:          m.sources.ListDescriptors(),
		SupportedSourceKinds: m.sources.SupportedKinds(),
	}, nil
}

func (m *Manager) ApplyConfig(ctx context.Context, next model.SensorConfig, actor string) (model.SensorConfig, error) {
	next.UpdatedBy = actor
	next.UpdatedAtNs = time.Now().UTC().UnixNano()
	if next.Enabled && strings.TrimSpace(next.Interface) == "" {
		return next, errors.New("启用实时旁路抓包前请先选择监听网卡")
	}
	saved, err := m.store.Config().SaveSensorConfig(ctx, next)
	if err != nil {
		return next, err
	}

	hm := NewHomeNetMatcher(saved.HomeNets)
	m.cfgMu.Lock()
	prevHome := m.homeMatcher.SuricataHomeNetExpr()
	m.cfg = saved
	m.homeMatcher = hm
	m.cfgMu.Unlock()

	m.secvecAnalyzer.SetEnabled(saved.EnableSecVec)
	if hm.SuricataHomeNetExpr() != prevHome {
		_ = m.rulesets.CompileAndReload(ctx, hm.SuricataHomeNetExpr())
	}

	if saved.Enabled {
		if err := m.restartLiveCapture(saved); err != nil {
			saved.Enabled = false
			if reverted, revErr := m.store.Config().SaveSensorConfig(ctx, saved); revErr == nil {
				saved = reverted
			}
			m.cfgMu.Lock()
			m.cfg = saved
			m.cfgMu.Unlock()
			return saved, err
		}
	} else {
		m.stopLiveCapture()
	}
	return saved, nil
}

func (m *Manager) HomeNetExpr() string {
	m.cfgMu.RLock()
	defer m.cfgMu.RUnlock()
	return m.homeMatcher.SuricataHomeNetExpr()
}

func (m *Manager) restartLiveCapture(cfg model.SensorConfig) error {
	m.stopLiveCapture()

	if err := m.baseCtx.Err(); err != nil {
		return err
	}
	m.liveMu.Lock()
	eng := m.liveEngine
	m.liveMu.Unlock()
	if eng == nil {
		return errors.New("Suricata 引擎尚未就绪")
	}

	effBPF := BuildEffectiveBPF(cfg.BPFFilter, m.excludeTCPPorts...)
	src := m.liveSource
	if src == nil {
		src = ingest.NewLocalHelperSource(m.helperClient)
		m.liveMu.Lock()
		m.liveSource = src
		m.liveMu.Unlock()
		if m.sources != nil {
			m.sources.RegisterSource(src)
		}
	}
	src.Configure(cfg.Interface, effBPF, cfg.Promiscuous, cfg.EnableSuricata)

	if err := src.Start(m.baseCtx, m); err != nil {
		m.liveMu.Lock()
		m.liveRunning = false
		m.liveIface = cfg.Interface
		m.liveBPF = effBPF
		m.lastLiveErr = err.Error()
		m.liveMu.Unlock()
		return fmt.Errorf("无法在网卡 %s 启动抓包（请核对 CAP_NET_RAW 权限与网卡名称）: %w", cfg.Interface, err)
	}

	m.liveMu.Lock()
	m.liveRunning = true
	m.liveIface = cfg.Interface
	m.liveBPF = effBPF
	m.liveStartedNs = time.Now().UTC().UnixNano()
	m.lastLiveErr = ""
	m.liveMu.Unlock()
	return nil
}

func (m *Manager) stopLiveCapture() {
	m.liveMu.Lock()
	src := m.liveSource
	m.liveRunning = false
	m.liveMu.Unlock()
	if src != nil {
		_ = src.Stop()
	}
}

// ---------------------------------------------------------------------------
// Offline PCAP / PCAPNG Import & Replay
// ---------------------------------------------------------------------------

func (m *Manager) ImportPcap(ctx context.Context, filename string, r io.Reader, actor string) (model.PcapJob, error) {
	cleanName := filepath.Base(strings.TrimSpace(filename))
	if cleanName == "" || cleanName == "." || cleanName == "/" {
		cleanName = "capture.pcap"
	}
	if len(cleanName) > 180 {
		cleanName = cleanName[len(cleanName)-180:]
	}

	existing, err := m.store.Config().ListPcapJobs(ctx, MaxStoredPcapJobs+5)
	if err == nil && len(existing) >= MaxStoredPcapJobs {
		return model.PcapJob{}, fmt.Errorf("离线抓包任务已达上限 (%d 个)，请先删除旧任务后再导入", MaxStoredPcapJobs)
	}

	jobID := "job_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	dstPath := filepath.Join(m.pcapDir, jobID+".pcap")
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return model.PcapJob{}, err
	}

	hasher := sha256.New()
	limited := io.LimitReader(r, MaxPcapUploadBytes+1)
	var header [4]byte
	nHead, err := io.ReadFull(limited, header[:])
	if err != nil || nHead < 4 || !ValidatePcapMagic(header[:]) {
		_ = f.Close()
		_ = os.Remove(dstPath)
		return model.PcapJob{}, errors.New("文件格式无效，仅支持标准 PCAP 或 PCAPNG 抓包文件")
	}
	if _, err := io.MultiWriter(f, hasher).Write(header[:]); err != nil {
		_ = f.Close()
		_ = os.Remove(dstPath)
		return model.PcapJob{}, err
	}
	nRest, err := io.Copy(io.MultiWriter(f, hasher), limited)
	_ = f.Close()
	if err != nil {
		_ = os.Remove(dstPath)
		return model.PcapJob{}, err
	}
	totalBytes := int64(nHead) + nRest
	if totalBytes > MaxPcapUploadBytes {
		_ = os.Remove(dstPath)
		return model.PcapJob{}, errors.New("抓包文件大小超过 200 MiB 限制")
	}

	job := model.PcapJob{
		ID:          jobID,
		Filename:    cleanName,
		StoragePath: dstPath,
		SHA256:      hex.EncodeToString(hasher.Sum(nil)),
		SizeBytes:   totalBytes,
		Status:      model.JobQueued,
		CreatedBy:   actor,
		CreatedAtNs: time.Now().UTC().UnixNano(),
	}
	if err := m.store.Config().CreatePcapJob(ctx, job); err != nil {
		_ = os.Remove(dstPath)
		return model.PcapJob{}, err
	}

	select {
	case m.pcapJobs <- job.ID:
	default:
		job.Status = model.JobFailed
		job.ErrorMessage = "离线分析任务队列已满，请稍后重试"
		job.CompletedAtNs = time.Now().UTC().UnixNano()
		_ = m.store.Config().UpdatePcapJob(ctx, job)
		return job, errors.New(job.ErrorMessage)
	}
	return job, nil
}

func (m *Manager) DeletePcapJob(ctx context.Context, jobID string) error {
	job, err := m.store.Config().GetPcapJob(ctx, jobID)
	if err != nil {
		return err
	}
	if job.Status == model.JobRunning {
		return errors.New("该抓包任务正在回放分析中，请等待完成后再删除")
	}
	if err := m.store.Config().DeletePcapJobCascade(ctx, jobID); err != nil {
		return err
	}
	if job.StoragePath != "" {
		_ = os.Remove(job.StoragePath)
	}
	return nil
}

func (m *Manager) runPcapWorker() {
	for {
		select {
		case <-m.baseCtx.Done():
			return
		case jobID := <-m.pcapJobs:
			m.executePcapJob(jobID)
		}
	}
}

func (m *Manager) executePcapJob(jobID string) {
	ctx := m.baseCtx
	job, err := m.store.Config().GetPcapJob(ctx, jobID)
	if err != nil {
		return
	}
	job.Status = model.JobRunning
	job.StartedAtNs = time.Now().UTC().UnixNano()
	_ = m.store.Config().UpdatePcapJob(ctx, job)

	m.cfgMu.RLock()
	enableSuri := m.cfg.EnableSuricata
	m.cfgMu.RUnlock()

	var flowsCount, eventsCount, alertsCount, packetsCount, bytesCount atomic.Int64
	var firstNs, lastNs atomic.Int64
	observeStamp := func(ns int64) {
		if ns <= 0 {
			return
		}
		for {
			cur := firstNs.Load()
			if cur != 0 && cur <= ns {
				break
			}
			if firstNs.CompareAndSwap(cur, ns) {
				break
			}
		}
		for {
			cur := lastNs.Load()
			if cur >= ns {
				break
			}
			if lastNs.CompareAndSwap(cur, ns) {
				break
			}
		}
	}

	var jobEng *suricata.Engine
	if enableSuri {
		jobEng, err = m.rulesets.NewIsolatedEngine(suricata.WithOnAlert(func(a *suricata.Alert) {
			alertsCount.Add(1)
			m.handleSuricataAlert(jobID, a)
		}))
		if err != nil {
			job.Status = model.JobFailed
			job.ErrorMessage = err.Error()
			job.CompletedAtNs = time.Now().UTC().UnixNano()
			_ = m.store.Config().UpdatePcapJob(ctx, job)
			return
		}
		defer jobEng.Close()
	}

	src := ingest.NewOfflinePcapSource(jobID, job.StoragePath)
	src.EnableSuricata = enableSuri
	src.SuricataEngine = jobEng
	src.OnFlow = func(fr *shark.FlowRecord) {
		if fr == nil {
			return
		}
		flowsCount.Add(1)
		packetsCount.Add(int64(fr.Packets[0] + fr.Packets[1]))
		bytesCount.Add(int64(fr.Bytes[0] + fr.Bytes[1]))
		observeStamp(fr.FirstSeenNs)
		observeStamp(fr.LastSeenNs)
	}
	src.OnEvent = func(ev *shark.Event) {
		if ev == nil {
			return
		}
		eventsCount.Add(1)
		if !ev.Timestamp.IsZero() {
			observeStamp(ev.Timestamp.UTC().UnixNano())
		}
	}
	if m.sources != nil {
		m.sources.RegisterSource(src)
	}
	replayErr := src.Start(ctx, m)
	if m.sources != nil {
		m.sources.UnregisterSource(jobID)
	}
	_ = m.Flush(ctx)

	if jobEng != nil {
		st := jobEng.Stats()
		if st.PhysicalPackets > 0 && int64(st.PhysicalPackets) > packetsCount.Load() {
			packetsCount.Store(int64(st.PhysicalPackets))
		}
	}

	// Query exact deduplicated alert rows stored for this job.
	var storedAlerts int64 = alertsCount.Load()
	if page, qErr := m.store.Query().ListAlerts(ctx, model.AlertQuery{SourceID: jobID, Limit: 1}); qErr == nil {
		storedAlerts = page.Total
	}

	job.PacketsTotal = packetsCount.Load()
	job.BytesTotal = bytesCount.Load()
	job.FlowsTotal = flowsCount.Load()
	job.EventsTotal = eventsCount.Load()
	job.AlertsTotal = storedAlerts
	job.CaptureFirstNs = firstNs.Load()
	job.CaptureLastNs = lastNs.Load()
	job.CompletedAtNs = time.Now().UTC().UnixNano()
	if replayErr != nil {
		job.Status = model.JobFailed
		job.ErrorMessage = replayErr.Error()
	} else {
		job.Status = model.JobCompleted
	}
	_ = m.store.Config().UpdatePcapJob(ctx, job)
}

// ---------------------------------------------------------------------------
// Single-Pass Event Handlers -> Telemetry Batch Enqueue
// ---------------------------------------------------------------------------

func (m *Manager) enqueueBatch(b store.IngestBatch) {
	if b.Empty() {
		return
	}
	if m.baseCtx.Err() != nil {
		return
	}
	select {
	case m.ingestCh <- ingestEnvelope{batch: b}:
	default:
		m.droppedTelemetry.Add(1)
	}
}

func (m *Manager) resolveGeo(ipStr string, isInternal bool) (country, city string) {
	if isInternal {
		return "LOCAL", ""
	}
	r, err := geoip.Ready()
	if err != nil || r == nil {
		return "", ""
	}
	if src, ok := r.Lookup(ipStr); ok {
		return src.Country, src.City
	}
	return "", ""
}

// EmitFlow implements ingest.Sink and persists a normalized connection flow
// plus host assets, topology edges, rollups, and Analyzer SPI signals.
func (m *Manager) EmitFlow(sourceID string, flow model.FlowRecord) {
	if sourceID == "" {
		sourceID = flow.SourceID
	}
	if sourceID == "" {
		sourceID = model.LiveSourceID
	}
	if sourceID == model.LiveSourceID {
		m.liveFlowsCount.Add(1)
	}

	m.cfgMu.RLock()
	hm := m.homeMatcher
	m.cfgMu.RUnlock()

	srcIP, srcInt := hm.Classify(flow.SrcIP)
	dstIP, dstInt := hm.Classify(flow.DstIP)
	if srcIP == "" || dstIP == "" {
		return
	}
	dir := model.ClassifyDirection(srcInt, dstInt)
	srcCountry, srcCity := m.resolveGeo(srcIP, srcInt)
	dstCountry, dstCity := m.resolveGeo(dstIP, dstInt)

	firstNs := flow.FirstSeenNs
	lastNs := flow.LastSeenNs
	nowNs := time.Now().UTC().UnixNano()
	if firstNs <= 0 {
		firstNs = nowNs
	}
	if lastNs < firstNs {
		lastNs = firstNs
	}
	durMs := (lastNs - firstNs) / int64(time.Millisecond)
	appProto := strings.ToLower(strings.TrimSpace(flow.AppProtocol))
	transport := strings.ToLower(strings.TrimSpace(flow.Transport))
	if transport == "" {
		transport = "tcp"
	}
	rollupProto := appProto
	if rollupProto == "" {
		rollupProto = transport
	}
	cid := flow.CommunityID
	if cid == "" {
		cid = analyze.ComputeCommunityID(transport, srcIP, dstIP, flow.SrcPort, flow.DstPort)
	}

	flowRow := model.FlowRecord{
		ID:          "fl_" + strings.ReplaceAll(uuid.NewString(), "-", ""),
		SourceID:    sourceID,
		CommunityID: cid,
		Transport:   transport,
		AppProtocol: appProto,
		VLANID:      flow.VLANID,
		SrcIP:       srcIP,
		SrcPort:     flow.SrcPort,
		DstIP:       dstIP,
		DstPort:     flow.DstPort,
		SrcInternal: srcInt,
		DstInternal: dstInt,
		Direction:   dir,
		SrcCountry:  srcCountry,
		DstCountry:  dstCountry,
		PacketsC2S:  flow.PacketsC2S,
		PacketsS2C:  flow.PacketsS2C,
		BytesC2S:    flow.BytesC2S,
		BytesS2C:    flow.BytesS2C,
		TCPFlagsC2S: flow.TCPFlagsC2S,
		TCPFlagsS2C: flow.TCPFlagsS2C,
		CloseReason: flow.CloseReason,
		FirstSeenNs: firstNs,
		LastSeenNs:  lastNs,
		DurationMs:  durMs,
	}

	totalPkts := int64(flow.PacketsC2S + flow.PacketsS2C)
	totalBytes := int64(flow.BytesC2S + flow.BytesS2C)
	bucketNs := (lastNs / int64(time.Minute)) * int64(time.Minute)

	var protoSlice []string
	if appProto != "" {
		protoSlice = []string{appProto}
	}
	var dstOpenPorts []uint16
	if flow.DstPort > 0 && (transport == "tcp" || transport == "udp") {
		dstOpenPorts = []uint16{flow.DstPort}
	}

	batch := store.IngestBatch{
		Flows: []model.FlowRecord{flowRow},
		Assets: []model.HostAsset{
			{
				SourceID:      sourceID,
				IP:            srcIP,
				IsInternal:    srcInt,
				Country:       srcCountry,
				City:          srcCity,
				AppProtocols:  protoSlice,
				FlowsOutbound: 1,
				BytesOutbound: int64(flow.BytesC2S),
				BytesInbound:  int64(flow.BytesS2C),
				FirstSeenNs:   firstNs,
				LastSeenNs:    lastNs,
			},
			{
				SourceID:      sourceID,
				IP:            dstIP,
				IsInternal:    dstInt,
				Country:       dstCountry,
				City:          dstCity,
				OpenPorts:     dstOpenPorts,
				AppProtocols:  protoSlice,
				FlowsInbound:  1,
				BytesInbound:  int64(flow.BytesC2S),
				BytesOutbound: int64(flow.BytesS2C),
				FirstSeenNs:   firstNs,
				LastSeenNs:    lastNs,
			},
		},
		Edges: []model.TopologyEdge{
			{
				SourceID:    sourceID,
				SrcIP:       srcIP,
				DstIP:       dstIP,
				DstPort:     flow.DstPort,
				Transport:   transport,
				AppProtocol: rollupProto,
				Direction:   dir,
				FlowCount:   1,
				PacketCount: totalPkts,
				ByteCount:   totalBytes,
				FirstSeenNs: firstNs,
				LastSeenNs:  lastNs,
			},
		},
		Rollups: []model.TrafficRollup1m{
			{
				SourceID:      sourceID,
				BucketStartNs: bucketNs,
				AppProtocol:   rollupProto,
				FlowsCount:    1,
				PacketsCount:  totalPkts,
				BytesCount:    totalBytes,
			},
		},
	}

	// Dispatch FlowRecord to any future ScopeFlow Analyzer plugins.
	sf := &shark.FlowRecord{
		CommunityID:         cid,
		Transport:           transport,
		SrcIP:               srcIP,
		DstIP:               dstIP,
		SrcPort:             flow.SrcPort,
		DstPort:             flow.DstPort,
		VLAN:                flow.VLANID,
		FirstSeenNs:         firstNs,
		LastSeenNs:          lastNs,
		Packets:             [2]uint64{flow.PacketsC2S, flow.PacketsS2C},
		Bytes:               [2]uint64{flow.BytesC2S, flow.BytesS2C},
		TCPFlags:            [2]uint8{flow.TCPFlagsC2S, flow.TCPFlagsS2C},
		CloseReason:         flow.CloseReason,
		ApplicationProtocol: appProto,
	}
	signals := m.orchestrator.DispatchFlow(m.baseCtx, sourceID, sf)
	for _, sig := range signals {
		m.appendSignalToBatch(&batch, sig)
	}
	m.enqueueBatch(batch)
}

// EmitProtocolEvent implements ingest.Sink for decoded L7 protocol messages.
func (m *Manager) EmitProtocolEvent(sourceID string, ev *shark.Event) {
	m.handleProtocolEvent(sourceID, ev)
}

// EmitSignal implements ingest.Sink for external analyzer/source signals.
func (m *Manager) EmitSignal(sourceID string, sig analyze.Signal) {
	if sourceID != "" {
		sig.SourceID = sourceID
	}
	var batch store.IngestBatch
	m.appendSignalToBatch(&batch, sig)
	m.enqueueBatch(batch)
}

func (m *Manager) handleProtocolEvent(sourceID string, ev *shark.Event) int {
	if ev == nil {
		return 0
	}
	if sourceID == model.LiveSourceID {
		m.liveEventsCount.Add(1)
	}

	srcIP, srcPort := analyze.SplitEndpoint(ev.Source)
	dstIP, dstPort := analyze.SplitEndpoint(ev.Destination)
	transport := strings.ToLower(strings.TrimSpace(ev.Transport))
	if transport == "" {
		transport = "tcp"
	}
	proto := strings.ToLower(strings.TrimSpace(ev.Protocol))
	if proto == "" {
		proto = transport
	}
	tsNs := time.Now().UTC().UnixNano()
	if !ev.Timestamp.IsZero() {
		tsNs = ev.Timestamp.UTC().UnixNano()
	}
	cid := analyze.ComputeCommunityID(transport, srcIP, dstIP, srcPort, dstPort)

	row := model.ProtocolEvent{
		ID:             "ev_" + strings.ReplaceAll(uuid.NewString(), "-", ""),
		SourceID:       sourceID,
		CommunityID:    cid,
		SharkFlowID:    ev.FlowID,
		TxID:           ev.TransactionID,
		ResponseToTxID: ev.ResponseTo,
		Direction:      uint8(max(0, min(1, ev.Direction))),
		Transport:      transport,
		Protocol:       proto,
		Status:         ev.Status,
		Completeness:   ev.Completeness,
		ExpertCode:     ev.ExpertCode,
		SrcIP:          srcIP,
		SrcPort:        srcPort,
		DstIP:          dstIP,
		DstPort:        dstPort,
		PayloadLength:  ev.Length,
		Summary:        ev.Summary,
		Attributes:     sanitizeEventAttributes(ev),
		TimestampNs:    tsNs,
	}

	bucketNs := (tsNs / int64(time.Minute)) * int64(time.Minute)
	batch := store.IngestBatch{
		Events: []model.ProtocolEvent{row},
		Rollups: []model.TrafficRollup1m{
			{
				SourceID:      sourceID,
				BucketStartNs: bucketNs,
				AppProtocol:   proto,
				EventsCount:   1,
			},
		},
	}

	signals := m.orchestrator.DispatchProtocolEvent(m.baseCtx, sourceID, ev)
	for _, sig := range signals {
		m.appendSignalToBatch(&batch, sig)
	}
	m.enqueueBatch(batch)
	return len(signals)
}

func (m *Manager) handleSuricataAlert(sourceID string, a *suricata.Alert) {
	if a == nil {
		return
	}
	m.cfgMu.RLock()
	enabled := m.cfg.EnableSuricata
	m.cfgMu.RUnlock()
	if !enabled {
		return
	}

	prio := m.rulesets.PriorityFor(a.GID, a.SID)
	sig := analyze.SignalFromSuricata(sourceID, a, prio)
	var batch store.IngestBatch
	m.appendSignalToBatch(&batch, sig)
	m.enqueueBatch(batch)
}

func (m *Manager) appendSignalToBatch(batch *store.IngestBatch, sig analyze.Signal) {
	alert := analyze.SignalToAlert(sig)
	if alert.SourceID == model.LiveSourceID {
		m.liveAlertsCount.Add(1)
	}

	m.cfgMu.RLock()
	cfg := m.cfg
	hm := m.homeMatcher
	m.cfgMu.RUnlock()

	srcIP, srcInt := hm.Classify(alert.SrcIP)
	dstIP, dstInt := hm.Classify(alert.DstIP)
	alert.SrcIP = srcIP
	alert.DstIP = dstIP

	// Optional automatic IP ban for external high-severity live alerts.
	if alert.SourceID == model.LiveSourceID && cfg.AutoBanEnabled && m.autoBan != nil && !srcInt {
		if addr, err := netip.ParseAddr(srcIP); err == nil && addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() {
			if alert.SeverityRank >= model.SeverityRank(cfg.AutoBanMinSeverity) {
				if banID, banErr := m.autoBan(m.baseCtx, alert, cfg.AutoBanMinutes); banErr == nil && banID != "" {
					alert.BanRuleID = banID
					alert.Status = model.AlertMitigated
				}
			}
		}
	}

	batch.Alerts = append(batch.Alerts, alert)

	bucketNs := (alert.LastSeenNs / int64(time.Minute)) * int64(time.Minute)
	rollupProto := alert.AppProtocol
	if rollupProto == "" {
		rollupProto = alert.Transport
	}
	rollup := model.TrafficRollup1m{
		SourceID:      alert.SourceID,
		BucketStartNs: bucketNs,
		AppProtocol:   rollupProto,
	}
	switch alert.Detector {
	case model.DetectorSuricata:
		rollup.AlertsSuricata = 1
	case model.DetectorSecVec:
		rollup.AlertsSecVec = 1
	default:
		rollup.AlertsExt = 1
	}
	batch.Rollups = append(batch.Rollups, rollup)

	if srcIP != "" {
		c, city := m.resolveGeo(srcIP, srcInt)
		batch.Assets = append(batch.Assets, model.HostAsset{
			SourceID:        alert.SourceID,
			IP:              srcIP,
			IsInternal:      srcInt,
			Country:         c,
			City:            city,
			AlertCount:      1,
			MaxSeverityRank: alert.SeverityRank,
			FirstSeenNs:     alert.FirstSeenNs,
			LastSeenNs:      alert.LastSeenNs,
		})
	}
	if dstIP != "" && dstIP != srcIP {
		c, city := m.resolveGeo(dstIP, dstInt)
		batch.Assets = append(batch.Assets, model.HostAsset{
			SourceID:        alert.SourceID,
			IP:              dstIP,
			IsInternal:      dstInt,
			Country:         c,
			City:            city,
			AlertCount:      1,
			MaxSeverityRank: alert.SeverityRank,
			FirstSeenNs:     alert.FirstSeenNs,
			LastSeenNs:      alert.LastSeenNs,
		})
	}
	if srcIP != "" && dstIP != "" {
		tp := alert.Transport
		if tp == "" {
			tp = "tcp"
		}
		batch.Edges = append(batch.Edges, model.TopologyEdge{
			SourceID:        alert.SourceID,
			SrcIP:           srcIP,
			DstIP:           dstIP,
			DstPort:         alert.DstPort,
			Transport:       tp,
			AppProtocol:     rollupProto,
			Direction:       model.ClassifyDirection(srcInt, dstInt),
			AlertCount:      1,
			MaxSeverityRank: alert.SeverityRank,
			FirstSeenNs:     alert.FirstSeenNs,
			LastSeenNs:      alert.LastSeenNs,
		})
	}
}

// ---------------------------------------------------------------------------
// Background Batch Coalescer & Retention Loop
// ---------------------------------------------------------------------------

func (m *Manager) runIngestWriter() {
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	var pending store.IngestBatch
	pendingCount := 0

	flushNow := func() error {
		if pending.Empty() {
			pendingCount = 0
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := m.store.Ingest().WriteBatch(ctx, pending)
		cancel()
		pending = store.IngestBatch{}
		pendingCount = 0
		return err
	}

	merge := func(src store.IngestBatch) {
		pending.Flows = append(pending.Flows, src.Flows...)
		pending.Events = append(pending.Events, src.Events...)
		pending.Alerts = append(pending.Alerts, src.Alerts...)
		pending.Assets = append(pending.Assets, src.Assets...)
		pending.Edges = append(pending.Edges, src.Edges...)
		pending.Rollups = append(pending.Rollups, src.Rollups...)
		pendingCount += len(src.Flows) + len(src.Events) + len(src.Alerts)
	}

	for {
		select {
		case <-m.baseCtx.Done():
			for {
				select {
				case env := <-m.ingestCh:
					merge(env.batch)
					if env.flush != nil {
						env.flush <- flushNow()
					}
				default:
					_ = flushNow()
					return
				}
			}
		case env := <-m.ingestCh:
			merge(env.batch)
			if env.flush != nil {
				env.flush <- flushNow()
			} else if pendingCount >= flushBatchMax {
				_ = flushNow()
			}
		case <-ticker.C:
			_ = flushNow()
		}
	}
}

func (m *Manager) runMaintenance() {
	pruneTicker := time.NewTicker(time.Hour)
	tickTicker := time.NewTicker(15 * time.Second)
	defer pruneTicker.Stop()
	defer tickTicker.Stop()

	for {
		select {
		case <-m.baseCtx.Done():
			return
		case now := <-tickTicker.C:
			// Periodic clock pulse for future ScopeTick stateful/ML Analyzer plugins.
			sigs := m.orchestrator.DispatchTick(m.baseCtx, now.UTC())
			if len(sigs) > 0 {
				var batch store.IngestBatch
				for _, sig := range sigs {
					m.appendSignalToBatch(&batch, sig)
				}
				m.enqueueBatch(batch)
			}
		case <-pruneTicker.C:
			ctx, cancel := context.WithTimeout(m.baseCtx, 30*time.Second)
			_, _ = m.store.ApplyRetention(ctx)
			cancel()
		}
	}
}

// PatrolSummary produces a strictly sanitized, coarse-counter NDR summary for
// AI Patrol and Assistant prompts (never exposing IPs, domains, payloads, or raw rules).
func (m *Manager) PatrolSummary(ctx context.Context, english bool) string {
	st, err := m.Status(ctx)
	if err != nil {
		return ""
	}
	sinceNs := time.Now().UTC().Add(-24 * time.Hour).UnixNano()
	ov, err := m.store.Query().GetOverview(ctx, model.LiveSourceID, sinceNs, 0)
	if err != nil {
		return ""
	}

	protoParts := make([]string, 0, min(5, len(ov.Protocols)))
	for i := 0; i < len(ov.Protocols) && i < 5; i++ {
		p := ov.Protocols[i]
		protoParts = append(protoParts, fmt.Sprintf("%s=%d", p.AppProtocol, p.Flows))
	}
	protoText := "none"
	if !english {
		protoText = "暂无"
	}
	if len(protoParts) > 0 {
		protoText = strings.Join(protoParts, ", ")
	}

	var suriAlerts, secvecAlerts int64
	for _, d := range ov.Detectors {
		switch d.Detector {
		case model.DetectorSuricata:
			suriAlerts = d.Alerts
		case model.DetectorSecVec:
			secvecAlerts = d.Alerts
		}
	}

	if english {
		state := "stopped"
		if st.LiveRunning {
			state = "capturing"
		}
		return fmt.Sprintf(
			" NDR sensor=%s, store=%s, active Suricata rules=%d, 24h passive flows=%d, L7 events=%d, observed hosts=%d (internal=%d, external=%d), top protocols=[%s], 24h NDR alerts=%d (open=%d, high/critical=%d, suricata=%d, secvec=%d), dropped=%d.",
			state, st.Driver, st.ActiveRules, ov.FlowsTotal, ov.EventsTotal, ov.HostsTotal, ov.InternalHosts, ov.ExternalHosts,
			protoText, ov.AlertsTotal, ov.AlertsOpen, ov.AlertsHighPlus, suriAlerts, secvecAlerts, st.DroppedTelemetry,
		)
	}

	state := "已停止"
	if st.LiveRunning {
		state = "实时抓包中"
	}
	return fmt.Sprintf(
		" NDR 旁路传感器=%s，存储驱动=%s，已启用 Suricata 规则=%d 条，近 24 小时解析流记录=%d 条、L7 协议事件=%d 条、观测主机资产=%d 个（内网=%d、外部=%d），Top 应用协议=[%s]，NDR 告警=%d 条（待处置=%d、高危及以上=%d、Suricata 命中=%d、旁路 SecVec 命中=%d），遥测队列丢弃=%d。",
		state, st.Driver, st.ActiveRules, ov.FlowsTotal, ov.EventsTotal, ov.HostsTotal, ov.InternalHosts, ov.ExternalHosts,
		protoText, ov.AlertsTotal, ov.AlertsOpen, ov.AlertsHighPlus, suriAlerts, secvecAlerts, st.DroppedTelemetry,
	)
}
