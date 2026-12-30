package ingest

import (
	"context"
	"errors"
	"os"
	"sync"

	"github.com/yaklang/shark"
	"github.com/yaklang/shark/suricata"
)

// OfflinePcapSource replays an uploaded PCAP/PCAPNG file through the unified
// Sink with deterministic offline replay clocks.
type OfflinePcapSource struct {
	id          string
	storagePath string
	kind        SourceKind

	// EnableSuricata and SuricataEngine are configured by the offline replay
	// runner before Start.
	EnableSuricata bool
	SuricataEngine *suricata.Engine
	OnFlow         func(*shark.FlowRecord)
	OnEvent        func(*shark.Event)

	mu          sync.Mutex
	running     bool
	startedAtNs int64
	lastErr     string
	session     PacketSession
}

// NewOfflinePcapSource creates an offline replay source for a stored capture.
func NewOfflinePcapSource(id, storagePath string) *OfflinePcapSource {
	return &OfflinePcapSource{
		id:          id,
		storagePath: storagePath,
		kind:        KindOfflinePcap,
	}
}

func (s *OfflinePcapSource) ID() string       { return s.id }
func (s *OfflinePcapSource) Kind() SourceKind { return KindOfflinePcap }

func (s *OfflinePcapSource) Descriptor() Descriptor {
	s.mu.Lock()
	running := s.running
	started := s.startedAtNs
	lastErr := s.lastErr
	session := s.session
	s.mu.Unlock()

	var stats PacketSessionStats
	if session != nil {
		stats = session.Stats()
	}
	return Descriptor{
		ID:               s.id,
		Name:             "离线抓包回放 (PCAP/PCAPNG)",
		Kind:             KindOfflinePcap,
		Capabilities:     cloneStrings(CapabilityFlags(CapRawPackets | CapDecodedL7).Strings()),
		Running:          running,
		PrivilegedHelper: false,
		Detail:           "离线回放抓包文件 " + s.storagePath,
		LastError:        lastErr,
		PacketsIn:        stats.Packets,
		BytesIn:          stats.Bytes,
		StartedAtNs:      started,
	}
}

// Start opens the stored PCAP file and replays it synchronously through the
// sink packet session with ReplayClock enabled.
func (s *OfflinePcapSource) Start(ctx context.Context, sink Sink) error {
	if sink == nil {
		return errors.New("nil ingest sink")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s.storagePath == "" {
		return errors.New("离线抓包文件路径为空")
	}
	f, err := os.Open(s.storagePath)
	if err != nil {
		s.mu.Lock()
		s.lastErr = err.Error()
		s.mu.Unlock()
		return err
	}
	defer f.Close()

	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("离线抓包回放任务已在运行")
	}
	s.running = true
	s.startedAtNs = nowUnixNano()
	s.lastErr = ""
	s.mu.Unlock()

	session, err := sink.OpenPacketSession(ctx, PacketSessionOptions{
		SourceID:       s.id,
		ReplayClock:    true,
		EnableSuricata: s.EnableSuricata,
		SuricataEngine: s.SuricataEngine,
		OnFlow:         s.OnFlow,
		OnEvent:        s.OnEvent,
	})
	if err != nil {
		s.mu.Lock()
		s.running = false
		s.lastErr = err.Error()
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	s.session = session
	s.mu.Unlock()

	replayErr := session.ConsumePcapStream(ctx, f)
	closeErr := session.Close()

	s.mu.Lock()
	s.running = false
	s.session = nil
	if replayErr != nil {
		s.lastErr = replayErr.Error()
	} else if closeErr != nil {
		s.lastErr = closeErr.Error()
	}
	s.mu.Unlock()

	if replayErr != nil {
		return replayErr
	}
	return closeErr
}

// Stop is a no-op for synchronous offline replay; cancellation is controlled
// by the context passed to Start.
func (s *OfflinePcapSource) Stop() error { return nil }

var _ Source = (*OfflinePcapSource)(nil)
