package ingest

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"

	"github.com/yaklang/firebreak/internal/ndr/caphelper"
	"github.com/yaklang/firebreak/internal/ndr/model"
)

// LocalHelperSource consumes a live PCAP byte stream from firebreak-cap through
// either the Unix socket broker or a direct subprocess, and feeds it into the
// unified Shark PacketSession sink.
type LocalHelperSource struct {
	client *caphelper.Client
	id     string

	mu             sync.Mutex
	iface          string
	bpf            string
	promisc        bool
	enableSuricata bool
	running        bool
	startedAtNs    int64
	lastErr        string
	cancel         context.CancelFunc
	done           chan struct{}
	stream         io.ReadCloser
	session        PacketSession
	onExit         func(error)
}

// NewLocalHelperSource creates the built-in local live capture source. If
// client is nil a default caphelper.Client is used.
func NewLocalHelperSource(client *caphelper.Client) *LocalHelperSource {
	if client == nil {
		client = caphelper.NewClient()
	}
	return &LocalHelperSource{
		client:  client,
		id:      model.LiveSourceID,
		promisc: true,
	}
}

// ID returns the canonical live source identifier.
func (s *LocalHelperSource) ID() string { return s.id }

// Kind identifies this source as the privilege-separated local helper.
func (s *LocalHelperSource) Kind() SourceKind { return KindLocalHelper }

// Configure sets capture parameters before Start. It is safe to call between
// Stop and Start cycles.
func (s *LocalHelperSource) Configure(iface, effectiveBPF string, promisc, enableSuricata bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.iface = strings.TrimSpace(iface)
	s.bpf = strings.TrimSpace(effectiveBPF)
	s.promisc = promisc
	s.enableSuricata = enableSuricata
}

// SetOnExit installs an optional callback invoked when a running capture
// stream terminates unexpectedly.
func (s *LocalHelperSource) SetOnExit(fn func(error)) {
	s.mu.Lock()
	s.onExit = fn
	s.mu.Unlock()
}

// Descriptor reports the live source runtime state for the console API.
func (s *LocalHelperSource) Descriptor() Descriptor {
	s.mu.Lock()
	running := s.running
	started := s.startedAtNs
	lastErr := s.lastErr
	iface := s.iface
	session := s.session
	s.mu.Unlock()

	var stats PacketSessionStats
	if session != nil {
		stats = session.Stats()
	}
	detail := "通过 firebreak-cap 特权分离采集实时流量（Unix broker 或独立子进程）"
	if iface != "" {
		detail += "；网卡=" + iface
	}
	return Descriptor{
		ID:               s.id,
		Name:             "本机特权分离实时采集 (firebreak-cap)",
		Kind:             KindLocalHelper,
		Capabilities:     cloneStrings(CapabilityFlags(CapRawPackets | CapDecodedL7).Strings()),
		Running:          running,
		PrivilegedHelper: true,
		Detail:           detail,
		LastError:        lastErr,
		PacketsIn:        stats.Packets,
		BytesIn:          stats.Bytes,
		StartedAtNs:      started,
	}
}

// Start opens the live PCAP stream synchronously (so missing CAP_NET_RAW,
// invalid interface, or BPF errors fail fast) and then consumes it in a managed
// goroutine.
func (s *LocalHelperSource) Start(ctx context.Context, sink Sink) error {
	if sink == nil {
		return errors.New("nil ingest sink")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("本地实时采集源已在运行")
	}
	iface := s.iface
	bpf := s.bpf
	promisc := s.promisc
	enableSuricata := s.enableSuricata
	s.mu.Unlock()

	if iface == "" {
		return errors.New("启用实时旁路抓包前请先选择监听网卡")
	}

	captureCtx, cancel := context.WithCancel(ctx)
	stream, err := s.client.StartCaptureStream(captureCtx, caphelper.CaptureRequest{
		Interface:   iface,
		BPFFilter:   bpf,
		Promiscuous: promisc,
		SnapLen:     65535,
	})
	if err != nil {
		cancel()
		s.mu.Lock()
		s.lastErr = err.Error()
		s.mu.Unlock()
		return err
	}

	session, err := sink.OpenPacketSession(captureCtx, PacketSessionOptions{
		SourceID:            s.id,
		ReplayClock:         false,
		EnableSuricata:      enableSuricata,
		ExtendedTunnelDecap: true,
	})
	if err != nil {
		cancel()
		_ = stream.Close()
		s.mu.Lock()
		s.lastErr = err.Error()
		s.mu.Unlock()
		return err
	}

	done := make(chan struct{})
	s.mu.Lock()
	s.cancel = cancel
	s.done = done
	s.stream = stream
	s.session = session
	s.running = true
	s.startedAtNs = nowUnixNano()
	s.lastErr = ""
	onExit := s.onExit
	s.mu.Unlock()

	go func() {
		defer close(done)
		consumeErr := session.ConsumePcapStream(captureCtx, stream)
		_ = stream.Close()
		_ = session.Close()

		stopping := captureCtx.Err() != nil
		if !stopping && consumeErr == nil {
			consumeErr = errors.New("firebreak-cap 采集流意外结束")
		}
		s.mu.Lock()
		if s.done == done {
			s.running = false
			s.cancel = nil
			s.done = nil
			s.stream = nil
			s.session = nil
			if !stopping && consumeErr != nil {
				s.lastErr = consumeErr.Error()
			}
		}
		s.mu.Unlock()

		if !stopping && consumeErr != nil && onExit != nil {
			onExit(consumeErr)
		}
	}()
	return nil
}

// Stop cancels the capture context, closes the helper stream, waits for the
// consumer goroutine to exit, and releases the PacketSession (so the shared
// live Suricata engine can re-attach on the next start).
func (s *LocalHelperSource) Stop() error {
	s.mu.Lock()
	cancel := s.cancel
	stream := s.stream
	session := s.session
	done := s.done
	s.cancel = nil
	s.done = nil
	s.stream = nil
	s.session = nil
	s.running = false
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if stream != nil {
		_ = stream.Close()
	}
	if done != nil {
		<-done
	}
	if session != nil {
		return session.Close()
	}
	return nil
}

var _ Source = (*LocalHelperSource)(nil)
