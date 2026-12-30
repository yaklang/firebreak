package ingest

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"

	"github.com/yaklang/firebreak/internal/ndr/model"
)

type sharkPacketSession struct {
	ctx  context.Context
	sink Sink
	opts PacketSessionOptions

	mu       sync.Mutex
	analyzer *pcaputil.PacketAnalyzer
	closed   atomic.Bool

	packets atomic.Uint64
	bytes   atomic.Uint64
	flows   atomic.Uint64
	events  atomic.Uint64

	closeOnce sync.Once
	closeErr  error
}

// NewPacketSession creates a Shark-backed PacketSession. For live streams
// (ReplayClock=false) it builds a pcaputil.PacketAnalyzer immediately so
// wall-clock TCP idle expiry and live callbacks behave exactly like native
// capture. Offline replay (ReplayClock=true) uses pcaputil.ReplayPcap inside
// ConsumePcapStream to preserve PCAPNG multi-interface and capture-domain
// deterministic clocks.
func NewPacketSession(ctx context.Context, sink Sink, opts PacketSessionOptions) (PacketSession, error) {
	if sink == nil {
		return nil, errors.New("nil ingest sink")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s := &sharkPacketSession{ctx: ctx, sink: sink, opts: opts}
	if !opts.ReplayClock {
		if err := s.ensureAnalyzer(false); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// FlowRecordToModel converts a Shark FlowRecord into the transport-agnostic
// NDR model.FlowRecord used by the Sink SPI.
func FlowRecordToModel(sourceID string, fr *shark.FlowRecord) model.FlowRecord {
	if fr == nil {
		return model.FlowRecord{SourceID: sourceID}
	}
	return model.FlowRecord{
		SourceID:    sourceID,
		CommunityID: fr.CommunityID,
		Transport:   fr.Transport,
		AppProtocol: fr.ApplicationProtocol,
		VLANID:      fr.VLAN,
		SrcIP:       fr.SrcIP,
		SrcPort:     fr.SrcPort,
		DstIP:       fr.DstIP,
		DstPort:     fr.DstPort,
		PacketsC2S:  fr.Packets[0],
		PacketsS2C:  fr.Packets[1],
		BytesC2S:    fr.Bytes[0],
		BytesS2C:    fr.Bytes[1],
		TCPFlagsC2S: fr.TCPFlags[0],
		TCPFlagsS2C: fr.TCPFlags[1],
		CloseReason: fr.CloseReason,
		FirstSeenNs: fr.FirstSeenNs,
		LastSeenNs:  fr.LastSeenNs,
	}
}

func (s *sharkPacketSession) baseCaptureOptions(ctx context.Context) []pcaputil.CaptureOption {
	opts := []pcaputil.CaptureOption{
		pcaputil.WithContext(ctx),
		pcaputil.WithOnFlowRecord(func(fr *shark.FlowRecord) {
			if fr == nil {
				return
			}
			s.flows.Add(1)
			if s.opts.OnFlow != nil {
				s.opts.OnFlow(fr)
			}
			s.sink.EmitFlow(s.opts.SourceID, FlowRecordToModel(s.opts.SourceID, fr))
		}),
		pcaputil.WithOnProtocolMessage(func(ev *shark.Event) {
			if ev == nil {
				return
			}
			s.events.Add(1)
			if s.opts.OnEvent != nil {
				s.opts.OnEvent(ev)
			}
			s.sink.EmitProtocolEvent(s.opts.SourceID, ev)
		}),
	}
	if s.opts.ExtendedTunnelDecap {
		opts = append(opts, pcaputil.WithExtendedTunnelDecapsulation(true))
	}
	if s.opts.EnableSuricata && s.opts.SuricataEngine != nil {
		opts = append(opts, s.opts.SuricataEngine.CaptureOption())
	}
	return opts
}

func (s *sharkPacketSession) ensureAnalyzer(replay bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return errors.New("packet session closed")
	}
	if s.analyzer != nil {
		return nil
	}
	opts := s.baseCaptureOptions(s.ctx)
	if replay || s.opts.ReplayClock {
		opts = append(opts, pcaputil.WithCaptureReplayClock())
	}
	analyzer, err := pcaputil.NewPacketAnalyzer(opts...)
	if err != nil {
		return err
	}
	s.analyzer = analyzer
	return nil
}

func (s *sharkPacketSession) FeedPacket(raw []byte, ci gopacket.CaptureInfo, link layers.LinkType) error {
	if s.closed.Load() {
		return errors.New("packet session closed")
	}
	if len(raw) == 0 {
		return nil
	}
	if ci.CaptureLength == 0 {
		ci.CaptureLength = len(raw)
	}
	if ci.Length < len(raw) {
		ci.Length = len(raw)
	}
	if s.opts.ReplayClock {
		if err := s.ensureAnalyzer(true); err != nil {
			return err
		}
	}
	s.mu.Lock()
	analyzer := s.analyzer
	s.mu.Unlock()
	if analyzer == nil {
		return errors.New("packet analyzer not initialized")
	}
	if err := analyzer.Feed(raw, ci, link); err != nil {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		return err
	}
	s.packets.Add(1)
	s.bytes.Add(uint64(len(raw)))
	return nil
}

func (s *sharkPacketSession) ConsumePcapStream(ctx context.Context, r io.Reader) error {
	if r == nil {
		return errors.New("nil pcap stream")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s.closed.Load() {
		return errors.New("packet session closed")
	}
	if s.opts.ReplayClock {
		opts := s.baseCaptureOptions(ctx)
		opts = append(opts, pcaputil.WithCaptureReplayClock())
		cr := &countingReader{r: r, dst: &s.bytes}
		return pcaputil.ReplayPcap(cr, opts...)
	}

	reader, err := pcaputil.NewCaptureReader(r)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, ci, readErr := reader.ReadPacketData()
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return readErr
		}
		if err := s.FeedPacket(raw, ci, reader.LinkType()); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
}

func (s *sharkPacketSession) Stats() PacketSessionStats {
	return PacketSessionStats{
		Packets: s.packets.Load(),
		Bytes:   s.bytes.Load(),
		Flows:   s.flows.Load(),
		Events:  s.events.Load(),
	}
}

func (s *sharkPacketSession) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.mu.Lock()
		analyzer := s.analyzer
		s.analyzer = nil
		s.mu.Unlock()
		if analyzer != nil {
			s.closeErr = analyzer.Close()
		}
	})
	return s.closeErr
}

type countingReader struct {
	r   io.Reader
	dst *atomic.Uint64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 && c.dst != nil {
		c.dst.Add(uint64(n))
	}
	return n, err
}

var _ PacketSession = (*sharkPacketSession)(nil)
