// Package ingest defines FireBreak NDR's unified pluggable data-source
// ingestion SPI. Local live capture, offline PCAP replay, and future external
// sources (VXLAN/TZSP/GENEVE UDP mirrors, remote agents, HTTP mirrors, flow
// telemetry, and external event streams) all plug into this boundary and emit
// normalized telemetry into a Sink without coupling data sources to Shark,
// Suricata, SecVec, or storage internals.
package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/suricata"

	"github.com/yaklang/firebreak/internal/ndr/analyze"
	"github.com/yaklang/firebreak/internal/ndr/model"
)

// SourceKind identifies a data-source driver class.
type SourceKind string

const (
	KindLocalHelper  SourceKind = "local_helper"
	KindOfflinePcap  SourceKind = "offline_pcap"
	KindTunnelUDP    SourceKind = "tunnel_udp"
	KindRemoteAgent  SourceKind = "remote_agent"
	KindHTTPMirror   SourceKind = "http_mirror"
	KindFlowTelemetry SourceKind = "flow_telemetry"
	KindExternalEvent SourceKind = "external_event"
)

// CapabilityFlags advertises what telemetry a data source can produce.
type CapabilityFlags uint32

const (
	CapRawPackets CapabilityFlags = 1 << iota
	CapDecodedL7
	CapFlowMetadata
	CapExternalAlerts
)

// Strings returns the stable capability identifiers for UI/API descriptors.
func (f CapabilityFlags) Strings() []string {
	out := make([]string, 0, 4)
	if f&CapRawPackets != 0 {
		out = append(out, "raw_packets")
	}
	if f&CapDecodedL7 != 0 {
		out = append(out, "decoded_l7")
	}
	if f&CapFlowMetadata != 0 {
		out = append(out, "flow_metadata")
	}
	if f&CapExternalAlerts != 0 {
		out = append(out, "external_alerts")
	}
	return out
}

// Descriptor is the runtime-safe description of a registered data source.
type Descriptor struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Kind             SourceKind `json:"kind"`
	Capabilities     []string `json:"capabilities"`
	Running          bool     `json:"running"`
	PrivilegedHelper bool     `json:"privilegedHelper"`
	Detail           string   `json:"detail,omitempty"`
	LastError        string   `json:"lastError,omitempty"`
	PacketsIn        uint64   `json:"packetsIn"`
	BytesIn          uint64   `json:"bytesIn"`
	StartedAtNs      int64    `json:"startedAtNs,omitempty"`
}

// PacketSessionOptions controls a packet-analytics session opened by a source.
type PacketSessionOptions struct {
	SourceID               string
	ReplayClock            bool
	EnableSuricata         bool
	ExtendedTunnelDecap    bool
	SuricataEngine         *suricata.Engine
	OnFlow                 func(*shark.FlowRecord)
	OnEvent                func(*shark.Event)
}

// PacketSessionStats reports packet-session ingest counters.
type PacketSessionStats struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
	Flows   uint64 `json:"flows"`
	Events  uint64 `json:"events"`
}

// PacketSession is a single-pass packet ingest session bound to a Sink.
type PacketSession interface {
	FeedPacket(raw []byte, ci gopacket.CaptureInfo, link layers.LinkType) error
	ConsumePcapStream(ctx context.Context, r io.Reader) error
	Stats() PacketSessionStats
	Close() error
}

// Sink is implemented by the NDR Manager and receives normalized telemetry
// from every data source regardless of transport or vendor.
type Sink interface {
	OpenPacketSession(ctx context.Context, opts PacketSessionOptions) (PacketSession, error)
	EmitFlow(sourceID string, flow model.FlowRecord)
	EmitProtocolEvent(sourceID string, ev *shark.Event)
	EmitSignal(sourceID string, sig analyze.Signal)
}

// Source is the lifecycle contract for every NDR data source driver.
type Source interface {
	ID() string
	Kind() SourceKind
	Descriptor() Descriptor
	Start(ctx context.Context, sink Sink) error
	Stop() error
}

// SourceFactory builds a Source from its JSON configuration blob.
type SourceFactory func(cfg json.RawMessage) (Source, error)

// ErrNotImplemented marks reserved data-source drivers whose listener contract
// is registered but not yet implemented.
var ErrNotImplemented = errors.New("data source driver not implemented")

// Registry is a thread-safe source-factory and live-source registry.
type Registry struct {
	mu           sync.RWMutex
	factories    map[SourceKind]SourceFactory
	factoryOrder []SourceKind
	sources      map[string]Source
	sourceOrder  []string
}

// NewRegistry creates a registry pre-populated with all built-in and reserved
// source kinds. Local helper and offline replay have working factories; the
// upcoming external source kinds have reserved contracts ready for mounting.
func NewRegistry() *Registry {
	r := &Registry{
		factories: make(map[SourceKind]SourceFactory),
		sources:   make(map[string]Source),
	}
	for _, kind := range []SourceKind{
		KindLocalHelper,
		KindOfflinePcap,
		KindTunnelUDP,
		KindRemoteAgent,
		KindHTTPMirror,
		KindFlowTelemetry,
		KindExternalEvent,
	} {
		r.RegisterFactory(kind, defaultFactoryFor(kind))
	}
	return r
}

func defaultFactoryFor(kind SourceKind) SourceFactory {
	switch kind {
	case KindLocalHelper:
		return func(cfg json.RawMessage) (Source, error) {
			var parsed LocalHelperConfig
			if len(cfg) > 0 {
				if err := json.Unmarshal(cfg, &parsed); err != nil {
					return nil, err
				}
			}
			src := NewLocalHelperSource(nil)
			src.Configure(parsed.Interface, parsed.BPFFilter, parsed.Promiscuous, parsed.EnableSuricata)
			return src, nil
		}
	case KindOfflinePcap:
		return func(cfg json.RawMessage) (Source, error) {
			var parsed OfflinePcapConfig
			if len(cfg) > 0 {
				if err := json.Unmarshal(cfg, &parsed); err != nil {
					return nil, err
				}
			}
			if parsed.ID == "" || parsed.StoragePath == "" {
				return nil, errors.New("offline_pcap factory requires id and storagePath")
			}
			src := NewOfflinePcapSource(parsed.ID, parsed.StoragePath)
			src.EnableSuricata = parsed.EnableSuricata
			return src, nil
		}
	default:
		k := kind
		return func(json.RawMessage) (Source, error) {
			return nil, fmt.Errorf("%w: %s", ErrNotImplemented, k)
		}
	}
}

// RegisterFactory registers or replaces the factory for a source kind.
func (r *Registry) RegisterFactory(kind SourceKind, factory SourceFactory) {
	if r == nil || kind == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.factories == nil {
		r.factories = make(map[SourceKind]SourceFactory)
	}
	if _, exists := r.factories[kind]; !exists {
		r.factoryOrder = append(r.factoryOrder, kind)
	}
	r.factories[kind] = factory
}

// SupportedKinds returns all registered factory kinds in deterministic order.
func (r *Registry) SupportedKinds() []SourceKind {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]SourceKind, 0, len(r.factoryOrder))
	out = append(out, r.factoryOrder...)
	return out
}

// CreateSource instantiates a source through its registered factory.
func (r *Registry) CreateSource(kind SourceKind, cfg json.RawMessage) (Source, error) {
	if r == nil {
		return nil, errors.New("nil source registry")
	}
	r.mu.RLock()
	factory := r.factories[kind]
	r.mu.RUnlock()
	if factory == nil {
		return nil, fmt.Errorf("unsupported data source kind: %s", kind)
	}
	return factory(cfg)
}

// RegisterSource registers or replaces a live source instance by ID.
func (r *Registry) RegisterSource(src Source) {
	if r == nil || src == nil || src.ID() == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sources == nil {
		r.sources = make(map[string]Source)
	}
	if _, exists := r.sources[src.ID()]; !exists {
		r.sourceOrder = append(r.sourceOrder, src.ID())
	}
	r.sources[src.ID()] = src
}

// UnregisterSource removes a source from the registry.
func (r *Registry) UnregisterSource(id string) {
	if r == nil || id == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.sources[id]; !exists {
		return
	}
	delete(r.sources, id)
	for i, existing := range r.sourceOrder {
		if existing == id {
			r.sourceOrder = append(r.sourceOrder[:i], r.sourceOrder[i+1:]...)
			break
		}
	}
}

// ListDescriptors snapshots descriptors for all registered live sources.
func (r *Registry) ListDescriptors() []Descriptor {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	ordered := make([]Source, 0, len(r.sourceOrder))
	for _, id := range r.sourceOrder {
		if src, ok := r.sources[id]; ok {
			ordered = append(ordered, src)
		}
	}
	r.mu.RUnlock()
	out := make([]Descriptor, 0, len(ordered))
	for _, src := range ordered {
		out = append(out, src.Descriptor())
	}
	return out
}

// LocalHelperConfig configures a local_helper source through its factory.
type LocalHelperConfig struct {
	Interface      string `json:"interface"`
	BPFFilter      string `json:"bpfFilter"`
	Promiscuous    bool   `json:"promiscuous"`
	EnableSuricata bool   `json:"enableSuricata"`
}

// OfflinePcapConfig configures an offline_pcap source through its factory.
type OfflinePcapConfig struct {
	ID             string `json:"id"`
	StoragePath    string `json:"storagePath"`
	EnableSuricata bool   `json:"enableSuricata"`
}

// nowUnixNano is overridable in tests if needed.
var nowUnixNano = func() int64 { return time.Now().UTC().UnixNano() }

// cloneStrings makes a defensive copy of string slices in descriptors.
func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

// ensure io is referenced for documentation/tooling parity.
var _ io.Reader
