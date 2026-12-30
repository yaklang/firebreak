// Package store defines the backend-agnostic persistence contract for FireBreak NDR.
// Embedded deployments use the built-in SQLite WAL driver, while enterprise or
// clustered deployments can register PostgreSQL or ClickHouse drivers (or compose
// them via NewCompositeStore) without changing upper NDR layers.
package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/yaklang/firebreak/internal/ndr/model"
)

var (
	ErrNotFound = errors.New("记录不存在")
	ErrConflict = errors.New("配置版本冲突，请刷新后重试")
)

type Options struct {
	MaxOpenConns int
	ReadOnly     bool
}

type PruneStats struct {
	FlowsDeleted   int64 `json:"flowsDeleted"`
	EventsDeleted  int64 `json:"eventsDeleted"`
	AlertsDeleted  int64 `json:"alertsDeleted"`
	AssetsDeleted  int64 `json:"assetsDeleted"`
	EdgesDeleted   int64 `json:"edgesDeleted"`
	RollupsDeleted int64 `json:"rollupsDeleted"`
}

// Store aggregates configuration transactions, high-throughput telemetry batch
// ingestion, and analytical queries behind a driver-independent boundary.
type Store interface {
	DriverName() string
	Migrate(ctx context.Context) error
	Health(ctx context.Context) error
	ApplyRetention(ctx context.Context) (PruneStats, error)
	Close() error

	Config() ConfigRepository
	Ingest() IngestRepository
	Query() QueryRepository
}

// ConfigRepository handles low-frequency, strongly consistent control-plane state.
type ConfigRepository interface {
	GetSensorConfig(ctx context.Context) (model.SensorConfig, error)
	SaveSensorConfig(ctx context.Context, cfg model.SensorConfig) (model.SensorConfig, error)

	ListRulesets(ctx context.Context, includeContent bool) ([]model.SuricataRuleset, error)
	GetRuleset(ctx context.Context, id string) (model.SuricataRuleset, error)
	UpsertRuleset(ctx context.Context, rs model.SuricataRuleset) error
	SetRulesetEnabled(ctx context.Context, id string, enabled bool, actor string, nowNs int64) error
	DeleteRuleset(ctx context.Context, id string) error

	CreatePcapJob(ctx context.Context, job model.PcapJob) error
	UpdatePcapJob(ctx context.Context, job model.PcapJob) error
	GetPcapJob(ctx context.Context, id string) (model.PcapJob, error)
	ListPcapJobs(ctx context.Context, limit int) ([]model.PcapJob, error)
	DeletePcapJobCascade(ctx context.Context, jobID string) error

	DisposeAlert(ctx context.Context, id, status, banRuleID, actor string, nowNs int64) error
}

// IngestBatch carries one coalesced flush window of NDR telemetry records.
type IngestBatch struct {
	Flows   []model.FlowRecord
	Events  []model.ProtocolEvent
	Alerts  []model.DetectionAlert
	Assets  []model.HostAsset
	Edges   []model.TopologyEdge
	Rollups []model.TrafficRollup1m
}

func (b IngestBatch) Empty() bool {
	return len(b.Flows) == 0 && len(b.Events) == 0 && len(b.Alerts) == 0 &&
		len(b.Assets) == 0 && len(b.Edges) == 0 && len(b.Rollups) == 0
}

// IngestRepository writes batched telemetry with idempotent alert/asset/rollup merges.
type IngestRepository interface {
	WriteBatch(ctx context.Context, batch IngestBatch) error
}

// QueryRepository serves keyset-paginated records, timelines, topology, and rollups.
type QueryRepository interface {
	GetOverview(ctx context.Context, sourceID string, sinceNs, untilNs int64) (model.OverviewMetrics, error)
	ListFlows(ctx context.Context, q model.FlowQuery) (model.Page[model.FlowRecord], error)
	GetFlowTimeline(ctx context.Context, sourceID, communityID string, eventLimit int) ([]model.FlowRecord, []model.ProtocolEvent, error)
	ListAlerts(ctx context.Context, q model.AlertQuery) (model.Page[model.DetectionAlert], error)
	GetAlert(ctx context.Context, id string) (model.DetectionAlert, error)
	ListHostAssets(ctx context.Context, q model.AssetQuery) (model.Page[model.HostAsset], error)
	GetTopology(ctx context.Context, q model.TopologyQuery) (model.TopologyGraph, error)
}

type DriverOpener func(ctx context.Context, dsn string, opts Options) (Store, error)

var (
	driversMu sync.RWMutex
	drivers   = map[string]DriverOpener{}
)

// RegisterDriver registers a database backend scheme (for example "sqlite",
// "postgres", or "clickhouse").
func RegisterDriver(scheme string, opener DriverOpener) {
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if scheme == "" || opener == nil {
		panic("ndr/store: invalid driver registration")
	}
	driversMu.Lock()
	drivers[scheme] = opener
	driversMu.Unlock()
}

func RegisteredDrivers() []string {
	driversMu.RLock()
	defer driversMu.RUnlock()
	out := make([]string, 0, len(drivers))
	for k := range drivers {
		out = append(out, k)
	}
	return out
}

// Open instantiates a Store from a "<scheme>://<target>" DSN. Bare file paths
// default to the "sqlite" scheme for single-node ergonomic configuration.
func Open(ctx context.Context, dsn string, opts Options) (Store, error) {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return nil, errors.New("ndr/store: empty DSN")
	}
	scheme := "sqlite"
	target := dsn
	if idx := strings.Index(dsn, "://"); idx > 0 {
		scheme = strings.ToLower(dsn[:idx])
		target = dsn[idx+3:]
	}
	driversMu.RLock()
	opener, ok := drivers[scheme]
	driversMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("ndr/store: unsupported database driver %q", scheme)
	}
	return opener(ctx, target, opts)
}

// CompositeStore routes control-plane transactions to a relational Store (e.g.
// PostgreSQL) and high-volume telemetry ingestion/queries to an analytical
// Store (e.g. ClickHouse).
type CompositeStore struct {
	control   Store
	telemetry Store
}

func NewCompositeStore(control, telemetry Store) (*CompositeStore, error) {
	if control == nil || telemetry == nil {
		return nil, errors.New("ndr/store: composite store requires both control and telemetry stores")
	}
	return &CompositeStore{control: control, telemetry: telemetry}, nil
}

func (c *CompositeStore) DriverName() string {
	return c.control.DriverName() + "+" + c.telemetry.DriverName()
}

func (c *CompositeStore) Migrate(ctx context.Context) error {
	if err := c.control.Migrate(ctx); err != nil {
		return err
	}
	if c.telemetry != c.control {
		return c.telemetry.Migrate(ctx)
	}
	return nil
}

func (c *CompositeStore) Health(ctx context.Context) error {
	if err := c.control.Health(ctx); err != nil {
		return err
	}
	if c.telemetry != c.control {
		return c.telemetry.Health(ctx)
	}
	return nil
}

func (c *CompositeStore) ApplyRetention(ctx context.Context) (PruneStats, error) {
	return c.telemetry.ApplyRetention(ctx)
}

func (c *CompositeStore) Close() error {
	err1 := c.telemetry.Close()
	var err2 error
	if c.control != c.telemetry {
		err2 = c.control.Close()
	}
	return errors.Join(err1, err2)
}

func (c *CompositeStore) Config() ConfigRepository { return c.control.Config() }
func (c *CompositeStore) Ingest() IngestRepository { return c.telemetry.Ingest() }
func (c *CompositeStore) Query() QueryRepository   { return c.telemetry.Query() }
