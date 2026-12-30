package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"github.com/yaklang/firebreak/internal/ndr/model"
	"github.com/yaklang/firebreak/internal/ndr/store"
)

func init() {
	store.RegisterDriver("sqlite", Open)
	store.RegisterDriver("sqlite3", Open)
}

type Store struct {
	db      *sql.DB
	path    string
	writeMu sync.Mutex
}

// Open opens or creates an SQLite WAL database at targetPath with 0600 permissions.
func Open(ctx context.Context, targetPath string, opts store.Options) (store.Store, error) {
	targetPath = strings.TrimSpace(targetPath)
	if targetPath == "" {
		return nil, errors.New("ndr/sqlite: empty database path")
	}
	var dsn string
	if targetPath == ":memory:" || strings.HasPrefix(targetPath, "file:") {
		dsn = targetPath
	} else {
		abs, err := filepath.Abs(targetPath)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(abs), 0700); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return nil, err
		}
		_ = f.Close()
		targetPath = abs
		dsn = (&url.URL{Scheme: "file", Path: filepath.ToSlash(abs)}).String() +
			"?_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=5000&_foreign_keys=ON"
	}
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, err
	}
	maxConns := opts.MaxOpenConns
	if maxConns <= 0 {
		if targetPath == ":memory:" {
			maxConns = 1
		} else {
			maxConns = 4
		}
	}
	db.SetMaxOpenConns(maxConns)
	s := &Store{db: db, path: targetPath}
	if err := s.Health(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) DriverName() string             { return "sqlite" }
func (s *Store) Config() store.ConfigRepository { return s }
func (s *Store) Ingest() store.IngestRepository { return s }
func (s *Store) Query() store.QueryRepository   { return s }

func (s *Store) Health(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Migrate(ctx context.Context) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, migrationV1SQL); err != nil {
		return fmt.Errorf("ndr/sqlite migrate v1: %w", err)
	}
	sum := sha256.Sum256([]byte(migrationV1SQL))
	checksum := hex.EncodeToString(sum[:])

	var existing string
	err = tx.QueryRowContext(ctx, "SELECT checksum FROM ndr_schema_migrations WHERE version = 1").Scan(&existing)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = tx.ExecContext(ctx,
			"INSERT INTO ndr_schema_migrations (version, description, checksum, applied_at_ns) VALUES (1, ?, ?, ?)",
			migrationV1Description, checksum, time.Now().UTC().UnixNano(),
		)
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ApplyRetention(ctx context.Context) (store.PruneStats, error) {
	cfg, err := s.GetSensorConfig(ctx)
	if err != nil {
		return store.PruneStats{}, err
	}
	cutoffNs := time.Now().UTC().Add(-time.Duration(cfg.RetentionDays) * 24 * time.Hour).UnixNano()

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return store.PruneStats{}, err
	}
	defer tx.Rollback()

	var stats store.PruneStats
	execCount := func(query string, args ...any) (int64, error) {
		res, e := tx.ExecContext(ctx, query, args...)
		if e != nil {
			return 0, e
		}
		n, _ := res.RowsAffected()
		return n, nil
	}

	if n, err := execCount(
		`DELETE FROM ndr_flows WHERE source_id = 'live' AND (last_seen_ns < ? OR rowid <= COALESCE((SELECT MAX(rowid) FROM ndr_flows WHERE source_id = 'live'), 0) - ?)`,
		cutoffNs, cfg.MaxFlows,
	); err != nil {
		return stats, err
	} else {
		stats.FlowsDeleted = n
	}

	if n, err := execCount(
		`DELETE FROM ndr_protocol_events WHERE source_id = 'live' AND (timestamp_ns < ? OR rowid <= COALESCE((SELECT MAX(rowid) FROM ndr_protocol_events WHERE source_id = 'live'), 0) - ?)`,
		cutoffNs, cfg.MaxEvents,
	); err != nil {
		return stats, err
	} else {
		stats.EventsDeleted = n
	}

	if n, err := execCount(
		`DELETE FROM ndr_alerts WHERE source_id = 'live' AND (last_seen_ns < ? OR rowid <= COALESCE((SELECT MAX(rowid) FROM ndr_alerts WHERE source_id = 'live'), 0) - ?)`,
		cutoffNs, cfg.MaxAlerts,
	); err != nil {
		return stats, err
	} else {
		stats.AlertsDeleted = n
	}

	if n, err := execCount(`DELETE FROM ndr_host_assets WHERE source_id = 'live' AND last_seen_ns < ?`, cutoffNs); err != nil {
		return stats, err
	} else {
		stats.AssetsDeleted = n
	}

	if n, err := execCount(`DELETE FROM ndr_topology_edges WHERE source_id = 'live' AND last_seen_ns < ?`, cutoffNs); err != nil {
		return stats, err
	} else {
		stats.EdgesDeleted = n
	}

	if n, err := execCount(`DELETE FROM ndr_traffic_rollups_1m WHERE source_id = 'live' AND bucket_start_ns < ?`, cutoffNs); err != nil {
		return stats, err
	} else {
		stats.RollupsDeleted = n
	}

	if err := tx.Commit(); err != nil {
		return stats, err
	}
	return stats, nil
}

// ---------------------------------------------------------------------------
// ConfigRepository
// ---------------------------------------------------------------------------

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (s *Store) GetSensorConfig(ctx context.Context) (model.SensorConfig, error) {
	cfg := model.DefaultSensorConfig()
	var enabled, promisc, suri, secvec, autoBan int
	var homeRaw, flagsRaw string
	err := s.db.QueryRowContext(ctx, `
		SELECT version, enabled, iface, bpf_filter, promisc, home_nets_json,
		       enable_suricata, enable_secvec, analyzer_flags_json,
		       auto_ban_enabled, auto_ban_min_severity, auto_ban_minutes,
		       retention_days, max_flows, max_events, max_alerts, updated_by, updated_at_ns
		FROM ndr_sensor_config WHERE id = 1
	`).Scan(
		&cfg.Version, &enabled, &cfg.Interface, &cfg.BPFFilter, &promisc, &homeRaw,
		&suri, &secvec, &flagsRaw,
		&autoBan, &cfg.AutoBanMinSeverity, &cfg.AutoBanMinutes,
		&cfg.RetentionDays, &cfg.MaxFlows, &cfg.MaxEvents, &cfg.MaxAlerts, &cfg.UpdatedBy, &cfg.UpdatedAtNs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	cfg.Enabled = enabled != 0
	cfg.Promiscuous = promisc != 0
	cfg.EnableSuricata = suri != 0
	cfg.EnableSecVec = secvec != 0
	cfg.AutoBanEnabled = autoBan != 0
	if homeRaw != "" {
		_ = json.Unmarshal([]byte(homeRaw), &cfg.HomeNets)
	}
	if flagsRaw != "" {
		_ = json.Unmarshal([]byte(flagsRaw), &cfg.AnalyzerFlags)
	}
	if cfg.AnalyzerFlags == nil {
		cfg.AnalyzerFlags = map[string]bool{}
	}
	return cfg, nil
}

func (s *Store) SaveSensorConfig(ctx context.Context, cfg model.SensorConfig) (model.SensorConfig, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return cfg, err
	}
	homeJSON, err := json.Marshal(cfg.HomeNets)
	if err != nil {
		return cfg, err
	}
	flagsJSON, err := json.Marshal(cfg.AnalyzerFlags)
	if err != nil {
		return cfg, err
	}
	if cfg.UpdatedAtNs <= 0 {
		cfg.UpdatedAtNs = time.Now().UTC().UnixNano()
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	res, err := s.db.ExecContext(ctx, `
		UPDATE ndr_sensor_config
		SET version = version + 1,
		    enabled = ?, iface = ?, bpf_filter = ?, promisc = ?, home_nets_json = ?,
		    enable_suricata = ?, enable_secvec = ?, analyzer_flags_json = ?,
		    auto_ban_enabled = ?, auto_ban_min_severity = ?, auto_ban_minutes = ?,
		    retention_days = ?, max_flows = ?, max_events = ?, max_alerts = ?,
		    updated_by = ?, updated_at_ns = ?
		WHERE id = 1 AND version = ?
	`,
		boolToInt(cfg.Enabled), cfg.Interface, cfg.BPFFilter, boolToInt(cfg.Promiscuous), string(homeJSON),
		boolToInt(cfg.EnableSuricata), boolToInt(cfg.EnableSecVec), string(flagsJSON),
		boolToInt(cfg.AutoBanEnabled), cfg.AutoBanMinSeverity, cfg.AutoBanMinutes,
		cfg.RetentionDays, cfg.MaxFlows, cfg.MaxEvents, cfg.MaxAlerts,
		cfg.UpdatedBy, cfg.UpdatedAtNs, cfg.Version,
	)
	if err != nil {
		return cfg, err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return cfg, store.ErrConflict
	}
	cfg.Version++
	return cfg, nil
}

func (s *Store) ListRulesets(ctx context.Context, includeContent bool) ([]model.SuricataRuleset, error) {
	contentCol := "''"
	if includeContent {
		contentCol = "content"
	}
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT id, name, description, kind, enabled, priority_order,
		       total_rules, valid_rules, invalid_rules, diagnostics_json,
		       sha256, %s, updated_by, created_at_ns, updated_at_ns
		FROM ndr_suricata_rulesets
		ORDER BY priority_order ASC, kind ASC, name ASC
	`, contentCol))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.SuricataRuleset, 0)
	for rows.Next() {
		rs, err := scanRuleset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rs)
	}
	return out, rows.Err()
}

func (s *Store) GetRuleset(ctx context.Context, id string) (model.SuricataRuleset, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, description, kind, enabled, priority_order,
		       total_rules, valid_rules, invalid_rules, diagnostics_json,
		       sha256, content, updated_by, created_at_ns, updated_at_ns
		FROM ndr_suricata_rulesets WHERE id = ?
	`, id)
	rs, err := scanRuleset(row)
	if errors.Is(err, sql.ErrNoRows) {
		return rs, store.ErrNotFound
	}
	return rs, err
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRuleset(r rowScanner) (model.SuricataRuleset, error) {
	var rs model.SuricataRuleset
	var enabled int
	var diagRaw string
	err := r.Scan(
		&rs.ID, &rs.Name, &rs.Description, &rs.Kind, &enabled, &rs.PriorityOrder,
		&rs.TotalRules, &rs.ValidRules, &rs.InvalidRules, &diagRaw,
		&rs.SHA256, &rs.Content, &rs.UpdatedBy, &rs.CreatedAtNs, &rs.UpdatedAtNs,
	)
	if err != nil {
		return rs, err
	}
	rs.Enabled = enabled != 0
	if diagRaw != "" {
		_ = json.Unmarshal([]byte(diagRaw), &rs.Diagnostics)
	}
	if rs.Diagnostics == nil {
		rs.Diagnostics = []model.ValidationIssue{}
	}
	return rs, nil
}

func (s *Store) UpsertRuleset(ctx context.Context, rs model.SuricataRuleset) error {
	if rs.Diagnostics == nil {
		rs.Diagnostics = []model.ValidationIssue{}
	}
	diagJSON, err := json.Marshal(rs.Diagnostics)
	if err != nil {
		return err
	}
	now := time.Now().UTC().UnixNano()
	if rs.CreatedAtNs <= 0 {
		rs.CreatedAtNs = now
	}
	if rs.UpdatedAtNs <= 0 {
		rs.UpdatedAtNs = now
	}
	if rs.SHA256 == "" {
		sum := sha256.Sum256([]byte(rs.Content))
		rs.SHA256 = hex.EncodeToString(sum[:])
	}
	if rs.PriorityOrder == 0 {
		rs.PriorityOrder = 100
	}
	if rs.UpdatedBy == "" {
		rs.UpdatedBy = "system"
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO ndr_suricata_rulesets (
			id, name, description, kind, enabled, priority_order,
			total_rules, valid_rules, invalid_rules, diagnostics_json,
			sha256, content, updated_by, created_at_ns, updated_at_ns
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			description = excluded.description,
			kind = excluded.kind,
			enabled = excluded.enabled,
			priority_order = excluded.priority_order,
			total_rules = excluded.total_rules,
			valid_rules = excluded.valid_rules,
			invalid_rules = excluded.invalid_rules,
			diagnostics_json = excluded.diagnostics_json,
			sha256 = excluded.sha256,
			content = excluded.content,
			updated_by = excluded.updated_by,
			updated_at_ns = excluded.updated_at_ns
	`,
		rs.ID, rs.Name, rs.Description, rs.Kind, boolToInt(rs.Enabled), rs.PriorityOrder,
		rs.TotalRules, rs.ValidRules, rs.InvalidRules, string(diagJSON),
		rs.SHA256, rs.Content, rs.UpdatedBy, rs.CreatedAtNs, rs.UpdatedAtNs,
	)
	return err
}

func (s *Store) SetRulesetEnabled(ctx context.Context, id string, enabled bool, actor string, nowNs int64) error {
	if nowNs <= 0 {
		nowNs = time.Now().UTC().UnixNano()
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	res, err := s.db.ExecContext(ctx, `
		UPDATE ndr_suricata_rulesets SET enabled = ?, updated_by = ?, updated_at_ns = ? WHERE id = ?
	`, boolToInt(enabled), actor, nowNs, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) DeleteRuleset(ctx context.Context, id string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	res, err := s.db.ExecContext(ctx, `DELETE FROM ndr_suricata_rulesets WHERE id = ? AND kind <> 'builtin'`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) CreatePcapJob(ctx context.Context, job model.PcapJob) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO ndr_pcap_jobs (
			id, filename, storage_path, sha256, size_bytes, status,
			packets_total, bytes_total, flows_total, events_total, alerts_total,
			capture_first_ns, capture_last_ns, error_message, created_by,
			created_at_ns, started_at_ns, completed_at_ns
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		job.ID, job.Filename, job.StoragePath, job.SHA256, job.SizeBytes, job.Status,
		job.PacketsTotal, job.BytesTotal, job.FlowsTotal, job.EventsTotal, job.AlertsTotal,
		job.CaptureFirstNs, job.CaptureLastNs, job.ErrorMessage, job.CreatedBy,
		job.CreatedAtNs, job.StartedAtNs, job.CompletedAtNs,
	)
	return err
}

func (s *Store) UpdatePcapJob(ctx context.Context, job model.PcapJob) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	res, err := s.db.ExecContext(ctx, `
		UPDATE ndr_pcap_jobs
		SET status = ?, packets_total = ?, bytes_total = ?, flows_total = ?,
		    events_total = ?, alerts_total = ?, capture_first_ns = ?, capture_last_ns = ?,
		    error_message = ?, started_at_ns = ?, completed_at_ns = ?
		WHERE id = ?
	`,
		job.Status, job.PacketsTotal, job.BytesTotal, job.FlowsTotal,
		job.EventsTotal, job.AlertsTotal, job.CaptureFirstNs, job.CaptureLastNs,
		job.ErrorMessage, job.StartedAtNs, job.CompletedAtNs, job.ID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) GetPcapJob(ctx context.Context, id string) (model.PcapJob, error) {
	var job model.PcapJob
	err := s.db.QueryRowContext(ctx, `
		SELECT id, filename, storage_path, sha256, size_bytes, status,
		       packets_total, bytes_total, flows_total, events_total, alerts_total,
		       capture_first_ns, capture_last_ns, error_message, created_by,
		       created_at_ns, started_at_ns, completed_at_ns
		FROM ndr_pcap_jobs WHERE id = ?
	`, id).Scan(
		&job.ID, &job.Filename, &job.StoragePath, &job.SHA256, &job.SizeBytes, &job.Status,
		&job.PacketsTotal, &job.BytesTotal, &job.FlowsTotal, &job.EventsTotal, &job.AlertsTotal,
		&job.CaptureFirstNs, &job.CaptureLastNs, &job.ErrorMessage, &job.CreatedBy,
		&job.CreatedAtNs, &job.StartedAtNs, &job.CompletedAtNs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return job, store.ErrNotFound
	}
	return job, err
}

func (s *Store) ListPcapJobs(ctx context.Context, limit int) ([]model.PcapJob, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, filename, storage_path, sha256, size_bytes, status,
		       packets_total, bytes_total, flows_total, events_total, alerts_total,
		       capture_first_ns, capture_last_ns, error_message, created_by,
		       created_at_ns, started_at_ns, completed_at_ns
		FROM ndr_pcap_jobs
		ORDER BY created_at_ns DESC, id DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.PcapJob, 0)
	for rows.Next() {
		var job model.PcapJob
		if err := rows.Scan(
			&job.ID, &job.Filename, &job.StoragePath, &job.SHA256, &job.SizeBytes, &job.Status,
			&job.PacketsTotal, &job.BytesTotal, &job.FlowsTotal, &job.EventsTotal, &job.AlertsTotal,
			&job.CaptureFirstNs, &job.CaptureLastNs, &job.ErrorMessage, &job.CreatedBy,
			&job.CreatedAtNs, &job.StartedAtNs, &job.CompletedAtNs,
		); err != nil {
			return nil, err
		}
		out = append(out, job)
	}
	return out, rows.Err()
}

func (s *Store) DeletePcapJobCascade(ctx context.Context, jobID string) error {
	jobID = strings.TrimSpace(jobID)
	if jobID == "" || jobID == model.LiveSourceID {
		return errors.New("无效的离线任务标识")
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, table := range []string{
		"ndr_flows",
		"ndr_protocol_events",
		"ndr_alerts",
		"ndr_host_assets",
		"ndr_topology_edges",
		"ndr_traffic_rollups_1m",
	} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE source_id = ?", jobID); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM ndr_pcap_jobs WHERE id = ?", jobID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return tx.Commit()
}

func (s *Store) DisposeAlert(ctx context.Context, id, status, banRuleID, actor string, nowNs int64) error {
	switch status {
	case model.AlertOpen, model.AlertAcknowledged, model.AlertFalsePositive, model.AlertMitigated:
	default:
		return errors.New("无效的告警处置状态")
	}
	if nowNs <= 0 {
		nowNs = time.Now().UTC().UnixNano()
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	res, err := s.db.ExecContext(ctx, `
		UPDATE ndr_alerts
		SET status = ?,
		    ban_rule_id = CASE WHEN ? <> '' THEN ? ELSE ban_rule_id END,
		    disposed_by = ?,
		    disposed_at_ns = ?
		WHERE id = ?
	`, status, banRuleID, banRuleID, actor, nowNs, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// ---------------------------------------------------------------------------
// IngestRepository
// ---------------------------------------------------------------------------

func (s *Store) WriteBatch(ctx context.Context, batch store.IngestBatch) error {
	if batch.Empty() {
		return nil
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if len(batch.Flows) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT OR IGNORE INTO ndr_flows (
				id, source_id, community_id, transport, app_protocol, vlan_id,
				src_ip, src_port, dst_ip, dst_port, src_internal, dst_internal, direction,
				src_country, dst_country, packets_c2s, packets_s2c, bytes_c2s, bytes_s2c,
				tcp_flags_c2s, tcp_flags_s2c, close_reason, first_seen_ns, last_seen_ns, duration_ms
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`)
		if err != nil {
			return err
		}
		for _, f := range batch.Flows {
			if _, err := stmt.ExecContext(ctx,
				f.ID, defaultSource(f.SourceID), f.CommunityID, f.Transport, f.AppProtocol, f.VLANID,
				f.SrcIP, f.SrcPort, f.DstIP, f.DstPort, boolToInt(f.SrcInternal), boolToInt(f.DstInternal), f.Direction,
				f.SrcCountry, f.DstCountry, int64(f.PacketsC2S), int64(f.PacketsS2C), int64(f.BytesC2S), int64(f.BytesS2C),
				f.TCPFlagsC2S, f.TCPFlagsS2C, f.CloseReason, f.FirstSeenNs, f.LastSeenNs, f.DurationMs,
			); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	if len(batch.Events) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT OR IGNORE INTO ndr_protocol_events (
				id, source_id, community_id, shark_flow_id, tx_id, response_to_tx_id,
				direction, transport, protocol, status, completeness, expert_code,
				src_ip, src_port, dst_ip, dst_port, payload_length, summary, attributes_json, timestamp_ns
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`)
		if err != nil {
			return err
		}
		for _, ev := range batch.Events {
			attrs := "{}"
			if len(ev.Attributes) > 0 {
				attrs = string(ev.Attributes)
			}
			if _, err := stmt.ExecContext(ctx,
				ev.ID, defaultSource(ev.SourceID), ev.CommunityID, int64(ev.SharkFlowID), int64(ev.TxID), int64(ev.ResponseToTxID),
				ev.Direction, ev.Transport, ev.Protocol, ev.Status, ev.Completeness, ev.ExpertCode,
				ev.SrcIP, ev.SrcPort, ev.DstIP, ev.DstPort, ev.PayloadLength, ev.Summary, attrs, ev.TimestampNs,
			); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	if len(batch.Alerts) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO ndr_alerts (
				id, source_id, dedup_key, window_bucket, detector, rule_id, rule_rev,
				title, category, classtype, severity, severity_rank, confidence, status,
				ban_rule_id, disposed_by, disposed_at_ns, community_id, transport, app_protocol,
				src_ip, src_port, dst_ip, dst_port, target_ip, hit_count, summary, evidence_json,
				first_seen_ns, last_seen_ns
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(source_id, dedup_key, window_bucket) DO UPDATE SET
				hit_count = ndr_alerts.hit_count + excluded.hit_count,
				first_seen_ns = MIN(ndr_alerts.first_seen_ns, excluded.first_seen_ns),
				last_seen_ns = MAX(ndr_alerts.last_seen_ns, excluded.last_seen_ns),
				severity_rank = MAX(ndr_alerts.severity_rank, excluded.severity_rank),
				severity = CASE WHEN excluded.severity_rank > ndr_alerts.severity_rank THEN excluded.severity ELSE ndr_alerts.severity END,
				confidence = MAX(ndr_alerts.confidence, excluded.confidence),
				summary = CASE WHEN excluded.last_seen_ns >= ndr_alerts.last_seen_ns THEN excluded.summary ELSE ndr_alerts.summary END,
				evidence_json = CASE WHEN excluded.last_seen_ns >= ndr_alerts.last_seen_ns THEN excluded.evidence_json ELSE ndr_alerts.evidence_json END,
				ban_rule_id = CASE WHEN excluded.ban_rule_id <> '' THEN excluded.ban_rule_id ELSE ndr_alerts.ban_rule_id END,
				status = CASE WHEN excluded.ban_rule_id <> '' AND ndr_alerts.status = 'open' THEN 'mitigated' ELSE ndr_alerts.status END
		`)
		if err != nil {
			return err
		}
		for _, a := range batch.Alerts {
			ev := "{}"
			if len(a.Evidence) > 0 {
				ev = string(a.Evidence)
			}
			sev := model.NormalizeSeverity(a.Severity)
			rank := model.SeverityRank(sev)
			status := a.Status
			if status == "" {
				status = model.AlertOpen
			}
			hits := a.HitCount
			if hits <= 0 {
				hits = 1
			}
			if _, err := stmt.ExecContext(ctx,
				a.ID, defaultSource(a.SourceID), a.DedupKey, a.WindowBucket, a.Detector, a.RuleID, a.RuleRev,
				a.Title, a.Category, a.ClassType, sev, rank, a.Confidence, status,
				a.BanRuleID, a.DisposedBy, a.DisposedAtNs, a.CommunityID, a.Transport, a.AppProtocol,
				a.SrcIP, a.SrcPort, a.DstIP, a.DstPort, a.TargetIP, hits, a.Summary, ev,
				a.FirstSeenNs, a.LastSeenNs,
			); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	if len(batch.Assets) > 0 {
		for _, a := range batch.Assets {
			if err := upsertHostAssetTx(ctx, tx, a); err != nil {
				return err
			}
		}
	}

	if len(batch.Edges) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO ndr_topology_edges (
				source_id, src_ip, dst_ip, dst_port, transport, app_protocol, direction,
				flow_count, packet_count, byte_count, alert_count, max_severity_rank,
				first_seen_ns, last_seen_ns
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(source_id, src_ip, dst_ip, dst_port, transport, app_protocol) DO UPDATE SET
				flow_count = ndr_topology_edges.flow_count + excluded.flow_count,
				packet_count = ndr_topology_edges.packet_count + excluded.packet_count,
				byte_count = ndr_topology_edges.byte_count + excluded.byte_count,
				alert_count = ndr_topology_edges.alert_count + excluded.alert_count,
				max_severity_rank = MAX(ndr_topology_edges.max_severity_rank, excluded.max_severity_rank),
				first_seen_ns = MIN(ndr_topology_edges.first_seen_ns, excluded.first_seen_ns),
				last_seen_ns = MAX(ndr_topology_edges.last_seen_ns, excluded.last_seen_ns)
		`)
		if err != nil {
			return err
		}
		for _, e := range batch.Edges {
			if _, err := stmt.ExecContext(ctx,
				defaultSource(e.SourceID), e.SrcIP, e.DstIP, e.DstPort, e.Transport, e.AppProtocol, e.Direction,
				e.FlowCount, e.PacketCount, e.ByteCount, e.AlertCount, e.MaxSeverityRank,
				e.FirstSeenNs, e.LastSeenNs,
			); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	if len(batch.Rollups) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO ndr_traffic_rollups_1m (
				source_id, bucket_start_ns, app_protocol,
				flows_count, packets_count, bytes_count, events_count,
				alerts_suricata, alerts_secvec, alerts_ext
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(source_id, bucket_start_ns, app_protocol) DO UPDATE SET
				flows_count = ndr_traffic_rollups_1m.flows_count + excluded.flows_count,
				packets_count = ndr_traffic_rollups_1m.packets_count + excluded.packets_count,
				bytes_count = ndr_traffic_rollups_1m.bytes_count + excluded.bytes_count,
				events_count = ndr_traffic_rollups_1m.events_count + excluded.events_count,
				alerts_suricata = ndr_traffic_rollups_1m.alerts_suricata + excluded.alerts_suricata,
				alerts_secvec = ndr_traffic_rollups_1m.alerts_secvec + excluded.alerts_secvec,
				alerts_ext = ndr_traffic_rollups_1m.alerts_ext + excluded.alerts_ext
		`)
		if err != nil {
			return err
		}
		for _, r := range batch.Rollups {
			proto := r.AppProtocol
			if proto == "" {
				proto = "unknown"
			}
			if _, err := stmt.ExecContext(ctx,
				defaultSource(r.SourceID), r.BucketStartNs, proto,
				r.FlowsCount, r.PacketsCount, r.BytesCount, r.EventsCount,
				r.AlertsSuricata, r.AlertsSecVec, r.AlertsExt,
			); err != nil {
				_ = stmt.Close()
				return err
			}
		}
		_ = stmt.Close()
	}

	return tx.Commit()
}

func upsertHostAssetTx(ctx context.Context, tx *sql.Tx, incoming model.HostAsset) error {
	srcID := defaultSource(incoming.SourceID)
	var portsRaw, protosRaw, country, city string
	var isInternal int
	err := tx.QueryRowContext(ctx,
		`SELECT is_internal, country, city, open_ports_json, app_protocols_json FROM ndr_host_assets WHERE source_id = ? AND ip = ?`,
		srcID, incoming.IP,
	).Scan(&isInternal, &country, &city, &portsRaw, &protosRaw)
	if errors.Is(err, sql.ErrNoRows) {
		ports := mergePorts(nil, incoming.OpenPorts)
		protos := mergeProtocols(nil, incoming.AppProtocols)
		portsJSON, _ := json.Marshal(ports)
		protosJSON, _ := json.Marshal(protos)
		_, err = tx.ExecContext(ctx, `
			INSERT INTO ndr_host_assets (
				source_id, ip, is_internal, country, city, open_ports_json, app_protocols_json,
				flows_inbound, flows_outbound, bytes_inbound, bytes_outbound,
				alert_count, max_severity_rank, first_seen_ns, last_seen_ns
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			srcID, incoming.IP, boolToInt(incoming.IsInternal), incoming.Country, incoming.City,
			string(portsJSON), string(protosJSON),
			incoming.FlowsInbound, incoming.FlowsOutbound, incoming.BytesInbound, incoming.BytesOutbound,
			incoming.AlertCount, incoming.MaxSeverityRank, incoming.FirstSeenNs, incoming.LastSeenNs,
		)
		return err
	}
	if err != nil {
		return err
	}

	var existingPorts []uint16
	var existingProtos []string
	_ = json.Unmarshal([]byte(portsRaw), &existingPorts)
	_ = json.Unmarshal([]byte(protosRaw), &existingProtos)
	portsJSON, _ := json.Marshal(mergePorts(existingPorts, incoming.OpenPorts))
	protosJSON, _ := json.Marshal(mergeProtocols(existingProtos, incoming.AppProtocols))
	if incoming.Country != "" {
		country = incoming.Country
	}
	if incoming.City != "" {
		city = incoming.City
	}
	internalVal := isInternal
	if incoming.IsInternal {
		internalVal = 1
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE ndr_host_assets
		SET is_internal = ?,
		    country = ?,
		    city = ?,
		    open_ports_json = ?,
		    app_protocols_json = ?,
		    flows_inbound = flows_inbound + ?,
		    flows_outbound = flows_outbound + ?,
		    bytes_inbound = bytes_inbound + ?,
		    bytes_outbound = bytes_outbound + ?,
		    alert_count = alert_count + ?,
		    max_severity_rank = MAX(max_severity_rank, ?),
		    first_seen_ns = MIN(first_seen_ns, ?),
		    last_seen_ns = MAX(last_seen_ns, ?)
		WHERE source_id = ? AND ip = ?
	`,
		internalVal, country, city, string(portsJSON), string(protosJSON),
		incoming.FlowsInbound, incoming.FlowsOutbound, incoming.BytesInbound, incoming.BytesOutbound,
		incoming.AlertCount, incoming.MaxSeverityRank, incoming.FirstSeenNs, incoming.LastSeenNs,
		srcID, incoming.IP,
	)
	return err
}

func mergePorts(a, b []uint16) []uint16 {
	out := make([]uint16, 0, len(a)+len(b))
	for _, p := range a {
		if p > 0 && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, p := range b {
		if p > 0 && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	if len(out) > model.MaxAssetOpenPorts {
		out = out[:model.MaxAssetOpenPorts]
	}
	return out
}

func mergeProtocols(a, b []string) []string {
	out := make([]string, 0, len(a)+len(b))
	for _, p := range a {
		p = strings.TrimSpace(strings.ToLower(p))
		if p != "" && p != "unknown" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, p := range b {
		p = strings.TrimSpace(strings.ToLower(p))
		if p != "" && p != "unknown" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	if len(out) > model.MaxAssetProtocols {
		out = out[:model.MaxAssetProtocols]
	}
	return out
}

func defaultSource(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return model.LiveSourceID
	}
	return s
}

// ---------------------------------------------------------------------------
// QueryRepository
// ---------------------------------------------------------------------------

func (s *Store) GetOverview(ctx context.Context, sourceID string, sinceNs, untilNs int64) (model.OverviewMetrics, error) {
	sourceID = defaultSource(sourceID)
	out := model.OverviewMetrics{
		SourceID:   sourceID,
		Series:     []model.SeriesBucket{},
		Protocols:  []model.ProtocolMetric{},
		Detectors:  []model.DetectorMetric{},
		Severities: []model.SeverityMetric{},
	}

	var timePred string
	args := []any{sourceID}
	if sinceNs > 0 {
		timePred += " AND bucket_start_ns >= ?"
		args = append(args, sinceNs)
	}
	if untilNs > 0 {
		timePred += " AND bucket_start_ns <= ?"
		args = append(args, untilNs)
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT bucket_start_ns,
		       COALESCE(SUM(flows_count), 0),
		       COALESCE(SUM(packets_count), 0),
		       COALESCE(SUM(bytes_count), 0),
		       COALESCE(SUM(events_count), 0),
		       COALESCE(SUM(alerts_suricata), 0),
		       COALESCE(SUM(alerts_secvec), 0),
		       COALESCE(SUM(alerts_ext), 0)
		FROM ndr_traffic_rollups_1m
		WHERE source_id = ?`+timePred+`
		GROUP BY bucket_start_ns
		ORDER BY bucket_start_ns ASC
	`, args...)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var b model.SeriesBucket
		if err := rows.Scan(&b.BucketStartNs, &b.Flows, &b.Packets, &b.Bytes, &b.Events, &b.AlertsSuricata, &b.AlertsSecVec, &b.AlertsExt); err != nil {
			rows.Close()
			return out, err
		}
		out.FlowsTotal += b.Flows
		out.PacketsTotal += b.Packets
		out.BytesTotal += b.Bytes
		out.EventsTotal += b.Events
		out.Series = append(out.Series, b)
	}
	rows.Close()

	protoRows, err := s.db.QueryContext(ctx, `
		SELECT app_protocol,
		       COALESCE(SUM(flows_count), 0) AS fc,
		       COALESCE(SUM(bytes_count), 0) AS bc,
		       COALESCE(SUM(events_count), 0) AS ec
		FROM ndr_traffic_rollups_1m
		WHERE source_id = ?`+timePred+`
		GROUP BY app_protocol
		ORDER BY fc DESC, bc DESC
		LIMIT 12
	`, args...)
	if err != nil {
		return out, err
	}
	for protoRows.Next() {
		var pm model.ProtocolMetric
		if err := protoRows.Scan(&pm.AppProtocol, &pm.Flows, &pm.Bytes, &pm.Events); err != nil {
			protoRows.Close()
			return out, err
		}
		out.Protocols = append(out.Protocols, pm)
	}
	protoRows.Close()

	_ = s.db.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COALESCE(SUM(CASE WHEN is_internal = 1 THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN is_internal = 0 THEN 1 ELSE 0 END), 0)
		FROM ndr_host_assets WHERE source_id = ?
	`, sourceID).Scan(&out.HostsTotal, &out.InternalHosts, &out.ExternalHosts)

	var alertPred string
	alertArgs := []any{sourceID}
	if sinceNs > 0 {
		alertPred += " AND last_seen_ns >= ?"
		alertArgs = append(alertArgs, sinceNs)
	}
	if untilNs > 0 {
		alertPred += " AND last_seen_ns <= ?"
		alertArgs = append(alertArgs, untilNs)
	}

	_ = s.db.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COALESCE(SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN severity_rank >= 3 THEN 1 ELSE 0 END), 0)
		FROM ndr_alerts WHERE source_id = ?`+alertPred, alertArgs...,
	).Scan(&out.AlertsTotal, &out.AlertsOpen, &out.AlertsHighPlus)

	detRows, err := s.db.QueryContext(ctx, `
		SELECT detector, COUNT(*), COALESCE(SUM(hit_count), 0)
		FROM ndr_alerts WHERE source_id = ?`+alertPred+`
		GROUP BY detector ORDER BY COUNT(*) DESC
	`, alertArgs...)
	if err != nil {
		return out, err
	}
	for detRows.Next() {
		var dm model.DetectorMetric
		if err := detRows.Scan(&dm.Detector, &dm.Alerts, &dm.Hits); err != nil {
			detRows.Close()
			return out, err
		}
		out.Detectors = append(out.Detectors, dm)
	}
	detRows.Close()

	sevRows, err := s.db.QueryContext(ctx, `
		SELECT severity, COUNT(*)
		FROM ndr_alerts WHERE source_id = ?`+alertPred+`
		GROUP BY severity, severity_rank ORDER BY severity_rank DESC
	`, alertArgs...)
	if err != nil {
		return out, err
	}
	for sevRows.Next() {
		var sm model.SeverityMetric
		if err := sevRows.Scan(&sm.Severity, &sm.Alerts); err != nil {
			sevRows.Close()
			return out, err
		}
		out.Severities = append(out.Severities, sm)
	}
	sevRows.Close()

	return out, nil
}

func (s *Store) ListFlows(ctx context.Context, q model.FlowQuery) (model.Page[model.FlowRecord], error) {
	limit := q.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	cur, err := model.DecodeCursor(q.Cursor)
	if err != nil {
		return model.Page[model.FlowRecord]{}, err
	}

	where := []string{"source_id = ?"}
	args := []any{defaultSource(q.SourceID)}
	if q.CommunityID != "" {
		where = append(where, "community_id = ?")
		args = append(args, strings.TrimSpace(q.CommunityID))
	}
	if ip := strings.TrimSpace(q.IP); ip != "" {
		where = append(where, "(src_ip = ? OR dst_ip = ?)")
		args = append(args, ip, ip)
	}
	if q.Port > 0 {
		where = append(where, "(src_port = ? OR dst_port = ?)")
		args = append(args, q.Port, q.Port)
	}
	if tp := strings.ToLower(strings.TrimSpace(q.Transport)); tp != "" {
		where = append(where, "transport = ?")
		args = append(args, tp)
	}
	if ap := strings.ToLower(strings.TrimSpace(q.AppProtocol)); ap != "" {
		where = append(where, "app_protocol = ?")
		args = append(args, ap)
	}
	if dir := strings.TrimSpace(q.Direction); dir != "" {
		where = append(where, "direction = ?")
		args = append(args, dir)
	}
	if q.SinceNs > 0 {
		where = append(where, "last_seen_ns >= ?")
		args = append(args, q.SinceNs)
	}
	if q.UntilNs > 0 {
		where = append(where, "last_seen_ns <= ?")
		args = append(args, q.UntilNs)
	}

	baseWhere := strings.Join(where, " AND ")
	var total int64
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM ndr_flows WHERE "+baseWhere, args...).Scan(&total)

	queryArgs := slices.Clone(args)
	cursorClause := ""
	if cur != nil {
		cursorClause = " AND (last_seen_ns < ? OR (last_seen_ns = ? AND id < ?))"
		queryArgs = append(queryArgs, cur.TimestampNs, cur.TimestampNs, cur.ID)
	}
	queryArgs = append(queryArgs, limit+1)

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, source_id, community_id, transport, app_protocol, vlan_id,
		       src_ip, src_port, dst_ip, dst_port, src_internal, dst_internal, direction,
		       src_country, dst_country, packets_c2s, packets_s2c, bytes_c2s, bytes_s2c,
		       tcp_flags_c2s, tcp_flags_s2c, close_reason, first_seen_ns, last_seen_ns, duration_ms
		FROM ndr_flows
		WHERE `+baseWhere+cursorClause+`
		ORDER BY last_seen_ns DESC, id DESC
		LIMIT ?
	`, queryArgs...)
	if err != nil {
		return model.Page[model.FlowRecord]{}, err
	}
	defer rows.Close()

	items := make([]model.FlowRecord, 0, limit)
	for rows.Next() {
		f, err := scanFlow(rows)
		if err != nil {
			return model.Page[model.FlowRecord]{}, err
		}
		items = append(items, f)
	}
	if err := rows.Err(); err != nil {
		return model.Page[model.FlowRecord]{}, err
	}

	var next string
	if len(items) > limit {
		items = items[:limit]
		last := items[len(items)-1]
		next = model.EncodeCursor(model.Cursor{TimestampNs: last.LastSeenNs, ID: last.ID})
	}
	return model.Page[model.FlowRecord]{Items: items, Next: next, Total: total}, nil
}

func scanFlow(r rowScanner) (model.FlowRecord, error) {
	var f model.FlowRecord
	var srcInt, dstInt int
	var pC2S, pS2C, bC2S, bS2C int64
	err := r.Scan(
		&f.ID, &f.SourceID, &f.CommunityID, &f.Transport, &f.AppProtocol, &f.VLANID,
		&f.SrcIP, &f.SrcPort, &f.DstIP, &f.DstPort, &srcInt, &dstInt, &f.Direction,
		&f.SrcCountry, &f.DstCountry, &pC2S, &pS2C, &bC2S, &bS2C,
		&f.TCPFlagsC2S, &f.TCPFlagsS2C, &f.CloseReason, &f.FirstSeenNs, &f.LastSeenNs, &f.DurationMs,
	)
	if err != nil {
		return f, err
	}
	f.SrcInternal = srcInt != 0
	f.DstInternal = dstInt != 0
	f.PacketsC2S, f.PacketsS2C = uint64(pC2S), uint64(pS2C)
	f.BytesC2S, f.BytesS2C = uint64(bC2S), uint64(bS2C)
	return f, nil
}

func (s *Store) GetFlowTimeline(ctx context.Context, sourceID, communityID string, eventLimit int) ([]model.FlowRecord, []model.ProtocolEvent, error) {
	sourceID = defaultSource(sourceID)
	communityID = strings.TrimSpace(communityID)
	if communityID == "" {
		return nil, nil, errors.New("缺少 CommunityID")
	}
	if eventLimit <= 0 || eventLimit > 500 {
		eventLimit = 200
	}

	fRows, err := s.db.QueryContext(ctx, `
		SELECT id, source_id, community_id, transport, app_protocol, vlan_id,
		       src_ip, src_port, dst_ip, dst_port, src_internal, dst_internal, direction,
		       src_country, dst_country, packets_c2s, packets_s2c, bytes_c2s, bytes_s2c,
		       tcp_flags_c2s, tcp_flags_s2c, close_reason, first_seen_ns, last_seen_ns, duration_ms
		FROM ndr_flows
		WHERE source_id = ? AND community_id = ?
		ORDER BY last_seen_ns DESC
		LIMIT 20
	`, sourceID, communityID)
	if err != nil {
		return nil, nil, err
	}
	flows := make([]model.FlowRecord, 0)
	for fRows.Next() {
		f, err := scanFlow(fRows)
		if err != nil {
			fRows.Close()
			return nil, nil, err
		}
		flows = append(flows, f)
	}
	fRows.Close()

	eRows, err := s.db.QueryContext(ctx, `
		SELECT id, source_id, community_id, shark_flow_id, tx_id, response_to_tx_id,
		       direction, transport, protocol, status, completeness, expert_code,
		       src_ip, src_port, dst_ip, dst_port, payload_length, summary, attributes_json, timestamp_ns
		FROM ndr_protocol_events
		WHERE source_id = ? AND community_id = ?
		ORDER BY timestamp_ns ASC, id ASC
		LIMIT ?
	`, sourceID, communityID, eventLimit)
	if err != nil {
		return nil, nil, err
	}
	defer eRows.Close()

	events := make([]model.ProtocolEvent, 0)
	for eRows.Next() {
		var ev model.ProtocolEvent
		var sfid, txid, respID int64
		var attrs string
		if err := eRows.Scan(
			&ev.ID, &ev.SourceID, &ev.CommunityID, &sfid, &txid, &respID,
			&ev.Direction, &ev.Transport, &ev.Protocol, &ev.Status, &ev.Completeness, &ev.ExpertCode,
			&ev.SrcIP, &ev.SrcPort, &ev.DstIP, &ev.DstPort, &ev.PayloadLength, &ev.Summary, &attrs, &ev.TimestampNs,
		); err != nil {
			return nil, nil, err
		}
		ev.SharkFlowID, ev.TxID, ev.ResponseToTxID = uint64(sfid), uint64(txid), uint64(respID)
		ev.Attributes = json.RawMessage(attrs)
		events = append(events, ev)
	}
	return flows, events, eRows.Err()
}

func (s *Store) ListAlerts(ctx context.Context, q model.AlertQuery) (model.Page[model.DetectionAlert], error) {
	limit := q.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	cur, err := model.DecodeCursor(q.Cursor)
	if err != nil {
		return model.Page[model.DetectionAlert]{}, err
	}

	where := []string{"source_id = ?"}
	args := []any{defaultSource(q.SourceID)}
	if det := strings.TrimSpace(q.Detector); det != "" {
		where = append(where, "detector = ?")
		args = append(args, det)
	}
	if sev := strings.TrimSpace(q.Severity); sev != "" {
		where = append(where, "severity = ?")
		args = append(args, sev)
	}
	if st := strings.TrimSpace(q.Status); st != "" {
		where = append(where, "status = ?")
		args = append(args, st)
	}
	if ip := strings.TrimSpace(q.IP); ip != "" {
		where = append(where, "(src_ip = ? OR dst_ip = ?)")
		args = append(args, ip, ip)
	}
	if rid := strings.TrimSpace(q.RuleID); rid != "" {
		where = append(where, "rule_id = ?")
		args = append(args, rid)
	}
	if cid := strings.TrimSpace(q.CommunityID); cid != "" {
		where = append(where, "community_id = ?")
		args = append(args, cid)
	}
	if kw := strings.TrimSpace(q.Search); kw != "" {
		like := "%" + kw + "%"
		where = append(where, "(title LIKE ? OR rule_id LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR category LIKE ?)")
		args = append(args, like, like, like, like, like)
	}
	if q.SinceNs > 0 {
		where = append(where, "last_seen_ns >= ?")
		args = append(args, q.SinceNs)
	}
	if q.UntilNs > 0 {
		where = append(where, "last_seen_ns <= ?")
		args = append(args, q.UntilNs)
	}

	baseWhere := strings.Join(where, " AND ")
	var total int64
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM ndr_alerts WHERE "+baseWhere, args...).Scan(&total)

	queryArgs := slices.Clone(args)
	cursorClause := ""
	if cur != nil {
		cursorClause = " AND (last_seen_ns < ? OR (last_seen_ns = ? AND id < ?))"
		queryArgs = append(queryArgs, cur.TimestampNs, cur.TimestampNs, cur.ID)
	}
	queryArgs = append(queryArgs, limit+1)

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, source_id, dedup_key, window_bucket, detector, rule_id, rule_rev,
		       title, category, classtype, severity, severity_rank, confidence, status,
		       ban_rule_id, disposed_by, disposed_at_ns, community_id, transport, app_protocol,
		       src_ip, src_port, dst_ip, dst_port, target_ip, hit_count, summary, evidence_json,
		       first_seen_ns, last_seen_ns
		FROM ndr_alerts
		WHERE `+baseWhere+cursorClause+`
		ORDER BY last_seen_ns DESC, id DESC
		LIMIT ?
	`, queryArgs...)
	if err != nil {
		return model.Page[model.DetectionAlert]{}, err
	}
	defer rows.Close()

	items := make([]model.DetectionAlert, 0, limit)
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return model.Page[model.DetectionAlert]{}, err
		}
		items = append(items, a)
	}
	if err := rows.Err(); err != nil {
		return model.Page[model.DetectionAlert]{}, err
	}

	var next string
	if len(items) > limit {
		items = items[:limit]
		last := items[len(items)-1]
		next = model.EncodeCursor(model.Cursor{TimestampNs: last.LastSeenNs, ID: last.ID})
	}
	return model.Page[model.DetectionAlert]{Items: items, Next: next, Total: total}, nil
}

func (s *Store) GetAlert(ctx context.Context, id string) (model.DetectionAlert, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, source_id, dedup_key, window_bucket, detector, rule_id, rule_rev,
		       title, category, classtype, severity, severity_rank, confidence, status,
		       ban_rule_id, disposed_by, disposed_at_ns, community_id, transport, app_protocol,
		       src_ip, src_port, dst_ip, dst_port, target_ip, hit_count, summary, evidence_json,
		       first_seen_ns, last_seen_ns
		FROM ndr_alerts WHERE id = ?
	`, id)
	a, err := scanAlert(row)
	if errors.Is(err, sql.ErrNoRows) {
		return a, store.ErrNotFound
	}
	return a, err
}

func scanAlert(r rowScanner) (model.DetectionAlert, error) {
	var a model.DetectionAlert
	var ev string
	err := r.Scan(
		&a.ID, &a.SourceID, &a.DedupKey, &a.WindowBucket, &a.Detector, &a.RuleID, &a.RuleRev,
		&a.Title, &a.Category, &a.ClassType, &a.Severity, &a.SeverityRank, &a.Confidence, &a.Status,
		&a.BanRuleID, &a.DisposedBy, &a.DisposedAtNs, &a.CommunityID, &a.Transport, &a.AppProtocol,
		&a.SrcIP, &a.SrcPort, &a.DstIP, &a.DstPort, &a.TargetIP, &a.HitCount, &a.Summary, &ev,
		&a.FirstSeenNs, &a.LastSeenNs,
	)
	if err != nil {
		return a, err
	}
	a.Evidence = json.RawMessage(ev)
	return a, nil
}

func (s *Store) ListHostAssets(ctx context.Context, q model.AssetQuery) (model.Page[model.HostAsset], error) {
	limit := q.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	offset := max(0, q.Offset)
	where := []string{"source_id = ?"}
	args := []any{defaultSource(q.SourceID)}
	if q.Internal != nil {
		where = append(where, "is_internal = ?")
		args = append(args, boolToInt(*q.Internal))
	}
	if kw := strings.TrimSpace(q.Search); kw != "" {
		like := "%" + kw + "%"
		where = append(where, "(ip LIKE ? OR app_protocols_json LIKE ? OR country LIKE ?)")
		args = append(args, like, like, like)
	}
	baseWhere := strings.Join(where, " AND ")

	var total int64
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM ndr_host_assets WHERE "+baseWhere, args...).Scan(&total)

	qArgs := append(slices.Clone(args), limit, offset)
	rows, err := s.db.QueryContext(ctx, `
		SELECT source_id, ip, is_internal, country, city, open_ports_json, app_protocols_json,
		       flows_inbound, flows_outbound, bytes_inbound, bytes_outbound,
		       alert_count, max_severity_rank, first_seen_ns, last_seen_ns
		FROM ndr_host_assets
		WHERE `+baseWhere+`
		ORDER BY alert_count DESC, (bytes_inbound + bytes_outbound) DESC, last_seen_ns DESC
		LIMIT ? OFFSET ?
	`, qArgs...)
	if err != nil {
		return model.Page[model.HostAsset]{}, err
	}
	defer rows.Close()

	items := make([]model.HostAsset, 0)
	for rows.Next() {
		a, err := scanHostAsset(rows)
		if err != nil {
			return model.Page[model.HostAsset]{}, err
		}
		items = append(items, a)
	}
	return model.Page[model.HostAsset]{Items: items, Total: total}, rows.Err()
}

func scanHostAsset(r rowScanner) (model.HostAsset, error) {
	var a model.HostAsset
	var internal int
	var portsRaw, protosRaw string
	err := r.Scan(
		&a.SourceID, &a.IP, &internal, &a.Country, &a.City, &portsRaw, &protosRaw,
		&a.FlowsInbound, &a.FlowsOutbound, &a.BytesInbound, &a.BytesOutbound,
		&a.AlertCount, &a.MaxSeverityRank, &a.FirstSeenNs, &a.LastSeenNs,
	)
	if err != nil {
		return a, err
	}
	a.IsInternal = internal != 0
	_ = json.Unmarshal([]byte(portsRaw), &a.OpenPorts)
	_ = json.Unmarshal([]byte(protosRaw), &a.AppProtocols)
	if a.OpenPorts == nil {
		a.OpenPorts = []uint16{}
	}
	if a.AppProtocols == nil {
		a.AppProtocols = []string{}
	}
	return a, nil
}

func (s *Store) GetTopology(ctx context.Context, q model.TopologyQuery) (model.TopologyGraph, error) {
	sourceID := defaultSource(q.SourceID)
	maxEdges := q.MaxEdges
	if maxEdges <= 0 || maxEdges > 300 {
		maxEdges = 120
	}
	maxNodes := q.MaxNodes
	if maxNodes <= 0 || maxNodes > 150 {
		maxNodes = 64
	}

	where := []string{"source_id = ?"}
	args := []any{sourceID}
	if ap := strings.ToLower(strings.TrimSpace(q.AppProtocol)); ap != "" {
		where = append(where, "app_protocol = ?")
		args = append(args, ap)
	}
	if q.AlertsOnly {
		where = append(where, "alert_count > 0")
	}
	args = append(args, maxEdges)

	eRows, err := s.db.QueryContext(ctx, `
		SELECT source_id, src_ip, dst_ip, dst_port, transport, app_protocol, direction,
		       flow_count, packet_count, byte_count, alert_count, max_severity_rank,
		       first_seen_ns, last_seen_ns
		FROM ndr_topology_edges
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY alert_count DESC, byte_count DESC, last_seen_ns DESC
		LIMIT ?
	`, args...)
	if err != nil {
		return model.TopologyGraph{}, err
	}
	edges := make([]model.TopologyEdge, 0)
	nodeIPs := make([]string, 0)
	seenIP := map[string]bool{}
	for eRows.Next() {
		var e model.TopologyEdge
		if err := eRows.Scan(
			&e.SourceID, &e.SrcIP, &e.DstIP, &e.DstPort, &e.Transport, &e.AppProtocol, &e.Direction,
			&e.FlowCount, &e.PacketCount, &e.ByteCount, &e.AlertCount, &e.MaxSeverityRank,
			&e.FirstSeenNs, &e.LastSeenNs,
		); err != nil {
			eRows.Close()
			return model.TopologyGraph{}, err
		}
		edges = append(edges, e)
		for _, ip := range []string{e.SrcIP, e.DstIP} {
			if !seenIP[ip] && len(nodeIPs) < maxNodes {
				seenIP[ip] = true
				nodeIPs = append(nodeIPs, ip)
			}
		}
	}
	eRows.Close()

	nodes := make([]model.HostAsset, 0, len(nodeIPs))
	if len(nodeIPs) > 0 {
		placeholders := make([]string, len(nodeIPs))
		nArgs := make([]any, 0, len(nodeIPs)+1)
		nArgs = append(nArgs, sourceID)
		for i, ip := range nodeIPs {
			placeholders[i] = "?"
			nArgs = append(nArgs, ip)
		}
		nRows, err := s.db.QueryContext(ctx, `
			SELECT source_id, ip, is_internal, country, city, open_ports_json, app_protocols_json,
			       flows_inbound, flows_outbound, bytes_inbound, bytes_outbound,
			       alert_count, max_severity_rank, first_seen_ns, last_seen_ns
			FROM ndr_host_assets
			WHERE source_id = ? AND ip IN (`+strings.Join(placeholders, ",")+`)
			ORDER BY alert_count DESC, (bytes_inbound + bytes_outbound) DESC
		`, nArgs...)
		if err != nil {
			return model.TopologyGraph{}, err
		}
		for nRows.Next() {
			a, err := scanHostAsset(nRows)
			if err != nil {
				nRows.Close()
				return model.TopologyGraph{}, err
			}
			nodes = append(nodes, a)
		}
		nRows.Close()
	}

	// Filter edges to only endpoints present in nodes so graph rendering never sees dangling edges.
	present := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		present[n.IP] = true
	}
	filteredEdges := make([]model.TopologyEdge, 0, len(edges))
	for _, e := range edges {
		if present[e.SrcIP] && present[e.DstIP] {
			filteredEdges = append(filteredEdges, e)
		}
	}

	return model.TopologyGraph{Nodes: nodes, Edges: filteredEdges}, nil
}
