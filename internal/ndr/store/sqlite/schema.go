// Package sqlite implements the FireBreak NDR multi-database Store contract
// using SQLite in WAL mode with deterministic schema migrations.
package sqlite

const migrationV1Description = "init_ndr_core_schema_v1"

const migrationV1SQL = `
CREATE TABLE IF NOT EXISTS ndr_schema_migrations (
    version       INTEGER PRIMARY KEY,
    description   TEXT    NOT NULL,
    checksum      TEXT    NOT NULL,
    applied_at_ns BIGINT  NOT NULL
);

CREATE TABLE IF NOT EXISTS ndr_sensor_config (
    id                    INTEGER PRIMARY KEY CHECK (id = 1),
    version               BIGINT  NOT NULL DEFAULT 1,
    enabled               INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    iface                 TEXT    NOT NULL DEFAULT '',
    bpf_filter            TEXT    NOT NULL DEFAULT '',
    promisc               INTEGER NOT NULL DEFAULT 1 CHECK (promisc IN (0, 1)),
    home_nets_json        TEXT    NOT NULL DEFAULT '["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]',
    enable_suricata       INTEGER NOT NULL DEFAULT 1 CHECK (enable_suricata IN (0, 1)),
    enable_secvec         INTEGER NOT NULL DEFAULT 1 CHECK (enable_secvec IN (0, 1)),
    analyzer_flags_json   TEXT    NOT NULL DEFAULT '{}',
    auto_ban_enabled      INTEGER NOT NULL DEFAULT 0 CHECK (auto_ban_enabled IN (0, 1)),
    auto_ban_min_severity TEXT    NOT NULL DEFAULT 'critical' CHECK (auto_ban_min_severity IN ('medium', 'high', 'critical')),
    auto_ban_minutes      INTEGER NOT NULL DEFAULT 30 CHECK (auto_ban_minutes BETWEEN 1 AND 43200),
    retention_days        INTEGER NOT NULL DEFAULT 7 CHECK (retention_days BETWEEN 1 AND 365),
    max_flows             INTEGER NOT NULL DEFAULT 200000,
    max_events            INTEGER NOT NULL DEFAULT 100000,
    max_alerts            INTEGER NOT NULL DEFAULT 50000,
    updated_by            TEXT    NOT NULL DEFAULT 'system',
    updated_at_ns         BIGINT  NOT NULL DEFAULT 0
);

INSERT OR IGNORE INTO ndr_sensor_config (id, version) VALUES (1, 1);

CREATE TABLE IF NOT EXISTS ndr_pcap_jobs (
    id               TEXT   PRIMARY KEY,
    filename         TEXT   NOT NULL,
    storage_path     TEXT   NOT NULL,
    sha256           TEXT   NOT NULL,
    size_bytes       BIGINT NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    status           TEXT   NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    packets_total    BIGINT NOT NULL DEFAULT 0,
    bytes_total      BIGINT NOT NULL DEFAULT 0,
    flows_total      BIGINT NOT NULL DEFAULT 0,
    events_total     BIGINT NOT NULL DEFAULT 0,
    alerts_total     BIGINT NOT NULL DEFAULT 0,
    capture_first_ns BIGINT NOT NULL DEFAULT 0,
    capture_last_ns  BIGINT NOT NULL DEFAULT 0,
    error_message    TEXT   NOT NULL DEFAULT '',
    created_by       TEXT   NOT NULL DEFAULT '',
    created_at_ns    BIGINT NOT NULL,
    started_at_ns    BIGINT NOT NULL DEFAULT 0,
    completed_at_ns  BIGINT NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_ndr_pcap_jobs_created ON ndr_pcap_jobs (created_at_ns DESC);
CREATE INDEX IF NOT EXISTS idx_ndr_pcap_jobs_status  ON ndr_pcap_jobs (status, created_at_ns ASC);

CREATE TABLE IF NOT EXISTS ndr_suricata_rulesets (
    id               TEXT    PRIMARY KEY,
    name             TEXT    NOT NULL UNIQUE,
    description      TEXT    NOT NULL DEFAULT '',
    kind             TEXT    NOT NULL DEFAULT 'custom' CHECK (kind IN ('builtin', 'custom', 'imported')),
    enabled          INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    priority_order   INTEGER NOT NULL DEFAULT 100,
    total_rules      INTEGER NOT NULL DEFAULT 0,
    valid_rules      INTEGER NOT NULL DEFAULT 0,
    invalid_rules    INTEGER NOT NULL DEFAULT 0,
    diagnostics_json TEXT    NOT NULL DEFAULT '[]',
    sha256           TEXT    NOT NULL,
    content          TEXT    NOT NULL DEFAULT '',
    updated_by       TEXT    NOT NULL DEFAULT 'system',
    created_at_ns    BIGINT  NOT NULL,
    updated_at_ns    BIGINT  NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ndr_rulesets_enabled ON ndr_suricata_rulesets (enabled, priority_order ASC, id ASC);

CREATE TABLE IF NOT EXISTS ndr_flows (
    id            TEXT    PRIMARY KEY,
    source_id     TEXT    NOT NULL DEFAULT 'live',
    community_id  TEXT    NOT NULL,
    transport     TEXT    NOT NULL,
    app_protocol  TEXT    NOT NULL DEFAULT '',
    vlan_id       INTEGER NOT NULL DEFAULT 0,
    src_ip        TEXT    NOT NULL,
    src_port      INTEGER NOT NULL DEFAULT 0,
    dst_ip        TEXT    NOT NULL,
    dst_port      INTEGER NOT NULL DEFAULT 0,
    src_internal  INTEGER NOT NULL DEFAULT 0 CHECK (src_internal IN (0, 1)),
    dst_internal  INTEGER NOT NULL DEFAULT 0 CHECK (dst_internal IN (0, 1)),
    direction     TEXT    NOT NULL DEFAULT 'external' CHECK (direction IN ('inbound', 'outbound', 'east_west', 'external')),
    src_country   TEXT    NOT NULL DEFAULT '',
    dst_country   TEXT    NOT NULL DEFAULT '',
    packets_c2s   BIGINT  NOT NULL DEFAULT 0,
    packets_s2c   BIGINT  NOT NULL DEFAULT 0,
    bytes_c2s     BIGINT  NOT NULL DEFAULT 0,
    bytes_s2c     BIGINT  NOT NULL DEFAULT 0,
    tcp_flags_c2s INTEGER NOT NULL DEFAULT 0,
    tcp_flags_s2c INTEGER NOT NULL DEFAULT 0,
    close_reason  TEXT    NOT NULL DEFAULT '',
    first_seen_ns BIGINT  NOT NULL,
    last_seen_ns  BIGINT  NOT NULL,
    duration_ms   BIGINT  NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_ndr_flows_cursor    ON ndr_flows (source_id, last_seen_ns DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_ndr_flows_community ON ndr_flows (source_id, community_id, last_seen_ns DESC);
CREATE INDEX IF NOT EXISTS idx_ndr_flows_src_ip    ON ndr_flows (source_id, src_ip, last_seen_ns DESC);
CREATE INDEX IF NOT EXISTS idx_ndr_flows_dst_ip    ON ndr_flows (source_id, dst_ip, dst_port, last_seen_ns DESC);
CREATE INDEX IF NOT EXISTS idx_ndr_flows_proto     ON ndr_flows (source_id, app_protocol, last_seen_ns DESC);

CREATE TABLE IF NOT EXISTS ndr_protocol_events (
    id                TEXT    PRIMARY KEY,
    source_id         TEXT    NOT NULL DEFAULT 'live',
    community_id      TEXT    NOT NULL,
    shark_flow_id     BIGINT  NOT NULL DEFAULT 0,
    tx_id             BIGINT  NOT NULL DEFAULT 0,
    response_to_tx_id BIGINT  NOT NULL DEFAULT 0,
    direction         INTEGER NOT NULL DEFAULT 0,
    transport         TEXT    NOT NULL,
    protocol          TEXT    NOT NULL,
    status            TEXT    NOT NULL,
    completeness      TEXT    NOT NULL DEFAULT '',
    expert_code       TEXT    NOT NULL DEFAULT '',
    src_ip            TEXT    NOT NULL,
    src_port          INTEGER NOT NULL DEFAULT 0,
    dst_ip            TEXT    NOT NULL,
    dst_port          INTEGER NOT NULL DEFAULT 0,
    payload_length    INTEGER NOT NULL DEFAULT 0,
    summary           TEXT    NOT NULL DEFAULT '',
    attributes_json   TEXT    NOT NULL DEFAULT '{}',
    timestamp_ns      BIGINT  NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ndr_events_flow_timeline ON ndr_protocol_events (source_id, community_id, timestamp_ns ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_ndr_events_proto_cursor  ON ndr_protocol_events (source_id, protocol, timestamp_ns DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_ndr_events_time          ON ndr_protocol_events (source_id, timestamp_ns DESC);

CREATE TABLE IF NOT EXISTS ndr_alerts (
    id             TEXT    PRIMARY KEY,
    source_id      TEXT    NOT NULL DEFAULT 'live',
    dedup_key      TEXT    NOT NULL,
    window_bucket  BIGINT  NOT NULL,
    detector       TEXT    NOT NULL,
    rule_id        TEXT    NOT NULL,
    rule_rev       INTEGER NOT NULL DEFAULT 1,
    title          TEXT    NOT NULL,
    category       TEXT    NOT NULL DEFAULT '',
    classtype      TEXT    NOT NULL DEFAULT '',
    severity       TEXT    NOT NULL DEFAULT 'medium' CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    severity_rank  INTEGER NOT NULL DEFAULT 2 CHECK (severity_rank BETWEEN 1 AND 4),
    confidence     REAL    NOT NULL DEFAULT 1.0,
    status         TEXT    NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'false_positive', 'mitigated')),
    ban_rule_id    TEXT    NOT NULL DEFAULT '',
    disposed_by    TEXT    NOT NULL DEFAULT '',
    disposed_at_ns BIGINT  NOT NULL DEFAULT 0,
    community_id   TEXT    NOT NULL DEFAULT '',
    transport      TEXT    NOT NULL DEFAULT '',
    app_protocol   TEXT    NOT NULL DEFAULT '',
    src_ip         TEXT    NOT NULL,
    src_port       INTEGER NOT NULL DEFAULT 0,
    dst_ip         TEXT    NOT NULL,
    dst_port       INTEGER NOT NULL DEFAULT 0,
    target_ip      TEXT    NOT NULL DEFAULT '',
    hit_count      BIGINT  NOT NULL DEFAULT 1,
    summary        TEXT    NOT NULL DEFAULT '',
    evidence_json  TEXT    NOT NULL DEFAULT '{}',
    first_seen_ns  BIGINT  NOT NULL,
    last_seen_ns   BIGINT  NOT NULL,
    UNIQUE (source_id, dedup_key, window_bucket)
);

CREATE INDEX IF NOT EXISTS idx_ndr_alerts_cursor    ON ndr_alerts (source_id, last_seen_ns DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_ndr_alerts_detector  ON ndr_alerts (source_id, detector, severity_rank DESC, last_seen_ns DESC);
CREATE INDEX IF NOT EXISTS idx_ndr_alerts_status    ON ndr_alerts (source_id, status, last_seen_ns DESC);
CREATE INDEX IF NOT EXISTS idx_ndr_alerts_src_ip    ON ndr_alerts (source_id, src_ip, last_seen_ns DESC);
CREATE INDEX IF NOT EXISTS idx_ndr_alerts_community ON ndr_alerts (source_id, community_id);

CREATE TABLE IF NOT EXISTS ndr_host_assets (
    source_id          TEXT    NOT NULL DEFAULT 'live',
    ip                 TEXT    NOT NULL,
    is_internal        INTEGER NOT NULL DEFAULT 0 CHECK (is_internal IN (0, 1)),
    country            TEXT    NOT NULL DEFAULT '',
    city               TEXT    NOT NULL DEFAULT '',
    open_ports_json    TEXT    NOT NULL DEFAULT '[]',
    app_protocols_json TEXT    NOT NULL DEFAULT '[]',
    flows_inbound      BIGINT  NOT NULL DEFAULT 0,
    flows_outbound     BIGINT  NOT NULL DEFAULT 0,
    bytes_inbound      BIGINT  NOT NULL DEFAULT 0,
    bytes_outbound     BIGINT  NOT NULL DEFAULT 0,
    alert_count        BIGINT  NOT NULL DEFAULT 0,
    max_severity_rank  INTEGER NOT NULL DEFAULT 0,
    first_seen_ns      BIGINT  NOT NULL,
    last_seen_ns       BIGINT  NOT NULL,
    PRIMARY KEY (source_id, ip)
);

CREATE INDEX IF NOT EXISTS idx_ndr_assets_activity ON ndr_host_assets (source_id, alert_count DESC, last_seen_ns DESC);
CREATE INDEX IF NOT EXISTS idx_ndr_assets_internal ON ndr_host_assets (source_id, is_internal, bytes_inbound DESC);

CREATE TABLE IF NOT EXISTS ndr_topology_edges (
    source_id         TEXT    NOT NULL DEFAULT 'live',
    src_ip            TEXT    NOT NULL,
    dst_ip            TEXT    NOT NULL,
    dst_port          INTEGER NOT NULL DEFAULT 0,
    transport         TEXT    NOT NULL,
    app_protocol      TEXT    NOT NULL DEFAULT '',
    direction         TEXT    NOT NULL DEFAULT 'external' CHECK (direction IN ('inbound', 'outbound', 'east_west', 'external')),
    flow_count        BIGINT  NOT NULL DEFAULT 0,
    packet_count      BIGINT  NOT NULL DEFAULT 0,
    byte_count        BIGINT  NOT NULL DEFAULT 0,
    alert_count       BIGINT  NOT NULL DEFAULT 0,
    max_severity_rank INTEGER NOT NULL DEFAULT 0,
    first_seen_ns     BIGINT  NOT NULL,
    last_seen_ns      BIGINT  NOT NULL,
    PRIMARY KEY (source_id, src_ip, dst_ip, dst_port, transport, app_protocol)
);

CREATE INDEX IF NOT EXISTS idx_ndr_edges_rank ON ndr_topology_edges (source_id, alert_count DESC, byte_count DESC);
CREATE INDEX IF NOT EXISTS idx_ndr_edges_src  ON ndr_topology_edges (source_id, src_ip);
CREATE INDEX IF NOT EXISTS idx_ndr_edges_dst  ON ndr_topology_edges (source_id, dst_ip);

CREATE TABLE IF NOT EXISTS ndr_traffic_rollups_1m (
    source_id       TEXT   NOT NULL DEFAULT 'live',
    bucket_start_ns BIGINT NOT NULL,
    app_protocol    TEXT   NOT NULL DEFAULT 'unknown',
    flows_count     BIGINT NOT NULL DEFAULT 0,
    packets_count   BIGINT NOT NULL DEFAULT 0,
    bytes_count     BIGINT NOT NULL DEFAULT 0,
    events_count    BIGINT NOT NULL DEFAULT 0,
    alerts_suricata BIGINT NOT NULL DEFAULT 0,
    alerts_secvec   BIGINT NOT NULL DEFAULT 0,
    alerts_ext      BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (source_id, bucket_start_ns, app_protocol)
);

CREATE INDEX IF NOT EXISTS idx_ndr_rollups_range ON ndr_traffic_rollups_1m (source_id, bucket_start_ns ASC);
`
