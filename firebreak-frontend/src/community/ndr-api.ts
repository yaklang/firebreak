import { locale } from "@/i18n";
import { date, num } from "./api";

export type NDRSensorConfig = {
  version: number;
  enabled: boolean;
  interface: string;
  bpfFilter: string;
  promiscuous: boolean;
  homeNets: string[];
  enableSuricata: boolean;
  enableSecVec: boolean;
  analyzerFlags: Record<string, boolean>;
  autoBanEnabled: boolean;
  autoBanMinSeverity: "medium" | "high" | "critical";
  autoBanMinutes: number;
  retentionDays: number;
  maxFlows: number;
  maxEvents: number;
  maxAlerts: number;
  updatedBy: string;
  updatedAtNs: number;
};

export type NDRNetworkInterface = {
  name: string;
  description?: string;
  addresses: string[];
  loopback: boolean;
  up: boolean;
};

export type NDRAnalyzerStats = {
  id: string;
  scopes: number;
  evaluated: number;
  emitted: number;
  skipped: number;
  errors: number;
};

export type NDRSuricataStats = {
  Events: number;
  PacketEvents: number;
  StreamEvents: number;
  Transactions: number;
  Alerts: number;
  Suppressed: number;
  Diagnostics: number;
  ActiveFlows: number;
  ActiveRules: number;
  Reloads: number;
  PrefilterEnabled: boolean;
  CandidatesEvaluated: number;
  RulesSkipped: number;
  PhysicalPackets: number;
  NormalizedPackets: number;
  StreamFrames: number;
};

export type NDRCapturePrivilege = {
  helperAvailable: boolean;
  mode: "broker" | "subprocess" | "unavailable" | string;
  binaryPath?: string;
  socketPath?: string;
  canLiveCapture: boolean;
  canPromiscuous: boolean;
  effectiveCapsHex?: string;
  mainProcessZeroPrivilege: boolean;
  serviceManaged: boolean;
  noNewPrivs?: boolean;
  setupHint?: string;
  interfaces?: NDRNetworkInterface[];
  error?: string;
};

export type NDRDataSourceDescriptor = {
  id: string;
  name: string;
  kind: string;
  capabilities: string[];
  running: boolean;
  privilegedHelper: boolean;
  detail?: string;
  lastError?: string;
  packetsIn: number;
  bytesIn: number;
  startedAtNs?: number;
};

export type NDRRuntimeStatus = {
  driver: string;
  config: NDRSensorConfig;
  liveRunning: boolean;
  liveInterface?: string;
  effectiveBpf?: string;
  liveStartedAtNs?: number;
  lastError?: string;
  interfaces: NDRNetworkInterface[];
  interfaceError?: string;
  activeRules: number;
  ruleReloads: number;
  queueDepth: number;
  droppedTelemetry: number;
  liveFlowsObserved: number;
  liveEventsObserved: number;
  liveAlertsEmitted: number;
  suricataStats: NDRSuricataStats;
  analyzers: NDRAnalyzerStats[];
  capturePrivilege: NDRCapturePrivilege;
  dataSources: NDRDataSourceDescriptor[];
  supportedSourceKinds: string[];
};

export type NDRPcapJob = {
  id: string;
  filename: string;
  sha256: string;
  sizeBytes: number;
  status: "queued" | "running" | "completed" | "failed";
  packetsTotal: number;
  bytesTotal: number;
  flowsTotal: number;
  eventsTotal: number;
  alertsTotal: number;
  captureFirstNs: number;
  captureLastNs: number;
  errorMessage?: string;
  createdBy: string;
  createdAtNs: number;
  startedAtNs: number;
  completedAtNs: number;
};

export type NDRSeriesBucket = {
  bucketStartNs: number;
  flows: number;
  packets: number;
  bytes: number;
  events: number;
  alertsSuricata: number;
  alertsSecVec: number;
  alertsExt: number;
};

export type NDRProtocolMetric = {
  appProtocol: string;
  flows: number;
  bytes: number;
  events: number;
};

export type NDRDetectorMetric = {
  detector: string;
  alerts: number;
  hits: number;
};

export type NDRSeverityMetric = {
  severity: string;
  alerts: number;
};

export type NDROverview = {
  sourceId: string;
  flowsTotal: number;
  packetsTotal: number;
  bytesTotal: number;
  eventsTotal: number;
  hostsTotal: number;
  internalHosts: number;
  externalHosts: number;
  alertsTotal: number;
  alertsOpen: number;
  alertsHighPlus: number;
  series: NDRSeriesBucket[];
  protocols: NDRProtocolMetric[];
  detectors: NDRDetectorMetric[];
  severities: NDRSeverityMetric[];
};

export type NDRPage<T> = {
  items: T[];
  next?: string;
  total: number;
};

export type NDRFlowRecord = {
  id: string;
  sourceId: string;
  communityId: string;
  transport: string;
  appProtocol: string;
  vlanId: number;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  srcInternal: boolean;
  dstInternal: boolean;
  direction: "inbound" | "outbound" | "east_west" | "external";
  srcCountry: string;
  dstCountry: string;
  packetsC2S: number;
  packetsS2C: number;
  bytesC2S: number;
  bytesS2C: number;
  tcpFlagsC2S: number;
  tcpFlagsS2C: number;
  closeReason: string;
  firstSeenNs: number;
  lastSeenNs: number;
  durationMs: number;
};

export type NDRProtocolEvent = {
  id: string;
  sourceId: string;
  communityId: string;
  sharkFlowId: number;
  txId: number;
  responseToTxId: number;
  direction: number;
  transport: string;
  protocol: string;
  status: string;
  completeness?: string;
  expertCode?: string;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  payloadLength: number;
  summary: string;
  attributes: Record<string, unknown>;
  timestampNs: number;
};

export type NDRDetectionAlert = {
  id: string;
  sourceId: string;
  detector: string;
  ruleId: string;
  ruleRev: number;
  title: string;
  category: string;
  classType?: string;
  severity: "low" | "medium" | "high" | "critical";
  severityRank: number;
  confidence: number;
  status: "open" | "acknowledged" | "false_positive" | "mitigated";
  banRuleId?: string;
  disposedBy?: string;
  disposedAtNs?: number;
  communityId: string;
  transport: string;
  appProtocol: string;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  targetIp?: string;
  hitCount: number;
  summary: string;
  evidence: Record<string, unknown>;
  firstSeenNs: number;
  lastSeenNs: number;
};

export type NDRHostAsset = {
  sourceId: string;
  ip: string;
  isInternal: boolean;
  country: string;
  city: string;
  openPorts: number[];
  appProtocols: string[];
  flowsInbound: number;
  flowsOutbound: number;
  bytesInbound: number;
  bytesOutbound: number;
  alertCount: number;
  maxSeverityRank: number;
  firstSeenNs: number;
  lastSeenNs: number;
};

export type NDRTopologyEdge = {
  sourceId: string;
  srcIp: string;
  dstIp: string;
  dstPort: number;
  transport: string;
  appProtocol: string;
  direction: "inbound" | "outbound" | "east_west" | "external";
  flowCount: number;
  packetCount: number;
  byteCount: number;
  alertCount: number;
  maxSeverityRank: number;
  firstSeenNs: number;
  lastSeenNs: number;
};

export type NDRTopologyResponse = {
  graph: {
    nodes: NDRHostAsset[];
    edges: NDRTopologyEdge[];
  };
  assets: NDRPage<NDRHostAsset>;
};

export type NDRValidationIssue = {
  severity: string;
  stage: string;
  line: number;
  sid?: number;
  gid?: number;
  keyword?: string;
  message: string;
  raw?: string;
};

export type NDRSuricataRuleset = {
  id: string;
  name: string;
  description: string;
  kind: "builtin" | "custom" | "imported";
  enabled: boolean;
  priorityOrder: number;
  totalRules: number;
  validRules: number;
  invalidRules: number;
  diagnostics: NDRValidationIssue[];
  sha256: string;
  content?: string;
  updatedBy: string;
  createdAtNs: number;
  updatedAtNs: number;
};

export type NDRRulesetTrialResult = {
  validRules: number;
  invalidRules: number;
  diagnostics: NDRValidationIssue[];
  alerts: NDRDetectionAlert[];
  packets: number;
  durationMs: number;
  targetLabel: string;
};

export const defaultTrialRule =
  'alert dns any any -> any any (msg:"Observed CryptoMining Pool DNS Query (ppxxmr.com)"; dns.query; content:"ppxxmr.com"; nocase; endswith; classtype:coin-mining; priority:2; sid:9500001; rev:1;)';

export function formatNs(ns?: number): string {
  if (!ns || ns <= 0) return "—";
  return date(Math.floor(ns / 1_000_000));
}

export function formatBytes(bytes?: number): string {
  if (bytes == null || bytes < 0) return "—";
  if (bytes < 1024) return num(bytes) + " B";
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx++;
  }
  return (
    value.toLocaleString(locale(), { maximumFractionDigits: 1 }) +
    " " +
    units[idx]
  );
}

export function formatEndpoint(ip: string, port?: number): string {
  if (!ip) return "—";
  if (!port || port <= 0) return ip;
  return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
}
