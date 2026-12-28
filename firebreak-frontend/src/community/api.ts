import { locale, msg } from "@/i18n";
import type { LiveObservation } from "@/detection/secvec/SecVecTrace";
export type User = { name: string; role: "admin" | "monitor" };
export type WebPage = "spring" | "php" | "docs";
export type Site = {
  site: string;
  revision: number;
  mode: "" | "waf" | "honeypot";
  origin?: string;
  enforce: boolean;
  decoyPath?: string;
  webPage?: WebPage;
  webBind?: "0.0.0.0" | "127.0.0.1";
  webPort?: number;
};
export type Candidate = {
  domain: string;
  engine: string;
  ports: number[];
  tls: boolean;
  config: string;
  runtime: string;
};
export type Plan = {
  id: string;
  domain: string;
  state: "prepared" | "checked" | "active" | "recovery_required";
  observation?: string;
  protectionMode: string;
  protection: string;
  error?: string;
  edgePort: number;
  updatedAt: string;
  entries: { port: number; tls: boolean; backendPort: number }[];
  checks: { title: string; state: string; detail: string }[] | null;
};
export type Interval = { end: number; requests: number; blocked: number };
export type TrapPolicy = { minutes: number; signals: string[] };
export type DecoyPath = {
  id: string;
  name: string;
  path: string;
  match?: string;
  methods?: string[];
  entryOnly?: boolean;
  defaultEnabled?: boolean;
};
export type Binding = {
  updated?: number;
  headerName?: string;
  scope?: string;
  hash: string;
  mode: string;
  inject: boolean;
  disabled?: string[];
  custom?: DecoyPath[];
};
export type Mount = {
  bundle?: Binding;
  fault?: string;
  kind: string;
  path: string;
  created?: number;
  auto?: TrapPolicy;
};
export type XDRHealth = { lastSuccess: number; lastError: string | null };
export type Snapshot = {
  pausedWaf?: Site | null;
  openxdr?: {
    actions?: {
      direct: boolean;
      claims: XDRHealth;
      receipts: XDRHealth;
      pending: number;
      rejected: number;
      signatureErrors: number;
    };
    intel?: XDRHealth & {
      export: boolean;
      matches: {
        ip: string;
        source: string;
        severity: number | null;
        cidr?: string;
        stamp: number;
      }[] | null;
    };
  };
  mounts?: Mount[] | null;
  localRouting?: boolean;
  traffic: Interval[] | null;
  user: User;
  edge: {
    started: string;
    policy: Site;
    stats: {
      requests: number;
      hits: number;
      blocked: number;
      partial: number;
      skipped: number;
      failed: number;
    };
    stored: number;
    queue: number;
    dropped: number;
    lastWriteMicros: number;
  };
  nginxDecoyPath?: string;
  plan: Plan | null;
  generation: number;
  rules: number;
  listen: string;
  defaultListen?: string;
  localProxy?: boolean;
  secvecVersion: string;
  semanticHTTP: boolean;
  inspected: number;
  observed: number;
  wouldBlock: number;
  minutes: number;
  ai: boolean;
  engine?: {
    enabled: boolean;
    mode?: string;
    minCredibility?: number;
    modelSha256?: string;
    totalEvaluated?: number;
    oodAbstained?: number;
    digestsEmitted?: number;
    httpObservation?: {
      evaluated: number;
      alerts: number;
      review: number;
      wouldBlock: number;
      errors: number;
      incomplete: number;
      skipped: number;
    };
  };
};
export type EventRow = {
  id: string;
  time: string;
  kind: "config" | "honeypot" | "detection";
  session?: { id: string };
  result: {
    action: string;
    suggested?: string;
    evidence: {
      rule?: string;
      revision?: number;
      severity?: string;
      coverage: string;
    };
    secvec?: {
      classCn?: string;
      cwe?: string;
      tier: string;
      confidence?: number;
      credibility: number;
      attackTacticCn?: string;
      attackId?: string;
      httpObservation?: LiveObservation;
    };
  };
};
export type Trial = {
  observation?: LiveObservation;
  matches: EventRow[];
  bytes: number;
  micros: number;
  method: string;
};
export type Rule = {
  name: string;
  id: string;
  description: string;
  custom: boolean;
  revision: number;
  action: string;
  source: string;
  enabled: boolean;
  severity: string;
};
export type RuleList = { generation: number; rules: Rule[] };
export type Model = {
  baseUrl: string;
  model: string;
  key?: string;
  hasKey?: boolean;
  clearKey?: boolean;
  minutes: number;
  nativeTools: boolean;
};
export type Report = {
  id: number;
  ok: boolean;
  created: number;
  text: string;
  tokens: number;
  model: string;
};
export const current = (s: Snapshot) => ({
  host: s.plan?.domain || s.edge.policy.site,
  displayHost:
    s.edge.policy.mode === "honeypot"
      ? s.listen
      : s.plan?.domain || s.edge.policy.site,
  active: s.plan ? s.plan.state === "active" : !!s.edge.policy.site,
  enforce: s.plan ? s.plan.protectionMode === "enforce" : s.edge.policy.enforce,
  decoy:
    s.mounts?.[0]?.path ||
    (s.plan ? s.nginxDecoyPath : s.edge.policy.decoyPath),
  trap: s.edge.policy.mode === "honeypot",
});
const sessionKey = "fb-local-session";
let session = sessionStorage.getItem(sessionKey) || "";
export function sessionActive() {
  return !!session;
}
export function authenticate(key: string) {
  session = key;
  if (key) sessionStorage.setItem(sessionKey, key);
  else sessionStorage.removeItem(sessionKey);
}
export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}
export async function api<T>(
  endpoint: string,
  data?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  const auth = session;
  // Keep a stalled read from holding the login screen or its refresh loop
  // indefinitely. Site changes and long-running analysis jobs have their own deadlines.
  if (["login-state", "status", "events", "secvec"].includes(endpoint)) {
    const timeout = AbortSignal.timeout(15000);
    signal = signal ? AbortSignal.any([timeout, signal]) : timeout;
  }
  const res = await fetch("/local/" + endpoint, {
    signal,
    cache: "no-store",
    method: data === undefined ? "GET" : "POST",
    headers: {
      "Accept-Language": locale(),
      "Content-Type":
        data instanceof Blob ? "application/zip" : "application/json",
      ...(auth ? { Authorization: "Bearer " + auth } : {}),
    },
    body: data instanceof Blob ? data : JSON.stringify(data),
  });
  if (res.ok && res.headers.get("Content-Type") === "application/zip")
    return (await res.blob()) as T;
  const value = await res.json().catch((error) => {
    if (signal?.aborted) throw signal.reason || error;
    return null;
  });
  if (!res.ok || value === null) {
    if (res.status === 401 && endpoint !== "login" && session === auth) {
      authenticate("");
      window.dispatchEvent(new Event("edge:logout"));
    }
    throw new ApiError(res.status, value?.error || "");
  }
  return value as T;
}
export function errText(e: unknown): string {
  if (!(e instanceof Error)) return String(e);
  if (e.name === "TimeoutError") return msg("请求超时，请检查连接后重试");
  if (!e.message || (e instanceof TypeError && e.message === "Failed to fetch"))
    return msg("无法读取本机服务，请检查运行状态后重试");
  return e.message;
}
export const date = (v: string | number) =>
  new Date(v).toLocaleString(locale(), {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
export const num = (v?: number) =>
  v == null ? "—" : v.toLocaleString(locale());
export const pct = (v?: number) =>
  v == null ? "—" : (100 * v).toFixed(1) + "%";
export const label = (value?: string) =>
  value
    ? (
        {
          observe: msg("仅观察"),
          log: msg("仅记录"),
          block: msg("拦截"),
          blocked: msg("已拦截"),
          allow: msg("放行"),
          pass: msg("放行"),
          waf: msg("WAF 网关"),
          honeypot: msg("独立蜜罐"),
          isolated: msg("已隔离"),
          sanitize: msg("净化"),
          challenge: msg("验证"),
          critical: msg("严重"),
          high: msg("高危"),
          medium: msg("中危"),
          low: msg("低危"),
          info: msg("提示"),
          matched: msg("规则命中"),
        } as Record<string, string>
      )[value] || value
    : "—";
