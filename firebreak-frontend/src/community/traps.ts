import { msg, perLocale } from "@/i18n";
import { builtInLabel } from "@/i18n/labels";
import type { DeviceKind } from "@/device-kinds";
import type { DecoyPath, Mount, Plan, Snapshot, TrapPolicy } from "./api";
import { api, current } from "./api";

export const prefix = "/.well-known/firebreak-decoy/";
// These legacy values are part of the API and stored policy, in every locale.
export const signals = ["口令字段", "令牌字段", "账号字段", "认证头"];
export const trialSignals = [
  ...signals,
  "账号字段、口令字段",
  "令牌字段、认证头",
];
export type Clue = {
  kind: string;
  notes?: string;
  fields?: Record<string, string>;
};
export type Outcome = {
  code: number;
  mime: string;
  reply: string;
  reports: Clue[];
};
export type Bundle = {
  hash: string;
  version: string;
  size: number;
  script: string;
  tests: number;
  assets: string[] | null;
  decoys: DecoyPath[] | null;
  entry: {
    mode: string;
    headerName?: string;
    pathScope: string;
    match: string;
    injectOn: string;
    excludePaths?: string[];
  };
  router: {
    basePath: string;
    methods: string[];
    token: { ttlSeconds: number; mergeLimit: number };
    trigger: {
      sources: string[];
      headerNames?: string[];
      headerTriggers?: { name: string; extract: string }[];
    };
  };
};
export type Pack = Template & { bundle: Bundle };
export type Template = {
  bundle?: Bundle;
  id: string;
  name: string;
  description: string;
  suffix: string;
  builtin: boolean;
  retired?: boolean;
  revision: number;
  source?: string;
  preview: Outcome;
  supports: string[];
};
export const devices: Record<string, DeviceKind> = {
  docs: "static",
  api: "api",
  health: "vm",
  config: "app",
  jobs: "queue",
  release: "ci",
};
export const reportTriggers = ["anomaly", "credential", "high"];
export const clueLabel = perLocale<Record<string, string>>(() => ({
  [signals[0]]: msg("口令字段"),
  [signals[1]]: msg("令牌字段"),
  [signals[2]]: msg("账号字段"),
  [signals[3]]: msg("认证头"),
  custom: msg("自定义"),
  credential: msg("认证尝试"),
  anomaly: msg("异常行为"),
  high: msg("高风险上报"),
  download: msg("资源读取"),
  beacon: msg("回访"),
  vpn_tunnel_up: msg("隧道建立"),
  vpn_probe: msg("内网探测"),
}));
export function triggerTitle(kind: string) {
  return Object.hasOwn(clueLabel(), kind) ? clueLabel()[kind] : kind;
}

const actions = perLocale(
  () =>
    new Map([
      ["unauthenticated_config_export", msg("尝试未授权导出配置")],
      ["token_reused_across_ips", msg("跨 IP 复用入口")],
      ["job_poll", msg("轮询诊断任务")],
      ["api_probe", msg("调用诊断接口")],
      ["cmd_probe", msg("命令探测")],
      ["sqli_probe", msg("SQL 注入探测")],
      ["ssrf_probe", msg("内网地址探测")],
      ["lfi_probe", msg("文件读取探测")],
      ["/openapi.json", msg("读取 OpenAPI 文档")],
      ["/swagger.json", msg("读取 Swagger 文档")],
      ["/api/v1/debug/env", msg("读取调试环境")],
      ["/api/v1/config/export", msg("导出网关配置")],
      ["/.env", msg("读取 .env 配置")],
      ["/.git/config", msg("读取 Git 配置")],
      ["/api/internal/bootstrap", msg("读取运维初始化清单")],
      ["/latest/meta-data/iam/security-credentials", msg("探测云元数据")],
    ]),
);

export function clueTitle(r: Clue) {
  const f = r.fields;
  return (
    (f && actions().get(f.reason || f.probe_type || f.artifact)) ||
    r.notes ||
    f?.stage ||
    f?.asset ||
    triggerTitle(r.kind)
  );
}

export function highSeverity(r: Clue) {
  return ["high", "critical"].includes(r.fields?.severity?.toLowerCase() || "");
}
export function importantClue(r: Clue) {
  return r.kind === "anomaly" || r.kind === "credential" || highSeverity(r);
}

export function duration(minutes: number) {
  if (minutes % 1440 === 0) return msg("{0} 天", minutes / 1440);
  if (minutes % 60 === 0) return msg("{0} 小时", minutes / 60);
  return msg("{0} 分钟", minutes);
}
export function request(
  s: Snapshot,
  m: Mount,
  action: "mount" | "unmount" | "policy" | "configure",
  auto?: TrapPolicy,
  scriptRevision?: number,
) {
  return api("mount", {
    site: current(s).host,
    planId: s.plan?.id,
    revision: s.edge.policy.revision,
    action,
    path: m.path,
    kind: m.kind,
    created: m.created,
    confirm: true,
    auto,
    previous: m.auto,
    scriptRevision,
    bundle: action === "mount" || action === "configure" ? m.bundle : undefined,
    updated: m.bundle?.updated,
  });
}
export function templateName(t: Template, name = t.name) {
  return t.builtin ? builtInLabel(name) : name;
}
export function templateSummary(t: Template) {
  return t.builtin ? builtInLabel(t.description) : t.description;
}
export function titleOf(all: Template[], kind: string, name?: string) {
  const item = all.find((t) => t.id === kind);
  return item
    ? templateName(item, name || item.name)
    : name || msg("已移除的蜜罐");
}
export const isBlocked = (value?: string) =>
  value === "banned" || value === "covered";
export const verdict = perLocale<Record<string, string>>(() => ({
  banned: msg("已自动封禁"),
  covered: msg("已有封禁"),
  allow: msg("白名单豁免"),
  local: msg("本机或特殊地址豁免"),
  failed: msg("写入封禁失败"),
  changed: msg("配置已变更，未封禁"),
  error: msg("脚本异常，已隔离"),
}));

type VerificationTarget = {
  id: string;
  label: string;
  url?: string;
  command: string;
};

// The management origin, Edge listener and public website can all be different.
// Prefer the website over private listener addresses on operator workstations.
export function verificationTargets(
  site: string,
  path: string,
  listen = "",
  entries?: Plan["entries"],
): VerificationTarget[] {
  const host = site.includes(":") ? "[" + site + "]" : site;
  // Paths can come from imported ZIPs. Keep shell expansions and curl globs
  // inert while preserving the site's path separators and dot files.
  const suffix = (path === "/*" ? "/" : path)
    .split("/")
    .map(encodeURIComponent)
    .join("/")
    .replace(
      /[!'()*]/g,
      (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase(),
    );
  const targets: VerificationTarget[] = [];
  function website(tls: boolean, port = tls ? 443 : 80) {
    const scheme = tls ? "https" : "http";
    const extra = port === (tls ? 443 : 80) ? "" : ":" + port;
    const url = `${scheme}://${host}${extra}${suffix}`;
    if (!targets.some((t) => t.url === url))
      targets.push({
        id: scheme + extra,
        label:
          msg("网站 ") + scheme.toUpperCase() + (extra ? " · " + port : ""),
        url,
        command: `curl -i "${url}"`,
      });
  }
  if (entries?.length) {
    // Preserve all configured front doors. Never expose an upstream port.
    for (const e of entries) if (e.tls) website(true, e.port);
    for (const e of entries) if (!e.tls) website(false, e.port);
    return targets;
  }

  const loopback = /^(?:127\.\d+\.\d+\.\d+|\[::1\]|(?:.*\.)?localhost)$/i;
  const split = listen.lastIndexOf(":");
  const address = listen.slice(0, split);
  const port = Number(listen.slice(split + 1));
  if (!loopback.test(host) || !listen) {
    // A manually connected website may terminate TLS at a reverse proxy.
    // A standalone HTTP listener can also be reached on its configured port.
    if (port && !loopback.test(address) && port !== 443) website(false, port);
    website(true);
    website(false);
  }
  if (listen) {
    const local = listen
      .replace(/^0\.0\.0\.0:/, "127.0.0.1:")
      .replace(/^\[::\]:/, "[::1]:");
    // --local-proxy requires exactly one client address on loopback.
    const client = loopback.test(address) ? ' -H "X-Real-IP: 127.0.0.1"' : "";
    targets.push({
      id: "local",
      label: msg("Edge 本机"),
      command: `curl -i --noproxy "*" -H "Host: ${host}"${client} "http://${local}${suffix}"`,
    });
  }
  return targets;
}
