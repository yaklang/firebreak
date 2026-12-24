import type { DeviceKind } from "@/device-kinds";
import type { DecoyPath, Mount, Plan, Snapshot, TrapPolicy } from "./api";
import { api, current } from "./api";

export const prefix = "/.well-known/firebreak-decoy/";
export const signals = ["口令字段", "令牌字段", "账号字段", "认证头"];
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
export const clueLabel: Record<string, string> = {
  custom: "自定义",
  credential: "认证尝试",
  anomaly: "异常行为",
  high: "高风险上报",
  download: "资源读取",
  beacon: "回访",
  vpn_tunnel_up: "隧道建立",
  vpn_probe: "内网探测",
};
export function triggerTitle(kind: string) {
  return Object.hasOwn(clueLabel, kind) ? clueLabel[kind] : kind;
}

const actions = new Map([
  ["unauthenticated_config_export", "尝试未授权导出配置"],
  ["token_reused_across_ips", "跨 IP 复用入口"],
  ["job_poll", "轮询诊断任务"],
  ["api_probe", "调用诊断接口"],
  ["cmd_probe", "命令探测"],
  ["sqli_probe", "SQL 注入探测"],
  ["ssrf_probe", "内网地址探测"],
  ["lfi_probe", "文件读取探测"],
  ["/openapi.json", "读取 OpenAPI 文档"],
  ["/swagger.json", "读取 Swagger 文档"],
  ["/api/v1/debug/env", "读取调试环境"],
  ["/api/v1/config/export", "导出网关配置"],
  ["/.env", "读取 .env 配置"],
  ["/.git/config", "读取 Git 配置"],
  ["/api/internal/bootstrap", "读取运维初始化清单"],
  ["/latest/meta-data/iam/security-credentials", "探测云元数据"],
]);

export function clueTitle(r: Clue) {
  const f = r.fields;
  return (
    (f && actions.get(f.reason || f.probe_type || f.artifact)) ||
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
  if (minutes % 1440 === 0) return minutes / 1440 + " 天";
  if (minutes % 60 === 0) return minutes / 60 + " 小时";
  return minutes + " 分钟";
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
export function titleOf(all: Template[], kind: string, name?: string) {
  return name || all.find((t) => t.id === kind)?.name || "已移除的蜜罐";
}
export const isBlocked = (value?: string) =>
  value === "banned" || value === "covered";
export const verdict: Record<string, string> = {
  banned: "已自动封禁",
  covered: "已有封禁",
  allow: "白名单豁免",
  local: "本机或特殊地址豁免",
  failed: "写入封禁失败",
  changed: "配置已变更，未封禁",
  error: "脚本异常，已隔离",
};

type VerificationTarget = { label: string; url?: string; command: string };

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
        label: "网站 " + scheme.toUpperCase() + (extra ? " · " + port : ""),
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
      label: "Edge 本机",
      command: `curl -i --noproxy "*" -H "Host: ${host}"${client} "http://${local}${suffix}"`,
    });
  }
  return targets;
}
