import { useError } from "./useError";
import { locale, msg, perLocale } from "@/i18n";
import { useEffect, useState } from "react";
import { NativeSelect } from "@/components/density";
import { sourceRegionName } from "@/traffic-regions";
import { api, current, num } from "./api";
import { Note, useEdge } from "./ui";

export const periods = perLocale(() => ({
  "15m": msg("近 15 分钟"),
  "1h": msg("近 1 小时"),
  "24h": msg("近 24 小时"),
  "7d": msg("近 7 天"),
}));
export type Period = keyof ReturnType<typeof periods>;
export type Bucket = {
  start: number;
  requests: number;
  hits: number;
  blocked: number;
};
export type Place = {
  country: string;
  city: string;
  lat: number;
  lon: number;
  requests: number;
  hits: number;
};
export type Group = { name: string; hits: number };
export type Source = {
  ip: string;
  country: string;
  city: string;
  asn?: number;
  organization?: string;
  first: number;
  last: number;
  hits: number;
  blocked: number;
  semantic: number;
  categories: Group[];
  related?: {
    start: number;
    peers: string[];
    total: number;
    method: string;
    path: string;
    rule: string;
  };
};
export type Entry = {
  id: string;
  stamp: number;
  ip: string;
  method: string;
  path: string;
  engine: string;
  category: string;
  rule: string;
  severity: string;
  action: string;
  semantic: boolean;
};
export type Analysis = {
  site: string;
  geo: "ready" | "loading" | "unavailable";
  connected: boolean;
  dropped: number;
  limited: boolean;
  requests: number;
  hits: number;
  blocked: number;
  semantic: number;
  sourceCount: number;
  episodes?: { first: number; last: number; hits: number }[];
  categories: Group[];
  trend: Bucket[];
  places?: Place[];
  sources?: Source[];
  source?: Source;
  logs?: Entry[];
  total: number;
  page: number;
  next?: string;
};
export type Query = {
  view: "overview" | "sources" | "logs";
  period: Period;
  ip?: string;
  search?: string;
  category?: string;
  semanticOnly?: boolean;
  page?: number;
};

export function useAnalysis(query: Query) {
  const { s, at } = useEdge();
  const { host, active } = current(s);
  const key = JSON.stringify({ ...query });
  const [value, put] = useState<{ key: string; data: Analysis }>();
  const [error, warn] = useError();
  const [retry, again] = useState(0);
  useEffect(() => {
    if (!active) return;
    const controller = new AbortController();
    const { signal } = controller;
    warn("");
    api<Analysis>("analysis", JSON.parse(key), signal)
      .then((data) => {
        if (!signal.aborted && data.site === host) put({ key, data });
      })
      .catch((e) => {
        if (!signal.aborted) warn(e);
      });
    return () => controller.abort();
  }, [key, host, active, at, retry]);
  const data =
    value?.key === key && value.data.site === host && active
      ? value.data
      : undefined;
  const notice = error ? (
    <Note error={error} retry={() => again((v) => v + 1)} />
  ) : !data ? (
    <small>{msg("正在读取本机记录…")}</small>
  ) : (
    <AnalysisNotice data={data} />
  );
  return { data, notice };
}
export function AnalysisNotice({ data }: { data: Analysis }) {
  return !data.connected ? (
    <Note>{msg("当前 Edge 版本缺少来源采集接口，请更新本机组件。")}</Note>
  ) : data.dropped || data.limited ? (
    <Note>
      {data.dropped
        ? msg("本进程有 {0} 条统计记录未写入。", num(data.dropped))
        : ""}
      {data.limited ? msg("当前范围仅统计最近 10,000 条命中。") : ""}
    </Note>
  ) : null;
}
export function Range({
  value,
  change,
}: {
  value: Period;
  change: (value: Period) => void;
}) {
  return (
    <NativeSelect
      aria-label={msg("时间范围")}
      value={value}
      onChange={(e) => change(e.target.value as Period)}
    >
      {Object.entries(periods()).map(([v, label]) => (
        <option key={v} value={v}>
          {label}
        </option>
      ))}
    </NativeSelect>
  );
}
export const geoName = (row: { country: string; city: string }) =>
  row.country === "LOCAL"
    ? msg("本机 / 内网")
    : row.country === "UNKNOWN"
      ? msg("未定位")
      : [sourceRegionName(row.country), row.city].filter(Boolean).join(" · ");
export function GeoCredit() {
  return (
    <a
      href="https://db-ip.com"
      target="_blank"
      rel="noreferrer"
      title={msg("离线 GeoIP 近似位置，不能确定个人位置")}
    >
      IP Geolocation by DB-IP
    </a>
  );
}
export function Trend({
  points,
  attacks = false,
}: {
  points: Bucket[];
  attacks?: boolean;
}) {
  const [over, focus] = useState<number>();
  if (!points.length) return null;
  const span = points.length > 1 ? points[1].start - points[0].start : 60;
  const tick = (t: number) =>
    new Date(t * 1000).toLocaleString(locale(), {
      ...(span >= 1800 ? { month: "2-digit", day: "2-digit" } : {}),
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
  const lines = (
    attacks ? ["hits", "blocked"] : ["requests", "hits", "blocked"]
  ) as ("requests" | "hits" | "blocked")[];
  const titles = {
    requests: msg("访问"),
    hits: msg("检测命中"),
    blocked: msg("阻断命中"),
  };
  const colors = {
    requests: "var(--primary)",
    hits: "var(--attack)",
    blocked: "var(--protection)",
  };
  const max = Math.max(1, ...points.flatMap((p) => lines.map((k) => p[k])));
  const pos = (n: number) => 100 - (Math.log1p(n) / Math.log1p(max)) * 91;
  const w = 720 / points.length;
  const point = over === undefined ? undefined : points[over];
  return (
    <div className="ce-trend">
      <div className="ce-line">
        {lines.map((k) => (
          <span key={k}>
            <svg width="9" height="9" aria-hidden>
              <circle cx={4.5} cy={4.5} r={4} fill={colors[k]} />
            </svg>
            {titles[k]}{" "}
            <b>{num(point?.[k] ?? points.reduce((a, p) => a + p[k], 0))}</b>
          </span>
        ))}
        <small className="ce-spacer">
          {point
            ? tick(point.start)
            : (span >= 3600
                ? msg("每 {0} 小时", span / 3600)
                : msg("每 {0} 分钟", span / 60)) + msg(" · 对数压缩")}
        </small>
      </div>
      <svg
        className="ce-plot"
        role="img"
        aria-label={attacks ? msg("IP 攻击趋势") : msg("访问与命中趋势")}
        viewBox="0 0 720 106"
        preserveAspectRatio="none"
        onPointerLeave={() => focus(undefined)}
      >
        {[0, 1, 2, 3].map((n) => (
          <line
            key={n}
            x1="0"
            x2="720"
            y1={100 - 30 * n}
            y2={100 - 30 * n}
            stroke="var(--border)"
            strokeDasharray={n ? "3 4" : ""}
          />
        ))}
        {lines.map((k, i) => {
          const coords = points.map((p, n) => [(n + 0.5) * w, pos(p[k])]);
          if (i && !points.some((p) => p[k])) return null;
          const path =
            "M0 " +
            coords[0][1] +
            " L" +
            coords.map((v) => v.join(" ")).join(" L") +
            " H720";
          return (
            <g key={k}>
              {i === 0 && (
                <path d={path + " V100 H0 Z"} fill={colors[k]} opacity=".09" />
              )}
              <path
                d={path}
                stroke={colors[k]}
                strokeWidth={i ? 1.6 : 2}
                fill="none"
                strokeLinejoin="round"
                vectorEffect="non-scaling-stroke"
              />
            </g>
          );
        })}
        {points.map((p, i) => (
          <rect
            key={p.start}
            x={i * w}
            y={0}
            width={w}
            height={106}
            opacity={i === over ? 0.13 : 0}
            fill="var(--primary)"
            onPointerMove={() => focus(i)}
          >
            <title>
              {tick(p.start) +
                " " +
                lines.map((k) => titles[k] + " " + num(p[k])).join(" · ")}
            </title>
          </rect>
        ))}
      </svg>
      <div className="ce-ticks">
        <small>{tick(points[0].start)}</small>
        <small>{tick(points[Math.floor(points.length / 2)].start)}</small>
        <small>{tick(points.at(-1)!.start)}</small>
      </div>
    </div>
  );
}
