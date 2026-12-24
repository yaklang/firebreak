import { useState } from "react";
import { ChartNoAxesCombined } from "lucide-react";
import { Panel } from "@/components/density";
import { num, type Interval } from "./api";

function stamp(at: number) {
  return new Date(at * 1000).toLocaleTimeString("zh-CN", { hour12: false });
}
export function Traffic({ points }: { points: Interval[] }) {
  const [index, set] = useState<number>();
  const hover = index === undefined ? undefined : points[index];
  const max = Math.max(1, ...points.flatMap((v) => [v.requests, v.blocked]));
  const sum = points.reduce((n, v) => n + v.requests, 0);
  const blocks = points.reduce((n, v) => n + v.blocked, 0);
  const height = (value: number) => (Math.log1p(value) / Math.log1p(max)) * 64;
  const span = 600 / Math.max(points.length, 1);
  // Plot only observed intervals. Each flat segment represents the actual
  // count for that bucket, including zero. Nothing predates the first sample.
  function series(field: "requests" | "blocked") {
    return points
      .map(
        (p, i) =>
          (i ? "V" : "M0 ") + (66 - height(p[field])) + "H" + (i + 1) * span,
      )
      .join(" ");
  }
  return (
    <Panel
      title="入口流量"
      icon={<ChartNoAxesCombined />}
      actions={<small>每 15 秒 · 最长 15 分钟 · 对数压缩</small>}
    >
      {!points.length ? (
        <small>
          正在采集当前入口计数。完成首个区间后显示趋势，重新接入后重新计时。
        </small>
      ) : (
        <>
          <div className="ce-line ce-legend">
            <small>
              {hover ? stamp(hover.end) + " 前 15 秒" : "已采集区间合计"}
            </small>
            <span>
              请求 <b>{num(hover?.requests ?? sum)}</b>
            </span>
            <span>
              阻断 <b>{num(hover?.blocked ?? blocks)}</b>
            </span>
            <span className="ce-spacer" />
            <small>
              峰值 {num(Math.max(...points.map((r) => r.requests)))} 次 / 15 秒
            </small>
          </div>
          <svg
            viewBox="0 0 600 70"
            className="ce-chart"
            preserveAspectRatio="none"
            role="img"
            aria-label={
              "当前窗口内共 " + sum + " 个请求，阻断 " + blocks + " 次"
            }
            onPointerLeave={() => set(undefined)}
          >
            {[2, 34, 66].map((y) => (
              <line
                key={y}
                x1="0"
                x2="600"
                y1={y}
                y2={y}
                stroke="var(--border)"
                strokeDasharray={y === 66 ? "" : "3,3"}
              />
            ))}
            <path
              d={series("requests") + " V66 H0 Z"}
              fill="var(--primary)"
              opacity={0.1}
            />
            <path
              d={series("requests")}
              fill="none"
              stroke="var(--primary)"
              strokeWidth={2}
              vectorEffect="non-scaling-stroke"
            />
            {blocks > 0 && (
              <path
                d={series("blocked")}
                fill="none"
                stroke="var(--attack)"
                strokeWidth={2}
                vectorEffect="non-scaling-stroke"
              />
            )}
            {points.map((p, i) => (
              <rect
                key={p.end}
                x={i * span}
                width={span}
                height={70}
                fill="var(--primary)"
                opacity={i === index ? 0.12 : 0}
                onPointerMove={() => set(i)}
              >
                <title>
                  {stamp(p.end) +
                    " 前 15 秒，请求 " +
                    num(p.requests) +
                    " 次，阻断 " +
                    num(p.blocked) +
                    " 次"}
                </title>
              </rect>
            ))}
          </svg>
          <div className="ce-line">
            <small>{stamp(points[0].end - 15)}</small>
            <small className="ce-spacer">{stamp(points.at(-1)!.end)}</small>
          </div>
        </>
      )}
    </Panel>
  );
}
