import { msg } from "@/i18n";
import { useMemo, useState, type MouseEvent } from "react";
import {
  dimensionName,
  vectorSlices,
  type VectorSchema,
} from "./secvec-dimensions";
import "./secvec-fingerprint.css";

type Props = {
  values: ArrayLike<number>;
  schema?: VectorSchema;
  inspectable?: boolean;
  reference?: ArrayLike<number>;
};

function decode(values: ArrayLike<number>) {
  if (values.length !== 128) return null;
  const data = Array.from(values);
  return data.every((v) => Number.isInteger(v) && v >= -128 && v <= 127)
    ? data
    : null;
}

const signed = (n: number) => (n > 0 ? "+" + n : String(n));
const axis = (i: number) => "D" + String(i).padStart(3, "0");
const height = (v: number) => Math.abs(v) * 0.235;

// SQ8 is a signed coordinate, not a classification or risk percentage.
export function SecVecFingerprint({
  values,
  schema = "flow",
  inspectable = false,
  reference,
}: Props) {
  const [pin, setPin] = useState<number>();
  const [hover, setHover] = useState<number>();
  const vector = useMemo(() => decode(values), [values]);
  const ref = useMemo(() => reference && decode(reference), [reference]);
  const top = useMemo(() => {
    if (!inspectable || !vector) return [];
    // Exclude context metadata when ranking the shared dimensions.
    const magnitude = (i: number) => Math.abs(vector[i] - (ref?.[i] ?? 0));
    return Array.from({ length: 88 }, (_, i) => i)
      .filter((i) => magnitude(i) > 0)
      .sort((a, b) => magnitude(b) - magnitude(a))
      .slice(0, 3);
  }, [vector, ref, inspectable]);
  if (!vector) return <span role="status">{msg("缺少有效的 128 维向量")}</span>;
  const current = hover ?? pin ?? top[0] ?? 0;
  const readout = (i: number) =>
    axis(i) +
    " · " +
    dimensionName(i, schema) +
    " · SQ8 " +
    signed(vector[i]) +
    (ref ? " · Δ " + signed(vector[i] - ref[i]) : "");
  const graph = (
    <div
      className="fb-vector"
      role="img"
      aria-label={
        (schema === "field" ? msg("HTTP 字段") : "PVec2x") +
        msg(" 128 维语义指纹")
      }
      onMouseLeave={() => setHover(undefined)}
    >
      {vectorSlices().map(({ label, start, end }) => {
        const n = end - start;
        const active = inspectable && current >= start && current < end;
        function indexAt(e: MouseEvent<SVGSVGElement>) {
          const box = e.currentTarget.getBoundingClientRect();
          return (
            start +
            Math.max(
              0,
              Math.min(
                n - 1,
                Math.floor(((e.clientX - box.left) * n) / box.width),
              ),
            )
          );
        }
        return (
          <div
            key={start}
            style={{ flex: n }}
            data-active={active || undefined}
          >
            <svg
              aria-hidden="true"
              viewBox={"0 0 " + n * 4 + " 64"}
              preserveAspectRatio="none"
              onMouseMove={
                inspectable ? (e) => setHover(indexAt(e)) : undefined
              }
              onClick={inspectable ? (e) => setPin(indexAt(e)) : undefined}
            >
              <line
                x1="0"
                x2="100%"
                y1="32"
                y2="32"
                stroke="currentColor"
                opacity=".28"
              />
              {ref && (
                <path
                  className="fb-vec-ghost"
                  d={ref
                    .slice(start, end)
                    .map((v, i) => "M" + (4 * i + 2) + " 32v" + -v * 0.235)
                    .join("")}
                />
              )}
              {vector.slice(start, end).map((v, i) => (
                <rect
                  key={i}
                  x={i * 4 + 0.55}
                  y={32 - Math.max(0, v) * 0.235}
                  width={2.9}
                  height={Math.max(1, height(v))}
                  rx=".55"
                  fill="currentColor"
                  opacity={v === 0 ? 0.32 : 1}
                >
                  <title>
                    {msg("维度 ")}
                    {start + i} · {v}
                  </title>
                </rect>
              ))}
              {active && (
                <line
                  className="fb-vec-marker"
                  x1={(current - start) * 4 + 2}
                  x2={(current - start) * 4 + 2}
                  y1={0}
                  y2={64}
                />
              )}
            </svg>
            <span>
              {start === 88 && schema === "field" ? msg("字段上下文") : label}
            </span>
          </div>
        );
      })}
    </div>
  );
  if (!inspectable) return graph;
  return (
    <div className="fb-vec-explorer">
      <div className="fb-vec-track">
        <input
          className="sr-only"
          type="range"
          min={0}
          max={127}
          value={pin ?? top[0] ?? 0}
          aria-label={msg("查看向量维度")}
          aria-valuetext={readout(pin ?? top[0] ?? 0)}
          onChange={(e) => {
            setHover(undefined);
            setPin(e.currentTarget.valueAsNumber);
          }}
        />
        {graph}
      </div>
      <div className="fb-vec-readout">
        <span>
          <b>{axis(current)}</b> {dimensionName(current, schema)}
        </span>
        <code>SQ8 {signed(vector[current])}</code>
        {ref && (
          <code>
            {msg("参考 ")}
            {signed(ref[current])}　Δ {signed(vector[current] - ref[current])}
          </code>
        )}
        {top.length > 0 && (
          <div
            role="group"
            aria-label={
              ref
                ? msg("前 88 维中差异较大的维度")
                : msg("前 88 维中幅值较大的维度")
            }
          >
            <span>{ref ? msg("差异") : msg("峰值")}</span>
            {top.map((i) => (
              <button
                type="button"
                key={i}
                onClick={() => setPin(i)}
                title={readout(i)}
                aria-label={readout(i)}
                aria-pressed={i === current}
              >
                {axis(i)}
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
