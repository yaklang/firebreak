import { locale, msg, perLocale } from "@/i18n";
import { useId } from "react";
import { ArrowRight, ScanLine, ShieldCheck } from "lucide-react";
import { Status } from "@/components/density";
import "./trace.css";

export type FieldTrace = {
  index: number;
  label: string;
  rank: number;
  location: string;
  start: number;
  end: number;
  sq8: number[];
};

// Only the HTTP view of the 0.3 result. A field score, a classifier's
// confidence and a request score are different quantities.
export type HttpObservation = {
  result: {
    alert: boolean;
    review: boolean;
    family?: string;
    risk_source: string;
    risk_score: number;
    uncertainty: number;
    serialized_content?: number;
    protocol_anomaly?: boolean;
    policy_violation?: number;
    attack_probability?: number;
    attribution?: string;
    evidence: {
      start: number;
      end: number;
      localized: boolean;
      field?: { index: number; rank: number; location: string };
    };
    coverage: {
      complete: boolean;
      input_bytes: number;
      fields?: number;
      selected?: number;
      deselected?: number;
      omitted?: number;
    };
  };
  recommend: { alert: boolean; review: boolean; block: boolean };
  shadow: {
    action: string;
    status: number;
    reasons: number;
    scored: boolean;
    request_high: boolean;
    value_high: boolean;
    value_tested: boolean;
    request_score: number;
    value_score: number;
  };
};

export type LiveObservation = HttpObservation & {
  version: string;
  capture: "unknown" | "partial" | "complete";
  fieldSq8?: number[];
};

export const fieldLabel = (field: FieldTrace) =>
  (({ cookie: "Cookie", query: "Query", body: "Body" })[field.location] ??
    field.location) +
  " · " +
  field.label;

const count = (v: number) => v.toLocaleString(locale());

function WireLocation({
  bytes,
  field,
  attributed,
}: {
  bytes: number;
  field: FieldTrace;
  attributed: boolean;
}) {
  const ranged =
    field.end > field.start && field.start >= 0 && field.end <= bytes;
  return (
    <div className="svc-wire">
      <span>
        <ScanLine size={14} /> {attributed ? msg("归因字段") : msg("保留字段")}
        <code>#{field.rank}</code>
      </span>
      <strong>{fieldLabel(field)}</strong>
      {ranged ? (
        <>
          <div
            className="svc-ruler"
            role="img"
            aria-label={
              msg("原始输入共 ") +
              bytes +
              msg(" 字节，字段从 ") +
              field.start +
              msg(" 到 ") +
              field.end +
              msg("，不含结束位置")
            }
          >
            <i
              style={{
                left: (field.start / bytes) * 100 + "%",
                width: ((field.end - field.start) / bytes) * 100 + "%",
              }}
            />
          </div>
          <small>
            <code>
              [{field.start}, {field.end})
            </code>{" "}
            · {count(bytes)} B
          </small>
        </>
      ) : (
        <small>{msg("未返回字节区间")}</small>
      )}
    </div>
  );
}

function Signal({
  name,
  score,
  high,
}: {
  name: string;
  score?: number;
  high: boolean;
}) {
  const available =
    score !== undefined && Number.isFinite(score) && score >= 0 && score <= 1;
  return (
    <div
      className="svc-signal"
      data-missing={!available}
      title={
        available
          ? msg("模型分值，不能换算成攻击概率")
          : msg("本次未计算该分值")
      }
    >
      <span>{name}</span>
      {available && high && <small>{msg("强信号")}</small>}
      <b>{available ? score.toFixed(5) : msg("未计分")}</b>
      <div aria-hidden>
        <i style={{ width: available ? score * 100 + "%" : "0%" }} />
      </div>
    </div>
  );
}

// Branches encode availability of the two model outputs. The dashed lane
// denotes an unevaluated value, not a value score of zero.
function Branch({
  merge,
  scored,
  tested,
}: {
  merge?: boolean;
  scored: boolean;
  tested: boolean;
}) {
  return (
    <svg
      className="svc-branch"
      viewBox="0 0 100 100"
      preserveAspectRatio="none"
      aria-hidden
    >
      <g transform={merge ? "translate(100 0) scale(-1 1)" : undefined}>
        {[scored, tested].map((active, i) => {
          const d =
            "M0 50 C48 50 52 " + (i ? 76 : 24) + " 100 " + (i ? 76 : 24);
          return (
            <g key={i} data-inactive={!active}>
              <path d={d} vectorEffect="non-scaling-stroke" />
              {active && (
                <path
                  className="svc-pulse"
                  d={d}
                  pathLength={100}
                  vectorEffect="non-scaling-stroke"
                  style={{ animationDirection: merge ? "reverse" : "normal" }}
                />
              )}
            </g>
          );
        })}
      </g>
    </svg>
  );
}

function VectorGlyph() {
  const id = useId().replaceAll(":", "");
  return (
    <svg className="svc-glyph" viewBox="0 0 84 88" aria-hidden>
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="1" y2=".8">
          <stop stopColor="var(--primary)" />
          <stop offset="1" stopColor="var(--svc-ink)" />
        </linearGradient>
      </defs>
      {[24, 12, 0].map((y, i) => (
        <g key={y} transform={"translate(0 " + y + ")"}>
          <path
            d="M6 25 42 7 78 25V31L42 50 6 31Z"
            fill="var(--card)"
            stroke="var(--primary)"
            strokeOpacity=".35"
          />
          <path
            d="M6 25 42 44 78 25 V31L42 50 6 31Z"
            fill={"url(#" + id + ")"}
            opacity={0.16 + i * 0.2}
          />
          <path
            d="M6 25 42 7 78 25 42 44Z"
            fill={"url(#" + id + ")"}
            fillOpacity={i === 2 ? 1 : 0.28}
            stroke="var(--primary)"
            strokeOpacity=".7"
          />
        </g>
      ))}
      <g
        transform="matrix(1 .52 -1 .52 42 25)"
        stroke="var(--primary-foreground)"
        strokeWidth="2.25"
        strokeLinecap="round"
      >
        {[3, 9, 5, 16, 11, 4, 8].map((h, i) => (
          <path d={"M" + (i * 3.8 - 11.4) + " " + -h * 0.5 + "v" + h} key={i} />
        ))}
      </g>
    </svg>
  );
}

export const actionLabels = perLocale<Record<string, string>>(() => ({
  ALLOW: msg("通过"),
  OBSERVE: msg("观察"),
  REVIEW: msg("复核"),
  WOULD_BLOCK: msg("拟阻断"),
}));

export function SecVecTrace({
  field,
  observation,
  actual = msg("离线未执行"),
}: {
  actual?: string;
  field?: FieldTrace;
  observation: HttpObservation;
}) {
  const { result, shadow, recommend } = observation;
  const { coverage, evidence } = result;
  const attributed =
    !!field &&
    evidence.field?.index === field.index &&
    evidence.field.location === field.location &&
    evidence.field.rank === field.rank;
  const valueScored = shadow.scored && shadow.value_tested;
  const name =
    result.family === "AtkCMDi"
      ? msg("命令注入")
      : result.family ||
        (result.review
          ? msg("需要复核")
          : result.alert
            ? msg("未确定家族")
            : msg("未告警"));
  return (
    <div className="svc-trace">
      <div className="svc-lanes">
        {field ? (
          <WireLocation
            bytes={coverage.input_bytes}
            field={field}
            attributed={attributed}
          />
        ) : (
          <div className="svc-wire">
            <span>
              <ScanLine size={14} />
              {msg(" 整请求")}
            </span>
            <strong>{count(coverage.input_bytes)} B</strong>
            <small>
              {evidence.localized
                ? msg("证据区间 ") + evidence.start + "–" + evidence.end
                : msg("未归因到具体字段")}
            </small>
          </div>
        )}
        <Branch scored={shadow.scored} tested={valueScored} />
        <div className="svc-models">
          <Signal
            name={msg("请求分")}
            high={shadow.request_high}
            score={shadow.scored ? shadow.request_score : undefined}
          />
          <Signal
            name={msg("字段值分")}
            high={shadow.value_high}
            score={valueScored ? shadow.value_score : undefined}
          />
        </div>
        <Branch merge scored={shadow.scored} tested={valueScored} />
        <div className="svc-outcome">
          <VectorGlyph />
          <div>
            <Status
              tone={
                result.alert ? "danger" : result.review ? "warning" : "neutral"
              }
            >
              {result.alert
                ? msg("原生告警")
                : result.review
                  ? msg("原生复核")
                  : msg("原生检测")}
            </Status>
            <strong>{name}</strong>
            <small>
              {result.family ||
                (coverage.complete ? msg("无攻击归因") : msg("检测未完成"))}
            </small>
          </div>
        </div>
      </div>
      <div className="svc-decisions" aria-live="polite">
        <span>
          {msg("检测覆盖")}
          <b data-warn={!coverage.complete}>
            {coverage.complete ? msg("完整") : msg("未完成")}
          </b>
        </span>
        <span>
          {msg("默认建议")}
          <b>
            {recommend.block
              ? msg("阻断")
              : recommend.review
                ? msg("复核")
                : recommend.alert
                  ? msg("告警")
                  : msg("无处置")}
          </b>
        </span>
        <span>
          {msg("旁路建议")}
          <b
            data-warn={
              shadow.action === "REVIEW" || shadow.action === "WOULD_BLOCK"
            }
          >
            {actionLabels()[shadow.action] ?? msg("未知")}
          </b>
          <code>{shadow.action}</code>
        </span>
        <span>
          <ShieldCheck size={14} />
          {msg("实际动作")}
          <b>{actual}</b>
        </span>
      </div>
    </div>
  );
}

export function SecVecCoverage({
  observation,
}: {
  observation: HttpObservation;
}) {
  const { coverage: c } = observation.result;
  const { fields, selected = 0, deselected = 0, omitted = 0 } = c;
  if (fields === undefined) return <span>{msg("未提供字段计数")}</span>;
  return (
    <div className="svc-cover">
      <div className="svc-cover-head">
        <strong>{msg("字段覆盖")}</strong>
        <span>{count(c.input_bytes)} B</span>
      </div>
      <div className="svc-stats">
        <span>
          {msg("参与筛选")}
          <b>{count(fields)}</b>
        </span>
        <ArrowRight size={14} />
        <span>
          {msg("已保留")}
          <b>{count(selected)}</b>
        </span>
        <span>
          {msg("未入选")}
          <b>{count(deselected)}</b>
        </span>
        <span>
          {msg("已遗漏")}
          <b data-warn={omitted > 0}>{count(omitted)}</b>
        </span>
      </div>
      <p>
        {omitted
          ? msg("未入选的字段已参与筛选。超出限额的 ") +
            count(omitted) +
            msg(" 个字段没有生成向量。")
          : !c.complete
            ? msg("采集完整性未确认，不能将此次结果计为完整检测。")
            : deselected
              ? msg("未入选的字段也参与了筛选，不计入遗漏。")
              : observation.result.evidence.field
                ? observation.result.evidence.localized
                  ? msg("已定位到字段内的证据片段。")
                  : msg("已定位到整个字段值，未进一步定位到子串。")
                : msg("全部字段完成检测，未返回攻击归因。")}
      </p>
    </div>
  );
}
