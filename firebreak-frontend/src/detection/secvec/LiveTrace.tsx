import type { ReactNode } from "react";
import { msg, perLocale } from "@/i18n";
import { Fingerprint, ScanLine } from "lucide-react";
import { SecVecFingerprint } from "@/components/density";
import {
  SecVecTrace,
  SecVecCoverage,
  type LiveObservation,
} from "./SecVecTrace";
import { RawResult } from "./RawResult";
import "./lab.css";

export const captures = perLocale(() => ({
  complete: msg("完整"),
  partial: msg("截断"),
  unknown: msg("未知"),
}));

export function LiveTrace({
  observation,
  reference,
  local,
  showRaw = true,
  packet,
}: {
  observation: LiveObservation;
  reference?: LiveObservation;
  local?: { action?: string };
  showRaw?: boolean;
  packet?: ReactNode;
}) {
  const { evidence } = observation.result;
  const f = evidence.field;
  const vector = observation.fieldSq8;
  const description =
    (local?.action ? msg("本机事件") : msg("离线测试")) +
    msg(" · 采集{0}", captures()[observation.capture]) +
    " · v" +
    observation.version;
  return (
    <section className="svc-replay sv-live" aria-label={msg("HTTP 原生研判")}>
      <div className="sv-row">
        <ScanLine size={15} />
        <strong>{msg("HTTP 原生研判")}</strong>
        <small>{description}</small>
        {showRaw && (
          <div className="sv-end">
            <RawResult
              packet={packet}
              data={observation}
              local={!!local}
              description={description}
            />
          </div>
        )}
      </div>
      <SecVecTrace
        observation={observation}
        actual={local?.action || msg("测试未执行")}
        field={
          f
            ? {
                ...f,
                start: evidence.start,
                end: evidence.end,
                label: msg("索引 ") + f.index,
                sq8: vector || [],
              }
            : undefined
        }
      />
      <div className="sv-evidence">
        <SecVecCoverage observation={observation} />
        {vector?.length === 128 && (
          <div className="sv-finger">
            <div className="sv-row">
              <Fingerprint size={14} />
              <strong>{msg("归因字段指纹")}</strong>
              <small>
                {reference?.fieldSq8
                  ? msg("与另一组归因字段对照")
                  : msg("SQ8 · 128 维")}
              </small>
            </div>
            <SecVecFingerprint
              values={vector}
              schema="field"
              inspectable
              reference={reference?.fieldSq8}
            />
          </div>
        )}
      </div>
    </section>
  );
}
