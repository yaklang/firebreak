import { Fingerprint, ScanLine } from "lucide-react";
import { SecVecFingerprint } from "@/components/density";
import {
  SecVecTrace,
  SecVecCoverage,
  type LiveObservation,
} from "./SecVecTrace";
import { RawResult } from "./RawResult";
import "./lab.css";

export const captures = { complete: "完整", partial: "截断", unknown: "未知" };

export function LiveTrace({
  observation,
  reference,
  local,
  showRaw = true,
}: {
  observation: LiveObservation;
  reference?: LiveObservation;
  local?: { action?: string };
  showRaw?: boolean;
}) {
  const { evidence } = observation.result;
  const f = evidence.field;
  const vector = observation.fieldSq8;
  const description =
    (local?.action ? "本机事件" : "离线测试") +
    " · 采集" +
    captures[observation.capture] +
    " · v" +
    observation.version;
  return (
    <section className="svc-replay sv-live" aria-label="HTTP 原生研判">
      <div className="sv-row">
        <ScanLine size={15} />
        <strong>HTTP 原生研判</strong>
        <small>{description}</small>
        {showRaw && (
          <div className="sv-end">
            <RawResult
              data={observation}
              local={!!local}
              description={description}
            />
          </div>
        )}
      </div>
      <SecVecTrace
        observation={observation}
        actual={local?.action || "测试未执行"}
        field={
          f
            ? {
                ...f,
                start: evidence.start,
                end: evidence.end,
                label: "索引 " + f.index,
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
              <strong>归因字段指纹</strong>
              <small>
                {reference?.fieldSq8 ? "与另一组归因字段对照" : "SQ8 · 128 维"}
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
