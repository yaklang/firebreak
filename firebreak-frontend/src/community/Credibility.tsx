import { CircleHelp } from "lucide-react";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/density";

const levels = {
  T1: ["弱信号", "证据较弱，保留线索并结合后续行为观察。"],
  T2: ["待复核", "语义有疑点，核对参数用途与业务上下文。"],
  T3: ["高可信", "攻击特征明确，优先检查命中字段。"],
  T4: ["极高可信", "最高分诊等级，优先核查影响范围。"],
} as const;

export function Tier({ value }: { value?: string }) {
  const tier = value?.split("_")[0];
  if (!tier || !Object.hasOwn(levels, tier))
    return <>{tier === "T0" ? "T0" : "—"}</>;
  return (
    <span
      className="ce-tier"
      data-level={tier}
      title={levels[tier as keyof typeof levels][0]}
    >
      {tier}
    </span>
  );
}

export function Credibility() {
  return (
    <span className="ce-trust">
      可信度
      <Tooltip>
        <TooltipTrigger asChild>
          <button type="button" aria-label="查看可信度等级说明">
            <CircleHelp size={14} />
          </button>
        </TooltipTrigger>
        <TooltipContent
          side="bottom"
          align="end"
          collisionPadding={12}
          sideOffset={6}
          className="ce-trust-tip"
        >
          <span>
            {Object.entries(levels).map(([code, [name, help]]) => (
              <span key={code}>
                <b>
                  {code} {name}
                </b>
                {help}
              </span>
            ))}
            <span>等级反映攻击判定的可信程度，是否拦截请看「实际动作」。</span>
          </span>
        </TooltipContent>
      </Tooltip>
    </span>
  );
}
