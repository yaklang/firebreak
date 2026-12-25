import { msg, perLocale } from "@/i18n";
import { CircleHelp } from "lucide-react";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/density";

const levels = perLocale(
  () =>
    ({
      T1: [msg("弱信号"), msg("证据较弱，保留线索并结合后续行为观察。")],
      T2: [msg("待复核"), msg("语义有疑点，核对参数用途与业务上下文。")],
      T3: [msg("高可信"), msg("攻击特征明确，优先检查命中字段。")],
      T4: [msg("极高可信"), msg("最高分诊等级，优先核查影响范围。")],
    }) as const,
);

export function Tier({ value }: { value?: string }) {
  const tier = value?.split("_")[0];
  if (!tier || !Object.hasOwn(levels(), tier))
    return <>{tier === "T0" ? "T0" : "—"}</>;
  return (
    <span
      className="ce-tier"
      data-level={tier}
      title={levels()[tier as keyof ReturnType<typeof levels>][0]}
    >
      {tier}
    </span>
  );
}

export function Credibility() {
  return (
    <span className="ce-trust">
      {msg("可信度")}
      <Tooltip>
        <TooltipTrigger asChild>
          <button type="button" aria-label={msg("查看可信度等级说明")}>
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
            {Object.entries(levels()).map(([code, [name, help]]) => (
              <span key={code}>
                <b>
                  {code} {name}
                </b>
                {help}
              </span>
            ))}
            <span>
              {msg("等级反映攻击判定的可信程度，是否拦截请看「实际动作」。")}
            </span>
          </span>
        </TooltipContent>
      </Tooltip>
    </span>
  );
}
