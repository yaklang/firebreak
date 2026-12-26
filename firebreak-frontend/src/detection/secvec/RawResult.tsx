import { msg, perLocale } from "@/i18n";
import { useState, type ReactNode } from "react";
import { Braces, Copy, Check } from "lucide-react";
import {
  Button,
  DetailDrawer,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/density";
import { actionLabels, type HttpObservation } from "./SecVecTrace";

// SecVec detection_result.go and http_shadow.go. Multiple flags can
// coexist. Preserve any future bits instead of interpreting them as success.
const formats = perLocale(() => [
  msg("Java 原生"),
  "Hessian",
  msg("Java 多态 JSON"),
  "Java XML / YAML",
  msg("PHP 对象"),
  "Phar",
  "Python Pickle",
  ".NET",
  "Ruby Marshal",
]);
const uncertainty = perLocale(() => [
  msg("采集未核实"),
  msg("检测未完成"),
  msg("待复核"),
  msg("家族未知"),
  msg("上下文有歧义"),
  msg("语法分析受限"),
  msg("缺少分值"),
  msg("需结合字段上下文，单个值不能作为拦截依据"),
  msg("字段名外观相似，不能据此认定为重复字段"),
]);
const status = perLocale(() => [
  msg("输入不完整"),
  msg("协议错误"),
  msg("解码错误"),
  msg("超出处理限额"),
  msg("模型错误"),
  msg("违反策略"),
  msg("上下文未知"),
  msg("配置错误"),
]);
const reasons = perLocale(() => [
  msg("无告警"),
  msg("待复核"),
  msg("输入未核实"),
  msg("覆盖不明确"),
  msg("协议不一致"),
  msg("字段约定不符"),
  msg("模型不可用"),
  msg("缺少行为证据"),
  msg("未归因"),
  msg("字段未保留"),
  msg("字段不支持"),
  msg("上下文冲突"),
  msg("编码不确定"),
  msg("缺少请求信号"),
  msg("缺少字段值信号"),
  msg("行为不支持"),
  msg("缺少关联证据"),
  msg("不支持的请求行"),
  msg("配置无效"),
]);
function flags(mask: number, names: string[]) {
  const set = names.filter((_, i) => mask & (1 << i));
  const unknown = (mask & ~((1 << names.length) - 1)) >>> 0;
  if (unknown) set.push(msg("未知标记 0x") + unknown.toString(16));
  return set.join(" · ") || msg("无");
}

const labels = perLocale(() => ({
  result: ["DetectionResult", msg("检测结果")],
  shadow: ["HTTPShadowDecision", msg("旁路决策")],
  recommend: ["Recommend", msg("默认建议")],
}));
type View = keyof ReturnType<typeof labels>;

function ResultNotes({
  data,
  view,
  local,
}: {
  data: HttpObservation;
  view: View;
  local?: boolean;
}) {
  const { result, shadow, recommend } = data;
  const notes = {
    result: [
      [
        msg("风险来源"),
        result.risk_source === "http_request"
          ? msg("HTTP 请求模型")
          : result.risk_source,
      ],
      [
        msg("风险分"),
        Number.isFinite(result.risk_score) ? result.risk_score : msg("未计分"),
      ],
      [msg("攻击概率"), result.attack_probability ?? msg("未提供校准概率")],
      [msg("不确定性"), flags(result.uncertainty, uncertainty())],
      ...(result.serialized_content
        ? [
            [
              msg("序列化格式"),
              flags(result.serialized_content, formats()) +
                msg("（格式信号，单独出现不能确认攻击）"),
            ],
          ]
        : []),
      ...(result.protocol_anomaly ? [[msg("协议异常"), msg("已检出")]] : []),
      ...(result.policy_violation
        ? [[msg("上下文策略标记"), "0x" + result.policy_violation.toString(16)]]
        : []),
    ],
    shadow: [
      [msg("旁路建议"), actionLabels()[shadow.action] ?? shadow.action],
      [
        msg("处理状态"),
        shadow.status ? flags(shadow.status, status()) : msg("正常"),
      ],
      [msg("旁路限制"), flags(shadow.reasons, reasons())],
    ],
    recommend: [
      [msg("策略"), msg("DetectionPolicy{} · 引擎默认值")],
      [
        msg("默认建议"),
        [
          recommend.alert && msg("告警"),
          recommend.review && msg("复核"),
          recommend.block && msg("阻断"),
        ]
          .filter(Boolean)
          .join(" · ") || msg("无处置"),
      ],
      [
        msg("实际执行"),
        local
          ? msg(
              "HTTP 旁路建议仅供复核。业务处置遵循网站模式、SecVec 可信度门槛及已启用的自定义规则。离线测试不会拦截真实流量。",
            )
          : msg("引擎建议仅供研判。实际处置遵循 Core 策略。"),
      ],
    ],
  };
  return (
    <dl className="svc-explain">
      {notes[view].map(([name, value]) => (
        <div key={name}>
          <dt>{name}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function RawResult({
  data,
  description,
  local,
  packet,
}: {
  data: HttpObservation;
  description: string;
  packet?: ReactNode;
  local?: boolean;
}) {
  return (
    <DetailDrawer
      className="svc-raw-drawer fb-density"
      title={msg("SecVec 原始返回")}
      description={description}
      trigger={
        <Button variant="outline" size="sm">
          <Braces />
          {msg("原始返回")}
        </Button>
      }
    >
      <ResultTabs
        data={data}
        local={local}
        leading={
          packet ? { title: msg("数据包原文"), content: packet } : undefined
        }
      />
    </DetailDrawer>
  );
}

// Keep the request or the attribution in the same inspector as the engine outputs.
export function ResultTabs({
  data,
  local,
  leading,
}: {
  data: HttpObservation;
  local?: boolean;
  leading?: { title: string; content: ReactNode };
}) {
  const names = labels();
  const views = Object.keys(names) as View[];
  return (
    <Tabs
      className={leading ? "ce-result-tabs" : undefined}
      defaultValue={leading ? "lead" : "result"}
    >
      <TabsList aria-label={msg("返回类型")}>
        {leading && <TabsTrigger value="lead">{leading.title}</TabsTrigger>}
        {views.map((view) => {
          const [name, short] = names[view];
          return (
            <TabsTrigger
              value={view}
              key={view}
              title={name}
              aria-label={leading ? short : name}
            >
              {leading ? (
                short
              ) : (
                <>
                  <span className="svc-raw-full">{name}</span>
                  <span className="svc-raw-short" aria-hidden>
                    {short}
                  </span>
                </>
              )}
            </TabsTrigger>
          );
        })}
      </TabsList>
      {leading && <TabsContent value="lead">{leading.content}</TabsContent>}
      {views.map((view) => (
        <TabsContent value={view} key={view}>
          <ResultBody
            data={data}
            view={view}
            local={local}
            inspect={!!leading}
          />
        </TabsContent>
      ))}
    </Tabs>
  );
}

function ResultBody({
  inspect,
  data,
  view,
  local,
}: {
  data: HttpObservation;
  view: View;
  local?: boolean;
  inspect: boolean;
}) {
  const name = labels()[view][0];
  const json = JSON.stringify(data[view], null, 2);
  const [copied, setCopied] = useState<boolean>();
  async function copy() {
    try {
      await navigator.clipboard.writeText(json);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }
  return (
    <>
      <ResultNotes data={data} view={view} local={local} />
      {inspect && (
        <div className="ce-json-toolbar">
          <Braces size={14} />
          <strong>{name}</strong>
          <span role="status">
            {copied === false && msg("复制失败，请手动选择文本")}
          </span>
          <Button size="sm" variant="ghost" onClick={copy}>
            {copied ? <Check /> : <Copy />}
            {copied ? msg("已复制") : msg("复制 JSON")}
          </Button>
        </div>
      )}
      <pre tabIndex={0} aria-label={name} className="svc-result-json">
        {json}
      </pre>
    </>
  );
}
