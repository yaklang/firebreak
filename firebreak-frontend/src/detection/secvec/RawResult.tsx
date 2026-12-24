import { useState } from "react";
import { Braces } from "lucide-react";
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
const formats = [
  "Java 原生",
  "Hessian",
  "Java 多态 JSON",
  "Java XML / YAML",
  "PHP 对象",
  "Phar",
  "Python Pickle",
  ".NET",
  "Ruby Marshal",
];
const uncertainty = [
  "采集未核实",
  "检测未完成",
  "待复核",
  "家族未知",
  "上下文有歧义",
  "语法分析受限",
  "缺少分值",
  "需结合字段上下文，单个值不能作为拦截依据",
  "字段名外观相似，不能据此认定为重复字段",
];
const status = [
  "输入不完整",
  "协议错误",
  "解码错误",
  "超出处理限额",
  "模型错误",
  "违反策略",
  "上下文未知",
  "配置错误",
];
const reasons = [
  "无告警",
  "待复核",
  "输入未核实",
  "覆盖不明确",
  "协议不一致",
  "字段约定不符",
  "模型不可用",
  "缺少行为证据",
  "未归因",
  "字段未保留",
  "字段不支持",
  "上下文冲突",
  "编码不确定",
  "缺少请求信号",
  "缺少字段值信号",
  "行为不支持",
  "缺少关联证据",
  "不支持的请求行",
  "配置无效",
];
function flags(mask: number, names: string[]) {
  const set = names.filter((_, i) => mask & (1 << i));
  const unknown = (mask & ~((1 << names.length) - 1)) >>> 0;
  if (unknown) set.push("未知标记 0x" + unknown.toString(16));
  return set.join(" · ") || "无";
}

const labels = {
  result: ["DetectionResult", "检测结果"],
  shadow: ["HTTPShadowDecision", "旁路决策"],
  recommend: ["Recommend", "默认建议"],
};
type View = keyof typeof labels;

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
        "风险来源",
        result.risk_source === "http_request"
          ? "HTTP 请求模型"
          : result.risk_source,
      ],
      [
        "风险分",
        Number.isFinite(result.risk_score) ? result.risk_score : "未计分",
      ],
      ["攻击概率", result.attack_probability ?? "未提供校准概率"],
      ["不确定性", flags(result.uncertainty, uncertainty)],
      ...(result.serialized_content
        ? [
            [
              "序列化格式",
              flags(result.serialized_content, formats) +
                "（格式信号，单独出现不能确认攻击）",
            ],
          ]
        : []),
      ...(result.protocol_anomaly ? [["协议异常", "已检出"]] : []),
      ...(result.policy_violation
        ? [["上下文策略标记", "0x" + result.policy_violation.toString(16)]]
        : []),
    ],
    shadow: [
      ["旁路建议", actionLabels[shadow.action] ?? shadow.action],
      ["处理状态", shadow.status ? flags(shadow.status, status) : "正常"],
      ["旁路限制", flags(shadow.reasons, reasons)],
    ],
    recommend: [
      ["策略", "DetectionPolicy{} · 引擎默认值"],
      [
        "默认建议",
        [
          recommend.alert && "告警",
          recommend.review && "复核",
          recommend.block && "阻断",
        ]
          .filter(Boolean)
          .join(" · ") || "无处置",
      ],
      [
        "实际执行",
        local
          ? "HTTP 旁路建议仅供复核。业务处置遵循网站模式、SecVec 可信度门槛及已启用的自定义规则。离线测试不会拦截真实流量。"
          : "引擎建议仅供研判。实际处置遵循 Core 策略。",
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
}: {
  data: HttpObservation;
  description: string;
  local?: boolean;
}) {
  const [view, setView] = useState<View>("result");
  return (
    <DetailDrawer
      className="svc-raw-drawer fb-density"
      title="SecVec 原始返回"
      description={description}
      trigger={
        <Button variant="outline" size="sm">
          <Braces />
          原始返回
        </Button>
      }
    >
      <Tabs value={view} onValueChange={(v) => setView(v as View)}>
        <TabsList aria-label="返回类型">
          {Object.entries(labels).map(([k, [name, short]]) => (
            <TabsTrigger value={k} key={k} title={name} aria-label={name}>
              <span className="svc-raw-full">{name}</span>
              <span className="svc-raw-short" aria-hidden>
                {short}
              </span>
            </TabsTrigger>
          ))}
        </TabsList>
        <TabsContent value={view}>
          <ResultNotes data={data} view={view} local={local} />
          <pre>{JSON.stringify(data[view], null, 2)}</pre>
        </TabsContent>
      </Tabs>
    </DetailDrawer>
  );
}
