import { ProtectionMode } from "./ProtectionMode";
import { lazy, Suspense, useState } from "react";
import {
  Activity,
  ChartNoAxesCombined,
  ChartPie,
  CheckCheck,
  ChevronRight,
  ListChecks,
  ServerCog,
  ShieldCheck,
} from "lucide-react";
import { Button, Meter, Panel, Status } from "@/components/density";
import { Action, Heading, Metrics, Note, useEdge, KV } from "./ui";
import { num, current } from "./api";
import {
  type Analysis,
  type Period,
  Range,
  Trend,
  useAnalysis,
} from "./insights";
import { EventList } from "./Samples";
import { Traffic } from "./Traffic";

const LocalMap = lazy(() => import("./LocalMap"));

function Tasks({
  data,
  period,
  manage,
}: {
  data?: Analysis;
  period: Period;
  manage: () => void;
}) {
  const { s, admin, events } = useEdge();
  const { trap } = current(s);
  const openRuntime = () => {
    const el = document.querySelector<HTMLDetailsElement>("#ce-runtime");
    if (el) {
      el.open = true;
      el.scrollIntoView({ block: "nearest" });
    }
  };
  const items: { title: string; detail: string; to?: string }[] = [];
  if (admin && (s.plan?.error || s.plan?.protection === "no_rules"))
    items.push({ title: "核对接入配置", detail: "配置异常" });
  if (s.edge.dropped || data?.dropped)
    items.push({
      title: "检查本机记录丢弃",
      detail: num((s.edge.dropped || 0) + (data?.dropped || 0)) + " 条",
      to: "#runtime",
    });
  if (data?.hits)
    items.push({
      title: "复核检测命中",
      detail: num(data.hits) + " 条",
      to: "#analysis/logs?period=" + period,
    });
  if (data?.semantic)
    items.push({
      title: "查看 SecVec 归因",
      detail: num(data.semantic) + " 条",
      to: "#secvec/overview?period=" + period,
    });
  if (!s.edge.stats.requests && !data?.requests && admin)
    items.push({ title: "确认网站入口流量", detail: "尚无访问" });
  const traps = events.filter((e) => e.kind === "honeypot").length;
  if (traps)
    items.push({
      title: "查看蜜罐访问",
      detail: "近期 " + num(traps) + " 条",
      to: "#trap/sessions",
    });
  if (s.edge.stats.failed || s.edge.stats.skipped)
    items.push({
      title: "核对采样覆盖",
      detail: "存在未评估请求",
      to: "#runtime",
    });
  if (admin && !s.ai)
    items.push({ title: "配置 AI 巡检", detail: "可选", to: "#settings/ai" });
  else if (admin && !s.minutes)
    items.push({ title: "设置巡检周期", detail: "当前手动", to: "#patrol" });
  if (!trap && !items.length && admin)
    items.push({
      title: "验证检测效果",
      detail: "离线测试",
      to: "#secvec/test",
    });
  return (
    <Panel
      title="待办事项"
      className="ce-tasks"
      icon={<ListChecks />}
      actions={<span className="ce-label">{items.length}</span>}
      flush
    >
      {!items.length && (
        <div className="ce-quiet">
          <CheckCheck size={16} /> 暂无待办
        </div>
      )}
      {items.map((o) => {
        const content = (
          <>
            <i />
            <span>{o.title}</span>
            <small>{o.detail}</small>
            <ChevronRight size={14} />
          </>
        );
        return o.to && o.to !== "#runtime" ? (
          <a key={o.title} href={o.to}>
            {content}
          </a>
        ) : (
          <button key={o.title} onClick={o.to ? openRuntime : manage}>
            {content}
          </button>
        );
      })}
    </Panel>
  );
}
function Distribution({ data, period }: { data?: Analysis; period: Period }) {
  const rows = data?.categories || [];
  return (
    <Panel
      title="攻击分布"
      className="ce-distribution"
      icon={<ChartPie />}
      actions={
        <a href={"#analysis/logs?period=" + period} className="ce-link">
          原始日志 ↗
        </a>
      }
    >
      {!rows.length ? (
        <div className="ce-quiet">
          <ShieldCheck size={24} />
          <div>
            <strong>暂无检测命中</strong>
            <small>出现命中后按攻击方式统计</small>
          </div>
        </div>
      ) : (
        rows.slice(0, 5).map((row) => (
          <a
            key={row.name}
            title={row.name + " · 查看命中日志"}
            href={
              "#analysis/logs?period=" +
              period +
              "&category=" +
              encodeURIComponent(row.name)
            }
          >
            <span>{row.name}</span>
            <Meter
              label={row.name}
              value={row.hits}
              max={data!.hits}
              tone="info"
            />
            <b>{num(row.hits)}</b>
            <small>{((100 * row.hits) / data!.hits).toFixed(1)}%</small>
          </a>
        ))
      )}
    </Panel>
  );
}

export function Dashboard({ manage }: { manage: () => void }) {
  const { s, at, admin, events } = useEdge();
  const [period, range] = useState<Period>("24h");
  const { data, notice } = useAnalysis({ view: "overview", period });
  const located =
    data?.places?.reduce(
      (sum, p) => sum + (p.country.length === 2 ? p.requests : 0),
      0,
    ) || 0;
  const { host, trap, decoy } = current(s);
  const stats = s.edge.stats,
    issue = s.plan?.error || s.plan?.protection === "no_rules";
  return (
    <>
      <Heading
        title="防御态势"
        tag={
          <>
            {issue ? (
              <Status tone="warning">配置需核对</Status>
            ) : trap ? (
              <Status tone="success">独立蜜罐</Status>
            ) : (
              <ProtectionMode />
            )}
            <span className="ce-site-name" title={host}>
              {host}
            </span>
          </>
        }
      >
        <small className="ce-optional">
          {new Date(at).toLocaleTimeString()} 更新
        </small>
        <Range value={period} change={range} />
        {admin && (
          <Button variant="outline" onClick={manage}>
            <ServerCog />
            接入管理
          </Button>
        )}
        <Action to="secvec/test" primary>
          测试 WAF
        </Action>
      </Heading>
      {s.plan?.error && <Note error={s.plan.error} />}
      {s.plan?.observation === "nginx-log" && (
        <Note>当前使用 Nginx 日志旁路观察，保留客户端证书校验。</Note>
      )}
      {notice}
      <Metrics
        items={[
          ["访问请求", num(data?.requests), "GeoIP 已定位 " + num(located)],
          [
            "检测命中",
            num(data?.hits),
            num(data?.categories.length) + " 种攻击方式",
          ],
          ["来源 IP", num(data?.sourceCount), "检测命中 · 去重"],
          [
            "阻断命中",
            num(data?.blocked),
            data?.hits
              ? "占命中 " + ((data.blocked / data.hits) * 100).toFixed(1) + "%"
              : "按实际动作统计",
          ],
          [
            "SecVec 命中",
            num(data?.semantic),
            data?.hits
              ? "占命中 " + ((data.semantic / data.hits) * 100).toFixed(1) + "%"
              : "语义研判",
          ],
        ]}
      />
      <div className="ce-board">
        <Suspense
          fallback={<div className="ce-map-loading">正在加载本地地图…</div>}
        >
          <LocalMap key={host} data={data} host={host} />
        </Suspense>
        <div className="ce-board-actions">
          <Tasks data={data} period={period} manage={manage} />
          <Distribution data={data} period={period} />
        </div>
        <Panel
          title="访问趋势"
          icon={<ChartNoAxesCombined />}
          actions={
            <a className="ce-link" href={"#analysis/ip?period=" + period}>
              按 IP 分析 ↗
            </a>
          }
        >
          {data && <Trend points={data.trend} />}
        </Panel>
        <Panel
          title="网关状态"
          icon={<Activity />}
          actions={
            <span className="ce-label">
              {s.plan ? "Nginx" : trap ? "蜜罐模式" : "WAF 模式"}
            </span>
          }
        >
          <KV
            items={[
              [
                "业务入口",
                s.plan
                  ? s.plan.entries.map((e) => e.port).join(" / ")
                  : s.listen,
              ],
              [
                "检测策略",
                trap ? (
                  "独立蜜罐"
                ) : (
                  <a className="ce-link" href="#secvec">
                    {s.engine?.enabled ? "SecVec" : "引擎未启用"}
                    {s.rules ? " · " + s.rules + " 条自定义规则" : ""}
                  </a>
                ),
              ],
              [
                "诱导蜜罐",
                <a className="ce-link" href="#trap">
                  {s.mounts?.length
                    ? "已挂载 " + s.mounts.length + " / 3"
                    : trap
                      ? "独立运行"
                      : decoy
                        ? "路径已启用"
                        : "未启用"}
                </a>,
              ],
              [
                "AI 值守",
                <a className="ce-link" href="#patrol">
                  {!s.ai
                    ? "待配置"
                    : s.minutes
                      ? "每 " + s.minutes + " 分钟"
                      : "手动巡检"}
                </a>,
              ],
            ]}
          />
        </Panel>
      </div>
      <details className="ce-runtime" id="ce-runtime">
        <summary>
          运行检查{" "}
          <small>
            事件队列 {num(s.edge.queue)} · 本进程已存 {num(s.edge.stored)} 条 ·
            丢弃 {num(s.edge.dropped)}
          </small>
        </summary>
        <div className="ce-stack">
          <KV
            items={[
              ["网关累计", num(stats.requests) + " 次访问"],
              [
                "本次运行",
                "引擎评估 " +
                  num(s.engine?.totalEvaluated || 0) +
                  " · 实际阻断 " +
                  num(stats.blocked),
              ],
              [
                "观察采样",
                "截断 " +
                  num(stats.partial) +
                  " · 跳过 " +
                  num(stats.skipped) +
                  " · 异常 " +
                  num(stats.failed),
              ],
              ["观察拟阻断", num(s.wouldBlock) + " 次 · 本进程"],
              [
                "业务上游",
                trap
                  ? "不转发业务"
                  : s.plan
                    ? "Nginx 托管"
                    : s.edge.policy.origin || "手动接入",
              ],
            ]}
          />
          {s.plan?.observation !== "nginx-log" && (
            <Traffic points={s.traffic || []} />
          )}
        </div>
      </details>
      <Panel
        title="近期事件"
        actions={
          <Action to={"secvec/overview?period=" + period}>语义引擎研判</Action>
        }
        flush
      >
        <EventList rows={events} />
      </Panel>
    </>
  );
}
