import { memo, useCallback, useEffect, useRef, useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  ChevronRight,
  FileJson,
  Network,
  RefreshCw,
  UsersRound,
  X,
} from "lucide-react";
import { Button, Panel, Input, Status } from "@/components/density";
import {
  api,
  current,
  date,
  errText,
  label,
  num,
  type EventRow,
  type RuleList,
} from "./api";
import {
  Action,
  Empty,
  Heading,
  KV,
  Note,
  Switcher,
  useEdge,
  useLoad,
} from "./ui";
import { EventEvidence } from "./Samples";
import { RequestPacket, type Detail } from "./Semantic";
import {
  SelectionActions,
  SplitScroll,
  useSplitList,
  type Steps,
} from "./SplitList";
import {
  AnalysisNotice,
  GeoCredit,
  geoName,
  periods,
  Range,
  Trend,
  type Entry,
  type Source,
  type Period,
  type Analysis,
  type Query,
} from "./insights";
import { BanIP } from "./Access";
import { explanation } from "./explain";

const tabs = { ip: "IP 攻击记录", logs: "原始日志" };
const when = (stamp: number) => date(stamp * 1000);
const scope = (period: Period, category: string, semanticOnly = false) =>
  "?period=" +
  period +
  (semanticOnly ? "&semantic=1" : "") +
  (category ? "&category=" + encodeURIComponent(category) : "");

type RecordRow = Entry | Source;
const rowKey = (r: RecordRow) => ("id" in r ? r.id : r.ip);
const logItems = (a: Analysis) => a.logs || [];
const sourceItems = (a: Analysis) => a.sources || [];

function useAnalysisList<T extends RecordRow>(
  query: Query,
  items: (a: Analysis) => T[],
  initial = "",
  auto = true,
) {
  const { s } = useEdge();
  const { host } = current(s);
  const key = JSON.stringify(query);
  const load = useCallback(
    async (cursor: string | undefined, signal: AbortSignal) => {
      const data = await api<Analysis>(
        "analysis",
        { ...JSON.parse(key), scroll: true, cursor },
        signal,
      );
      if (data.site !== host) throw Error("接入网站已变更，请刷新列表");
      return { rows: items(data), stats: data, next: data.next };
    },
    [key, host, items],
  );
  return useSplitList<T, Analysis>(load, rowKey, initial, auto);
}

function RuleSummary({ row }: { row: EventRow }) {
  const { data } = useLoad<RuleList>("rules");
  const evidence = row.result.evidence;
  const rule = data?.rules.find(
    (r) => r.id === evidence.rule && r.revision === evidence.revision,
  );
  return (
    <Note>
      {rule?.description && <span>{rule.description} </span>}
      本条由规则命中，未附带 SecVec 研判结果。
    </Note>
  );
}

function EventDetail({
  entry,
  steps,
  period,
  back,
}: {
  entry: Entry;
  steps: Steps;
  period: Period;
  back?: () => void;
}) {
  const { admin } = useEdge();
  const [data, put] = useState<Detail>(),
    [error, warn] = useState(""),
    [retry, again] = useState(0);
  useEffect(() => {
    const ctl = new AbortController();
    warn("");
    const loading =
      entry.semantic && admin
        ? api<Detail>("secvec", { id: entry.id }, ctl.signal)
        : api<EventRow>(
            "analysis",
            { view: "event", id: entry.id },
            ctl.signal,
          ).then((event) => ({ event }));
    loading
      .then((v) => {
        if (!ctl.signal.aborted) put(v);
      })
      .catch((e) => {
        if (!ctl.signal.aborted) warn(errText(e));
      });
    return () => ctl.abort();
  }, [entry.id, entry.semantic, admin, retry]);
  const row = data?.event;
  const sv = row?.result.secvec;
  const explain = explanation(sv?.cwe);
  return (
    <Panel
      flush
      className="ce-findings ce-log-detail"
      icon={<FileJson />}
      title={
        <>
          日志详情{" "}
          <small>
            {entry.category} · {when(entry.stamp)} · {entry.ip || "未知来源"}
          </small>
        </>
      }
      actions={
        <SelectionActions steps={steps} closeLabel="收起日志详情">
          <BanIP ip={entry.ip} source="analysis" reason={entry.category} />
          {back ? (
            <Button variant="outline" size="sm" onClick={back}>
              <ArrowLeft />
              返回时间线
            </Button>
          ) : (
            entry.ip && (
              <Action
                to={
                  "analysis/ip" +
                  scope(period, "") +
                  "&ip=" +
                  encodeURIComponent(entry.ip)
                }
              >
                查看 IP 记录
              </Action>
            )
          )}
        </SelectionActions>
      }
    >
      {error ? (
        <Note error={error} retry={() => again((v) => v + 1)} />
      ) : !row ? (
        <small className="ce-tools">正在读取日志…</small>
      ) : (
        <div className="ce-proof">
          <section className="ce-proof-trace ce-stack">
            <div className="ce-line">
              <h3>攻击方式与判定依据</h3>
              <span className="ce-label">
                {entry.semantic ? "SecVec" : entry.engine || "规则"}
              </span>
              <small>{label(entry.severity)}</small>
            </div>
            <code className="ce-log-path">
              {entry.method} {entry.path || "—"}
            </code>
            {explain && <p className="ce-log-explain">{explain}</p>}
            <EventEvidence row={row} inlineLog />
            {!sv && <RuleSummary row={row} />}
          </section>
          <section className="ce-proof-context ce-stack">
            {data?.packet && (
              <RequestPacket packet={data.packet} obs={sv?.httpObservation} />
            )}
            <details className="ce-guide ce-json" open={!data?.packet}>
              <summary>原始日志 · JSON</summary>
              <pre className="ce-raw-log" tabIndex={0}>
                {JSON.stringify({ ...entry, event: row }, null, 2)}
              </pre>
            </details>
          </section>
        </div>
      )}
    </Panel>
  );
}

const RecordLine = memo(function RecordLine({
  item,
  active,
  pick,
  compact = false,
}: {
  item: RecordRow;
  active: boolean;
  pick: (id: string) => void;
  compact?: boolean;
}) {
  const id = rowKey(item);
  const source = !("id" in item);
  return (
    <tr
      aria-selected={active}
      onClick={(e) => {
        if (
          e.target instanceof Element &&
          !e.target.closest("button") &&
          window.getSelection()?.type === "Range"
        )
          return;
        pick(id);
      }}
    >
      {source ? (
        <>
          <td>
            <button
              className="ce-link ce-ip ce-ellipsis"
              aria-expanded={active}
              title={item.ip}
            >
              {item.ip}
            </button>
          </td>
          <td>
            <span
              className="ce-ellipsis"
              title={[
                geoName(item),
                item.asn && "AS" + item.asn,
                item.organization,
              ]
                .filter(Boolean)
                .join(" · ")}
            >
              {geoName(item)}
            </span>
          </td>
          <td>
            <span
              className="ce-methods"
              title={item.categories
                .map((g) => g.name + " × " + num(g.hits))
                .join("、")}
            >
              <span>{item.categories[0]?.name || "未归类"}</span>
              {item.categories.length > 1 && (
                <small>+{item.categories.length - 1}</small>
              )}
            </span>
          </td>
          <td>
            {item.related ? (
              <Status tone="warning">疑似协同 · {item.related.total}</Status>
            ) : (
              <span className="ce-muted">证据不足</span>
            )}
          </td>
          <td>
            <b>{num(item.hits)}</b> / {num(item.blocked)}
          </td>
          <td className="ce-optional">
            {item.semantic ? num(item.semantic) + " 条" : "—"}
          </td>
          <td>{when(item.last)}</td>
        </>
      ) : (
        <>
          <td title={new Date(item.stamp * 1000).toLocaleString()}>
            {when(item.stamp)}
          </td>
          {!compact && (
            <td>
              <span title={item.ip} className="ce-ip ce-ellipsis">
                {item.ip || "未记录"}
              </span>
            </td>
          )}
          <td>
            <strong title={item.category} className="ce-ellipsis">
              {item.category}
            </strong>
          </td>
          <td>
            <code title={item.method + " " + item.path} className="ce-ellipsis">
              {item.method} {item.path}
            </code>
          </td>
          <td title={item.rule}>
            {item.semantic ? "SecVec" : item.engine || "规则"}
          </td>
          <td>
            <Status
              tone={
                item.action === "block" || item.action === "blocked"
                  ? "danger"
                  : "neutral"
              }
            >
              {label(item.action)}
            </Status>
          </td>
        </>
      )}
      <td>
        <button className="ce-timeline ce-link" aria-expanded={active}>
          {active ? (
            "收起"
          ) : source ? (
            <>
              时间线 <ChevronRight size={13} />
            </>
          ) : (
            "详情"
          )}
        </button>
      </td>
    </tr>
  );
});

function Records({
  logs,
  rows,
  selected,
  pick,
  compact = false,
}: {
  logs: boolean;
  rows: RecordRow[];
  selected: string;
  pick: (id: string) => void;
  compact?: boolean;
}) {
  return (
    <table
      aria-label={
        compact ? "该 IP 的攻击记录" : logs ? "原始日志" : "IP 攻击记录"
      }
    >
      <thead>
        <tr>
          {logs ? (
            <>
              <th>命中时间</th>
              {!compact && <th>来源 IP</th>}
              <th>攻击方式</th>
              <th>请求路径</th>
              <th>检测依据</th>
              <th>动作</th>
            </>
          ) : (
            <>
              <th>来源 IP</th>
              <th>GeoIP</th>
              <th>攻击方式</th>
              <th>团伙关联</th>
              <th>命中 / 阻断</th>
              <th className="ce-optional">SecVec</th>
              <th>最近活动</th>
            </>
          )}
          <th>操作</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((item) => (
          <RecordLine
            key={rowKey(item)}
            item={item}
            active={selected === rowKey(item)}
            pick={pick}
            compact={compact}
          />
        ))}
      </tbody>
    </table>
  );
}

function IPDetail({
  ip,
  initial,
  steps,
  inspect,
  category,
  semanticOnly,
}: {
  ip: string;
  initial: Period;
  steps: Steps;
  inspect: (ip: string) => void;
  category: string;
  semanticOnly: boolean;
}) {
  const [period, range] = useState(initial);
  const list = useAnalysisList(
    { view: "logs", ip, period, category, semanticOnly },
    logItems,
    "",
    false,
  );
  const data = list.stats,
    s = data?.source,
    rel = s?.related;
  const panel = useRef<HTMLDivElement>(null);
  const back = () => list.select("");
  const open = !!list.row;
  useEffect(() => {
    if (!open) return;
    const el = panel.current;
    if (el && el.getBoundingClientRect().top < 60)
      el.scrollIntoView?.({ block: "nearest" });
  }, [open]);
  return (
    <div ref={panel} className="ce-ip-workspace">
      {list.row && (
        <EventDetail
          key={list.row.id}
          entry={list.row}
          steps={list.steps(data?.total || list.rows.length)}
          period={period}
          back={back}
        />
      )}
      <div hidden={open}>
        <Panel
          className="ce-findings ce-ip-detail"
          flush
          icon={<Network />}
          title={
            <>
              {ip}
              <small>来源 IP · 攻击时间线</small>
            </>
          }
          actions={
            <SelectionActions steps={steps} closeLabel="收起 IP 详情">
              <BanIP ip={ip} source="analysis" reason="IP 攻击记录" />
              {period !== "7d" && (
                <button className="ce-link ce-week" onClick={() => range("7d")}>
                  查看近 7 天
                </button>
              )}
              <Range value={period} change={range} />
            </SelectionActions>
          }
        >
          {data && <AnalysisNotice data={data} />}
          {s && data && (
            <>
              <div className="ce-ip-summary">
                <section className="ce-ip-trend">
                  <h3>攻击趋势</h3>
                  <Trend points={data.trend} attacks />
                  {!!data.episodes?.length && (
                    <details className="ce-episodes">
                      <summary>
                        活动时段 · {data.episodes.length} 段
                        <small>
                          最近一段 {when(data.episodes[0].first)} ·{" "}
                          {num(data.episodes[0].hits)} 条
                        </small>
                      </summary>
                      <div>
                        <small>间隔超过 30 分钟分段</small>
                        {data.episodes.map((e) => (
                          <span key={e.first}>
                            {when(e.first)}
                            {e.first !== e.last
                              ? " – " + when(e.last)
                              : ""} · {num(e.hits)} 条
                          </span>
                        ))}
                      </div>
                    </details>
                  )}
                </section>
                <section className="ce-profile">
                  <KV
                    items={[
                      [
                        "GeoIP",
                        [geoName(s), s.asn && "AS" + s.asn, s.organization]
                          .filter(Boolean)
                          .join(" · "),
                      ],
                      ["活动时间", when(s.first) + " 至 " + when(s.last)],
                      [
                        "攻击方式",
                        s.categories
                          .map((g) => g.name + " × " + num(g.hits))
                          .join("、"),
                      ],
                    ]}
                  />
                  <div className="ce-line">
                    <UsersRound size={15} />
                    <strong>团伙关联</strong>
                    <Status tone={rel ? "warning" : "neutral"}>
                      {rel ? "疑似协同" : "证据不足"}
                    </Status>
                  </div>
                  {rel ? (
                    <>
                      <small>
                        {when(rel.start)} 起的 5 分钟内，该 IP 与另外{" "}
                        {rel.total} 个来源均至少两次访问{" "}
                        <code>
                          {rel.method} {rel.path}
                        </code>{" "}
                        并命中 {rel.rule}。相似行为不足以确认同一团伙。
                      </small>
                      <div className="ce-line">
                        {rel.peers.map((other) => (
                          <Button
                            key={other}
                            variant="outline"
                            size="sm"
                            onClick={() => inspect(other)}
                          >
                            {other}
                            <ArrowRight />
                          </Button>
                        ))}
                      </div>
                    </>
                  ) : (
                    <small>
                      未发现其他 IP 在同一 5
                      分钟内，以相同方法和路径重复命中同一规则。
                    </small>
                  )}
                </section>
              </div>
              <div className="ce-line ce-record-heading">
                <h3>攻击记录</h3>
                <small>
                  共 {num(data.total)} 条 · 其中 {num(s.semantic)} 条含 SecVec
                  解读
                </small>
              </div>
            </>
          )}
          <SplitScroll
            state={list.scroll}
            name="IP 命中日志"
            className="ce-log-table ce-ip-events"
            empty={<Note>此时间范围内未找到该来源的记录。</Note>}
          >
            {!!list.rows.length && (
              <Records
                logs
                compact
                rows={list.rows}
                selected={list.selected}
                pick={list.pick}
              />
            )}
          </SplitScroll>
        </Panel>
      </div>
    </div>
  );
}

function Results({
  logs,
  period,
  category,
  semanticOnly,
  initialIP,
}: {
  logs: boolean;
  period: Period;
  category: string;
  semanticOnly: boolean;
  initialIP: string;
}) {
  const [search, set] = useState(""),
    [term, filter] = useState(""),
    [focus, pin] = useState(initialIP);
  useEffect(() => {
    if (search.trim() === term) return;
    const timer = setTimeout(() => {
      filter(search.trim());
      pin("");
    }, 230);
    return () => clearTimeout(timer);
  }, [search, term]);
  const list = useAnalysisList<RecordRow>(
    {
      view: logs ? "logs" : "sources",
      period,
      category,
      semanticOnly,
      search: term,
      ip: focus || undefined,
    },
    logs ? logItems : sourceItems,
    focus,
  );
  const data = list.stats,
    row = list.row;
  const clear = () => {
    set("");
    filter("");
    pin("");
    if (category || semanticOnly)
      location.hash = "analysis/" + (logs ? "logs" : "ip") + scope(period, "");
  };
  function inspect(ip: string) {
    if (!list.rows.some((v) => v.ip === ip)) {
      set("");
      filter("");
      pin(ip);
    }
    list.select(ip);
  }
  const filtered = term || category || semanticOnly;
  const unit = logs ? "条日志" : "个 IP";
  const steps = list.steps(data?.total || list.rows.length);
  return (
    <>
      {data && <AnalysisNotice data={data} />}
      <Panel
        className="ce-alerts ce-analysis-list"
        flush
        title={
          <>
            {logs ? "原始日志" : "攻击来源"} <b>{num(data?.total)}</b>
            <small>{unit}</small>
          </>
        }
        icon={logs ? <FileJson /> : <Network />}
        actions={
          <>
            {(category || semanticOnly) && (
              <button className="ce-label ce-line" onClick={clear}>
                {[category, semanticOnly && "SecVec"]
                  .filter(Boolean)
                  .join(" · ")}
                <X size={12} />
              </button>
            )}
            <Input
              value={search}
              maxLength={96}
              aria-label={logs ? "搜索原始日志" : "搜索来源 IP"}
              placeholder={
                logs ? "搜索 IP、路径、攻击方式或规则" : "输入 IP 地址或片段"
              }
              onChange={(e) => set(e.target.value)}
            />
            {search && (
              <button className="ce-link" onClick={clear}>
                清空
              </button>
            )}
            <Button
              variant="ghost"
              size="sm"
              disabled={list.busy}
              onClick={list.refresh}
              aria-label="刷新记录"
              title="返回最新记录"
            >
              <RefreshCw />
            </Button>
          </>
        }
      >
        <SplitScroll
          name={logs ? "原始日志列表" : "攻击来源列表"}
          state={list.scroll}
          className={logs ? "ce-log-table" : "ce-source-table"}
          unit={unit}
          empty={
            <Empty
              kind="edge"
              title={filtered ? "没有匹配记录" : "暂无攻击记录"}
              description={
                filtered
                  ? "请调整筛选条件或时间范围。"
                  : "只统计网站检测命中，排除离线测试和普通蜜罐访问。"
              }
            >
              {filtered && (
                <Button variant="outline" onClick={clear}>
                  清除筛选
                </Button>
              )}
            </Empty>
          }
        >
          <Records
            logs={logs}
            rows={list.rows}
            selected={list.selected}
            pick={list.pick}
          />
        </SplitScroll>
      </Panel>
      {row &&
        ("id" in row ? (
          <EventDetail key={row.id} entry={row} steps={steps} period={period} />
        ) : (
          <IPDetail
            key={row.ip}
            ip={row.ip}
            initial={period}
            steps={steps}
            inspect={inspect}
            category={category}
            semanticOnly={semanticOnly}
          />
        ))}
      <small className="ce-line">
        仅在本机保存 · 最多 7 天或最近 10,000 条检测记录
        <span className="ce-spacer">
          <GeoCredit />
        </span>
      </small>
    </>
  );
}
export function Security({ route = "" }: { route?: string }) {
  const { s } = useEdge();
  const { host, active } = current(s);
  const [tab, query] = route.split("?");
  const params = new URLSearchParams(query),
    raw = params.get("period") || "";
  const [period, range] = useState<Period>(
    Object.hasOwn(periods, raw) ? (raw as Period) : "24h",
  );
  const category = params.get("category") || "",
    semanticOnly = params.get("semantic") === "1",
    which = tab === "logs" ? "logs" : "ip";
  return (
    <>
      <Heading
        title="安全分析"
        tag={active ? <span className="ce-site-name">{host}</span> : null}
      >
        {active && <Range value={period} change={range} />}
      </Heading>
      <Switcher
        items={tabs}
        value={which}
        onChange={(v) =>
          (location.hash =
            "analysis/" + v + scope(period, category, semanticOnly))
        }
      >
        {active ? (
          <Results
            key={host + period + which + category}
            logs={which === "logs"}
            initialIP={which === "ip" ? params.get("ip") || "" : ""}
            category={category}
            semanticOnly={semanticOnly}
            period={period}
          />
        ) : (
          <Empty
            kind="web"
            title="等待网站接入"
            description="接入网站后，可在这里查看来源 IP 和原始命中日志。"
          >
            <Action to="site">网站接入</Action>
          </Empty>
        )}
      </Switcher>
    </>
  );
}
