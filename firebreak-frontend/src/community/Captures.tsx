import { useCallback, useEffect, useState } from "react";
import { ArrowUpRight, History, RadioTower, RefreshCw } from "lucide-react";
import {
  Button,
  Input,
  NativeSelect,
  Panel,
  Status,
} from "@/components/density";
import { api, current, date, num } from "./api";
import { Action, Empty, KV, Note, useEdge } from "./ui";
import { BanIP } from "./Access";
import {
  clueTitle,
  importantClue,
  triggerTitle,
  titleOf,
  verdict,
  isBlocked,
  type Template,
  type Clue,
} from "./traps";
import { CaptureBento, entryLabel } from "./TrapPackages";
import { Reports } from "./TrapPolicy";
import {
  SelectionActions,
  SplitScroll,
  useSplitList,
  type Steps,
} from "./SplitList";

type Visit = {
  important?: boolean;
  channel?: string;
  entry?: { path: string; at: number; via: string };
  version?: string;
  observed?: string[];
  crossIP?: boolean;
  media?: string;
  size?: number;
  id: string;
  time: number;
  session: string;
  ip: string;
  kind: string;
  name?: string;
  revision?: number;
  reports?: Clue[];
  reply?: string;
  disposition?: string;
  expires?: number;
  matched?: string[];
  decision?: string;
  mountPath: string;
  path: string;
  method: string;
  code: number;
  signals: string[];
  body?: string;
};
type Page = {
  rows: Visit[];
  total: number;
  sources: number;
  last: number;
  important: number;
  next?: string;
};
const rowKey = (r: Visit) => r.id;
function useCaptures(
  search = "",
  kind = "",
  important = false,
  session = "",
  mountPath = "",
) {
  const { s } = useEdge(),
    { host } = current(s);
  const load = useCallback(
    async (cursor: string | undefined, signal: AbortSignal) => {
      const data = await api<Page>(
        "captures",
        { site: host, search, kind, important, session, cursor, mountPath },
        signal,
      );
      return { rows: data.rows, next: data.next, stats: data };
    },
    [host, search, kind, important, session, mountPath],
  );
  return useSplitList(load, rowKey, "", !session);
}
function primaryReport(row: Visit) {
  return row.reports?.find(importantClue) || row.reports?.[0];
}
function summary(row: Visit) {
  const r = primaryReport(row);
  if (r) return clueTitle(r);
  if (row.signals?.length && !row.reports) return "历史摘要";
  return "仅访问";
}
function timelineLabel(row: Visit) {
  const report = primaryReport(row);
  return (
    (row.disposition && verdict[row.disposition]) ||
    (report ? triggerTitle(report.kind) : "仅访问")
  );
}
function interactions(row: Visit) {
  const extra = (row.reports?.length || 0) - 1;
  const label = summary(row);
  return (
    <span
      className={
        "ce-report-summary ce-ellipsis" + (row.important ? " ce-warn" : "")
      }
      title={
        row.reports
          ?.map((x) =>
            [clueTitle(x), x.notes !== clueTitle(x) && x.notes]
              .filter(Boolean)
              .join(" · "),
          )
          .join("\n") || label
      }
    >
      {label}
      {extra > 0 && <small> +{extra}</small>}
    </span>
  );
}

function outcome(r: Visit) {
  if (r.disposition)
    return (
      <Status
        tone={
          isBlocked(r.disposition) ||
          ["failed", "error"].includes(r.disposition)
            ? "danger"
            : "neutral"
        }
      >
        {verdict[r.disposition]}
      </Status>
    );
  return (
    <span title={r.reports?.map((v) => v.notes).join(" · ")}>{r.code}</span>
  );
}

export function Captures({
  mountPath,
  all,
}: {
  mountPath: string;
  all: Template[];
}) {
  const [search, change] = useState(""),
    [query, set] = useState(""),
    [kind, filter] = useState(""),
    [important, flag] = useState(false);
  useEffect(() => {
    const t = setTimeout(() => set(search.trim()), 220);
    return () => clearTimeout(t);
  }, [search]);
  const list = useCaptures(query, kind, important, "", mountPath),
    data = list.stats;
  const { s } = useEdge();
  const filtered = !!query || !!kind || important || !!mountPath;
  if (
    !filtered &&
    !search &&
    data?.total === 0 &&
    !list.scroll.error &&
    !list.busy
  )
    return (
      <CaptureBento count={s.mounts?.length || 0} refresh={list.refresh} />
    );
  return (
    <>
      {mountPath && (
        <div className="ce-line ce-path-filter">
          <span>挂载路径</span>
          <code>{mountPath}</code>
          <a href="#trap/sessions" className="ce-link">
            查看全部路径
          </a>
        </div>
      )}
      <Panel
        flush
        className="ce-alerts ce-controls"
        icon={<RadioTower />}
        title={
          <>
            捕获记录 <b>{num(data?.total)}</b>
            <small>{num(data?.sources)} 个来源 IP</small>
          </>
        }
        actions={
          <>
            <Button
              size="sm"
              variant={important ? "default" : "outline"}
              aria-pressed={important}
              onClick={() => flag(!important)}
            >
              重点线索 {num(data?.important)}
            </Button>
            <Input
              type="search"
              aria-label="搜索捕获"
              placeholder="IP、路径或上报内容"
              value={search}
              maxLength={100}
              onChange={(e) => change(e.target.value)}
            />
            <NativeSelect
              aria-label="蜜罐类型"
              value={kind}
              onChange={(e) => filter(e.target.value)}
            >
              <option value="">全部蜜罐</option>
              <option value="custom">全部自定义</option>
              {all.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.name}
                </option>
              ))}
            </NativeSelect>
            <Button
              size="icon-sm"
              variant="ghost"
              aria-label="刷新捕获"
              disabled={list.busy}
              onClick={list.refresh}
            >
              <RefreshCw />
            </Button>
          </>
        }
      >
        <SplitScroll
          name="蜜罐捕获列表"
          state={list.scroll}
          className="ce-trap-list"
          empty={
            <Empty
              kind="honeypot"
              title={filtered ? "没有符合条件的记录" : "等待首次触发"}
              description={
                filtered
                  ? "可以调整筛选条件。"
                  : "在部署管理中获取 cURL 验证命令。"
              }
            >
              {filtered ? (
                <Button
                  variant="outline"
                  onClick={() => {
                    change("");
                    set("");
                    filter("");
                    flag(false);
                    if (mountPath) location.hash = "trap/sessions";
                  }}
                >
                  清除筛选
                </Button>
              ) : (
                <Action to="trap/mounts">查看挂载</Action>
              )}
            </Empty>
          }
        >
          {!!list.rows.length && (
            <table aria-label="捕获记录">
              <thead>
                <tr>
                  <th>触发时间</th>
                  <th>来源 IP</th>
                  <th>命中蜜罐</th>
                  <th>请求路径</th>
                  <th>脚本上报</th>
                  <th>响应 / 处置</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {list.rows.map((r) => (
                  <tr
                    key={r.id}
                    aria-selected={r.id === list.selected}
                    onClick={() => list.pick(r.id)}
                  >
                    <td>{date(r.time)}</td>
                    <td>
                      <strong title={r.ip} className="ce-ip ce-ellipsis">
                        {r.ip || "未知"}
                      </strong>
                    </td>
                    <td>
                      <span
                        className="ce-ellipsis"
                        title={titleOf(all, r.kind, r.name)}
                      >
                        {titleOf(all, r.kind, r.name)}
                      </span>
                    </td>
                    <td>
                      <code
                        title={r.method + " " + r.path}
                        className="ce-ellipsis"
                      >
                        {r.method}{" "}
                        {r.path.replace("/.well-known/firebreak-decoy/", "…/")}
                      </code>
                    </td>
                    <td>{interactions(r)}</td>
                    <td>{outcome(r)}</td>
                    <td>
                      <button
                        className="ce-link"
                        aria-expanded={r.id === list.selected}
                      >
                        {r.id === list.selected ? "收起" : "时间线"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </SplitScroll>
      </Panel>
      {list.row && (
        <VisitDetail
          all={all}
          key={list.row.id}
          row={list.row}
          steps={list.steps(data?.total || list.rows.length)}
        />
      )}
      <div className="ce-footnote">
        <small>近 7 天 · 最多 10,000 条 · 仅本机保存</small>
        <small>重点线索包括脚本上报的异常行为、认证尝试和高风险事件。</small>
      </div>
    </>
  );
}
function VisitDetail({
  row,
  steps,
  all,
}: {
  row: Visit;
  steps: Steps;
  all: Template[];
}) {
  const timeline = useCaptures("", "", false, row.session);
  const [picked, select] = useState(row);
  const template = all.find((t) => t.id === picked.kind);
  const mounted = useEdge().s.mounts?.some(
    (m) =>
      m.path === picked.mountPath &&
      m.kind === picked.kind &&
      (!m.created || m.created <= picked.time),
  );
  const name = titleOf(all, picked.kind, picked.name);
  return (
    <Panel
      className="ce-findings"
      title={
        <>
          {picked.ip || "未知来源"} <small>捕获详情</small>
        </>
      }
      flush
      icon={<History />}
      actions={
        <SelectionActions steps={steps} closeLabel="收起捕获详情">
          {picked.ip && (
            <Button size="sm" asChild variant="outline">
              <a
                href={
                  "#analysis/ip?period=7d&ip=" + encodeURIComponent(picked.ip)
                }
              >
                安全分析
                <ArrowUpRight />
              </a>
            </Button>
          )}
          <BanIP
            key={picked.ip}
            ip={picked.ip}
            source="trap"
            reason={
              name + " · " + picked.method + " " + picked.path.slice(0, 70)
            }
          />
        </SelectionActions>
      }
    >
      <div className="ce-visit">
        <section className="ce-stack">
          <div className="ce-line">
            <h3>触发时间线</h3>
            <small>同一会话 · {num(timeline.stats?.total)} 次</small>
          </div>
          {picked.entry && (
            <div className="ce-issued">
              <b>
                {picked.entry.via === "decoy"
                  ? "公开索引"
                  : entryLabel(picked.entry.via)}{" "}
                · 签发入口
              </b>
              <code>{picked.entry.path}</code>
              <time>{date(picked.entry.at)}</time>
            </div>
          )}
          <div
            ref={timeline.scroll.view}
            className="ce-visit-log"
            aria-label="同会话时间线"
            role="region"
          >
            {timeline.rows.map((r) => (
              <button
                key={r.id}
                aria-pressed={r.id === picked.id}
                onClick={() => select(r)}
              >
                <time>{date(r.time)}</time>
                <span>
                  {r.channel ? (
                    <>
                      <b>
                        {r.method} {r.path}
                      </b>
                      <small className="ce-visit-peer">
                        {r.ip} · {summary(r)}
                      </small>
                    </>
                  ) : (
                    titleOf(all, r.kind, r.name) + " · " + r.method
                  )}
                </span>
                <Status
                  tone={
                    isBlocked(r.disposition)
                      ? "danger"
                      : r.important || r.reports?.some(importantClue)
                        ? "warning"
                        : "neutral"
                  }
                >
                  {timelineLabel(r)}
                </Status>
              </button>
            ))}
            {timeline.busy && <small>读取中…</small>}
            {timeline.scroll.error ? (
              <Note
                error={timeline.scroll.error}
                retry={timeline.scroll.retry}
              />
            ) : (
              timeline.scroll.more && (
                <button className="ce-link" onClick={timeline.scroll.more}>
                  加载更早记录
                </button>
              )
            )}
          </div>
          <small>
            {picked.channel
              ? "按同一入口令牌关联。跨 IP 回访可能来自转发，不能单独证明团伙行为。"
              : "同一来源按 UTC 日期归并，重启后重新分组。共享出口可能对应多人。"}
          </small>
        </section>
        <section className="ce-stack">
          <div className="ce-line">
            <h3>{name}</h3>
            {picked.version && <small>Yak · v{picked.version}</small>}
            {picked.crossIP && <Status tone="warning">跨 IP 回访</Status>}
            {picked.revision && <small>Yak · v{picked.revision}</small>}
            <Status tone="info">
              {picked.code < 400 ? "已隔离" : "已拒绝"} · HTTP {picked.code}
            </Status>
          </div>
          <div className="ce-line ce-report-caption">
            <b>Yak 脚本上报</b>
            <small>{picked.reports?.length || 0} 条</small>
            <span className="ce-spacer" />
            <small>{date(picked.time)}</small>
          </div>
          <Reports reports={picked.reports || []} />
          <KV
            items={[
              [
                "请求",
                <code>
                  {picked.method} {picked.path}
                </code>,
              ],
            ]}
          />
          {picked.channel && (
            <KV
              items={[
                [
                  "触发来源",
                  picked.channel === "header"
                    ? "Header 令牌"
                    : picked.channel === "path"
                      ? "Path 令牌"
                      : "直接访问",
                ],
                ["路由前缀", <code>{picked.mountPath}</code>],
                ["会话 IP", picked.observed?.join(" · ") || picked.ip],
                [
                  "返回资源",
                  (picked.media || "—") + " · " + (picked.size || 0) + " B",
                ],
              ]}
            />
          )}
          {picked.decision && (
            <div className="ce-line ce-yak-action">
              <Status>{picked.decision}</Status>
              {mounted && (
                <a
                  className="ce-link"
                  href={
                    "#trap/mounts?mount=" + encodeURIComponent(picked.mountPath)
                  }
                >
                  查看联动设置
                </a>
              )}
            </div>
          )}
          {picked.disposition && (
            <div className="ce-line ce-yak-action">
              {outcome(picked)}
              {picked.matched?.length ? (
                <small>{picked.matched.join("、")}</small>
              ) : null}
              {!!picked.expires && (
                <small>封禁至 {date(picked.expires * 1000)}</small>
              )}
              {isBlocked(picked.disposition) && (
                <a
                  className="ce-link"
                  href={"#access/deny?address=" + encodeURIComponent(picked.ip)}
                >
                  查看黑名单
                </a>
              )}
            </div>
          )}
          <div>
            <small>诱导响应</small>
            <pre className="ce-trap-wire">
              {picked.method === "HEAD"
                ? "HEAD · 只返回响应头"
                : picked.reply !== undefined
                  ? picked.reply || "无响应正文"
                  : picked.channel
                    ? "仅记录响应类型与大小，未保存正文"
                    : picked.code === 405
                      ? "仅允许 GET 和 HEAD，未将提交转发到原站。"
                      : template?.builtin
                        ? template.preview.reply
                        : "历史记录未保存响应正文"}
            </pre>
          </div>
        </section>
      </div>
    </Panel>
  );
}
