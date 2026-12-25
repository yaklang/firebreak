import { systemLabel } from "@/i18n/labels";
import { msg } from "@/i18n";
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
  templateName,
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
  if (row.signals?.length && !row.reports) return msg("历史摘要");
  return msg("仅访问");
}
function timelineLabel(row: Visit) {
  const report = primaryReport(row);
  return (
    (row.disposition && verdict()[row.disposition]) ||
    (report ? triggerTitle(report.kind) : msg("仅访问"))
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
        {verdict()[r.disposition]}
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
          <span>{msg("挂载路径")}</span>
          <code>{mountPath}</code>
          <a href="#trap/sessions" className="ce-link">
            {msg("查看全部路径")}
          </a>
        </div>
      )}
      <Panel
        flush
        className="ce-alerts ce-controls"
        icon={<RadioTower />}
        title={
          <>
            {msg("捕获记录 ")}
            <b>{num(data?.total)}</b>
            <small>{msg("{0} 个来源 IP", num(data?.sources))}</small>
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
              {msg("重点线索 ")}
              {num(data?.important)}
            </Button>
            <Input
              type="search"
              aria-label={msg("搜索捕获")}
              placeholder={msg("IP、路径或上报内容")}
              value={search}
              maxLength={100}
              onChange={(e) => change(e.target.value)}
            />
            <NativeSelect
              aria-label={msg("蜜罐类型")}
              value={kind}
              onChange={(e) => filter(e.target.value)}
            >
              <option value="">{msg("全部蜜罐")}</option>
              <option value="custom">{msg("全部自定义")}</option>
              {all.map((v) => (
                <option key={v.id} value={v.id}>
                  {templateName(v)}
                </option>
              ))}
            </NativeSelect>
            <Button
              size="icon-sm"
              variant="ghost"
              aria-label={msg("刷新捕获")}
              disabled={list.busy}
              onClick={list.refresh}
            >
              <RefreshCw />
            </Button>
          </>
        }
      >
        <SplitScroll
          name={msg("蜜罐捕获列表")}
          state={list.scroll}
          className="ce-trap-list"
          empty={
            <Empty
              kind="honeypot"
              title={filtered ? msg("没有符合条件的记录") : msg("等待首次触发")}
              description={
                filtered
                  ? msg("可以调整筛选条件。")
                  : msg("在部署管理中获取 cURL 验证命令。")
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
                  {msg("清除筛选")}
                </Button>
              ) : (
                <Action to="trap/mounts">{msg("查看挂载")}</Action>
              )}
            </Empty>
          }
        >
          {!!list.rows.length && (
            <table aria-label={msg("捕获记录")}>
              <thead>
                <tr>
                  <th>{msg("触发时间")}</th>
                  <th>{msg("来源 IP")}</th>
                  <th>{msg("命中蜜罐")}</th>
                  <th>{msg("请求路径")}</th>
                  <th>{msg("脚本上报")}</th>
                  <th>{msg("响应 / 处置")}</th>
                  <th>{msg("操作")}</th>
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
                        {r.ip || msg("未知")}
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
                        {r.id === list.selected ? msg("收起") : msg("时间线")}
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
        <small>{msg("近 7 天 · 最多 10,000 条 · 仅本机保存")}</small>
        <small>
          {msg("重点线索包括脚本上报的异常行为、认证尝试和高风险事件。")}
        </small>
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
          {picked.ip || msg("未知来源")} <small>{msg("捕获详情")}</small>
        </>
      }
      flush
      icon={<History />}
      actions={
        <SelectionActions steps={steps} closeLabel={msg("收起捕获详情")}>
          {picked.ip && (
            <Button size="sm" asChild variant="outline">
              <a
                href={
                  "#analysis/ip?period=7d&ip=" + encodeURIComponent(picked.ip)
                }
              >
                {msg("安全分析")}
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
            <h3>{msg("触发时间线")}</h3>
            <small>
              {msg("同一会话 · {0} 次", num(timeline.stats?.total))}
            </small>
          </div>
          {picked.entry && (
            <div className="ce-issued">
              <b>
                {picked.entry.via === "decoy"
                  ? msg("公开索引")
                  : entryLabel(picked.entry.via)}{" "}
                {msg("· 签发入口")}
              </b>
              <code>{picked.entry.path}</code>
              <time>{date(picked.entry.at)}</time>
            </div>
          )}
          <div
            ref={timeline.scroll.view}
            className="ce-visit-log"
            aria-label={msg("同会话时间线")}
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
            {timeline.busy && <small>{msg("读取中…")}</small>}
            {timeline.scroll.error ? (
              <Note
                error={timeline.scroll.error}
                retry={timeline.scroll.retry}
              />
            ) : (
              timeline.scroll.more && (
                <button className="ce-link" onClick={timeline.scroll.more}>
                  {msg("加载更早记录")}
                </button>
              )
            )}
          </div>
          <small>
            {picked.channel
              ? msg(
                  "按同一入口令牌关联。跨 IP 回访可能来自转发，不能单独证明团伙行为。",
                )
              : msg(
                  "同一来源按 UTC 日期归并，重启后重新分组。共享出口可能对应多人。",
                )}
          </small>
        </section>
        <section className="ce-stack">
          <div className="ce-line">
            <h3>{name}</h3>
            {picked.version && <small>Yak · v{picked.version}</small>}
            {picked.crossIP && (
              <Status tone="warning">{msg("跨 IP 回访")}</Status>
            )}
            {picked.revision && <small>Yak · v{picked.revision}</small>}
            <Status tone="info">
              {picked.code < 400 ? msg("已隔离") : msg("已拒绝")} · HTTP{" "}
              {picked.code}
            </Status>
          </div>
          <div className="ce-line ce-report-caption">
            <b>{msg("Yak 脚本上报")}</b>
            <small>{msg("{0} 条", picked.reports?.length || 0)}</small>
            <span className="ce-spacer" />
            <small>{date(picked.time)}</small>
          </div>
          <Reports reports={picked.reports || []} />
          <KV
            items={[
              [
                msg("请求"),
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
                  msg("触发来源"),
                  picked.channel === "header"
                    ? msg("Header 令牌")
                    : picked.channel === "path"
                      ? msg("Path 令牌")
                      : msg("直接访问"),
                ],
                [msg("路由前缀"), <code>{picked.mountPath}</code>],
                [msg("会话 IP"), picked.observed?.join(" · ") || picked.ip],
                [
                  msg("返回资源"),
                  (picked.media || "—") + " · " + (picked.size || 0) + " B",
                ],
              ]}
            />
          )}
          {picked.decision && (
            <div className="ce-line ce-yak-action">
              <Status>{systemLabel(picked.decision)}</Status>
              {mounted && (
                <a
                  className="ce-link"
                  href={
                    "#trap/mounts?mount=" + encodeURIComponent(picked.mountPath)
                  }
                >
                  {msg("查看联动设置")}
                </a>
              )}
            </div>
          )}
          {picked.disposition && (
            <div className="ce-line ce-yak-action">
              {outcome(picked)}
              {picked.matched?.length ? (
                <small>
                  {picked.matched.map(triggerTitle).join(msg("、"))}
                </small>
              ) : null}
              {!!picked.expires && (
                <small>
                  {msg("封禁至 ")}
                  {date(picked.expires * 1000)}
                </small>
              )}
              {isBlocked(picked.disposition) && (
                <a
                  className="ce-link"
                  href={"#access/deny?address=" + encodeURIComponent(picked.ip)}
                >
                  {msg("查看黑名单")}
                </a>
              )}
            </div>
          )}
          <div>
            <small>{msg("诱导响应")}</small>
            <pre className="ce-trap-wire">
              {picked.method === "HEAD"
                ? msg("HEAD · 只返回响应头")
                : picked.reply !== undefined
                  ? picked.reply || msg("无响应正文")
                  : picked.channel
                    ? msg("仅记录响应类型与大小，未保存正文")
                    : picked.code === 405
                      ? msg("仅允许 GET 和 HEAD，未将提交转发到原站。")
                      : template?.builtin
                        ? template.preview.reply
                        : msg("历史记录未保存响应正文")}
            </pre>
          </div>
        </section>
      </div>
    </Panel>
  );
}
