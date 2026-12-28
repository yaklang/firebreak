import { locale, msg, perLocale } from "@/i18n";
import { useState } from "react";
import {
  Ban,
  Check,
  CircleCheck,
  Clock3,
  ListFilter,
  Plus,
  RefreshCw,
  Trash2,
} from "lucide-react";
import {
  Button,
  Input,
  NativeSelect,
  Panel,
  Status,
  WorkspaceModal,
} from "@/components/density";
import { api, current, date, num, type XDRHealth } from "./api";
import {
  Action,
  Empty,
  Heading,
  Note,
  Switcher,
  useEdge,
  useLoad,
  useTask,
} from "./ui";

const origins = perLocale(() => ({
  manual: msg("手动添加"),
  openxdr: "OpenXDR",
  trap: msg("诱导蜜罐"),
  "trap-auto": msg("蜜罐自动封禁"),
  analysis: msg("安全分析"),
  secvec: msg("SecVec 研判"),
}));
type Origin = keyof ReturnType<typeof origins>;
type Kind = "deny" | "allow";
type Rule = {
  id: string;
  address: string;
  kind: Kind;
  source: Origin;
  created: number;
  expires: number;
  actor: string;
  reason: string;
  hits: number;
};
type List = { rules: Rule[]; site: string; now: number };
type Draft = {
  action: "add" | "renew" | "remove";
  kind: Kind;
  row?: Rule;
  source?: Origin;
  ip?: string;
  reason?: string;
};
const ranges = perLocale(
  () =>
    [
      [15, msg("15 分钟")],
      [60, msg("1 小时")],
      [360, msg("6 小时")],
      [1440, msg("24 小时")],
      [10080, msg("7 天")],
      [43200, msg("30 天")],
      [0, msg("永久")],
      [-1, msg("自定义分钟数")],
    ] as const,
);
const names = perLocale(() => ({ deny: msg("黑名单"), allow: msg("白名单") }));
export function routingReady(s: ReturnType<typeof useEdge>["s"]) {
  return (
    current(s).active &&
    (s.plan ? s.plan.observation !== "nginx-log" : s.localRouting !== false)
  );
}

function EditRule({
  draft,
  close,
  saved,
}: {
  draft: Draft;
  close: () => void;
  saved: () => void;
}) {
  const { s, reload, toast } = useEdge(),
    { host } = current(s),
    task = useTask();
  const { kind, action, row } = draft,
    deny = kind === "deny",
    removing = action === "remove",
    origin = draft.source || row?.source || "manual";
  const [address, setAddress] = useState(draft.ip || row?.address || ""),
    [duration, setDuration] = useState(deny ? 60 : 1440),
    [custom, minutes] = useState("90"),
    [reason, write] = useState(draft.reason || row?.reason || "");
  const value = duration < 0 ? Number(custom) : duration;
  const expired = !!row?.expires && row.expires <= Date.now() / 1000;
  const label = removing
    ? expired
      ? msg("删除记录")
      : deny
        ? msg("解除封禁")
        : msg("取消放行")
    : action === "renew"
      ? msg("更新有效期")
      : deny
        ? msg("确认封禁")
        : msg("确认放行");
  const title = removing
    ? label
    : action === "renew"
      ? msg("调整有效期")
      : deny
        ? msg("封禁 IP")
        : msg("添加白名单");
  function submit() {
    void task.run(async () => {
      await api("access", {
        action,
        site: host,
        kind,
        address: address.trim(),
        id: row?.id,
        minutes: value,
        reason: reason.trim(),
        source: origin,
        confirm: true,
      });
      toast(
        removing
          ? expired
            ? msg("记录已删除")
            : deny
              ? msg("封禁已解除")
              : msg("已取消放行")
          : address.trim() +
              (deny ? msg(" 已加入黑名单") : msg(" 已加入白名单")),
      );
      saved();
      reload();
      close();
    });
  }
  return (
    <WorkspaceModal
      title={title}
      description={current(s).displayHost + " · " + origins()[origin]}
      onClose={() => {
        if (!task.busy) close();
      }}
    >
      <div className="ce-stack ce-control-form fb-density">
        {draft.ip || row ? (
          <div className="ce-line">
            <b className="ce-ip">{address}</b>
            <Status tone={deny ? "danger" : "success"}>{names()[kind]}</Status>
          </div>
        ) : (
          <label>
            {msg("IP 或 CIDR")}
            <Input
              autoFocus
              maxLength={64}
              value={address}
              placeholder={msg("例如 192.0.2.18 或 192.0.2.0/24")}
              onChange={(e) => setAddress(e.target.value)}
            />
          </label>
        )}
        {!removing && (
          <>
            <label>
              {msg("有效期")}
              <NativeSelect
                value={duration}
                onChange={(e) => setDuration(Number(e.target.value))}
              >
                {ranges().map(([v, name]) => (
                  <option key={v} value={v}>
                    {name}
                  </option>
                ))}
              </NativeSelect>
            </label>
            {duration < 0 && (
              <label>
                {msg("分钟数")}
                <Input
                  type="number"
                  min={1}
                  max={525600}
                  value={custom}
                  onChange={(e) => minutes(e.target.value)}
                />
              </label>
            )}
            {action === "add" && (
              <label>
                {msg("处置原因")}
                <Input
                  maxLength={120}
                  placeholder={msg("选填，便于日后复核")}
                  value={reason}
                  onChange={(e) => write(e.target.value)}
                />
              </label>
            )}
          </>
        )}
        <Note>
          {removing ? (
            expired ? (
              msg("删除后不再保留此记录。")
            ) : (
              msg("立即移除这条规则，其余规则保持生效。")
            )
          ) : (
            <>
              {deny
                ? msg(
                    "立即对本站业务入口返回 403，观察模式下也会封禁。请先核对共享出口 IP。",
                  )
                : msg(
                    "信任此来源，跳过本站 WAF 与 SecVec 检测，蜜罐路径仍然隔离。",
                  )}
              {action === "renew" && msg(" 有效期从现在起重新计算。")}
              {value === 0 && msg(" 此规则不会自动过期。")}
            </>
          )}
        </Note>
        {task.error && (
          <>
            <Note error={task.error} />
            {origin !== "manual" && (
              <Action to="access">{msg("查看黑白名单")}</Action>
            )}
          </>
        )}
        <div className="ce-line ce-form-end">
          <Button variant="outline" onClick={close} disabled={task.busy}>
            {msg("取消")}
          </Button>
          <Button
            variant={removing || deny ? "destructive" : "default"}
            onClick={submit}
            disabled={
              task.busy ||
              !address.trim() ||
              (!removing &&
                duration < 0 &&
                (!Number.isInteger(value) || value < 1 || value > 525600))
            }
          >
            {task.busy ? (
              <RefreshCw className="animate-spin" />
            ) : removing ? (
              <Trash2 />
            ) : deny ? (
              <Ban />
            ) : (
              <Check />
            )}
            {label}
          </Button>
        </div>
      </div>
    </WorkspaceModal>
  );
}

export function BanIP({
  ip,
  source,
  reason,
}: {
  ip?: string;
  source: Origin;
  reason?: string;
}) {
  const { admin, s } = useEdge();
  if (!admin || !ip || !routingReady(s)) return null;
  return <IPControl key={ip} ip={ip} source={source} reason={reason} />;
}
function IPControl({
  ip,
  source,
  reason,
}: {
  ip: string;
  source: Origin;
  reason?: string;
}) {
  const { s, at } = useEdge();
  const { data, reload } = useLoad<{
    ip: string;
    site: string;
    address: string;
    kind: Kind | "";
  }>("access?ip=" + encodeURIComponent(ip), at);
  const [open, edit] = useState(false);
  if (data?.ip === ip && data.site === current(s).host && data.kind)
    return (
      <Button size="sm" variant="outline" asChild>
        <a
          href={
            "#access/" +
            data.kind +
            "?address=" +
            encodeURIComponent(data.address)
          }
          title={data.address + msg(" · 查看对应规则")}
        >
          {data.kind === "deny" ? (
            <>
              <Ban />
              {msg("已封禁")}
            </>
          ) : (
            <>
              <CircleCheck />
              {msg("已放行")}
            </>
          )}
        </a>
      </Button>
    );
  return (
    <>
      <Button
        size="sm"
        variant="outline"
        title={msg("封禁 ") + ip}
        onClick={() => edit(true)}
      >
        <Ban />
        {msg("封禁 IP")}
      </Button>
      {open && (
        <EditRule
          draft={{ kind: "deny", action: "add", ip, source, reason }}
          close={() => edit(false)}
          saved={reload}
        />
      )}
    </>
  );
}

function syncState({ lastSuccess, lastError }: XDRHealth) {
  switch (lastError) {
    case "signature":
      return msg("签名无效");
    case "clock":
      return msg("请检查系统时间");
    case "request":
      return msg("无法连接 OpenXDR");
    case "storage":
      return msg("本地存储失败");
    case "payload":
      return msg("响应格式无效");
    default:
      return lastError || (lastSuccess ? date(lastSuccess) : "—");
  }
}

function OpenXDRStatus() {
  const { s } = useEdge();
  const { actions, intel } = s.openxdr || {};
  if (!actions && !intel) return null;
  return (
    <Note>
      <strong>OpenXDR</strong>
      {actions && (
        <div className="ce-line">
          <span>{msg("任务领取 · {0}", syncState(actions.claims))}</span>
          <span>{msg("待发送回执 · {0}", num(actions.pending))}</span>
          {actions.receipts.lastError && (
            <Status tone="warning">
              {msg("回执失败 · {0}", syncState(actions.receipts))}
            </Status>
          )}
          {!!actions.rejected && (
            <Status tone="warning">
              {msg("回执被拒 · {0}", num(actions.rejected))}
            </Status>
          )}
          {!!actions.signatureErrors && (
            <Status tone="danger">
              {msg("验签失败 · {0}", num(actions.signatureErrors))}
            </Status>
          )}
          {!actions.direct && (
            <Status tone="warning">{msg("未确认访客直连，拒绝新封禁")}</Status>
          )}
        </div>
      )}
      {intel && (
        <>
          <div>
            {msg("IP 情报同步 · {0}", syncState(intel))} ·{" "}
            {intel.export
              ? msg("仅标记和上报，已封禁来源只在本机显示")
              : msg("未配置事件外发，仅在本机标记")}
          </div>
          {!!intel.matches?.length && (
            <details>
              <summary>{msg("近期情报命中 · {0}", intel.matches.length)}</summary>
              {intel.matches.map((m) => (
                <div key={m.ip} className="ce-line">
                  <code className="ce-ip">{m.ip}</code>
                  <Status tone="neutral">{m.source}</Status>
                  {m.cidr && <code className="ce-ip">{m.cidr}</code>}
                  {m.severity !== null && (
                    <span>{msg("级别 {0}", m.severity)}</span>
                  )}
                  <span>{date(m.stamp)}</span>
                </div>
              ))}
            </details>
          )}
        </>
      )}
    </Note>
  );
}

export function AccessPage({ tab }: { tab?: string }) {
  const { s } = useEdge(),
    { host, active } = current(s);
  if (!routingReady(s))
    return (
      <>
        <Heading title={msg("黑白名单")} />
        <OpenXDRStatus />
        <Empty
          kind="firewall"
          title={active ? msg("当前入口无法执行 IP 规则") : msg("请先接入网站")}
          description={
            active
              ? msg(
                  "需要支持入口策略的 Edge 或 Nginx 网关，仅读取日志时不能封禁。",
                )
              : msg("黑白名单仅作用于当前网站的业务入口。")
          }
        >
          <Action to="site">{msg("查看接入")}</Action>
        </Empty>
      </>
    );
  const [section, params] = (tab || "").split("?");
  const initial = new URLSearchParams(params).get("address") || "";
  return (
    <AccessList
      key={tab}
      host={host}
      initial={initial}
      kind={section === "allow" ? "allow" : "deny"}
    />
  );
}
function AccessList({
  host,
  kind,
  initial,
}: {
  host: string;
  kind: Kind;
  initial: string;
}) {
  const { s, admin, at } = useEdge(),
    { data, notice, reload } = useLoad<List>("access", at);
  const [query, search] = useState(initial),
    [status, filter] = useState("all"),
    [draft, edit] = useState<Draft>();
  const deny = kind === "deny";
  const all = data?.site === host ? data.rules : [],
    expired = (r: Rule) =>
      !!r.expires && r.expires <= (data?.now || Date.now() / 1000);
  const rules = all.filter((r) => r.kind === kind),
    past = rules.filter(expired).length;
  const visible = rules.filter(
    (r) =>
      (status === "all" || (status === "expired") === expired(r)) &&
      [r.address, r.reason, r.actor, origins()[r.source]]
        .join(" ")
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
  );
  const count = (k: Kind) =>
    all.filter((r) => r.kind === k && !expired(r)).length;
  return (
    <>
      <Heading
        title={msg("黑白名单")}
        tag={<span className="ce-site-name">{current(s).displayHost}</span>}
      >
        {admin && (
          <Button onClick={() => edit({ action: "add", kind })}>
            <Plus />
            {deny ? msg("封禁 IP") : msg("添加白名单")}
          </Button>
        )}
      </Heading>
      <OpenXDRStatus />
      <Switcher
        value={kind}
        items={{
          deny: msg("黑名单 ") + num(count("deny")),
          allow: msg("白名单 ") + num(count("allow")),
        }}
        onChange={(v) => {
          search("");
          filter("all");
          location.hash = "access/" + v;
        }}
      >
        <Panel
          flush
          className="ce-alerts ce-controls"
          title={
            <>
              {deny ? msg("封禁规则") : msg("放行规则")}{" "}
              <b>{rules.length - past}</b>
              <small>
                {msg("生效中 · ")}
                {past}
                {msg(" 已过期")}
              </small>
            </>
          }
          icon={deny ? <Ban /> : <CircleCheck />}
          actions={
            <>
              <Input
                type="search"
                value={query}
                placeholder={msg("搜索 IP、来源或原因")}
                aria-label={msg("搜索名单")}
                onChange={(e) => search(e.target.value)}
              />
              <NativeSelect
                value={status}
                aria-label={msg("规则状态")}
                onChange={(e) => filter(e.target.value)}
              >
                <option value="all">{msg("全部状态")}</option>
                <option value="active">{msg("生效中")}</option>
                <option value="expired">{msg("已过期")}</option>
              </NativeSelect>
              <Button
                size="icon-sm"
                variant="ghost"
                onClick={reload}
                aria-label={msg("刷新名单")}
              >
                <RefreshCw />
              </Button>
            </>
          }
        >
          {notice}
          {data &&
            (!visible.length ? (
              <Empty
                kind={deny ? "firewall" : "iam"}
                title={
                  rules.length
                    ? msg("没有匹配的规则")
                    : deny
                      ? msg("暂无封禁记录")
                      : msg("暂无放行记录")
                }
                description={
                  rules.length
                    ? msg("调整 IP 搜索或状态筛选。")
                    : deny
                      ? msg(
                          "可从安全分析、SecVec 研判和蜜罐捕获记录直接封禁来源 IP。",
                        )
                      : msg("仅对可信的固定 IP 或网段放行。")
                }
              >
                {rules.length > 0 ? (
                  <Button
                    variant="outline"
                    onClick={() => {
                      search("");
                      filter("all");
                    }}
                  >
                    {msg("清除筛选")}
                  </Button>
                ) : deny ? (
                  <Action to="analysis">{msg("查看攻击来源")}</Action>
                ) : null}
              </Empty>
            ) : (
              <div className="ce-table ce-alert-scroll ce-rule-table">
                <table aria-label={names()[kind]}>
                  <thead>
                    <tr>
                      <th>IP / CIDR</th>
                      <th>{msg("状态")}</th>
                      <th>{msg("生效时间")}</th>
                      <th>{msg("到期时间")}</th>
                      <th>{msg("命中")}</th>
                      <th>{msg("来源 / 原因")}</th>
                      {admin && <th>{msg("操作")}</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map((r) => (
                      <tr key={r.id}>
                        <td>
                          <strong
                            className="ce-ip ce-ellipsis"
                            title={r.address}
                          >
                            {r.address}
                          </strong>
                        </td>
                        <td>
                          <Status tone={expired(r) ? "neutral" : "success"}>
                            {expired(r) ? msg("已过期") : msg("生效中")}
                          </Status>
                        </td>
                        <td title={msg("操作人 ") + r.actor}>
                          {date(r.created * 1000)}
                        </td>
                        <td
                          title={
                            expired(r)
                              ? date((r.expires + 30 * 86400) * 1000) +
                                msg(" 后清理")
                              : r.expires
                                ? new Date(r.expires * 1000).toLocaleString(
                                    locale(),
                                  )
                                : msg("永久有效")
                          }
                        >
                          {r.expires ? date(r.expires * 1000) : msg("永久")}
                        </td>
                        <td>{num(r.hits)}</td>
                        <td>
                          <span
                            className="ce-ellipsis"
                            title={
                              origins()[r.source] +
                              " · " +
                              r.actor +
                              " · " +
                              r.reason
                            }
                          >
                            {origins()[r.source]}
                            {r.reason ? " · " + r.reason : ""}
                          </span>
                        </td>
                        {admin && (
                          <td>
                            <div className="ce-line">
                              <button
                                className="ce-link"
                                onClick={() =>
                                  edit({ action: "renew", kind, row: r })
                                }
                              >
                                {expired(r) ? msg("重新生效") : msg("续期")}
                              </button>
                              <button
                                className="ce-link"
                                onClick={() =>
                                  edit({ action: "remove", kind, row: r })
                                }
                              >
                                {expired(r)
                                  ? msg("删除")
                                  : deny
                                    ? msg("解封")
                                    : msg("移除")}
                              </button>
                            </div>
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ))}
        </Panel>
        <div className="ce-footnote">
          <small>
            {deny
              ? msg("手动封禁立即生效，观察模式下也返回 403。")
              : msg("白名单跳过 WAF 和 SecVec 检测，蜜罐路径仍隔离。")}{" "}
            {msg("命中数从本次启动起统计。")}
          </small>
          <small>
            <Clock3 size={13} />
            {msg("过期 30 天后自动清理")}
          </small>
        </div>
      </Switcher>
      {draft && (
        <EditRule draft={draft} close={() => edit(undefined)} saved={reload} />
      )}
    </>
  );
}
