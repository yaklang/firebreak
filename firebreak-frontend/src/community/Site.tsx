import { diagnostic } from "@/i18n/diagnostics";
import { msg, perLocale } from "@/i18n";
import { useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronRight,
  CircleCheck,
  ClipboardCopy,
  Globe2,
  MonitorCheck,
  RefreshCw,
  ScanSearch,
  ServerCog,
  TriangleAlert,
} from "lucide-react";
import {
  Button,
  Panel,
  Input,
  Status,
  Toggle,
  DetailDrawer,
} from "@/components/density";
import { api, current, type Candidate, type Plan } from "./api";
import {
  Action,
  Confirm,
  Empty,
  Heading,
  IconDevice,
  KV,
  Note,
  useEdge,
  useTask,
} from "./ui";
import { Dashboard } from "./Dashboard";

const options = perLocale(
  () =>
    ({
      nginx: [
        msg("Nginx 自动接入"),
        msg("检测本机配置，保留原域名和证书。"),
        "nginx",
      ],
      waf: [
        msg("手动接入 WAF"),
        msg("指定业务上游，由 Edge 转发请求。"),
        "waf",
      ],
      honeypot: [
        msg("独立蜜罐"),
        msg("隔离整个入口，无需配置上游。"),
        "honeypot",
      ],
    }) as const,
);
type Method = keyof ReturnType<typeof options>;
function Path({ mode, active = false }: { mode: Method; active?: boolean }) {
  return (
    <div className={"ce-path" + (active ? " connected" : "")}>
      <div>
        <IconDevice kind="internet" />
        <b>{msg("客户端")}</b>
      </div>
      <span />
      <div>
        <IconDevice kind={mode === "nginx" ? "nginx" : "edge"} />
        <b>{mode === "nginx" ? "Nginx" : "Edge"}</b>
      </div>
      <span />
      <div>
        <IconDevice
          kind={
            mode === "honeypot" ? "honeypot" : mode === "nginx" ? "edge" : "web"
          }
        />
        <b>
          {mode === "honeypot"
            ? msg("隔离响应")
            : mode === "nginx"
              ? "Edge"
              : msg("业务服务")}
        </b>
      </div>
      {mode === "nginx" && (
        <>
          <span />
          <div>
            <IconDevice kind="web" />
            <b>{msg("原站")}</b>
          </div>
        </>
      )}
    </div>
  );
}
function Ruler({ index }: { index: number }) {
  return (
    <ol className="ce-steps">
      {[msg("选择入口"), msg("设置网站"), msg("验证配置"), msg("确认接入")].map(
        (v, i) => (
          <li
            key={v}
            data-at={index === i ? "here" : i < index ? "past" : "later"}
            aria-current={index === i ? "step" : undefined}
          >
            <b>{index > i ? <Check size={14} /> : i + 1}</b>
            {v}
          </li>
        ),
      )}
    </ol>
  );
}
function Profile({ mode, enforce }: { mode: Method; enforce: boolean }) {
  const { s } = useEdge();
  return (
    <Panel title={msg("接入路径")} icon={<Globe2 />}>
      <Path mode={mode} />
      <KV
        items={[
          [msg("运行方式"), options()[mode][0]],
          [msg("业务入口"), mode === "nginx" ? msg("原站监听端口") : s.listen],
          [
            msg("策略"),
            mode === "honeypot"
              ? msg("隔离响应")
              : (s.plan ? s.plan.protectionMode === "enforce" : enforce)
                ? msg("拦截模式")
                : msg("仅观察"),
          ],
          [msg("管理端"), location.host],
        ]}
      />
      <p className="ce-muted">
        {mode === "nginx"
          ? msg(
              "生成计划和预检均保留原站配置。确认上线时才会替换配置、重载并验证回源。",
            )
          : mode === "waf"
            ? msg(
                "接入后，将反向代理指向业务入口，并保留原始 Host。管理端仅限本机访问。",
              )
            : msg("仅返回内置维护响应。只保存匿名会话摘要，不执行请求内容。")}
      </p>
    </Panel>
  );
}
function Verify({ plan }: { plan: Plan }) {
  return (
    <>
      <KV
        items={[
          [msg("网站"), plan.domain],
          [
            msg("原站入口"),
            plan.entries
              .map((e) => (e.tls ? "HTTPS " : "HTTP ") + e.port)
              .join(" · "),
          ],
          [msg("Edge 端口"), plan.edgePort || msg("日志观察")],
          [
            msg("防护策略"),
            plan.protectionMode === "enforce" ? msg("拦截模式") : msg("仅观察"),
          ],
        ]}
      />
      <div className="ce-checks">
        {plan.checks?.map((c) => (
          <div className="ce-line" key={c.title}>
            {c.state === "passed" ? (
              <CircleCheck className="ce-ok" size={16} />
            ) : (
              <TriangleAlert className="ce-warn" size={16} />
            )}
            <strong>{diagnostic(c.title)}</strong>
            <span>{diagnostic(c.detail)}</span>
          </div>
        ))}
      </div>
      <Note error={plan.error} />
    </>
  );
}
function Setup({ initial }: { initial: Method }) {
  const { s, admin, reload, toast } = useEdge(),
    p = s.plan,
    policy = s.edge.policy;
  const [mode, select] = useState<Method>(initial),
    [candidate, pick] = useState<Candidate>();
  const [sites, list] = useState<Candidate[]>(),
    [query, search] = useState(""),
    [origin, setOrigin] = useState(""),
    [host, setHost] = useState("");
  const [enforce, toggle] = useState(true),
    [probe, setProbe] = useState<{ status?: number }>(),
    [later, go] = useState(initial === "nginx" ? 0 : 1);
  const task = useTask();
  const step = p ? (p.state === "checked" ? 3 : 2) : later;
  const method = p ? "nginx" : mode;
  const domain = (
    p?.domain ||
    (mode === "nginx" ? candidate?.domain : host) ||
    ""
  ).trim();
  const change = {
    domain,
    revision: policy.revision,
    planId: p?.id,
    updatedAt: p?.updatedAt,
    mode,
    origin: mode === "waf" ? origin.trim() : "",
    enforce: mode !== "honeypot" && enforce,
  };
  const filtered = sites?.filter((v) =>
    (v.domain + " " + v.engine).toLowerCase().includes(query.toLowerCase()),
  );
  function send(action: string) {
    void task.run(async () => {
      const result = await api<Plan>("admission", {
        ...change,
        action,
        confirm: true,
      });
      reload();
      if (result.error) throw Error(result.error);
      if (action === "activate" || action === "manual") {
        location.hash = "site";
        toast(msg("已接入 ") + domain);
      }
      if (action === "rollback") {
        pick(undefined);
        list(undefined);
        go(0);
        toast(msg("原计划已结束"));
      }
    });
  }
  function back() {
    task.clear();
    select("nginx");
    toggle(true);
    go(0);
    pick(undefined);
    setProbe(undefined);
  }
  const checking = task.busy;
  const canScan = admin && !p;
  const find = () =>
    void task.run(async () => {
      pick(undefined);
      search("");
      list(undefined);
      const data = await api<{ sites: Candidate[] }>("discover", {});
      list(data.sites);
    });
  const review = () =>
    void task.run(async () => {
      if (mode === "nginx") {
        const result = await api<Plan>("admission", {
          ...change,
          action: "prepare",
        });
        reload();
        if (result.error) throw Error(result.error);
        return;
      }
      const r = await api<{ status?: number }>("admission", {
        ...change,
        action: "probe",
      });
      setProbe(r);
      go(3);
    });
  return (
    <>
      <Heading
        title={msg("网站接入")}
        tag={
          <Status tone={p ? "warning" : "neutral"}>
            {p ? msg("计划待处理") : msg("未接入")}
          </Status>
        }
      >
        <Action to="secvec/test">{msg("离线测试 WAF")}</Action>
      </Heading>
      <Ruler index={!p && step === 1 && checking ? 2 : step} />
      <div className="ce-split">
        <div className="ce-stack">
          {!p && step === 0 && (
            <div className="ce-options">
              {(Object.keys(options()) as Method[]).map((k) => (
                <button
                  key={k}
                  aria-pressed={k === mode}
                  disabled={checking || !admin}
                  onClick={() => {
                    select(k);
                    task.clear();
                    toggle(true);
                    if (k !== "nginx") go(1);
                  }}
                >
                  <div className="ce-line">
                    <IconDevice kind={options()[k][2]} />
                    <strong>{options()[k][0]}</strong>
                    {k === mode ? (
                      <CircleCheck size={16} />
                    ) : (
                      <ChevronRight size={16} />
                    )}
                  </div>
                  <p>{options()[k][1]}</p>
                </button>
              ))}
            </div>
          )}
          <Panel
            title={
              p
                ? msg("Nginx 接入计划")
                : step === 0
                  ? msg("本机网站")
                  : step === 3
                    ? msg("确认配置")
                    : options()[mode][0]
            }
            icon={<ServerCog />}
            actions={
              !p &&
              step !== 0 && (
                <Button variant="ghost" onClick={back} disabled={checking}>
                  <ArrowLeft />
                  {msg("更换接入方式")}
                </Button>
              )
            }
          >
            <Note error={task.error} />
            {!admin ? (
              <p>{msg("请联系本机管理员完成接入。")}</p>
            ) : p ? (
              <>
                <Verify plan={p} />
                {p.state === "prepared" && (
                  <Button disabled={checking} onClick={() => send("check")}>
                    <MonitorCheck />
                    {msg("运行配置预检")}
                  </Button>
                )}
                {p.state === "checked" && (
                  <Confirm
                    key={p.id + p.updatedAt}
                    busy={checking}
                    label={msg("确认上线")}
                    summary={
                      msg("确认替换 ") +
                      p.domain +
                      msg(" 的 Nginx 配置并重载，验证失败时尝试恢复。")
                    }
                    onConfirm={() => send("activate")}
                  />
                )}
                {p.state === "recovery_required" ? (
                  <Confirm
                    danger
                    label={msg("恢复原配置")}
                    busy={checking}
                    summary={
                      msg("确认恢复 ") +
                      p.domain +
                      msg(" 的原始配置并重载 Nginx")
                    }
                    onConfirm={() => send("rollback")}
                  />
                ) : (
                  <Button
                    variant="outline"
                    onClick={() => send("rollback")}
                    disabled={checking}
                  >
                    {msg("取消接入计划")}
                  </Button>
                )}
              </>
            ) : step === 0 ? (
              <>
                {sites?.length ? (
                  <div className="ce-line">
                    <Input
                      aria-label={msg("搜索域名")}
                      placeholder={msg("搜索域名或服务")}
                      value={query}
                      onChange={(e) => search(e.target.value)}
                    />
                    <Button
                      variant="outline"
                      disabled={checking}
                      onClick={find}
                    >
                      <RefreshCw />
                      {msg("重新检测")}
                    </Button>
                  </div>
                ) : null}
                {sites === undefined || !sites.length ? (
                  <Empty
                    kind="scanner"
                    title={
                      checking
                        ? msg("正在读取本机服务…")
                        : sites
                          ? msg("未发现可用的网站配置")
                          : msg("检测 Nginx 与监听端口")
                    }
                    description={
                      sites
                        ? msg("检查 Nginx 是否运行，或选择手动接入。")
                        : msg(
                            "读取本机配置和监听状态。检测不会写入配置或重载服务。",
                          )
                    }
                  >
                    <Button onClick={find} disabled={!canScan || checking}>
                      <ScanSearch />
                      {sites ? msg("重新检测") : msg("开始检测")}
                    </Button>
                  </Empty>
                ) : !filtered?.length ? (
                  <Button variant="outline" onClick={() => search("")}>
                    {msg("没有匹配网站，清除筛选")}
                  </Button>
                ) : (
                  <div className="ce-sites">
                    {filtered.map((c) => {
                      const supported =
                        c.engine === "nginx" &&
                        ["conditional", "listener_observed"].includes(
                          c.runtime,
                        );
                      return (
                        <button
                          key={c.engine + c.domain}
                          onClick={() => {
                            pick(c);
                            setHost(c.domain);
                            if (!supported) select("waf");
                            go(1);
                          }}
                        >
                          <Globe2 />
                          <div>
                            <b>{c.domain}</b>
                            <small title={c.config}>
                              {c.engine} · {c.ports.join(" / ")}{" "}
                              {c.tls ? " · TLS" : ""}
                            </small>
                          </div>
                          <Status tone={supported ? "success" : "neutral"}>
                            {supported ? msg("可预检") : msg("手动配置")}
                          </Status>
                          <ChevronRight size={16} />
                        </button>
                      );
                    })}
                  </div>
                )}
              </>
            ) : step === 1 ? (
              <form
                className="ce-stack"
                onSubmit={(e) => {
                  e.preventDefault();
                  review();
                }}
              >
                {mode === "nginx" && candidate ? (
                  <KV
                    items={[
                      [msg("域名"), candidate.domain],
                      [msg("配置文件"), candidate.config],
                      [msg("监听端口"), candidate.ports.join(" / ")],
                    ]}
                  />
                ) : (
                  <label>
                    {msg("网站域名或 IP")}
                    <Input
                      disabled={checking}
                      value={host}
                      onChange={(e) => setHost(e.target.value)}
                      placeholder="www.example.com"
                      required
                    />
                    <small>
                      {msg("单个域名或 IP，不含协议、路径或通配符。")}
                    </small>
                  </label>
                )}
                {mode === "waf" && (
                  <label>
                    {msg("业务上游")}
                    <Input
                      type="url"
                      disabled={checking}
                      value={origin}
                      placeholder="http://127.0.0.1:3000"
                      required
                      onChange={(e) => setOrigin(e.target.value)}
                    />
                    <small>
                      {msg("下一步会使用上面的域名向该地址发送 HEAD 请求。")}
                    </small>
                  </label>
                )}
                {mode !== "honeypot" && (
                  <>
                    <Toggle
                      label={msg("拦截高可信攻击")}
                      disabled={checking}
                      checked={enforce}
                      onCheckedChange={toggle}
                    />
                    <Note>
                      {enforce
                        ? msg(
                            "SecVec 在回源前拦截高可信攻击。自定义规则需手动启用。",
                          )
                        : msg(
                            "仅观察并记录命中，SecVec 和自定义规则均不拦截。",
                          )}
                    </Note>
                  </>
                )}
                <Button disabled={!domain || checking}>
                  {mode === "nginx"
                    ? msg("生成接入计划")
                    : mode === "waf"
                      ? msg("验证上游")
                      : msg("核对蜜罐入口")}
                  <ArrowRight />
                </Button>
              </form>
            ) : (
              <>
                <KV
                  items={[
                    [msg("域名"), domain],
                    [
                      msg("运行模式"),
                      mode === "waf"
                        ? enforce
                          ? msg("拦截模式")
                          : msg("仅观察")
                        : msg("独立蜜罐"),
                    ],
                    [msg("业务入口"), s.listen],
                    ...(mode === "waf"
                      ? ([
                          [msg("业务上游"), origin],
                          [msg("HEAD 响应"), "HTTP " + probe?.status],
                        ] as [string, string][])
                      : []),
                  ]}
                />
                {!!probe?.status && probe.status >= 400 && (
                  <Note>
                    {msg(
                      "已连接到上游，根路径返回非成功状态，请确认符合业务预期。",
                    )}
                  </Note>
                )}
                <Confirm
                  busy={checking}
                  label={msg("应用配置")}
                  summary={msg("确认仅接入 ") + domain}
                  onConfirm={() => send("manual")}
                />
                <Button
                  variant="outline"
                  disabled={checking}
                  onClick={() => go(1)}
                >
                  {msg("返回设置")}
                </Button>
              </>
            )}
          </Panel>
        </div>
        <Profile mode={method} enforce={enforce} />
      </div>
    </>
  );
}
function ProxyGuide() {
  const { s, toast } = useEdge();
  const task = useTask();
  const listener = s.listen
    .replace(/^0\.0\.0\.0:/, "127.0.0.1:")
    .replace(/^\[::\]:/, "[::1]:");
  const snippet = [
    "location / {",
    "    proxy_set_header Host $host;",
    "    proxy_set_header X-Real-IP $remote_addr;",
    "    proxy_set_header X-Forwarded-For $remote_addr;",
    "    proxy_pass http://" + listener + ";",
    "}",
  ].join("\n");
  return (
    <details className="ce-guide">
      <summary>{msg("Nginx 反向代理示例")}</summary>
      <p>
        {msg(
          "适用于 Nginx 和 Edge 同机部署。将以下指令合并到目标域名已有的服务配置，保留证书与业务必要指令。请勿重复定义同一路由。如需区分访客 IP，请仅在专用回环入口启用 ",
        )}
        <code>--local-proxy</code>
        {msg(" 并由 Nginx 覆盖来源头。")}
      </p>
      <pre>{snippet}</pre>
      <small>
        {msg("确认业务上游不会重新指回当前入口。先备份并运行 ")}
        <code>nginx -t</code>
        {msg("，验证通过后再重载，观察入口请求是否增长。")}
      </small>
      <Note error={task.error} />
      <Button
        variant="outline"
        onClick={() =>
          void task.run(async () => {
            await navigator.clipboard.writeText(snippet);
            toast(msg("已复制 Nginx 配置示例"));
          })
        }
      >
        <ClipboardCopy />
        {msg("复制示例")}
      </Button>
    </details>
  );
}
function Manage({ close }: { close: () => void }) {
  const { s, reload, toast } = useEdge(),
    p = s.plan,
    { host, trap, enforce } = current(s),
    policy = s.edge.policy;
  const [mode, toggle] = useState(enforce),
    [origin, setOrigin] = useState(policy.origin || ""),
    [remove, setRemove] = useState(false);
  const task = useTask();
  const update = () =>
    void task.run(async () => {
      const payload = {
        action: p
          ? remove
            ? "rollback"
            : "mode"
          : remove
            ? "detach"
            : "manual",
        revision: policy.revision,
        domain: host,
        mode: policy.mode,
        origin,
        enforce: mode,
        decoyPath: policy.decoyPath,
        planId: p?.id,
        updatedAt: p?.updatedAt,
        confirm: true,
      };
      const res = await api<Plan>("admission", payload);
      reload();
      if (res.error) throw Error(res.error);
      close();
      toast(remove ? msg("网站已移除") : msg("配置已更新"));
    });
  return (
    <DetailDrawer
      title={msg("网站接入管理")}
      description={host}
      onClose={close}
    >
      {p ? (
        <Verify plan={p} />
      ) : (
        <KV
          items={[
            [msg("网站"), host],
            [msg("业务入口"), s.listen],
            [msg("版本"), "v" + policy.revision],
          ]}
        />
      )}
      {!p && !remove && <ProxyGuide />}
      {!p && !trap && !remove && (
        <label>
          {msg("业务上游")}
          <Input
            type="url"
            value={origin}
            onChange={(e) => setOrigin(e.target.value)}
          />
        </label>
      )}
      {!remove && !trap && (
        <>
          <Toggle
            label={msg("拦截高可信攻击")}
            checked={mode}
            disabled={task.busy || p?.observation === "nginx-log"}
            onCheckedChange={toggle}
          />
          <Note>
            {p?.observation === "nginx-log"
              ? msg("当前入口仅支持 Nginx 日志观察。")
              : mode
                ? msg(
                    "SecVec 拦截高可信攻击，已启用的自定义规则按各自动作执行。",
                  )
                : msg("仅观察并记录命中，SecVec 和自定义规则均不拦截。")}{" "}
            {msg("手动 IP 封禁独立生效。")}
          </Note>
        </>
      )}
      <Note error={task.error} />
      {(!trap || remove) && (
        <Confirm
          key={JSON.stringify([origin, mode, remove])}
          danger={remove}
          label={
            remove ? (p ? msg("恢复并移除") : msg("移除网站")) : msg("应用变更")
          }
          busy={task.busy}
          summary={
            remove
              ? p
                ? msg("恢复原配置并重载 Nginx，结束本机接入")
                : msg("停止处理本站请求，保留本机事件记录")
              : msg("确认更新 {0} 的防护配置", host)
          }
          onConfirm={update}
        />
      )}
      <Button
        variant={remove ? "outline" : "destructive"}
        disabled={task.busy}
        onClick={() => setRemove(!remove)}
      >
        {remove ? msg("取消移除") : msg("移除网站…")}
      </Button>
    </DetailDrawer>
  );
}
export function SitePage({ tab }: { tab?: string }) {
  const { s, admin } = useEdge(),
    [manage, open] = useState(false);
  if (!current(s).active)
    return (
      <Setup
        key={s.plan?.id || tab}
        initial={
          tab === "honeypot" ? "honeypot" : tab === "manual" ? "waf" : "nginx"
        }
      />
    );
  return (
    <>
      <Dashboard manage={() => open(true)} />
      {admin && manage && (
        <Manage
          key={s.plan?.updatedAt || s.edge.policy.revision}
          close={() => open(false)}
        />
      )}
    </>
  );
}
