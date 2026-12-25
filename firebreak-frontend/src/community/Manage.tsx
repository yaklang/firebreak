import { msg } from "@/i18n";
import { useEffect, useRef, useState } from "react";
import {
  Bot,
  CalendarClock,
  ChevronRight,
  ClipboardCheck,
  FileText,
  KeyRound,
  Play,
  Send,
  Settings2,
  Trash2,
  UserPlus,
  Users,
} from "lucide-react";
import { AppearanceControls } from "@/Theme";
import {
  Button,
  DetailDrawer,
  Input,
  NativeSelect,
  Panel,
  Status,
  Toggle,
} from "@/components/density";
import { api, date, num, type Model, type Report, type User } from "./api";
import {
  Action,
  Confirm,
  Empty,
  Heading,
  KV,
  Metrics,
  Note,
  Switcher,
  useEdge,
  useLoad,
  useTask,
} from "./ui";

type Message = { role: "user" | "assistant"; content: string };
export function Assistant({
  seed,
  close,
}: {
  seed?: string;
  close: () => void;
}) {
  const { s } = useEdge(),
    task = useTask(),
    [draft, type] = useState(""),
    [turns, save] = useState<Message[]>([]);
  const last = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (seed) type(seed);
  }, [seed]);
  useEffect(() => {
    last.current?.scrollIntoView({ block: "nearest" });
  }, [turns, seed]);
  if (seed === undefined) return null;
  function send() {
    const messages: Message[] = [
      ...turns.slice(-10),
      { role: "user", content: draft.trim() },
    ];
    void task.run(async () => {
      const r = await api<Report>("ask", { messages });
      save([...messages, { role: "assistant", content: r.text }]);
      type("");
    });
  }
  return (
    <DetailDrawer
      title={msg("全局 AI 助手")}
      description={msg("Yaklang ReAct · 本机统计只读")}
      onClose={close}
    >
      {!s.ai ? (
        <Empty
          kind="edge"
          title={msg("先连接一个模型")}
          description={msg("巡检和全局助手共用此配置。")}
        >
          <Action to="settings/ai" primary>
            {msg("配置 AI")}
          </Action>
        </Empty>
      ) : (
        <>
          <div className="ce-line">
            <span className="ce-muted">{msg("保留最近 6 轮，刷新后清空")}</span>
            <span className="ce-spacer" />
            <Button
              variant="ghost"
              disabled={!turns.length || task.busy}
              onClick={() => {
                save([]);
                task.clear();
              }}
            >
              {msg("新对话")}
            </Button>
          </div>
          {turns.length === 0 ? (
            <div className="ce-suggestions">
              {[
                msg("当前的防护还有哪些盲区？"),
                msg("如何核对最近的命中是否为误报？"),
                msg("最近的蜜罐活动需要关注吗？"),
              ].map((q) => (
                <button key={q} onClick={() => type(q)}>
                  {q}
                  <ChevronRight size={14} />
                </button>
              ))}
            </div>
          ) : (
            turns.map((t, i) => (
              <div key={i} className="ce-slab">
                <b>
                  {t.role === "assistant" ? msg("FireBreak 助手") : msg("我")}
                </b>
                <p className="ce-prose">{t.content}</p>
              </div>
            ))
          )}
          <div ref={last}>
            <Note error={task.error} />
          </div>
          <form
            className="ce-stack ce-compose"
            onSubmit={(e) => {
              e.preventDefault();
              if (!task.busy && draft.trim()) send();
            }}
          >
            <textarea
              rows={4}
              aria-label={msg("向助手提问")}
              value={draft}
              placeholder={msg("询问接入、语义研判或值守建议…")}
              disabled={task.busy}
              onChange={(e) => type(e.target.value)}
            />
            <small>
              {msg(
                "发送本机汇总与对话到所配模型，请勿输入密钥或原始报文。回答仅供参考。",
              )}
            </small>
            <Button type="submit" disabled={task.busy || !draft.trim()}>
              <Send />
              {task.busy ? msg("研判中…") : msg("发送")}
            </Button>
          </form>
        </>
      )}
    </DetailDrawer>
  );
}
export function Patrol() {
  const { s, admin, ask, at } = useEdge(),
    [which, select] = useState<number>(),
    task = useTask();
  const {
    data = [],
    notice,
    reload,
  } = useLoad<Report[]>("patrol", Math.floor(at / 30000));
  const active = data.find((x) => x.id === which) || data[0];
  const cycle = !s.ai
    ? msg("未配置")
    : s.minutes
      ? msg("每 {0} 分钟", s.minutes)
      : msg("手动");
  function run() {
    void task.run(async () => {
      const r = await api<Report>("patrol", {});
      select(r.id);
      reload();
    });
  }
  return (
    <>
      <Heading
        title={msg("AI 巡检与值守")}
        tag={<Status tone={s.minutes ? "success" : "neutral"}>{cycle}</Status>}
      >
        {admin && (
          <>
            <Action to="settings/ai">{msg("值守配置")}</Action>
            {s.ai && (
              <Button onClick={run} disabled={task.busy}>
                <Play />
                {task.busy ? msg("巡检中…") : msg("立即巡检")}
              </Button>
            )}
          </>
        )}
      </Heading>
      <Note error={task.error} />
      {notice}
      <Metrics
        items={[
          [
            msg("已完成"),
            data.filter((x) => x.ok).length,
            msg("最近 {0} 次巡检", data.length),
          ],
          [msg("失败"), data.filter((x) => !x.ok).length, msg("最近 50 次内")],
          [
            msg("Token 用量"),
            num(data.reduce((acc, x) => acc + x.tokens, 0)),
            msg("按模型回报汇总"),
          ],
          [
            msg("上次巡检"),
            data.length ? date(data[0].created * 1000) : "—",
            data[0]?.model || msg("暂无记录"),
          ],
        ]}
      />
      <div className="ce-split ce-reverse">
        <Panel icon={<CalendarClock />} title={msg("值守记录")}>
          {data.length ? (
            <div className="ce-records">
              {data.map((r) => (
                <button
                  key={r.id}
                  aria-pressed={active.id === r.id}
                  onClick={() => select(r.id)}
                >
                  <time>{date(r.created * 1000)}</time>
                  <Status tone={r.ok ? "success" : "danger"}>
                    {r.ok ? msg("完成") : msg("失败")}
                  </Status>
                </button>
              ))}
            </div>
          ) : (
            <KV
              items={[
                [msg("模型"), s.ai ? msg("已配置") : msg("未配置")],
                [msg("频率"), cycle],
                [msg("执行方式"), "Yaklang ReAct"],
                [msg("操作权限"), msg("只读建议")],
              ]}
            />
          )}
        </Panel>
        <Panel
          title={msg("巡检报告")}
          icon={<FileText />}
          actions={
            s.ai &&
            admin && (
              <Button
                variant="outline"
                onClick={() =>
                  ask(msg("请结合本机最新统计，给出需要优先核对的事项和依据。"))
                }
              >
                <Bot />
                {msg("询问助手")}
              </Button>
            )
          }
        >
          {active ? (
            <>
              <div className="ce-line">
                <strong>{date(active.created * 1000)}</strong>
                <small>
                  {active.model} · {num(active.tokens)} tokens
                </small>
              </div>
              {active.ok ? (
                <p className="ce-prose">{active.text}</p>
              ) : (
                <Note error={active.text} />
              )}
            </>
          ) : (
            <Empty
              kind="scanner"
              title={s.ai ? msg("等待首次巡检") : msg("开始第一次巡检")}
              description={msg(
                "汇总接入状态、规则命中、蜜罐活动与存储压力，生成处理建议。",
              )}
            >
              {admin && !s.ai && (
                <Action to="settings/ai" primary>
                  {msg("连接模型")}
                </Action>
              )}
            </Empty>
          )}
          <small>
            {msg("仅使用本机聚合计数。不会自动修改网站配置或防护策略。")}
          </small>
        </Panel>
      </div>
    </>
  );
}
function EditUser({
  target,
  lastAdmin,
  close,
  saved,
}: {
  target: User;
  lastAdmin: boolean;
  close: () => void;
  saved: () => void;
}) {
  const { s, toast, reload } = useEdge(),
    task = useTask(),
    [name, set] = useState(target.name),
    [password, pass] = useState(""),
    [role, choose] = useState(target.role),
    [remove, del] = useState(false);
  const exists = !!target.name,
    self = s.user.name === target.name;
  const submit = () =>
    void task.run(async () => {
      await api("user", {
        name,
        password: remove ? "" : password,
        role,
        action: remove ? "remove" : exists ? "update" : "add",
      });
      toast(
        remove
          ? msg("用户已移除")
          : exists
            ? msg("已更新，原登录会话已失效")
            : msg("已添加本机用户"),
      );
      close();
      if (self) reload();
      else saved();
    });
  return (
    <DetailDrawer
      title={exists ? msg("编辑用户") : msg("新增用户")}
      description={msg("仅在当前 Edge 生效")}
      onClose={close}
    >
      <Note error={task.error} />
      {remove ? (
        <Confirm
          label={msg("移除用户")}
          busy={task.busy}
          danger
          onConfirm={submit}
          summary={msg("移除 ") + name + msg(" 并使其会话失效")}
        />
      ) : (
        <form
          className="ce-stack"
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
        >
          <label>
            {msg("用户名")}
            <Input
              required
              disabled={exists}
              value={name}
              autoComplete="off"
              onChange={(e) => set(e.target.value)}
            />
          </label>
          <label>
            {msg("角色")}
            <NativeSelect
              disabled={self || lastAdmin}
              value={role}
              onChange={(e) => choose(e.target.value as User["role"])}
            >
              <option value="monitor">{msg("监控用户")}</option>
              <option value="admin">{msg("管理员")}</option>
            </NativeSelect>
            {lastAdmin && <small>{msg("本机需保留至少一名管理员。")}</small>}
          </label>
          <label>
            {exists ? msg("重置密码") : msg("密码")}
            <Input
              type="password"
              required={!exists}
              autoComplete="new-password"
              value={password}
              onChange={(e) => pass(e.target.value)}
            />
            <small>
              {msg("12 至 72 字节")}
              {exists ? msg("，留空保留原密码。保存后该用户需重新登录。") : ""}
            </small>
          </label>
          <Button disabled={task.busy || !name.trim()} type="submit">
            {msg("保存用户")}
          </Button>
        </form>
      )}
      {exists && !self && !lastAdmin && (
        <Button
          disabled={task.busy}
          variant="outline"
          onClick={() => del(!remove)}
        >
          <Trash2 />
          {remove ? msg("取消移除") : msg("移除用户…")}
        </Button>
      )}
    </DetailDrawer>
  );
}
function Accounts() {
  const { data, reload, notice } = useLoad<User[]>("users"),
    [user, edit] = useState<User>();
  return (
    <div className="ce-split">
      <Panel
        flush
        title={msg("本机用户")}
        icon={<Users />}
        actions={
          <Button onClick={() => edit({ name: "", role: "monitor" })}>
            <UserPlus />
            {msg("新增用户")}
          </Button>
        }
      >
        {notice}
        {data &&
          (data.length ? (
            <div className="ce-table">
              <table>
                <thead>
                  <tr>
                    <th>{msg("用户名")}</th>
                    <th>{msg("角色")}</th>
                    <th>{msg("操作")}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.map((u) => (
                    <tr key={u.name} onClick={() => edit(u)}>
                      <td>{u.name}</td>
                      <td>
                        {u.role === "admin" ? msg("管理员") : msg("监控用户")}
                      </td>
                      <td>
                        <button className="ce-link">{msg("编辑")}</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty
              kind="iam"
              title={msg("暂未创建本机账号")}
              description={msg("为日常值班人员分配独立的监控账号。")}
            />
          ))}
      </Panel>
      <Panel title={msg("访问权限")} icon={<KeyRound />}>
        <KV
          items={[
            [msg("管理员"), msg("管理接入、规则、用户和 AI 配置")],
            [msg("监控用户"), msg("查看状态、样本与报告，执行离线测试")],
            [msg("会话期限"), msg("8 小时")],
          ]}
        />
        <Note>
          {msg(
            "忘记管理员密码时，可在登录页使用本机数据目录中的一次性恢复文件重置。",
          )}
        </Note>
      </Panel>
      {user && (
        <EditUser
          target={user}
          lastAdmin={
            user.role === "admin" &&
            !data?.some((u) => u.role === "admin" && u.name !== user.name)
          }
          close={() => edit(undefined)}
          saved={reload}
        />
      )}
    </div>
  );
}
function ModelForm({ model, saved }: { model: Model; saved: () => void }) {
  const { reload, toast } = useEdge(),
    task = useTask(),
    [cfg, change] = useState(model),
    [remove, del] = useState(false);
  const update = (part: Partial<Model>) => change({ ...cfg, ...part });
  const save = () =>
    void task.run(async () => {
      const { model, baseUrl, key, clearKey, minutes, nativeTools } = cfg;
      await api(
        "ai",
        remove
          ? { remove }
          : { model, baseUrl, key, clearKey, minutes, nativeTools },
      );
      saved();
      reload();
      toast(remove ? msg("已移除模型并停用巡检") : msg("AI 配置已保存"));
    });
  return (
    <div className="ce-split">
      <Panel title={msg("模型连接")} icon={<Settings2 />}>
        <Note error={task.error} />
        {remove ? (
          <Confirm
            danger
            label={msg("移除配置")}
            busy={task.busy}
            summary={msg("清除模型与密钥并关闭定时巡检，保留历史报告")}
            onConfirm={save}
          />
        ) : (
          <form
            className="ce-stack"
            onSubmit={(e) => {
              e.preventDefault();
              save();
            }}
          >
            <label>
              {msg("网关地址")}
              <Input
                type="url"
                required
                placeholder="https://api.example.com/v1"
                value={cfg.baseUrl}
                onChange={(e) => update({ baseUrl: e.target.value })}
              />
              <small>
                {msg("兼容 OpenAI Chat Completions。支持 HTTPS 和本机 HTTP。")}
              </small>
            </label>
            <label>
              {msg("模型名称")}
              <Input
                required
                placeholder={msg("填写网关中的模型 ID")}
                value={cfg.model}
                onChange={(e) => update({ model: e.target.value })}
              />
            </label>
            <label>
              {msg("API 密钥")}
              <Input
                autoComplete="new-password"
                type="password"
                value={cfg.key || ""}
                placeholder={
                  cfg.hasKey ? msg("已加密保存，留空继续使用") : msg("可选")
                }
                onChange={(e) => update({ key: e.target.value })}
                disabled={cfg.clearKey}
              />
            </label>
            {cfg.hasKey && (
              <Toggle
                label={msg("清除已保存的密钥")}
                checked={!!cfg.clearKey}
                onCheckedChange={(v) => update({ key: "", clearKey: v })}
              />
            )}
            <Toggle
              label={msg("使用模型原生工具调用")}
              checked={cfg.nativeTools}
              onCheckedChange={(v) => update({ nativeTools: v })}
            />
            <label>
              {msg("自动值守")}
              <NativeSelect
                value={cfg.minutes}
                onChange={(e) => update({ minutes: +e.target.value })}
              >
                {[0, 5, 15, 30, 60, 360, 1440].map((n) => (
                  <option key={n} value={n}>
                    {n
                      ? n >= 60
                        ? msg("每 {0} 小时", n / 60)
                        : msg("每 {0} 分钟", n)
                      : msg("关闭 · 仅手动")}
                  </option>
                ))}
              </NativeSelect>
            </label>
            {cfg.minutes > 0 && (
              <Note>
                {msg(
                  "保存后，Edge 运行期间将定时向该模型发送统计汇总，可能产生模型费用。",
                )}
              </Note>
            )}
            <Button disabled={task.busy} type="submit">
              {msg("保存配置")}
            </Button>
          </form>
        )}
        {model.model && (
          <Button
            variant="outline"
            disabled={task.busy}
            onClick={() => del(!remove)}
          >
            {remove ? msg("取消移除") : msg("移除配置…")}
          </Button>
        )}
      </Panel>
      <Panel title={msg("值守范围")} icon={<ClipboardCheck />}>
        <KV
          items={[
            [msg("引擎"), "Yaklang ReAct"],
            [msg("自动发送"), msg("接入模式、访问计数、命中统计、事件队列")],
            [msg("本机保留"), msg("域名、IP、规则内容与报文")],
            [msg("手动对话"), msg("发送最近对话与汇总数据")],
          ]}
        />
        <p className="ce-muted">
          {msg(
            "配置后，可先手动执行一次巡检来验证模型。巡检报告对本机监控用户可见。",
          )}
        </p>
        <Action to="patrol">{msg("返回巡检")}</Action>
      </Panel>
    </div>
  );
}
function AISettings() {
  const { data, notice, reload } = useLoad<Model>("ai"),
    [v, bump] = useState(0);
  return (
    <>
      {notice}
      {data && (
        <ModelForm
          model={data}
          key={v + JSON.stringify(data)}
          saved={() => {
            bump((x) => x + 1);
            reload();
          }}
        />
      )}
    </>
  );
}
export function Settings({ tab }: { tab?: string }) {
  const { admin } = useEdge();
  const value =
    admin && tab !== "appearance"
      ? tab === "ai"
        ? "ai"
        : "users"
      : "appearance";
  return (
    <>
      <Heading title={msg("系统设置")} />
      <Switcher
        items={
          admin
            ? {
                users: msg("用户管理"),
                ai: msg("AI 配置"),
                appearance: msg("外观"),
              }
            : { appearance: msg("外观") }
        }
        value={value}
        onChange={(v) => (location.hash = "settings/" + v)}
      >
        {value === "users" ? (
          <Accounts />
        ) : value === "ai" ? (
          <AISettings />
        ) : (
          <Panel title={msg("控制台外观")}>
            <AppearanceControls inline />
          </Panel>
        )}
      </Switcher>
    </>
  );
}
