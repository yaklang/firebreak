import { useError } from "./useError";
import { diagnostic } from "@/i18n/diagnostics";
import { locale, msg } from "@/i18n";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  Bot,
  ChevronRight,
  ClipboardCheck,
  Hexagon,
  ShieldBan,
  KeyRound,
  ChartNoAxesCombined,
  LayoutDashboard,
  LockKeyhole,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Radar,
  RefreshCw,
  ScanLine,
  Settings2,
  ShieldCheck,
  SquareStack,
  UserRound,
  Waypoints,
  X,
} from "lucide-react";
import { LanguageSwitch, useLocale } from "@/i18n/LanguageSwitch";
import { ThemeToggle } from "@/Theme";
import { BrandMark } from "@/components/BrandMark";
import { Button, Status, TooltipProvider } from "@/components/density";
import {
  api,
  sessionActive,
  authenticate,
  current,
  type EventRow,
  type Snapshot,
} from "./api";
import { CommunityWordmark, Context, Note } from "./ui";
import { Login, OrderLink } from "./Login";
import { Security } from "./Security";
import { ModeSwitch } from "./Modes";
import { SitePage } from "./Site";
import { Detection } from "./Detection";
import { NDRPage } from "./NDR";
import { AccessPage } from "./Access";
import { TrapPage } from "./Trap";
import { Assistant, Patrol, Settings } from "./Manage";

type State = { s: Snapshot; events: EventRow[]; at: number };
function Desk({ exit }: { exit: () => void }) {
  const [data, show] = useState<State>(),
    [error, warn] = useError(),
    [busy, wait] = useState(false);
  const [route, set] = useState(location.hash.slice(1)),
    [compact, fold] = useState(false),
    [mobile, menu] = useState(false);
  const [message, toast] = useState(""),
    [chat, ask] = useState<string>();
  const active = useRef<AbortController | null>(null);
  const reload = useCallback(async () => {
    active.current?.abort();
    const signal = (active.current = new AbortController()).signal;
    wait(true);
    try {
      const [s, events] = await Promise.all([
        api<Snapshot>("status", undefined, signal),
        api<EventRow[]>("events", undefined, signal),
      ]);
      if (!signal.aborted) {
        show({ s, events, at: Date.now() });
        warn("");
      }
    } catch (e) {
      if (!signal.aborted) warn(e);
    } finally {
      if (!signal.aborted) {
        wait(false);
        active.current = null;
      }
    }
  }, []);
  useEffect(() => {
    const refresh = () => {
      if (!document.hidden && !active.current) void reload();
    };
    const id = setInterval(refresh, 12000);
    document.addEventListener("visibilitychange", refresh);
    void reload();
    return () => {
      active.current?.abort();
      clearInterval(id);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [reload]);
  useEffect(() => {
    const change = () => {
      set(location.hash.slice(1));
      menu(false);
      ask(undefined);
      window.scrollTo(0, 0);
    };
    window.addEventListener("hashchange", change);
    return () => window.removeEventListener("hashchange", change);
  }, []);
  useEffect(() => {
    if (!message) return;
    const id = setTimeout(() => toast(""), 3200);
    return () => clearTimeout(id);
  }, [message]);
  async function logout() {
    try {
      await api("logout", {});
    } catch {
      // Also discard the browser credential if the local process has exited.
    } finally {
      exit();
    }
  }
  if (!data)
    return (
      <div className="ce-loading">
        {error ? (
          <>
            <Note error={error} retry={reload} />
            <Button onClick={exit}>{msg("返回登录")}</Button>
          </>
        ) : (
          msg("正在连接本机 Edge…")
        )}
      </div>
    );
  const { s, at } = data,
    { host, active: connected, trap } = current(s),
    admin = s.user.role === "admin";
  const groups = [
    {
      title: msg("监测与分析"),
      items: [
        {
          id: "site",
          title: connected
            ? trap
              ? msg("蜜罐态势")
              : msg("防御态势")
            : s.plan
              ? msg("网站接入")
              : msg("运行模式"),
          icon: connected ? LayoutDashboard : Waypoints,
        },
        { id: "analysis", title: msg("安全分析"), icon: ChartNoAxesCombined },
        { id: "ndr", title: msg("网络检测 (NDR)"), icon: Radar },
        { id: "patrol", title: msg("AI 巡检与值守"), icon: ClipboardCheck },
      ],
    },
    {
      title: msg("防御策略"),
      items: [
        { id: "secvec", title: msg("SecVec 攻击检测"), icon: ScanLine },
        { id: "trap", title: msg("诱导蜜罐"), icon: Hexagon },
        { id: "access", title: msg("黑白名单"), icon: ShieldBan },
      ],
    },
    {
      title: msg("系统管理"),
      items: [{ id: "settings", title: msg("系统设置"), icon: Settings2 }],
    },
  ];
  const nav = groups.flatMap((g) => g.items);
  const [name, tab] = route.split("/");
  const page = nav.find((n) => n.id === name) || nav[0];
  const link = (n: typeof page, rail = false) => (
    <a
      key={n.id}
      href={"#" + n.id}
      aria-current={page === n ? "page" : undefined}
      aria-label={n.title}
      title={n.title}
      onClick={() => menu(false)}
    >
      <n.icon size={rail ? 18 : 16} />
      {!rail && n.title}
    </a>
  );
  return (
    <Context.Provider
      value={{ ...data, admin, reload, toast, ask: (seed = "") => ask(seed) }}
    >
      <div
        className={
          "ce-shell" + (compact ? " ce-fold" : "") + (mobile ? " ce-menu" : "")
        }
      >
        {mobile && (
          <button
            className="ce-overlay"
            aria-label={msg("关闭菜单")}
            onClick={() => menu(false)}
          />
        )}
        <aside className="ce-sidebar">
          <div className="ce-rail">
            <a
              href="#site"
              title={msg("万径 · 止戈，社区版首页")}
              className="ce-sign"
              onClick={() => menu(false)}
            >
              <BrandMark mainColor="#fff" accentColor="#ff7067" width={26} />
            </a>
            <nav aria-label={msg("快捷导航")}>
              {nav.map((n) => link(n, true))}
            </nav>
            <button
              title={msg("锁定控制台")}
              aria-label={msg("锁定控制台")}
              onClick={logout}
            >
              <LockKeyhole size={17} />
            </button>
          </div>
          <div className="ce-menu-body">
            <div className="ce-word">
              <a href="#site" onClick={() => menu(false)}>
                <CommunityWordmark />
              </a>
              <button
                className="ce-mobile"
                aria-label={msg("收起菜单")}
                onClick={() => menu(false)}
              >
                <X size={18} />
              </button>
            </div>
            <nav aria-label={msg("主导航")}>
              {groups.map((g) => (
                <section key={g.items[0].id}>
                  <small>{g.title}</small>
                  <div>{g.items.map((n) => link(n))}</div>
                </section>
              ))}
            </nav>
            <div className="ce-bottom">
              <div className="ce-line">
                <SquareStack size={16} />
                <b>{msg("本机 Edge")}</b>
              </div>
              <small title={trap ? s.listen : host}>
                {trap ? s.listen : host || s.listen}
              </small>
              <a href="#secvec" title={msg("查看研判状态")}>
                <span>SecVec {s.secvecVersion}</span>
                {trap ? (
                  <Status tone="neutral">{msg("离线测试")}</Status>
                ) : (
                  <Status tone={s.engine?.enabled ? "success" : "neutral"}>
                    {s.engine?.enabled ? msg("已加载") : msg("未启用")}
                  </Status>
                )}
              </a>
            </div>
          </div>
        </aside>
        <section className="ce-work">
          <header className="ce-header">
            <Button
              variant="ghost"
              size="icon-sm"
              className="ce-desktop"
              aria-label={compact ? msg("展开菜单") : msg("折叠菜单")}
              onClick={() => fold(!compact)}
            >
              {compact ? <PanelLeftOpen /> : <PanelLeftClose />}
            </Button>
            <Button
              variant="ghost"
              size="icon-sm"
              className="ce-mobile"
              aria-label={msg("打开菜单")}
              onClick={() => menu(true)}
            >
              <Menu />
            </Button>
            <ModeSwitch route={route} />
            {page.id !== "site" && (
              <span className="ce-crumb">
                <ChevronRight size={13} />
                <strong title={page.title}>{page.title}</strong>
              </span>
            )}
            <div className="ce-spacer" />
            {!trap && <OrderLink />}
            <Button
              variant="ghost"
              size="icon-sm"
              aria-label={msg("刷新数据")}
              title={
                msg("最近更新 ") + new Date(at).toLocaleTimeString(locale())
              }
              onClick={reload}
              disabled={busy}
            >
              <RefreshCw className={busy ? "animate-spin" : ""} />
            </Button>
            <LanguageSwitch />
            <ThemeToggle />
            {admin && (
              <Button
                variant="outline"
                className="ce-bot"
                aria-label={msg("全局 AI 助手")}
                onClick={() => ask("")}
              >
                <Bot />
                <span>{msg("AI 助手")}</span>
              </Button>
            )}
            <button
              className="ce-user"
              title={msg("锁定控制台")}
              aria-label={msg("退出登录")}
              onClick={logout}
            >
              <UserRound size={16} />
              <span>{s.user.name}</span>
            </button>
          </header>
          <main
            className="content ce-main ce-stack fb-density"
            data-page={page.id}
          >
            {error && (
              <Note
                error={msg(
                  "刷新失败，保留 {0} 的数据。{1}",
                  new Date(at).toLocaleTimeString(locale()),
                  diagnostic(error),
                )}
                retry={reload}
              />
            )}
            {!admin && (
              <div className="ce-line ce-muted ce-viewer-note">
                <KeyRound size={14} />
                {msg(
                  "监控用户 · 可查看运行情况、离线测试，配置仅限管理员修改。",
                )}
              </div>
            )}
            {page.id === "site" ? (
              <SitePage
                key={s.plan?.id || String(s.edge.policy.revision)}
                tab={tab}
              />
            ) : page.id === "analysis" ? (
              <Security key={tab} route={tab} />
            ) : page.id === "ndr" ? (
              <NDRPage tab={tab} />
            ) : page.id === "secvec" ? (
              <Detection tab={tab} />
            ) : page.id === "trap" ? (
              <TrapPage key={host} tab={tab} />
            ) : page.id === "access" ? (
              <AccessPage key={host} tab={tab} />
            ) : page.id === "patrol" ? (
              <Patrol />
            ) : (
              <Settings tab={tab} />
            )}
          </main>
        </section>
      </div>
      {message && (
        <div role="status" className="ce-toast">
          <ShieldCheck size={16} />
          {message}
        </div>
      )}
      {admin && <Assistant seed={chat} close={() => ask(undefined)} />}
    </Context.Provider>
  );
}
export function Community() {
  // Update existing views in place. A locale change must not reset drafts or sessions.
  useLocale();
  const [inside, set] = useState(sessionActive);
  function exit() {
    authenticate("");
    set(false);
  }
  useEffect(() => {
    window.addEventListener("edge:logout", exit);
    return () => window.removeEventListener("edge:logout", exit);
  }, []);
  return inside ? (
    <TooltipProvider delayDuration={180}>
      <Desk exit={exit} />
    </TooltipProvider>
  ) : (
    <Login enter={() => set(true)} />
  );
}
