import { useEffect, useState } from "react";
import {
  ArrowRight,
  ArrowLeft,
  ArrowUpRight,
  Eye,
  EyeOff,
  LockKeyhole,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { ThemeToggle } from "@/Theme";
import { BrandMark } from "@/components/BrandMark";
import { Button, Input } from "@/components/density";
import { api, ApiError, authenticate } from "./api";
import { Note, useLoad, useTask } from "./ui";
import { brandGeometry } from "@/brand";
import forest from "@/assets/firebreak-forest.webp";

type Setup = {
  setupRequired: true;
  reset: boolean;
  setupToken: string;
  adminName: string;
  captchaId: string;
};
type SignedIn = { session: string };
type LoginState = { hasAccounts: boolean; hasAdmin: boolean };
type Recovery = { file: string; expiresAt: number };
type PasswordResult = SignedIn | { passwordReset: true };

// Pure presentation. The host never selects authentication or grants a role.
export function orderShowcase() {
  return location.origin === "https://demo-ce.firebreak.yaklang.com";
}

export function OrderLink() {
  if (!orderShowcase()) return null;
  return (
    <a
      className="ce-link ce-orders-link"
      href="https://ce.firebreak.yaklang.com/"
      target="_blank"
      rel="noreferrer noopener"
      aria-label="打开订单演示站"
      title="打开订单演示站"
    >
      <span>订单演示站</span>
      <ArrowUpRight size={14} />
    </a>
  );
}

function FirebreakImage() {
  const [pinned, pin] = useState(false);
  const [preview, peek] = useState(false);
  const expanded = preview || pinned;
  return (
    <button
      className="ce-firebreak"
      type="button"
      aria-label={pinned ? "恢复品牌图形" : "展开完整防火带画面"}
      aria-pressed={pinned}
      data-expanded={expanded}
      onPointerEnter={(e) => {
        if (e.pointerType === "mouse" && !pinned) peek(true);
      }}
      onPointerLeave={() => peek(false)}
      onClick={() => {
        peek(false);
        pin(!pinned);
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          pin(false);
          peek(false);
        }
      }}
    >
      <img
        src={forest}
        alt="林地与山火之间的防火隔离带"
        draggable={false}
        fetchPriority="high"
      />
      <svg
        viewBox={brandGeometry.viewBox}
        preserveAspectRatio="none"
        aria-hidden="true"
      >
        <path
          fillRule="evenodd"
          d={`M-1 -1H65V61H-1Z${brandGeometry.main}${brandGeometry.accent}`}
        />
      </svg>
    </button>
  );
}

export function Login({ enter }: { enter: () => void }) {
  return (
    <main className="ce-login">
      <section className="ce-story" aria-label="FireBreak 社区版">
        <header className="ce-signature">
          <div className="ce-logotype">
            <span className="brand-name-en" lang="en">
              FireBreak
            </span>
            <span className="ce-hyphen">-</span>
            <span className="brand-name-zh">万径 · 止戈</span>
          </div>
          <p>
            <span lang="en">Community Edition</span>
            <span>共筑防线</span>
          </p>
        </header>
        <FirebreakImage />
      </section>
      <section className="ce-login-panel" aria-label="控制台登录">
        <div className="ce-login-theme">
          <ThemeToggle />
        </div>
        <div className="ce-login-box">
          <LoginForms enter={enter} />
        </div>
        <small lang="en" className="ce-login-credit">
          Powered by Yaklang
        </small>
      </section>
    </main>
  );
}

function LoginForms({ enter }: { enter: () => void }) {
  const hosted = orderShowcase();
  const { data: state, reload, notice } = useLoad<LoginState>("login-state");
  const task = useTask();
  const [step, show] = useState<Setup | Recovery>();
  const [resetUser, reset] = useState("");
  const [visible, reveal] = useState(false);
  // An installation completed in another tab should switch to accounts on focus.
  useEffect(() => {
    if (!state || state.hasAdmin) return;
    window.addEventListener("focus", reload);
    return () => window.removeEventListener("focus", reload);
  }, [state, reload]);
  if (!state || notice) return notice;
  const back = () => {
    reveal(false);
    show(undefined);
    task.clear();
    reload();
  };
  const run = (fn: () => Promise<void>) =>
    void task.run(async () => {
      try {
        await fn();
      } catch (e) {
        if (e instanceof ApiError && (e.status === 410 || e.status === 409))
          back();
        throw e;
      }
    });
  const finish = (result: SignedIn) => {
    authenticate(result.session);
    enter();
  };
  if (step && "setupRequired" in step && (step.reset || !state.hasAdmin)) {
    return (
      <AdminPassword
        setup={step}
        task={task}
        run={run}
        back={back}
        finish={(result) => {
          if ("passwordReset" in result) {
            reset(step.adminName);
            back();
          } else finish(result);
        }}
      />
    );
  }
  if (step && "file" in step) {
    return (
      <>
        <h1>{state.hasAdmin ? "找回管理员密码" : "验证本机访问权限"}</h1>
        <form
          className="ce-stack ce-setup"
          key="recovery"
          onSubmit={(e) => {
            e.preventDefault();
            const data = Object.fromEntries(new FormData(e.currentTarget));
            run(async () => show(await api<Setup>("recovery/verify", data)));
          }}
        >
          <div className="ce-recovery-file">
            请在运行 FireBreak
            的主机上打开数据目录，读取以下文件中的一次性恢复码。
            <code>{step.file}</code>
            <small>
              {hosted
                ? "请从演示服务器的数据目录中读取，勿将恢复码发送给他人。"
                : "默认目录为 .data/firebreak/，自定义安装请查看 -data 指定的目录。"}
            </small>
          </div>
          {state.hasAdmin && (
            <label>
              管理员账号
              <Input
                name="name"
                required
                defaultValue="admin"
                autoComplete="username"
              />
            </label>
          )}
          <div className="ce-login-field">
            <label htmlFor="ce-code">本机恢复码</label>
            <Input
              id="ce-code"
              aria-describedby="ce-code-help"
              name="code"
              type="password"
              required
              autoComplete="off"
              placeholder="粘贴文件中的恢复码"
            />
            <small id="ce-code-help">
              有效至{" "}
              {new Date(step.expiresAt).toLocaleTimeString("zh-CN", {
                hour12: false,
              })}
              ，验证通过后文件自动删除。
            </small>
          </div>
          <Note error={task.error} />
          <Button type="submit" size="lg" disabled={task.busy}>
            验证并继续 <ArrowRight />
          </Button>
          <button
            type="button"
            className="ce-line ce-link"
            disabled={task.busy}
            onClick={back}
          >
            <ArrowLeft size={14} />
            返回登录
          </button>
        </form>
      </>
    );
  }
  const recover = () =>
    run(async () => {
      reset("");
      show(await api<Recovery>("recovery", {}));
    });
  const legacy = state.hasAccounts && !state.hasAdmin;
  return (
    <>
      <h1>
        <BrandMark mainColor="currentColor" accentColor="var(--ce-vermilion)" />
        {state.hasAccounts ? "登录控制台" : "首次登录"}
      </h1>
      <form
        key={state.hasAccounts ? "account" : "token"}
        className="ce-stack"
        onSubmit={(e) => {
          e.preventDefault();
          if (legacy) return recover();
          const input = Object.fromEntries(new FormData(e.currentTarget));
          run(async () => {
            const r = await api<SignedIn | Setup>("login", input);
            if ("setupRequired" in r) show(r);
            else finish(r);
          });
        }}
      >
        {!state.hasAccounts ? (
          <div className="ce-login-field">
            <label htmlFor="ce-token">管理令牌</label>
            <Input
              id="ce-token"
              aria-describedby="ce-token-help"
              name="token"
              type="password"
              required
              autoComplete="off"
              placeholder={
                hosted ? "输入演示服务器的管理令牌" : "输入本机管理令牌"
              }
            />
            <small id="ce-token-help">
              {hosted
                ? "由部署者读取演示服务器数据目录中的 "
                : "打开本机数据目录中的 "}
              <code>admin.token</code> 文件，验证后创建管理员账号。
            </small>
          </div>
        ) : legacy ? (
          <Note>
            本机只有监控账号，请先通过本机恢复文件创建管理员。原账号与权限将保留。
          </Note>
        ) : (
          <>
            {resetUser && <Note>密码已重置，请使用新密码登录。</Note>}
            <label>
              用户名
              <Input
                name="name"
                required
                defaultValue={resetUser}
                autoComplete="username"
                placeholder={hosted ? "输入用户名" : "输入本机用户名"}
              />
            </label>
            <div className="ce-login-field">
              <div className="ce-password-label">
                <label htmlFor="ce-current">密码</label>
                <button type="button" disabled={task.busy} onClick={recover}>
                  忘记管理员密码？
                </button>
              </div>
              <div className="ce-password">
                <Input
                  id="ce-current"
                  name="password"
                  type={visible ? "text" : "password"}
                  required
                  autoComplete="current-password"
                  placeholder="输入密码"
                />
                <button
                  type="button"
                  aria-label={visible ? "隐藏密码" : "显示密码"}
                  aria-pressed={visible}
                  onClick={() => reveal(!visible)}
                >
                  {visible ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
              </div>
            </div>
          </>
        )}
        <Note error={task.error} />
        <Button type="submit" size="lg" disabled={task.busy}>
          {task.busy
            ? "正在验证…"
            : legacy
              ? "创建本机管理员"
              : state.hasAccounts
                ? "开始一起共筑防线"
                : "验证令牌并继续"}
          <ArrowRight />
        </Button>
        <div className="ce-login-footer">
          <small>{hosted ? "仅限授权用户登录" : "仅限当前设备访问"}</small>
          <OrderLink />
        </div>
      </form>
    </>
  );
}

function AdminPassword({
  setup,
  task,
  finish,
  run,
  back,
}: {
  setup: Setup;
  task: ReturnType<typeof useTask>;
  finish: (result: PasswordResult) => void;
  run: (fn: () => Promise<void>) => void;
  back: () => void;
}) {
  const [captchaId, setCaptchaId] = useState(setup.captchaId);
  const [imageError, setImageError] = useState(false);
  const refresh = async () => {
    const next = await api<{ captchaId: string }>("setup/captcha", {
      setupToken: setup.setupToken,
    });
    setCaptchaId(next.captchaId);
    setImageError(false);
  };
  return (
    <>
      <div className="ce-setup-heading">
        <h1>{setup.reset ? "重置管理员密码" : "创建本机管理员"}</h1>
        <span className="ce-line">
          <ShieldCheck size={15} />
          本机已验证
        </span>
      </div>
      <form
        className="ce-stack ce-setup"
        onSubmit={(e) => {
          e.preventDefault();
          const form = new FormData(e.currentTarget);
          run(async () => {
            const password = String(form.get("password"));
            const confirmPassword = String(form.get("confirmPassword"));
            const bytes = new TextEncoder().encode(password).length;
            if (!password.trim() || bytes < 12 || bytes > 72)
              throw new Error("密码需要 12 至 72 字节，不能全为空格");
            if (password !== confirmPassword)
              throw new Error("两次输入的密码不一致");
            try {
              const result = await api<PasswordResult>("setup", {
                setupToken: setup.setupToken,
                password,
                confirmPassword,
                captchaId,
                captcha: form.get("captcha"),
              });
              finish(result);
            } catch (e) {
              if (e instanceof ApiError && e.status === 400) await refresh();
              throw e;
            }
          });
        }}
      >
        <div className="ce-setup-account">
          <label htmlFor="ce-admin">管理员账号</label>
          <Input
            id="ce-admin"
            value={setup.adminName}
            readOnly
            autoComplete="username"
          />
          <LockKeyhole size={14} />
        </div>
        {!setup.reset && setup.adminName !== "admin" && (
          <small>
            已有监控用户使用 admin，原账号和权限保持不变。请使用{" "}
            {setup.adminName} 登录管理员账号。
          </small>
        )}
        <label htmlFor="ce-password">
          {setup.reset ? "新密码" : "设置密码"}
          <Input
            id="ce-password"
            type="password"
            name="password"
            required
            autoFocus
            autoComplete="new-password"
            placeholder="12 至 72 字节"
          />
        </label>
        <label htmlFor="ce-confirm">
          确认密码
          <Input
            id="ce-confirm"
            type="password"
            name="confirmPassword"
            required
            autoComplete="new-password"
            placeholder="再次输入密码"
          />
        </label>
        <div className="ce-captcha">
          <label>
            图形验证码
            <Input
              key={captchaId}
              name="captcha"
              required
              inputMode="numeric"
              pattern="[0-9]{5}"
              maxLength={5}
              autoComplete="off"
              placeholder="5 位数字"
            />
          </label>
          <button
            type="button"
            className="ce-refresh"
            aria-label="更换验证码"
            title="更换验证码"
            disabled={task.busy}
            onClick={() => run(refresh)}
          >
            {imageError ? (
              <span>点击重试</span>
            ) : (
              <img
                src={"/local/setup/captcha/" + captchaId}
                alt="图形验证码"
                onError={() => setImageError(true)}
              />
            )}
            <RefreshCw size={14} />
          </button>
        </div>
        <Note error={task.error} />
        <Button type="submit" size="lg" disabled={task.busy || imageError}>
          {setup.reset ? "重置密码并返回登录" : "创建并进入控制台"}{" "}
          <ArrowRight />
        </Button>
        <div className="ce-line">
          <button
            type="button"
            className="ce-line ce-link"
            disabled={task.busy}
            onClick={back}
          >
            <ArrowLeft size={14} /> 返回登录
          </button>
          <small className="ce-spacer">请在 5 分钟内完成设置</small>
        </div>
      </form>
    </>
  );
}
