import { msg, perLocale } from "@/i18n";
import { useState } from "react";
import type { DeviceKind } from "@/device-kinds";
import {
  ArrowRight,
  Box,
  ChevronRight,
  Code2,
  Fingerprint,
  FolderArchive,
  Network,
  RadioTower,
  RefreshCw,
  ShieldCheck,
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
import { api, current, type Mount, type TrapPolicy } from "./api";
import { Action, IconDevice, KV, Note, useEdge, useTask } from "./ui";
import { PolicyFields } from "./TrapPolicy";
import {
  request,
  templateName,
  templateSummary,
  type Pack,
  type Template,
} from "./traps";
import { routingReady } from "./Access";
import { shortPackageHash } from "@/honeypot-package";

export function CaptureBento({
  count,
  refresh,
}: {
  count: number;
  refresh?: () => void;
}) {
  return (
    <div className="ce-bento">
      <section className="ce-bento-main">
        <div className="ce-bento-art" aria-hidden>
          <IconDevice kind="honeypot" />
        </div>
        <div className="ce-stack">
          <span className="ce-bento-kicker">
            <RadioTower size={15} />{" "}
            {count ? msg("{0} 个蜜罐已挂载", count) : msg("未部署蜜罐")}
          </span>
          <h2>{count ? msg("等待首次触发") : msg("部署第一个蜜罐")}</h2>
          <p>
            {count
              ? msg(
                  "在部署管理中复制 cURL 命令。若返回专属链接，请沿链接继续访问以验证会话。",
                )
              : msg(
                  "选择一个剧本，为网站添加隔离入口。访客跟随入口后，回到这里查看会话时间线和脚本上报。",
                )}
          </p>
          <div className="ce-line">
            <Action primary to="trap/deploy">
              {msg("前往部署管理")}
            </Action>
            {refresh && (
              <Button variant="ghost" onClick={refresh}>
                <RefreshCw />
                {msg("刷新")}
              </Button>
            )}
          </div>
        </div>
      </section>
      <section className="ce-bento-step">
        <Network />
        <div>
          <b>{msg("投放入口")}</b>
          <p>{msg("独立路径、HTML 注释或响应头。签发链接不会触发封禁。")}</p>
        </div>
      </section>
      <section className="ce-bento-step">
        <Fingerprint />
        <div>
          <b>{msg("追踪回访")}</b>
          <p>{msg("从第一次读取到深入探测，逐步查看脚本上报的行为和证据。")}</p>
        </div>
      </section>
    </div>
  );
}
const scenarios = perLocale(
  () =>
    new Map<string, { icon: DeviceKind; steps: string[]; web?: boolean }>([
      [
        "pkg:agent-api-lure",
        {
          icon: "apigateway",
          steps: [msg("AI 入口"), msg("读取 OpenAPI"), msg("探测诊断接口")],
        },
      ],
      [
        "pkg:credential-leak-lure",
        {
          icon: "keyvault",
          steps: [msg("读取 .env"), msg("初始化接口"), msg("运维入口")],
        },
      ],
      [
        "pkg:vpn-intranet-lure",
        {
          icon: "vpn",
          steps: [msg("配置预览"), msg("内网拓扑"), msg("受限服务")],
          web: true,
        },
      ],
      [
        "pkg:agent-preflight-trap",
        {
          icon: "sandbox",
          steps: [msg("预检清单"), msg("权限枚举"), msg("受限工具")],
          web: true,
        },
      ],
    ]),
);
function Journey({ pack }: { pack: Pack }) {
  const steps = (pack.builtin && scenarios().get(pack.id)?.steps) || [
    msg("发现入口"),
    msg("Yak 交互"),
    msg("关联线索"),
  ];
  return (
    <div className="ce-journey">
      <span>
        <RadioTower />
        {steps[0]}
      </span>
      <ArrowRight />
      <span>
        <Box />
        {steps[1]}
      </span>
      <ArrowRight />
      <span>
        <Fingerprint />
        {steps[2]}
      </span>
    </div>
  );
}

export const entryLabel = (v: string) =>
  v === "header" ? msg("响应头 Header") : msg("HTML 注释");
export function verificationPaths(t: Template | undefined, m: Mount) {
  const b = t?.bundle,
    config = m.bundle;
  const options: { path: string; channel: string; message: string }[] = [];
  if (b && config) {
    const routes = [...(b.decoys || []), ...(config.custom || [])].filter(
      (r) =>
        r.defaultEnabled !== false &&
        !config.disabled?.includes(r.id) &&
        (!r.methods?.length || r.methods.includes("GET")),
    );
    for (const route of routes)
      options.push({
        path: route.path,
        channel: route.path,
        message: route.entryOnly
          ? msg(
              "此步只签发链接。复制返回的同站路径，替换命令末尾路径再执行一次，随后查看捕获记录。",
            )
          : msg("访问这条隔离路径后查看捕获记录。"),
      });
    if (config.inject)
      options.push({
        path: config.scope || b.entry.pathScope,
        channel:
          entryLabel(config.mode) +
          (config.mode === "header"
            ? " · " +
              (config.headerName || b.entry.headerName || "X-Gateway-Diag")
            : ""),
        message:
          msg("先访问匹配范围内的 ") +
          (b.entry.injectOn === "html" || config.mode === "html-comment"
            ? "HTML "
            : "") +
          msg("2xx 页面。用返回的专属路径替换命令末尾路径，继续验证。"),
      });
  }
  return options.length
    ? options
    : [
        {
          path: m.path,
          channel: msg("精确路径"),
          message: b
            ? msg("当前包没有可用的 GET 入口，请检查路径和请求方法。")
            : "",
        },
      ];
}
export function PackageShelf({
  all,
  mounts,
  refresh,
  legacy,
}: {
  all: Pack[];
  mounts: Mount[];
  refresh: () => void;
  legacy: boolean;
}) {
  const { admin, toast } = useEdge();
  const visible = all.filter(
    (p) => !p.retired || mounts.some((m) => m.kind === p.id),
  );
  const [remove, ask] = useState<Pack>();
  const task = useTask();
  return (
    <div className="ce-stack">
      <div className="ce-line ce-pack-title">
        <h3>{msg("蜜罐包")}</h3>
        <small>
          {visible.filter((t) => t.builtin && !t.retired).length}
          {msg(" 个内置 ·")} {visible.filter((t) => !t.builtin).length}
          {msg(" 个自定义")}
        </small>
        <span className="ce-spacer" />
        {legacy && (
          <a className="ce-link" href="#trap/deploy?legacy=1">
            {msg("兼容单路径脚本")}
          </a>
        )}
      </div>
      <div
        className={
          "ce-package-shelf" + (visible.length === 4 ? " ce-pack-quartet" : "")
        }
      >
        {visible.map((t) => {
          const scenario = t.builtin ? scenarios().get(t.id) : undefined;
          const m = mounts.find((x) => x.kind === t.id),
            b = t.bundle;
          return (
            <article key={t.id} className="ce-pack">
              <div className="ce-line">
                <IconDevice kind={scenario?.icon || "app"} />
                <div className="ce-pack-name">
                  <h3>{templateName(t)}</h3>
                  <small>
                    {t.retired
                      ? msg("兼容旧版")
                      : t.builtin
                        ? msg("内置")
                        : msg("自定义")}{" "}
                    · v{b.version} {scenario?.web && msg(" · Web 模拟")}
                  </small>
                </div>
                <span className="ce-spacer" />
                {m && (
                  <Status tone={m.fault ? "danger" : "success"}>
                    {m.fault ? msg("未运行") : msg("已挂载")}
                  </Status>
                )}
              </div>
              <p>{templateSummary(t) || msg("自定义 Yak 蜜罐")}</p>
              {scenario && <Journey pack={t} />}
              <div className="ce-pack-tags">
                <span>
                  {m?.bundle
                    ? m.bundle.inject
                      ? entryLabel(m.bundle.mode)
                      : msg("独立路径")
                    : entryLabel(b.entry.mode)}
                </span>
                {b.decoys?.length ? (
                  <span>{msg("{0} 条路径", b.decoys.length)}</span>
                ) : null}
                {b.assets?.length ? (
                  <span>{msg("{0} 个资源", b.assets.length)}</span>
                ) : null}
              </div>
              <div className="ce-line">
                {admin && (
                  <Button variant="ghost" size="sm" asChild>
                    <a href={"#trap/deploy?studio=" + encodeURIComponent(t.id)}>
                      <Code2 />
                      {msg("查看剧本")}
                    </a>
                  </Button>
                )}
                {!t.builtin && !m && admin && (
                  <Button
                    size="icon-sm"
                    variant="ghost"
                    aria-label={msg("移除 ") + templateName(t)}
                    onClick={() => {
                      task.clear();
                      ask(t);
                    }}
                  >
                    <Trash2 />
                  </Button>
                )}
                <span className="ce-spacer" />
                <Button variant="outline" size="sm" asChild>
                  <a
                    href={
                      m
                        ? "#trap/mounts?mount=" + encodeURIComponent(m.path)
                        : "#trap/deploy?setup=" + encodeURIComponent(t.id)
                    }
                  >
                    {m
                      ? msg("验证与设置")
                      : admin
                        ? msg("配置挂载")
                        : msg("查看配置")}
                    <ChevronRight />
                  </a>
                </Button>
              </div>
            </article>
          );
        })}
      </div>
      {remove && (
        <WorkspaceModal
          title={msg("移除自定义蜜罐包")}
          description={remove.name + " · v" + remove.bundle.version}
          onClose={() => {
            if (!task.busy) ask(undefined);
          }}
        >
          <div className="ce-stack fb-density">
            {msg("移除安装包后保留历史捕获记录。")}
            <Note error={task.error} />
            <div className="ce-line ce-form-end">
              <Button variant="outline" onClick={() => ask(undefined)}>
                {msg("取消")}
              </Button>
              <Button
                variant="destructive"
                disabled={task.busy}
                onClick={() =>
                  void task.run(async () => {
                    await api("package-remove", {
                      id: remove.id,
                      hash: remove.bundle.hash,
                    });
                    refresh();
                    ask(undefined);
                    toast(msg("安装包已移除"));
                  })
                }
              >
                {msg("确认移除")}
              </Button>
            </div>
          </div>
        </WorkspaceModal>
      )}
    </div>
  );
}
export function PackageSetup({
  pack,
  mounts,
}: {
  pack: Pack;
  mounts: Mount[];
}) {
  const { s, admin, reload, toast } = useEdge();
  const b = pack.bundle,
    { entry, router } = b,
    { active, trap } = current(s);
  const available = (b.decoys || []).filter((x) => x.defaultEnabled !== false);
  const [installed] = useState(() => mounts.find((m) => m.kind === pack.id)),
    options = installed?.bundle;
  const [mode, change] = useState(
    options
      ? options.inject
        ? options.mode
        : "off"
      : available.length
        ? "off"
        : entry.mode,
  );
  const [scope, setScope] = useState(options?.scope || entry.pathScope);
  const [header, setHeader] = useState(
    options?.headerName || entry.headerName || "X-Gateway-Diag",
  );
  const [disabled, disable] = useState<string[]>(options?.disabled || []);
  const [extra, setPath] = useState(options?.custom?.[0]?.path || "");
  const [policy, set] = useState<TrapPolicy | undefined>(installed?.auto);
  const task = useTask();
  const path = router.basePath;
  const headers = [
    ...(router.trigger.headerNames || []),
    ...(router.trigger.headerTriggers || []).map((x) => x.name),
  ];
  const channels =
    mode !== "off" ||
    !!extra.trim() ||
    available.some((x) => !disabled.includes(x.id));
  function submit() {
    const bundle = {
      hash: b.hash,
      updated: options?.updated,
      scope: scope.trim(),
      headerName: mode === "header" ? header.trim() : undefined,
      mode: mode === "off" ? entry.mode : mode,
      inject: mode !== "off",
      disabled,
      custom: extra.trim()
        ? [
            {
              id: "local-entry",
              name: msg("自定义入口"),
              path: extra.trim(),
              entryOnly: true,
              match: "exact",
              methods: ["GET", "HEAD"],
            },
          ]
        : [],
    };
    void task.run(async () => {
      await request(
        s,
        { ...installed, kind: pack.id, path, bundle },
        installed ? "configure" : "mount",
        policy,
      );
      await reload();
      location.hash = "trap/mounts?mount=" + encodeURIComponent(path);
      toast(
        (installed ? msg("已更新部署 ") : msg("已挂载 ")) + templateName(pack),
      );
    });
  }
  return (
    <div className="ce-pack-setup">
      <Panel
        title={templateName(pack)}
        icon={<FolderArchive />}
        actions={<small>v{b.version}</small>}
      >
        <p>{templateSummary(pack)}</p>
        <Journey pack={pack} />
        {pack.builtin && scenarios().get(pack.id)?.web && (
          <small>
            {msg("仅模拟 Web 交互，不建立网络隧道或下发客户端脚本。")}
          </small>
        )}
        <KV
          items={[
            [msg("路由前缀"), <code>{path}</code>],
            [msg("请求方法"), router.methods.join(" · ")],
            [
              msg("令牌来源"),
              [
                router.trigger.sources.includes("path") ? "Path" : "",
                ...headers,
              ]
                .filter(Boolean)
                .join(" · "),
            ],
            [
              msg("会话关联"),
              msg(
                "{0} 分钟 · 最多 {1} 个关联会话",
                router.token.ttlSeconds / 60,
                router.token.mergeLimit,
              ),
            ],
            [
              msg("包内资源"),
              <span className="ce-pack-files">
                {!b.assets?.length && msg("由 Yak 动态生成")}
                {(b.assets || []).map((x) => (
                  <code key={x}>{x.replace(/^assets\//, "")}</code>
                ))}
              </span>,
            ],
            [
              msg("内容指纹"),
              <code title={b.hash}>{shortPackageHash(b.hash)}</code>,
            ],
          ]}
        />
        {admin && (
          <div className="ce-line">
            <Action to={"trap/deploy?studio=" + encodeURIComponent(pack.id)}>
              {msg("查看与编辑剧本")}
            </Action>
            <small>{msg("可调整路由、响应头和资源内容")}</small>
          </div>
        )}
      </Panel>
      <Panel
        icon={<Network />}
        title={msg("入口与处置")}
        actions={
          <small>
            {installed ? msg("更新当前挂载") : msg("占用 1 个挂载位置")}
          </small>
        }
      >
        {!active ? (
          <Action to="site">{msg("先接入网站")}</Action>
        ) : !routingReady(s) ? (
          <Note>{msg("日志接入无法挂载，请先切换至网关。")}</Note>
        ) : !admin ? (
          <Note>{msg("请联系管理员挂载。")}</Note>
        ) : !installed && mounts.length >= 3 ? (
          <Note>{msg("已挂载 3 个蜜罐，请先卸载一个。")}</Note>
        ) : (
          <>
            <label>
              {msg("响应入口")}
              <NativeSelect
                value={mode}
                aria-label={msg("响应入口")}
                onChange={(e) => change(e.target.value)}
              >
                <option value="off">{msg("关闭 · 仅使用独立路径")}</option>
                <option value="html-comment">{msg("HTML 注释")}</option>
                <option value="header">{msg("响应头 Header")}</option>
              </NativeSelect>
            </label>
            {mode !== "off" && (
              <>
                <div className="ce-entry-fields">
                  <label>
                    {entry.match === "prefix"
                      ? msg("页面前缀")
                      : msg("精确路径")}
                    <Input
                      aria-label={msg("入口范围")}
                      maxLength={256}
                      value={scope}
                      onChange={(e) => setScope(e.target.value)}
                    />
                  </label>
                  {mode === "header" && (
                    <label>
                      {msg("响应头名称")}
                      <Input
                        aria-label={msg("响应头名称")}
                        maxLength={64}
                        value={header}
                        onChange={(e) => setHeader(e.target.value)}
                      />
                    </label>
                  )}
                </div>
                <div className="ce-pack-note">
                  {mode === "header" && entry.injectOn === "all2xx"
                    ? msg("2xx 响应")
                    : msg("HTML 页面")}
                  {entry.excludePaths?.length ? (
                    <div>
                      {msg("排除 ")}
                      {entry.excludePaths.join(msg("、"))}
                    </div>
                  ) : null}
                  <div>
                    {trap
                      ? msg("在本机合成页签发链接。")
                      : msg("启用后会改写匹配的业务响应，并禁用其共享缓存。")}
                  </div>
                </div>
              </>
            )}
            {available.length > 0 && (
              <div className="ce-stack">
                <strong>{msg("包内路径")}</strong>
                {available.map((v) => (
                  <label className="ce-route-check" key={v.id}>
                    <input
                      type="checkbox"
                      checked={!disabled.includes(v.id)}
                      onChange={(e) =>
                        disable(
                          e.target.checked
                            ? disabled.filter((id) => id !== v.id)
                            : [...disabled, v.id],
                        )
                      }
                    />
                    <code>{v.path}</code>
                    <small>
                      {v.entryOnly ? msg("只签发入口") : msg("触发交互")}
                    </small>
                  </label>
                ))}
              </div>
            )}
            {(available.length > 0 || extra) && (
              <label>
                {msg("附加入口路径 ")}
                <small>{msg("可选 · 仅签发链接")}</small>
                <Input
                  value={extra}
                  maxLength={128}
                  placeholder="/.well-known/preview.txt"
                  onChange={(e) => setPath(e.target.value)}
                />
              </label>
            )}
            <PolicyFields value={policy} onChange={set} />
            {installed && (
              <small>{msg("保存后原入口链接失效，历史记录保留。")}</small>
            )}
            <Note error={task.error} />
            <div className="ce-line">
              <Button
                disabled={
                  task.busy ||
                  !channels ||
                  (mode !== "off" && !scope.trim().startsWith("/")) ||
                  (mode === "header" && !header.trim()) ||
                  policy?.signals.length === 0
                }
                onClick={submit}
              >
                {task.busy ? (
                  <RefreshCw className="animate-spin" />
                ) : (
                  <ShieldCheck />
                )}
                {installed
                  ? msg("保存部署")
                  : policy
                    ? msg("挂载并启用封禁")
                    : msg("校验并挂载")}
              </Button>
              <small>
                {!channels
                  ? msg("请启用至少一种入口")
                  : trap
                    ? msg("优先处理匹配的隔离路径")
                    : msg("原站路径须返回 404")}
              </small>
            </div>
          </>
        )}
      </Panel>
    </div>
  );
}
