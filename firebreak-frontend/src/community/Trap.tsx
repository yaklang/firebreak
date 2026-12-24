import {
  devices,
  duration,
  prefix,
  request,
  titleOf,
  triggerTitle,
  verificationTargets,
  type Pack,
  type Template,
} from "./traps";
import { MountedPolicy, PolicyFields, Trial } from "./TrapPolicy";
import { TrapEditor } from "./TrapEditor";
import { useState } from "react";
import {
  Copy,
  FileCode2,
  Trash2,
  ArrowLeft,
  FileArchive,
  ArrowRight,
  BookOpen,
  Check,
  ClipboardCopy,
  Link2,
  Hexagon,
  Network,
  Plus,
  RefreshCw,
  Terminal,
  Unplug,
} from "lucide-react";
import {
  Button,
  Input,
  NativeSelect,
  Panel,
  Status,
  WorkspaceModal,
} from "@/components/density";
import { api, current, date, num, type TrapPolicy, type Mount } from "./api";
import {
  Action,
  Empty,
  Heading,
  IconDevice,
  Note,
  Switcher,
  useEdge,
  useLoad,
  useTask,
} from "./ui";
import { routingReady } from "./Access";
import { Captures } from "./Captures";

import {
  PackageShelf,
  PackageSetup,
  CaptureBento,
  verificationPaths,
} from "./TrapPackages";
import { PackageStudio } from "./TrapStudio";
import "./trap-packages.css";
const tabs = { sessions: "捕获记录", deploy: "部署管理" };
const wildcard = "/*";
type Activity = Record<
  string,
  {
    count: number;
    last?: { time: number; ip: string; method: string; code: number } | null;
    important: number;
  }
>;
export function TrapPage({ tab }: { tab?: string }) {
  const { s, admin } = useEdge(),
    { host, active, trap, decoy } = current(s);
  const mounts: Mount[] =
    s.mounts ??
    (trap || decoy ? [{ kind: "docs", path: trap ? wildcard : decoy! }] : []);
  const [section, query] = (tab || "").split("?");
  const params = new URLSearchParams(query),
    mountPath = params.get("mount") || "";
  const { data: all, notice, reload: refresh } = useLoad<Template[]>("traps");
  const which = !section || section === "sessions" ? "sessions" : "deploy";
  const packages = (all || []).filter((x): x is Pack => !!x.bundle);
  const legacy = (all || []).filter((x) => !x.bundle);
  const setup = packages.find((x) => x.id === params.get("setup"));
  const studio = admin && (params.has("studio") || section === "guide");
  const old = section === "custom" || params.has("legacy") || !packages.length;
  const detail =
    which === "deploy" && (studio || setup || (old && packages.length > 0));
  return (
    <>
      <Heading
        title="诱导蜜罐"
        tag={host ? <span className="ce-site-name">{host}</span> : null}
      >
        {active && (
          <Status tone={mounts.length ? "success" : "neutral"}>
            已挂载 {mounts.length} / 3
          </Status>
        )}
        {detail ? (
          <Button variant="outline" asChild>
            <a href="#trap/deploy">
              <ArrowLeft />
              返回部署管理
            </a>
          </Button>
        ) : which === "deploy" && admin ? (
          <>
            <Button variant="outline" asChild>
              <a href="#trap/deploy?studio=guide">
                <BookOpen />
                编写指南
              </a>
            </Button>
            <Button asChild>
              <a href="#trap/deploy?studio=import">
                <FileArchive />
                导入 ZIP
              </a>
            </Button>
          </>
        ) : null}
      </Heading>
      <Switcher
        items={tabs}
        value={which}
        onChange={(v) => (location.hash = "trap/" + v)}
        extra={
          active && (
            <small>
              {trap ? "独立蜜罐" : s.plan ? "Nginx 网关" : "WAF 网关"} ·
              本机隔离
            </small>
          )
        }
      >
        {notice}
        {!detail && (
          <p className="ce-trap-intro">
            蜜罐用隔离的仿真服务吸引探测，通过专属链接串起后续访问，由 Yak
            剧本上报每一步的行为线索。
          </p>
        )}
        {all &&
          (which === "sessions" ? (
            active ? (
              <Captures key={mountPath} mountPath={mountPath} all={all} />
            ) : (
              <CaptureBento count={0} />
            )
          ) : studio ? (
            <PackageStudio
              key={query}
              params={params}
              all={packages}
              refresh={refresh}
            />
          ) : setup ? (
            <PackageSetup key={setup.id} pack={setup} mounts={mounts} />
          ) : old && section !== "mounts" ? (
            <>
              <Catalog
                key={section + query}
                copyFrom={params.get("copy") || ""}
                initial={params.get("id") || ""}
                all={legacy}
                custom={section === "custom"}
                mounts={mounts}
                guide={false}
                refresh={refresh}
              />
              <a
                className="ce-link"
                href={
                  section === "custom"
                    ? "#trap/deploy?legacy=1"
                    : "#trap/custom"
                }
              >
                {section === "custom"
                  ? "查看早期内置脚本"
                  : "管理早期自定义脚本"}
              </a>
            </>
          ) : (
            <>
              {!active && <NeedSite />}
              {active && mounts.length > 0 && (
                <Mounted
                  key={section + mountPath}
                  initial={
                    mountPath ||
                    (section === "mounts" ? mounts.at(-1)?.path || "" : "")
                  }
                  mounts={mounts}
                  all={all}
                />
              )}
              <PackageShelf
                all={packages}
                mounts={mounts}
                refresh={refresh}
                legacy={legacy.length > 0}
              />
            </>
          ))}
      </Switcher>
    </>
  );
}
function NeedSite() {
  const { admin } = useEdge();
  return (
    <Empty
      kind="honeypot"
      title="先选择业务入口"
      description="独立蜜罐接管整个域名，也可在 WAF 网站上挂载专用路径。"
    >
      {admin && (
        <div className="ce-line">
          <Action to="site/honeypot" primary>
            接入独立蜜罐
          </Action>
          <Action to="site">接入网站</Action>
        </div>
      )}
    </Empty>
  );
}
type EditorMode = "edit" | "new" | "copy" | "view";
function Catalog({
  all,
  custom,
  guide,
  mounts,
  refresh,
  initial,
  copyFrom,
}: {
  copyFrom: string;
  initial: string;
  all: Template[];
  custom: boolean;
  guide: boolean;
  mounts: Mount[];
  refresh: () => void;
}) {
  const { admin, toast } = useEdge();
  const items = all.filter((t) => t.builtin !== custom);
  const [selected, select] = useState(initial);
  const [editor, open] = useState<
    { template: Template; mode: EditorMode } | undefined
  >(() => {
    const original = custom && all.find((t) => t.id === copyFrom);
    return original ? { template: original, mode: "copy" } : undefined;
  });
  const [remove, ask] = useState<Template>();
  const task = useTask();
  const active =
    items.find((t) => t.id === selected) ||
    items.find((t) => !mounts.some((m) => m.kind === t.id)) ||
    items[0];
  function deleteTemplate(t: Template) {
    void task.run(async () => {
      await api("trap", {
        action: "remove",
        id: t.id,
        revision: t.revision,
        confirm: true,
      });
      refresh();
      ask(undefined);
      select("");
      toast("已删除自定义蜜罐，保留历史记录");
    });
  }
  if (admin && editor) {
    return (
      <TrapEditor
        key={editor.mode + editor.template.id}
        {...editor}
        copy={() => duplicate(editor.template)}
        done={(id) => {
          select(id);
          refresh();
          open(undefined);
          location.hash = "trap/custom?id=" + id;
          toast("脚本已校验并保存，可以选择路径挂载");
        }}
        close={() => {
          open(undefined);
          if (copyFrom) location.hash = "trap/custom";
        }}
      />
    );
  }
  function create() {
    const source = all.find((t) => t.id === "docs") || all[0];
    if (source) open({ template: source, mode: "new" });
  }
  function duplicate(t: Template) {
    if (t.builtin) location.hash = "trap/custom?copy=" + t.id;
    else open({ template: t, mode: "copy" });
  }
  if (!active)
    return (
      <Empty
        kind="honeypot"
        title="自定义蜜罐"
        description={
          admin
            ? "从内置脚本开始，或导入自己的 .yak 文件。支持离线试跑，保存后单独挂载。"
            : "暂无自定义脚本。"
        }
      >
        {admin && (
          <div className="ce-line">
            <Button onClick={create}>
              <Plus />
              新建蜜罐
            </Button>
            <Action to="trap/deploy">从内置模板复制</Action>
          </div>
        )}
      </Empty>
    );
  const mounted = mounts.some((m) => m.kind === active.id);
  return (
    <>
      {custom ? (
        <Panel
          icon={<FileCode2 />}
          title={
            <>
              本机脚本库 <small>{items.length} / 24</small>
            </>
          }
          flush
          actions={
            admin ? (
              <Button onClick={create}>
                <Plus />
                新建蜜罐
              </Button>
            ) : null
          }
        >
          <div className="ce-table ce-alert-scroll ce-templates">
            <table aria-label="自定义脚本列表">
              <thead>
                <tr>
                  <th>蜜罐名称</th>
                  <th>用途说明</th>
                  <th>版本</th>
                  <th>挂载</th>
                  {admin && <th>操作</th>}
                </tr>
              </thead>
              <tbody>
                {items.map((t) => {
                  const used = mounts.filter((m) => m.kind === t.id).length;
                  return (
                    <tr
                      key={t.id}
                      aria-selected={active.id === t.id}
                      onClick={() => select(t.id)}
                    >
                      <td>
                        <button className="ce-link ce-ellipsis" title={t.name}>
                          {t.name}
                        </button>
                      </td>
                      <td>
                        <span className="ce-ellipsis" title={t.description}>
                          {t.description || "—"}
                        </span>
                      </td>
                      <td>Yak · v{t.revision}</td>
                      <td>
                        <Status tone={used ? "success" : "neutral"}>
                          {used ? used + " 条路径" : "未挂载"}
                        </Status>
                      </td>
                      {admin && (
                        <td>
                          <div className="ce-line">
                            <button
                              className="ce-link"
                              onClick={() =>
                                open({
                                  template: t,
                                  mode: used ? "view" : "edit",
                                })
                              }
                            >
                              {used ? "查看脚本" : "编辑脚本"}
                            </button>
                            <button
                              className="ce-link"
                              onClick={() => duplicate(t)}
                            >
                              另存副本
                            </button>
                            {!used && (
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                aria-label="删除脚本"
                                onClick={() => {
                                  task.clear();
                                  ask(t);
                                }}
                              >
                                <Trash2 />
                              </Button>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Panel>
      ) : (
        <>
          <div className="ce-builtins">
            {items.map((t) => {
              const used = mounts.filter((m) => m.kind === t.id).length;
              return (
                <button
                  key={t.id}
                  aria-pressed={active.id === t.id}
                  onClick={() => select(t.id)}
                >
                  <IconDevice kind={devices[t.id] || "honeypot"} />
                  <span>
                    <strong className="ce-ellipsis" title={t.name}>
                      {t.name}
                    </strong>
                    <small title={t.description}>
                      {t.description || "自定义 Yak 脚本"}
                    </small>
                  </span>
                  {used > 0 ? (
                    <Status tone="success">
                      已挂载{used > 1 ? " × " + used : ""}
                    </Status>
                  ) : (
                    <i>{t.id === active.id && <Check size={13} />}</i>
                  )}
                </button>
              );
            })}
          </div>
          <div className="ce-line ce-yak-toolbar">
            <FileCode2 size={15} />
            <strong title={active.name} className="ce-ellipsis">
              {active.name}
            </strong>
            <small>Yak · v{active.revision}</small>
            <span className="ce-spacer" />
            {admin && (
              <>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => open({ template: active, mode: "view" })}
                >
                  查看脚本
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => duplicate(active)}
                >
                  <Copy />
                  复制为自定义
                </Button>
              </>
            )}
          </div>
        </>
      )}
      {custom && mounted && (
        <small>正在运行的脚本已锁定，可另存副本，或卸载后编辑。</small>
      )}
      <MountSetup
        key={active.id + ":" + active.revision}
        chosen={active}
        mounts={mounts}
      />
      <details className="ce-guide ce-trap-guide" open={guide || undefined}>
        <summary>
          <BookOpen size={15} />
          部署与验证
        </summary>
        <ol>
          <li>
            先试跑脚本，确认响应和线索。离线试跑没有真实来源，不写入名单和捕获记录。
          </li>
          <li>
            单站最多同时挂载三个蜜罐，独立模式的全站响应占一个位置，精确路径优先。
          </li>
          <li>
            在部署管理中复制 cURL
            命令，核对响应和最近触发。人工验证也会留下记录。
          </li>
          <li>
            脚本上报命中所选条件时才会执行已开启的自动封禁。若前方有代理，请先核对来源
            IP，避免封禁共享出口。
          </li>
          <li>
            卸载后回到原站或全站默认响应。已生效的规则可在黑白名单中解除。
          </li>
        </ol>
      </details>
      {remove && (
        <WorkspaceModal
          title="删除自定义蜜罐"
          description={remove.name}
          onClose={() => ask(undefined)}
        >
          <div className="ce-stack fb-density">
            <p>删除后无法恢复脚本，已有捕获记录继续保留。</p>
            <Note error={task.error} />
            <div className="ce-line ce-form-end">
              <Button variant="outline" onClick={() => ask(undefined)}>
                取消
              </Button>
              <Button
                variant="destructive"
                disabled={task.busy}
                onClick={() => deleteTemplate(remove)}
              >
                确认删除
              </Button>
            </div>
          </div>
        </WorkspaceModal>
      )}
    </>
  );
}

function MountSetup({ chosen, mounts }: { chosen: Template; mounts: Mount[] }) {
  const { s, admin, reload, toast } = useEdge();
  const { active, trap } = current(s);
  const [suffix, type] = useState(
    chosen.builtin ? chosen.suffix : "custom-" + chosen.id.slice(-6),
  );
  const [policy, setPolicy] = useState<TrapPolicy>();
  const task = useTask();
  const path = prefix + suffix.trim();
  const existing = mounts.some((m) => m.path === path);
  const mount = () =>
    void task.run(async () => {
      await request(
        s,
        { path, kind: chosen.id },
        "mount",
        policy,
        chosen.revision,
      );
      await reload();
      location.hash = "trap/mounts";
      toast(chosen.name + " 已挂载");
    });
  return (
    <div className="ce-mount-setup">
      <Panel
        icon={<Network />}
        title="路径与处置"
        actions={<small>剩余 {3 - mounts.length} 个位置</small>}
      >
        {!active ? (
          <NeedSite />
        ) : !routingReady(s) ? (
          <Note>仅读取 Nginx 日志时无法挂载，请先接入网关。</Note>
        ) : !admin ? (
          <Note>请联系本机管理员配置挂载。</Note>
        ) : mounts.length >= 3 ? (
          <>
            <Note>已达到 3 个挂载上限，请先卸载一个路径。</Note>
            <Action to="trap/mounts">管理已挂载蜜罐</Action>
          </>
        ) : (
          <>
            <label>
              挂载路径
              <div className="ce-path-input">
                <code>{prefix}</code>
                <Input
                  aria-label="挂载路径后缀"
                  value={suffix}
                  maxLength={128 - prefix.length}
                  onChange={(e) => {
                    type(e.target.value);
                    task.clear();
                  }}
                />
              </div>
            </label>
            <small>
              {existing
                ? "此路径已经挂载，可更换后缀。"
                : trap
                  ? "精确路径优先，其余请求仍由独立蜜罐响应。"
                  : "挂载前自动检查原站，仅接管返回 404 的空闲路径。"}
            </small>
            <PolicyFields value={policy} onChange={setPolicy} />
            <Note error={task.error} />
            <div className="ce-line">
              <Button
                onClick={mount}
                disabled={
                  !suffix.trim() ||
                  existing ||
                  task.busy ||
                  policy?.signals.length === 0
                }
              >
                {task.busy ? <RefreshCw className="animate-spin" /> : <Plus />}
                {policy ? "挂载并启用封禁" : trap ? "确认挂载" : "校验并挂载"}
              </Button>
              {!!mounts.length && <Action to="trap/mounts">部署管理</Action>}
            </div>
          </>
        )}
      </Panel>
      <Trial source={chosen.source} preview={chosen.preview} policy={policy} />
    </div>
  );
}
function Mounted({
  mounts,
  all,
  initial,
}: {
  mounts: Mount[];
  all: Template[];
  initial: string;
}) {
  const { s, admin, reload, at, toast } = useEdge(),
    { trap, host } = current(s);
  const { data, notice, reload: refresh } = useLoad<Activity>("mounts", at);
  const [selected, choose] = useState(initial),
    [target, setTarget] = useState(0),
    [remove, edit] = useState<Mount>(),
    [destination, pick] = useState("");
  const task = useTask();
  if (!mounts.length)
    return (
      <Empty
        kind="honeypot"
        title="当前没有挂载"
        description="选择内置或自定义脚本，设置一条可供验证的隔离路径。"
      >
        <Action primary to="trap/deploy">
          选择内置蜜罐
        </Action>
      </Empty>
    );
  const currentMount =
    mounts.find((m) => m.path === selected) || mounts.at(-1)!;
  const template = all.find((t) => t.id === currentMount.kind);
  const methods = verificationPaths(template, currentMount),
    verify = methods[target] || methods[0];
  const options = verificationTargets(
    host,
    verify.path,
    s.listen,
    s.plan?.entries,
  );
  const { command, url, label } =
    options.find((t) => t.label === destination) || options[0];
  async function copy(value: string, what: string) {
    try {
      await navigator.clipboard.writeText(value);
      toast("已复制 " + what);
    } catch {
      toast("复制失败，请手动复制下方命令");
    }
  }
  const expanded = selected === currentMount.path;
  const last = data?.[currentMount.path]?.last;
  function unmount() {
    if (!remove) return;
    void task.run(async () => {
      await request(s, remove, "unmount");
      await reload();
      edit(undefined);
      toast("已卸载 " + remove.path);
    });
  }
  return (
    <>
      <Panel
        title="挂载状态"
        icon={<Hexagon />}
        flush
        actions={
          <>
            <small>近 7 天</small>
            <Button
              variant="ghost"
              size="icon-sm"
              onClick={refresh}
              aria-label="刷新挂载统计"
            >
              <RefreshCw />
            </Button>
          </>
        }
      >
        {notice}
        <div className="ce-table ce-alert-scroll ce-mounts">
          <table aria-label="挂载路径">
            <thead>
              <tr>
                <th>蜜罐</th>
                <th>挂载路径</th>
                <th>处置方式</th>
                <th>捕获 / 重点</th>
                <th>最近触发</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {mounts.map((m) => {
                const v = data?.[m.path];
                return (
                  <tr
                    key={m.path}
                    aria-selected={m.path === selected}
                    onClick={() => {
                      setTarget(0);
                      choose(m.path === selected ? "" : m.path);
                    }}
                  >
                    <td>
                      <strong
                        className="ce-ellipsis"
                        title={titleOf(all, m.kind)}
                      >
                        {titleOf(all, m.kind)}
                      </strong>
                    </td>
                    <td>
                      <code className="ce-full-route" title={m.path}>
                        {m.path === wildcard ? (
                          "/*  全站"
                        ) : m.path.startsWith(prefix) ? (
                          <>
                            {prefix}
                            <wbr />
                            <b>{m.path.slice(prefix.length)}</b>
                          </>
                        ) : (
                          m.path
                        )}
                      </code>
                    </td>
                    <td>
                      {m.fault ? (
                        <Status tone="danger">未运行</Status>
                      ) : (
                        <span
                          title={m.auto?.signals.map(triggerTitle).join("、")}
                        >
                          <Status tone={m.auto ? "warning" : "success"}>
                            {m.auto
                              ? "封禁 " + duration(m.auto.minutes)
                              : "仅记录"}
                          </Status>
                        </span>
                      )}
                    </td>
                    <td>
                      {num(v?.count)} /{" "}
                      <b className={v?.important ? "ce-warn" : ""}>
                        {num(v?.important)}
                      </b>
                    </td>
                    <td>{v?.last ? date(v.last.time) : "尚未触发"}</td>
                    <td>
                      <div className="ce-line">
                        <button
                          className="ce-link"
                          aria-label={"验证 " + m.path}
                        >
                          {selected === m.path ? "收起" : "验证与设置"}
                        </button>
                        {admin &&
                          (m.path !== wildcard ? (
                            <button
                              className="ce-muted"
                              onClick={(e) => {
                                e.stopPropagation();
                                task.clear();
                                edit(m);
                              }}
                            >
                              卸载
                            </button>
                          ) : (
                            <a className="ce-link" href="#site">
                              接入管理
                            </a>
                          ))}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Panel>
      {expanded && (
        <>
          <Panel
            title={
              <>
                cURL 验证 <small>{titleOf(all, currentMount.kind)}</small>
              </>
            }
            icon={<Terminal />}
            actions={
              <>
                {admin && currentMount.bundle && (
                  <Button size="sm" variant="outline" asChild>
                    <a
                      href={
                        "#trap/deploy?setup=" +
                        encodeURIComponent(currentMount.kind)
                      }
                    >
                      调整部署
                    </a>
                  </Button>
                )}
                {options.length > 1 && (
                  <NativeSelect
                    aria-label="验证地址"
                    value={label}
                    onChange={(e) => pick(e.target.value)}
                  >
                    {options.map((t) => (
                      <option key={t.label} value={t.label}>
                        {t.label}
                      </option>
                    ))}
                  </NativeSelect>
                )}
                {url && (
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => copy(url, "URL")}
                  >
                    <Link2 />
                    复制 URL
                  </Button>
                )}
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => copy(command, "cURL 命令")}
                >
                  <ClipboardCopy />
                  复制 cURL
                </Button>
              </>
            }
          >
            <Note error={currentMount.fault} />
            {methods.length > 1 && (
              <div
                className="ce-line ce-verification-paths"
                role="group"
                aria-label="验证入口"
              >
                <small>验证入口</small>
                {methods.map((option, i) => (
                  <Button
                    variant={verify === option ? "default" : "outline"}
                    size="sm"
                    key={i}
                    aria-pressed={verify === option}
                    onClick={() => setTarget(i)}
                  >
                    {option.channel}
                  </Button>
                ))}
              </div>
            )}
            <pre className="ce-trap-wire ce-curl" aria-live="polite">
              {command}
            </pre>
            {!template?.bundle && (
              <div className="ce-line">
                <Status tone="success">
                  预期 {template?.preview.code || "—"}
                </Status>
                <code className="ce-command-hint">
                  {template?.preview.reply || "无响应正文"}
                </code>
              </div>
            )}
            <div className="ce-line">
              <Status tone={url ? "info" : "warning"}>
                {url ? "网站访问" : "仅限 Edge 本机"}
              </Status>
              {methods.length === 1 && template?.bundle && (
                <small>{verify.channel}</small>
              )}
              <small>
                {template?.bundle
                  ? verify.message
                  : "每次验证会新增一条捕获记录。"}
              </small>
              <span className="ce-spacer" />
              <a
                className="ce-line ce-link"
                href={
                  "#trap/sessions?mount=" +
                  encodeURIComponent(currentMount.path)
                }
              >
                查看捕获记录
                <ArrowRight size={14} />
              </a>
            </div>
            <div className="ce-line ce-receipt">
              <strong>最近触发</strong>
              {last ? (
                <>
                  <time>{date(last.time)}</time>
                  <code className="ce-ip">{last.ip}</code>
                  <Status tone={last.code === 200 ? "success" : "neutral"}>
                    {last.method} · HTTP {last.code}
                  </Status>
                </>
              ) : (
                <small>等待首次访问</small>
              )}
              <span className="ce-spacer" />
              <Button variant="ghost" size="sm" onClick={refresh}>
                <RefreshCw />
                刷新结果
              </Button>
            </div>
          </Panel>
          <MountedPolicy
            key={JSON.stringify(currentMount)}
            mount={currentMount}
            template={template}
          />
        </>
      )}
      {remove && (
        <WorkspaceModal
          title="卸载蜜罐"
          description={titleOf(all, remove.kind) + " · " + remove.path}
          onClose={() => {
            if (!task.busy) edit(undefined);
          }}
        >
          <div className="ce-stack fb-density">
            <p>
              {trap
                ? "该路径将恢复独立蜜罐的默认响应。"
                : "该路径将交还原站处理。"}
              已有捕获记录继续保留。
            </p>
            <Note error={task.error} />
            <div className="ce-line ce-form-end">
              <Button
                variant="outline"
                onClick={() => edit(undefined)}
                disabled={task.busy}
              >
                取消
              </Button>
              <Button
                variant="destructive"
                onClick={unmount}
                disabled={task.busy}
              >
                <Unplug />
                确认卸载
              </Button>
            </div>
          </div>
        </WorkspaceModal>
      )}
    </>
  );
}
