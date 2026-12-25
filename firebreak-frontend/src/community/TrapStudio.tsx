import { useError } from "./useError";
import { diagnostic } from "@/i18n/diagnostics";
import { MessageError, locale, msg, perLocale } from "@/i18n";
import { useEffect, useRef, useState } from "react";
import {
  BookOpen,
  Bot,
  CheckCircle2,
  ClipboardCopy,
  Download,
  FileArchive,
  FileCode2,
  FilePlus,
  FlaskConical,
  FolderOpen,
  PackageCheck,
  Trash2,
  Upload,
} from "lucide-react";
import {
  Button,
  Input,
  NativeSelect,
  Panel,
  Status,
} from "@/components/density";
import { inspectHoneypotPackage, shortPackageHash } from "@/honeypot-package";
import authoringEN from "../../docs/honeypot-ai-authoring.en.md?raw";
import developmentEN from "../../docs/honeypot-development.en.md?raw";
import authoring from "../../docs/honeypot-ai-authoring.md?raw";
import development from "../../docs/honeypot-development.md?raw";
import { api } from "./api";
import { Note, useEdge, useTask } from "./ui";
import { templateName, type Pack } from "./traps";

const skill = perLocale(() =>
  [
    "---",
    "name: firebreak-honeypot-authoring",
    "description: Build and verify local FireBreak Yak honeypot archives using synthetic examples.",
    "---",
    "",
    locale() === "en" ? authoringEN : authoring,
    "",
    msg("## 社区版交付"),
    msg(
      "目标为单网站。仅使用合成样本和无表单页面，禁止外部请求和采集真实凭据。通过 report 上报 kind、notes 和标量 fields，标明行为、资源和前一步。公开投放点只签发链接。不要自行安装、信任脚本或修改站点。提供 ZIP 后由本机管理员在「诱导蜜罐 → 部署管理」核对。",
    ),
  ].join("\n"),
);
function save(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob),
    a = document.createElement("a");
  a.download = name;
  a.href = url;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 3000);
}
function Guide({ full = false }: { full?: boolean }) {
  const { ask, toast } = useEdge();
  const [doc, show] = useState(full ? "ai" : "");
  const docs: Record<string, string> = {
    ai: locale() === "en" ? authoringEN : authoring,
    skill: skill(),
    manual: locale() === "en" ? developmentEN : development,
  };
  return (
    <Panel
      title={msg("AI 编写与接口约定")}
      icon={<BookOpen />}
      actions={<small>firebreak.honeypot.v1</small>}
    >
      <div className="ce-kit-tools">
        <Button
          variant="outline"
          size="sm"
          onClick={() => show(doc === "manual" ? "" : "manual")}
        >
          {msg("开发手册")}
        </Button>
        <Button
          variant="outline"
          size="sm"
          onClick={() => show(doc === "ai" ? "" : "ai")}
        >
          {msg("AI 编写教程")}
        </Button>
        <Button
          variant="outline"
          size="sm"
          onClick={() => show(doc === "skill" ? "" : "skill")}
        >
          SKILL.md
        </Button>
        <Button
          variant="outline"
          size="sm"
          onClick={() =>
            ask(
              msg(
                "请帮我设计 FireBreak 单站点蜜罐。先询问我要模拟的业务场景，再给出开发建议。仅使用合成数据。\n",
              ) + skill(),
            )
          }
        >
          <Bot />
          {msg("请 AI 协助")}
        </Button>
      </div>
      <div className="ce-contract">
        <code>honeypotEntry(token, ctx)</code>
        <span>
          {msg("返回带令牌的同站入口，宿主写入 HTML 注释或 Header。")}
        </span>
        <code>honeypotRouter(token, req, w, report, ctx)</code>
        <span>{msg("路由请求，通过 w 返回内容，用 report 记录线索。")}</span>
        <code>report(&#123;kind, notes, fields&#125;)</code>
        <span>
          {msg(
            "每次最多 8 条。用 notes 说明行为，fields 可带 16 个标量。异常行为、认证尝试和 severity 为 high 或 critical 的事件进入重点线索。",
          )}
        </span>
        <code>ctx.Asset · ctx.Session · ctx.SetSession</code>
        <span>{msg("读取已登记的资源，串联多次访问。")}</span>
      </div>
      <pre className="ce-trap-wire">
        {msg(
          'report({"kind":"anomaly","notes":"探测受限目录","fields":{"endpoint":req["path"],"prev_stage":ctx.Session("stage")}})',
        )}
      </pre>
      {doc && (
        <>
          <div className="ce-line">
            <b>
              {doc === "manual"
                ? msg("开发手册")
                : doc === "skill"
                  ? "SKILL.md"
                  : msg("AI 编写教程")}
            </b>
            <span className="ce-spacer" />
            <Button
              size="sm"
              variant="ghost"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(docs[doc]);
                  toast(msg("已复制文档"));
                } catch {
                  toast(msg("请选中文本手动复制"));
                }
              }}
            >
              <ClipboardCopy />
              {msg("复制")}
            </Button>
            <Button
              size="sm"
              variant="ghost"
              onClick={() =>
                save(
                  new Blob([docs[doc]], { type: "text/markdown" }),
                  doc === "skill"
                    ? "SKILL.md"
                    : doc === "ai"
                      ? "honeypot-ai-authoring.md"
                      : "honeypot-development.md",
                )
              }
            >
              <Download />
              {msg("下载")}
            </Button>
          </div>
          <pre className="ce-guide-text">{docs[doc]}</pre>
        </>
      )}
    </Panel>
  );
}
type Tree = Map<string, Uint8Array>;
type Inspection = { package: Pack; scriptHash: string; trusted: boolean };
type Validation = {
  valid: boolean;
  runtime:
    | { pass: boolean; name: string; status?: number; detail?: string }[]
    | null;
  errors: { code: string; message: string }[] | null;
};
const encode = (v: string) => new TextEncoder().encode(v);
function asText(bytes: Uint8Array) {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}
async function build(tree: Tree) {
  const { ZipWriter, BlobWriter, Uint8ArrayReader } = await import(
    "@zip.js/zip.js"
  );
  const zip = new ZipWriter(new BlobWriter("application/zip"), {
    level: 0,
    useWebWorkers: false,
  });
  for (const [path, data] of tree)
    await zip.add(path, new Uint8ArrayReader(data));
  return new File([await zip.close()], "custom.zip", {
    type: "application/zip",
  });
}
function duplicate(tree: Tree) {
  const copy = new Map(tree);
  const m = JSON.parse(asText(copy.get("meta.json")!)!);
  const id = "local-" + crypto.randomUUID().slice(0, 8);
  m.id = id;
  m.name += msg(" 副本");
  m.router.basePath = "/.well-known/fb-" + id;
  m.decoys?.forEach((v: { path: string }, i: number) => {
    v.path = "/.well-known/" + id + "-" + i + ".txt";
  });
  copy.set("meta.json", encode(JSON.stringify(m, null, 2) + "\n"));
  return copy;
}
// This is an alternate editor for meta.json, never a second manifest.
function ManifestFields({
  tree,
  edit,
  busy,
}: {
  tree: Tree;
  edit: (tree: Tree) => void;
  busy: boolean;
}) {
  const raw = asText(tree.get("meta.json")!);
  let spec;
  try {
    spec = JSON.parse(raw || "");
  } catch {
    return null;
  }
  if (
    !spec?.entry ||
    !spec?.router ||
    typeof spec.entry !== "object" ||
    typeof spec.router !== "object"
  )
    return null;
  const update = (key: string, value: string) => {
    const [group, field] = key.split(".");
    if (!field) spec[group] = value;
    else spec[group][field] = value;
    if (key === "entry.mode") {
      spec.entry.headerName =
        value === "header" ? spec.entry.headerName || "X-Gateway-Diag" : "";
      if (value === "html-comment") spec.entry.injectOn = "html";
    }
    edit(
      new Map(tree).set(
        "meta.json",
        encode(JSON.stringify(spec, null, 2) + "\n"),
      ),
    );
  };
  const input = (key: string, label: string, v: unknown) => (
    <label>
      {label}
      <Input
        disabled={busy}
        value={typeof v === "string" ? v : ""}
        onChange={(e) => update(key, e.target.value)}
      />
    </label>
  );
  return (
    <details className="ce-manifest">
      <summary>
        {msg("快速设置包属性 ")}
        <small>{msg("同步写入 meta.json")}</small>
      </summary>
      <div className="ce-manifest-grid">
        {input("name", msg("蜜罐名称"), spec.name)}
        {input("id", msg("包 ID"), spec.id)}
        {input("version", msg("版本"), spec.version)}
        {input("router.basePath", msg("路由前缀"), spec.router.basePath)}
        {input("entry.pathScope", msg("响应路径"), spec.entry.pathScope)}
        <label>
          {msg("匹配方式")}
          <NativeSelect
            disabled={busy}
            value={spec.entry.match || "prefix"}
            onChange={(e) => update("entry.match", e.target.value)}
          >
            <option value="prefix">{msg("路径前缀")}</option>
            <option value="exact">{msg("精确匹配")}</option>
          </NativeSelect>
        </label>
        <label>
          {msg("默认入口")}
          <NativeSelect
            disabled={busy}
            value={spec.entry.mode}
            onChange={(e) => update("entry.mode", e.target.value)}
          >
            <option value="html-comment">{msg("HTML 注释")}</option>
            <option value="header">{msg("响应头 Header")}</option>
          </NativeSelect>
        </label>
        {spec.entry.mode === "header" && (
          <>
            {input(
              "entry.headerName",
              msg("响应头名称"),
              spec.entry.headerName,
            )}
            <label>
              {msg("响应类型")}
              <NativeSelect
                disabled={busy}
                value={spec.entry.injectOn || "html"}
                onChange={(e) => update("entry.injectOn", e.target.value)}
              >
                <option value="html">{msg("仅 HTML")}</option>
                <option value="all2xx">{msg("2xx 响应")}</option>
              </NativeSelect>
            </label>
          </>
        )}
      </div>
    </details>
  );
}
export function PackageStudio({
  params,
  all,
  refresh,
}: {
  params: URLSearchParams;
  all: Pack[];
  refresh: () => void;
}) {
  const { toast, s } = useEdge();
  const id = params.get("studio") || "guide";
  const source = all.find((x) => x.id === id);
  const task = useTask();
  const [file, hold] = useState<File>();
  const [tree, write] = useState<Tree>();
  const [inspect, show] = useState<Inspection>();
  const [validation, result] = useState<Validation>();
  const [selected, pick] = useState("meta.json");
  const [loading, pending] = useState(false),
    [error, fail] = useError();
  const [newPath, type] = useState("");
  const generation = useRef(0);
  const upload = useRef<HTMLInputElement>(null);
  const bundled = inspect?.package;
  const existing = all.find((p) => p.id === bundled?.id);
  const inUse = s.mounts?.some((m) => m.kind === existing?.id);
  const identical = existing && existing.bundle.hash === bundled?.bundle.hash;
  const bytes = tree?.get(selected);
  const text = bytes && selected !== "honeypot.yakc" ? asText(bytes) : null;
  function edit(next: Tree) {
    write(next);
    result(undefined);
    show(undefined);
    hold(undefined);
    task.clear();
    fail("");
  }
  async function check(f: File) {
    let entries: Tree | undefined;
    const info = await inspectHoneypotPackage(f, (v) => (entries = new Map(v)));
    const detail = await api<Inspection>("package?action=inspect", f);
    if (detail.package.bundle.hash !== info.hash)
      throw new MessageError("本地与网关解析的包指纹不一致，请重新打包");
    return { tree: entries!, detail };
  }
  async function load(input: File | Pack) {
    const seq = ++generation.current;
    pending(true);
    fail("");
    task.clear();
    try {
      const f =
        input instanceof File
          ? input
          : new File(
              [
                await api<Blob>(
                  "package?" +
                    new URLSearchParams({
                      id: input.id,
                      hash: input.bundle.hash,
                    }),
                ),
              ],
              input.id.slice(4) + ".zip",
              { type: "application/zip" },
            );
      const x = await check(f);
      if (seq !== generation.current) return;
      if (
        !(input instanceof File) &&
        input.bundle.hash !== x.detail.package.bundle.hash
      )
        throw new MessageError("安装包已变化，请刷新");
      write(x.tree);
      hold(f);
      show(x.detail);
      result(undefined);
      pick("meta.json");
    } catch (e) {
      if (seq === generation.current) fail(e);
    } finally {
      if (seq === generation.current) pending(false);
    }
  }
  useEffect(() => {
    if (source) void load(source);
    return () => {
      generation.current++;
    };
  }, [source?.id, source?.bundle.hash]);
  function doValidate(install = false) {
    if (!tree) return;
    void task.run(async () => {
      const f = file || (await build(tree));
      const detail = inspect?.trusted ? inspect : (await check(f)).detail;
      show(detail);
      hold(f);
      if (!detail.trusted) return;
      const q = new URLSearchParams({
        action: install ? "install" : "validate",
        hash: detail.package.bundle.hash,
        previous: existing?.bundle.hash || "",
      });
      const report = await api<Validation>("package?" + q, f);
      result(report);
      if (install && report.valid) {
        refresh();
        toast(msg("已安装 ") + detail.package.name + msg("，尚未挂载"));
        location.hash = "trap/deploy";
      }
    });
  }
  function asset(add: boolean) {
    if (!tree) return;
    void task.run(async () => {
      const next = new Map(tree);
      const name = add ? "assets/" + newPath.trim() : selected;
      if (
        add &&
        (!/^assets\/[a-zA-Z0-9_./-]+\.(html?|js|css|json|txt|md|xml)$/i.test(
          name,
        ) ||
          name.includes("..") ||
          name.includes("//") ||
          next.has(name))
      )
        throw new MessageError("请填写不重复的资源文件名，如 index.html");
      const meta = JSON.parse(asText(next.get("meta.json")!)!);
      if (add) next.set(name, encode(""));
      else next.delete(name);
      meta.assets = [...next.keys()].filter((x) => x.startsWith("assets/"));
      next.set("meta.json", encode(JSON.stringify(meta, null, 2) + "\n"));
      edit(next);
      pick(add ? name : "meta.json");
      type("");
    });
  }
  const busy = task.busy || loading;
  const canInstall =
    validation?.valid && !identical && !existing?.builtin && !inUse;
  return (
    <>
      <Panel
        title={
          (bundled && templateName(bundled)) ||
          (tree ? msg("自定义蜜罐包") : msg("蜜罐开发套件"))
        }
        icon={<FileArchive />}
        actions={
          <div className="ce-line">
            {tree && (
              <Button
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() =>
                  void task.run(async () => {
                    save(
                      file || (await build(tree)),
                      (bundled?.id.slice(4) || "custom") + ".zip",
                    );
                  })
                }
              >
                <Download />
                {msg("下载 ZIP")}
              </Button>
            )}
            <Button
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => upload.current?.click()}
            >
              <Upload />
              {msg("选择 ZIP")}
            </Button>
          </div>
        }
      >
        <input
          ref={upload}
          type="file"
          hidden
          accept=".zip,.fbh"
          aria-label={msg("选择蜜罐安装包")}
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) void load(f);
            e.target.value = "";
          }}
        />
        {!tree && !loading && (
          <div className="ce-stack">
            <button
              className="ce-upload-pack"
              onClick={() => upload.current?.click()}
              onDrop={(e) => {
                e.preventDefault();
                const f = e.dataTransfer.files[0];
                if (f && !busy) void load(f);
              }}
              onDragOver={(e) => e.preventDefault()}
            >
              <FolderOpen />
              <b>{msg("拖入蜜罐包，或点击选择文件")}</b>
              <small>
                {msg(
                  "ZIP / FBH · 最大 8 MiB · 上传后先检查文件与接口，再验证剧本",
                )}
              </small>
            </button>
            <div className="ce-line">
              <small>{msg("从内置包开始")}</small>
              {all
                .filter((x) => x.builtin)
                .map((x) => (
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    key={x.id}
                    onClick={() => void load(x)}
                  >
                    {templateName(x)}
                  </Button>
                ))}
            </div>
          </div>
        )}
        {loading && <small>{msg("正在读取安装包…")}</small>}
        <Note error={error || task.error} />
        {tree && (
          <>
            <div className="ce-line">
              {bundled ? (
                <>
                  <Status tone="info">v{bundled.bundle.version}</Status>
                  <code title={bundled.bundle.hash}>
                    {shortPackageHash(bundled.bundle.hash)}
                  </code>
                  <small>
                    {tree.size}
                    {msg(" 个文件 · ")}
                    {bundled.bundle.tests}
                    {msg(" 个包内用例")}
                  </small>
                </>
              ) : (
                <Status tone="warning">{msg("已编辑 · 等待校验")}</Status>
              )}
              <span className="ce-spacer" />
              <Button
                variant="outline"
                size="sm"
                disabled={busy}
                onClick={() =>
                  void task.run(async () => {
                    edit(duplicate(tree));
                    pick("meta.json");
                  })
                }
              >
                <FilePlus />
                {msg("另存副本")}
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={busy}
                onClick={() => doValidate()}
              >
                <FlaskConical />
                {busy ? msg("校验中…") : msg("验证剧本")}
              </Button>
              {!identical && (
                <Button
                  disabled={busy || !canInstall}
                  size="sm"
                  onClick={() => doValidate(true)}
                >
                  <PackageCheck />
                  {existing ? msg("更新本机包") : msg("安装到本机")}
                </Button>
              )}
            </div>
            <ManifestFields tree={tree} edit={edit} busy={busy} />
            <div className="ce-pack-editor">
              <div className="ce-files">
                {[...tree.keys()]
                  .sort((a, b) =>
                    a.startsWith("assets/") === b.startsWith("assets/")
                      ? a.localeCompare(b)
                      : a.startsWith("assets/")
                        ? 1
                        : -1,
                  )
                  .map((v) => (
                    <button
                      key={v}
                      title={v}
                      aria-pressed={selected === v}
                      onClick={() => pick(v)}
                    >
                      <FileCode2 />
                      <span className="ce-ellipsis">{v}</span>
                    </button>
                  ))}
                <div className="ce-line">
                  <Input
                    aria-label={msg("新资源文件名")}
                    value={newPath}
                    placeholder="index.html"
                    onChange={(e) => type(e.target.value)}
                  />
                  <Button
                    size="icon-sm"
                    variant="outline"
                    aria-label={msg("添加资源")}
                    disabled={busy || !newPath.trim()}
                    onClick={() => asset(true)}
                  >
                    <FilePlus />
                  </Button>
                </div>
              </div>
              <div className="ce-code-area">
                <div className="ce-line">
                  <code>{selected}</code>
                  <small>{bytes?.length} B</small>
                  <span className="ce-spacer" />
                  {selected.startsWith("assets/") && (
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      aria-label={msg("移除资源")}
                      disabled={busy}
                      onClick={() => asset(false)}
                    >
                      <Trash2 />
                    </Button>
                  )}
                </div>
                {text !== null ? (
                  <textarea
                    key={selected}
                    value={text}
                    disabled={busy}
                    spellCheck={false}
                    aria-label={msg("编辑 ") + selected}
                    onChange={(e) =>
                      edit(new Map(tree).set(selected, encode(e.target.value)))
                    }
                  />
                ) : (
                  <Note>{msg("二进制资源保留原始字节，仅支持导出。")}</Note>
                )}
              </div>
            </div>
            <small>
              {existing?.builtin
                ? msg("内置包只读，点击「另存副本」会生成独立的 ID 与路径。")
                : inUse
                  ? msg("此版本正在使用，请先卸载或另存副本。")
                  : existing
                    ? msg("更新同一 ID 将替换本机现有版本。")
                    : msg(
                        "修改 meta.json 可设置路径、Header、令牌与测试用例。修改内容后请重新验证。",
                      )}
            </small>
            {inspect && !inspect.trusted && (
              <div className="ce-pack-note">
                <b>{msg("新脚本尚未获得本机信任")}</b>
                <p>
                  {msg(
                    "请先审阅 Yak 代码。确认可信后，将以下脚本 SHA-256 单独写入 Edge 数据目录下的 ",
                  )}
                  <code>trusted-honeypots.sha256</code>
                  {msg(
                    "，然后重新验证。每行一个指纹，未信任时仅能查看、编辑与导出。",
                  )}
                </p>
                <code>{inspect.scriptHash}</code>
              </div>
            )}
            {validation && (
              <div className="ce-stack">
                <div className="ce-line">
                  <Status tone={validation.valid ? "success" : "danger"}>
                    {validation.valid ? msg("验证通过") : msg("验证失败")}
                  </Status>
                  <small>
                    {msg("运行时检查")}{" "}
                    {validation.runtime?.filter((v) => v.pass).length || 0} /{" "}
                    {validation.runtime?.length || 0}
                  </small>
                </div>
                {validation.errors?.map((e, i) => (
                  <Note
                    key={i}
                    error={e.code + " · " + diagnostic(e.message)}
                  />
                ))}
                <div className="ce-pack-tags">
                  {validation.runtime?.map((r, i) => (
                    <span
                      key={i}
                      title={r.detail && diagnostic(r.detail)}
                      className={r.pass ? "" : "ce-warn"}
                    >
                      {r.pass ? <CheckCircle2 size={13} /> : "× "}
                      {r.name}
                      {!r.pass ? " · " + diagnostic(r.detail || "") : ""}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </>
        )}
      </Panel>
      <Guide full={id === "guide" && !tree} />
    </>
  );
}
