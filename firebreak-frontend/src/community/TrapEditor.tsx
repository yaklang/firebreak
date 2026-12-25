import { MessageError, msg } from "@/i18n";
import { useRef, useState } from "react";
import {
  ArrowLeft,
  BookOpen,
  Copy,
  Download,
  FileCode2,
  Maximize2,
  Minimize2,
  Save,
  Upload,
} from "lucide-react";
import { Button, Input, Panel, Status } from "@/components/density";
import { api } from "./api";
import { templateName, type Template } from "./traps";
import { Trial } from "./TrapPolicy";
import { Note, useTask } from "./ui";

export function TrapEditor({
  template,
  mode,
  done,
  close,
  copy,
}: {
  template: Template;
  mode: "edit" | "view" | "copy" | "new";
  done: (id: string) => void;
  close: () => void;
  copy: () => void;
}) {
  const creating = mode === "new" || mode === "copy";
  const locked = mode === "view";
  const [name, rename] = useState(
    mode === "new" ? "" : template.name + (mode === "copy" ? msg(" 副本") : ""),
  );
  const [description, describe] = useState(
    mode === "new" ? "" : template.description,
  );
  const [source, write] = useState(template.source || "");
  const upload = useRef<HTMLInputElement>(null);
  const gutter = useRef<HTMLPreElement>(null);
  const [wide, expand] = useState(false);
  const lineCount = source.split("\n").length;
  const task = useTask();
  const size = new TextEncoder().encode(source).length;
  const change = (v: string) => {
    task.clear();
    write(v);
  };
  function loadFile(file?: File) {
    if (!file) return;
    void task.run(async () => {
      if (!file.name.toLowerCase().endsWith(".yak") || file.size > 16384)
        throw new MessageError("请使用 16 KiB 以内的 .yak 文本文件");
      const value = new TextDecoder("utf-8", { fatal: true }).decode(
        await file.arrayBuffer(),
      );
      write(value);
      if (!name) rename(file.name.slice(0, -4).slice(0, 28));
    });
  }
  function download() {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(
      new Blob([source], { type: "text/plain;charset=utf-8" }),
    );
    a.download = "honeypot.yak";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  function save() {
    void task.run(async () => {
      const result = await api<{ id: string }>("trap", {
        action: "save",
        id: creating ? undefined : template.id,
        revision: creating ? 0 : template.revision,
        name,
        description,
        source,
        confirm: true,
      });
      done(result.id);
    });
  }
  return (
    <>
      <div className="ce-line ce-yak-toolbar">
        <Button variant="ghost" size="sm" onClick={close} disabled={task.busy}>
          <ArrowLeft />
          {msg("返回列表")}
        </Button>
        <strong>
          {locked
            ? templateName(template)
            : creating
              ? msg("新建自定义蜜罐")
              : msg("编辑自定义蜜罐")}
        </strong>
        <Status tone="info">Yak</Status>
        <span className="ce-spacer" />
        {locked ? (
          <Button onClick={copy}>
            <Copy />
            {msg("复制为自定义")}
          </Button>
        ) : (
          <Button
            onClick={save}
            disabled={
              task.busy || !name.trim() || !source.trim() || size > 16384
            }
          >
            <Save />
            {msg("校验并保存")}
          </Button>
        )}
      </div>
      <div className={"ce-yak-grid" + (wide ? " ce-yak-wide" : "")}>
        <Panel
          icon={<FileCode2 />}
          title="honeypot.yak"
          actions={
            <>
              {!locked && (
                <>
                  <input
                    type="file"
                    hidden
                    accept=".yak"
                    aria-label={msg("加载 Yak 文件")}
                    ref={upload}
                    onChange={(e) => {
                      loadFile(e.target.files?.[0]);
                      e.target.value = "";
                    }}
                  />
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => upload.current?.click()}
                    disabled={task.busy}
                  >
                    <Upload />
                    {msg("导入")}
                  </Button>
                </>
              )}
              <Button variant="ghost" size="sm" onClick={download}>
                <Download />
                {msg("导出")}
              </Button>
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label={wide ? msg("并排编辑") : msg("全宽编辑")}
                title={wide ? msg("并排编辑") : msg("全宽编辑")}
                onClick={() => expand(!wide)}
              >
                {wide ? <Minimize2 /> : <Maximize2 />}
              </Button>
            </>
          }
        >
          {!locked && (
            <div className="ce-yak-names">
              <label>
                {msg("蜜罐名称")}
                <Input
                  maxLength={28}
                  autoFocus
                  placeholder={msg("例如，构建状态预览")}
                  value={name}
                  onChange={(e) => rename(e.target.value)}
                />
              </label>
              <label>
                {msg("用途说明")}
                <Input
                  maxLength={120}
                  placeholder={msg("简述识别的访问行为")}
                  value={description}
                  onChange={(e) => describe(e.target.value)}
                />
              </label>
            </div>
          )}
          <div className="ce-editor-frame">
            <pre ref={gutter} aria-hidden="true">
              {Array.from({ length: lineCount }, (_, i) => i + 1).join("\n")}
            </pre>
            <textarea
              className="ce-code ce-source"
              wrap="off"
              onScroll={(e) => {
                if (gutter.current)
                  gutter.current.scrollTop = e.currentTarget.scrollTop;
              }}
              readOnly={locked}
              aria-label={msg("Yak 蜜罐脚本")}
              spellCheck={false}
              maxLength={16384}
              autoCapitalize="off"
              value={source}
              onChange={(e) => change(e.target.value)}
            />
          </div>
          <div className="ce-footnote">
            <small>
              {locked
                ? msg("只读脚本，复制后可修改")
                : msg("保存仅更新本机脚本库，需单独挂载。")}
            </small>
            <small>{(size / 1024).toFixed(1)} / 16 KiB</small>
          </div>
          <Note error={size > 16384 ? msg("脚本超过 16 KiB") : task.error} />
        </Panel>
        <div className="ce-stack">
          <Trial source={source} />
          <Panel icon={<BookOpen />} title={msg("脚本约定")}>
            <div className="ce-script-help">
              <p>
                <code>req["method"]</code>
                {msg(" 为请求方法。")} <code>body</code>
                {msg(" 和")} <code>sensitive</code>
                {msg(" 表示有正文和检测到敏感字段。")}
              </p>
              <p>
                <code>password</code>
                {msg("、")}
                <code>token</code>
                {msg("、")}
                <code>account</code>
                {msg("、")}
                <code>authorization</code>
                {msg(" 只提供布尔值。支持 if、else、return、&&、|| 和 !。")}
              </p>
              <p>
                <code>report</code>
                {msg(
                  " 支持 credential、anomaly、custom、download、beacon，可附上 notes 和最多 16 组静态字符串 fields。异常行为、认证尝试和高风险上报可联动封禁。",
                )}
              </p>
              <p>
                <code>w.WriteHeader</code>
                {msg(" 和 ")}
                <code>w.Write</code>
                {msg(
                  " 返回状态码及 JSON 或纯文本，正文合计最多 4 KiB。每次最多 4 条报告。",
                )}
              </p>
              <p>
                {msg(
                  "单文件只定义 honeypotRouter，入口由挂载路径决定。禁用外部调用、循环、原始报文和文件访问。",
                )}
              </p>
            </div>
          </Panel>
        </div>
      </div>
    </>
  );
}
