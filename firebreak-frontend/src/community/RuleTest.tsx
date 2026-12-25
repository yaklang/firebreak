import { msg, perLocale } from "@/i18n";
import { useEffect, useRef, useState } from "react";
import { Copy, FlaskConical, Play } from "lucide-react";
import { Button, Status } from "@/components/density";
import { api, num } from "./api";
import { Note, useEdge, useTask } from "./ui";

type Result = {
  id: string;
  matched: boolean;
  method: string;
  micros: number;
  bytes: number;
  count: number;
  response: boolean;
  frequency: boolean;
  transforms: string[] | null;
  clauses: { part: string; type: string; start: number; end: number }[] | null;
};

const guide = perLocale(() =>
  msg(
    "为 FireBreak CE 编写一条范围明确的止血检测规则。只输出一个 firebreak-tpl/v1 YAML 文档，不要使用 Markdown 或额外的 JSON 包装。\n1. id 使用独立的本机标识，最长 96 字节，不用 secvec- 前缀。meta 中写明中文 name、description、severity 和 priority。\n2. 用 request.methods 限定必要的 HTTP 方法。request.matchers 是列表，每项指定 part 和 type。仅检查必要的 path、query 或 body，精确匹配优先。type 为 word 时用 words 列表，为 regex 时用 regex 列表。多条件同时满足用 matchers-condition: and。\n3. 默认保持 mitigation.action 和 mode 均为 observe。用 YAML 注释解释匹配依据、可能的误报和应当放行的业务场景。不要嵌入凭据或真实报文。\n4. 以注释附上两个使用 local.test 的无害 HTTP 请求示例，分别说明预期命中和未命中。",
  ),
);

export function Authoring({
  source,
  example,
}: {
  source: string;
  example: string;
}) {
  const { toast } = useEdge();
  const copy = (value: string, what: string) =>
    void navigator.clipboard.writeText(value).then(
      () => toast(msg("已复制{0}", what)),
      () => toast(msg("复制失败，请手动选择文本")),
    );
  return (
    <>
      <div className="ce-line ce-rule-title">
        <strong>FireTpl · YAML</strong>
        <span className="ce-spacer" />
        <Button
          size="sm"
          variant="ghost"
          onClick={() => copy(source, msg("规则 YAML"))}
          disabled={!source.trim()}
        >
          <Copy />
          {msg("复制 YAML")}
        </Button>
        <Button
          size="sm"
          variant="outline"
          title={msg("复制编写规范和当前 YAML，不包含测试报文")}
          onClick={() =>
            copy(
              guide() +
                msg("\n\n参考 YAML\n") +
                (source.trim() || example) +
                msg("\n\n具体需求\n"),
              msg("AI 编写说明和 YAML"),
            )
          }
        >
          <Copy />
          {msg("复制给 AI")}
        </Button>
      </div>
      <details className="ce-guide ce-rule-guide">
        <summary>{msg("AI 编写规范")}</summary>
        <p>{guide()}</p>
        <small>
          {msg(
            "复制内容只含规范和编辑区的规则。请检查后自行粘贴给 AI，返回的 YAML 可直接贴回编辑区。",
          )}
        </small>
      </details>
    </>
  );
}

export function RuleTest({
  id,
  source,
  example,
  quick,
}: {
  id?: string;
  source?: string;
  example: string;
  quick?: boolean;
}) {
  const [input, edit] = useState(""),
    [result, show] = useState<Result>();
  const task = useTask(),
    editor = useRef<HTMLTextAreaElement>(null);
  const version = useRef(0);
  useEffect(() => {
    version.current++;
    show(undefined);
    task.clear();
  }, [source, input, id]);
  useEffect(() => {
    if (quick) editor.current?.focus();
  }, [quick]);
  const check = () =>
    void task.run(async () => {
      const key = version.current;
      show(undefined);
      const r = await api<Result>("rule-test", { id, source, input });
      if (version.current === key) show(r);
    });
  const pending = result?.matched && (result.frequency || result.response);
  return (
    <section aria-label={msg("快速测试")} className="ce-stack ce-rule-test">
      <div className="ce-line ce-rule-title">
        <FlaskConical size={16} />
        <strong>{msg("快速测试")}</strong>
        <span className="ce-spacer" />
        <Button
          size="sm"
          variant="ghost"
          disabled={task.busy}
          onClick={() => edit(example)}
        >
          {msg("填入示例")}
        </Button>
      </div>
      <label htmlFor="ce-request-packet">
        {msg("HTTP 请求报文 · Request Packet")}
      </label>
      <textarea
        ref={editor}
        id="ce-request-packet"
        className="ce-code"
        placeholder={example}
        spellCheck={false}
        disabled={task.busy}
        value={input}
        onChange={(e) => edit(e.target.value)}
      />
      <div className="ce-line">
        <Button
          onClick={check}
          disabled={
            task.busy ||
            !input.trim() ||
            (source !== undefined && !source.trim())
          }
        >
          <Play />
          {task.busy ? msg("测试中…") : msg("测试命中")}
        </Button>
        <Button
          variant="ghost"
          disabled={!input || task.busy}
          onClick={() => edit("")}
        >
          {msg("清空")}
        </Button>
        <small className="ce-spacer">
          {num(new TextEncoder().encode(input).length)} B / 128 KiB
        </small>
      </div>
      <Note error={task.error} />
      {result ? (
        <div className="ce-rule-result" role="status">
          <div className="ce-line">
            <Status
              tone={
                pending ? "warning" : result.matched ? "success" : "neutral"
              }
            >
              {pending
                ? msg("请求条件满足")
                : result.matched
                  ? msg("规则命中")
                  : msg("未命中")}
            </Status>
            <small className="ce-spacer">
              {result.method} · {num(result.bytes)}
              {msg(" B · 匹配")} {num(result.micros)} μs
            </small>
          </div>
          {result.matched ? (
            <p>
              {result.id}
              {msg(" · 满足 ")}
              {msg("{0} 个匹配条件", result.count)}
            </p>
          ) : (
            <p>{msg("请求未满足这条规则。请核对方法、路径和匹配字段。")}</p>
          )}
          {result.clauses?.map((v, i) => (
            <div className="ce-line" key={i}>
              <code>{v.part || "request"}</code>
              <span>{v.type}</span>
              {v.start >= 0 && v.end > v.start && (
                <small>
                  {msg("字段内 [")}
                  {v.start}, {v.end})
                </small>
              )}
            </div>
          ))}
          {!!result.transforms?.length && (
            <small>
              {msg("转换顺序 ")}
              {result.transforms.join(" → ")}
            </small>
          )}
          {pending && (
            <Note>
              {msg("还需验证")}
              {[
                result.response && msg("响应内容"),
                result.frequency && msg("频度阈值"),
              ]
                .filter(Boolean)
                .join(msg("和"))}
              {msg("，单个请求无法判定完整规则命中。")}
            </Note>
          )}
        </div>
      ) : (
        <small>
          {msg("仅在本机测试")}
          {source !== undefined ? msg("当前 YAML 草稿") : msg("所选规则")}
          {msg("。不发起网络请求，不保存报文，不改变生效策略。")}
        </small>
      )}
    </section>
  );
}
