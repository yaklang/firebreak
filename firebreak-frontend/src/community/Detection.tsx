import { categoryName } from "@/i18n/labels";
import { msg, perLocale } from "@/i18n";
import { ProtectionMode } from "./ProtectionMode";
import { Tier, Credibility } from "./Credibility";
import { useState } from "react";
import { Braces, Cpu, FileCode2, FlaskConical, Play, Plus } from "lucide-react";
import {
  Button,
  DetailDrawer,
  Input,
  Meter,
  NativeSelect,
  Pagination,
  Panel,
  Status,
  Toggle,
} from "@/components/density";
import { openRowDetail } from "@/components/DetailDrawer";
import { LiveTrace } from "@/detection/secvec/LiveTrace";
import {
  api,
  current,
  label,
  num,
  pct,
  type RuleList,
  type Rule,
  type Trial,
} from "./api";
import {
  Confirm,
  Empty,
  Heading,
  KV,
  Note,
  Switcher,
  useEdge,
  useLoad,
  useTask,
} from "./ui";
import { Miss } from "./Samples";
import { Semantic } from "./Semantic";
import { Authoring, RuleTest } from "./RuleTest";

const tabs = perLocale(() => ({
  overview: msg("语义引擎研判"),
  test: msg("WAF 测试"),
  rules: msg("止血检测规则"),
}));
export function Detection({ tab = "" }: { tab?: string }) {
  const { s, admin } = useEdge();
  const [page, query] = tab.split("?");
  const which = Object.hasOwn(tabs(), page) ? page : "overview";
  const [engine, show] = useState(false);
  const stats = s.engine?.httpObservation,
    { host, active, trap } = current(s);
  const params = new URLSearchParams(query);
  return (
    <>
      <Heading
        title={msg("SecVec 攻击检测")}
        tag={<span className="ce-label">v{s.secvecVersion}</span>}
      >
        {admin && <Miss />}
        <Button variant="outline" onClick={() => show(true)}>
          <Cpu />
          {msg("引擎状态")}
        </Button>
      </Heading>
      <Switcher
        value={which}
        items={tabs()}
        onChange={(k) => (location.hash = "secvec/" + k)}
        extra={<ProtectionMode engine />}
      >
        {which === "overview" ? (
          <Semantic
            key={host + tab}
            range={params.get("period")}
            path={params.get("path") || ""}
          />
        ) : which === "test" ? (
          <Tester />
        ) : (
          <Rules />
        )}
      </Switcher>
      {engine && (
        <DetailDrawer
          title={msg("引擎状态")}
          description={msg(
            "本机进程启动以来的累计评估。HTTP 旁路建议供复核，实际动作由网站模式和检测策略决定。",
          )}
          onClose={() => show(false)}
        >
          <KV
            items={[
              [
                msg("当前接入"),
                active
                  ? trap
                    ? msg("独立蜜罐不进入 WAF")
                    : host
                  : msg("网站未上线"),
              ],
              [msg("处置模式"), <ProtectionMode engine />],
              [msg("自定义规则"), num(s.rules) + msg(" 条已启用")],
              [msg("语义模型"), s.engine?.modelSha256 || msg("未加载")],
              [msg("拦截门槛"), "T3 / T4 · " + pct(s.engine?.minCredibility)],
              [
                msg("HTTP 研判"),
                s.semanticHTTP ? msg("可用") : msg("构建未启用"),
              ],
              [
                msg("分布外弃判"),
                num(s.engine?.enabled ? s.engine.oodAbstained || 0 : undefined),
              ],
              [msg("引擎语义评估"), num(s.engine?.totalEvaluated)],
              [msg("HTTP 深度研判"), num(stats?.evaluated)],
              [
                msg("原生告警 / 复核"),
                num(stats?.alerts) + " / " + num(stats?.review),
              ],
              [
                msg("旁路拟阻断 / 覆盖不足"),
                num(stats?.wouldBlock) + " / " + num(stats?.incomplete),
              ],
              [
                msg("跳过 / 异常"),
                num(stats?.skipped) + " / " + num(stats?.errors),
              ],
            ]}
          />
          {stats && stats.evaluated > 0 && (
            <div>
              <div className="ce-line">
                <span>{msg("完整研判占比")}</span>
                <strong className="ce-spacer">
                  {pct((stats.evaluated - stats.incomplete) / stats.evaluated)}
                </strong>
              </div>
              <Meter
                label={msg("完整研判占比")}
                value={stats.evaluated - stats.incomplete}
                max={stats.evaluated}
              />
            </div>
          )}
        </DetailDrawer>
      )}
    </>
  );
}
const examples = perLocale(() => ({
  text: msg("搜索一份 FireBreak 使用指南"),
  http: "GET /docs/preview?topic=firebreak HTTP/1.1\nHost: local.test\nAccept: text/html\n\n",
}));
function Tester() {
  const [format, set] = useState<"text" | "http">("text"),
    [draft, edit] = useState({ text: "", http: "" }),
    [result, show] = useState<Trial>();
  const task = useTask();
  function update(value: string) {
    edit({ ...draft, [format]: value });
    show(undefined);
    task.clear();
  }
  const input = draft[format];
  return (
    <div className="ce-lab">
      <Panel
        title={msg("测试输入")}
        icon={<FileCode2 />}
        actions={
          <Button
            variant="ghost"
            disabled={task.busy}
            onClick={() => update(examples()[format])}
          >
            {msg("填入示例")}
          </Button>
        }
      >
        <div className="ce-line">
          <NativeSelect
            aria-label={msg("输入格式")}
            disabled={task.busy}
            value={format}
            onChange={(e) => {
              set(e.target.value as typeof format);
              show(undefined);
              task.clear();
            }}
          >
            <option value="text">{msg("任意文本")}</option>
            <option value="http">{msg("HTTP 请求")}</option>
          </NativeSelect>
          <small>{num(new TextEncoder().encode(input).length)} B</small>
        </div>
        <textarea
          aria-label={msg("待检测内容")}
          value={input}
          placeholder={
            format === "text"
              ? msg("在这里粘贴需要检查的文本…")
              : examples().http
          }
          disabled={task.busy}
          spellCheck={false}
          className="ce-code"
          onChange={(e) => update(e.target.value)}
        />
        <small>
          {format === "text"
            ? msg("文本作为 POST /inspect 请求正文进行分析。")
            : msg("请求头与正文用空行分隔。")}{" "}
          {msg("含封装最多 128 KiB。")}
        </small>
        <Note error={task.error} />
        <div className="ce-line">
          <Button
            disabled={task.busy || !input.trim()}
            onClick={() =>
              void task.run(async () => {
                show(undefined);
                show(await api<Trial>("test", { format, input }));
              })
            }
          >
            <Play />
            {task.busy ? msg("分析中…") : msg("开始检测")}
          </Button>
          <Button
            disabled={task.busy}
            variant="outline"
            onClick={() => update("")}
          >
            {msg("清空")}
          </Button>
        </div>
      </Panel>
      <Panel
        title={msg("研判结果")}
        icon={<FlaskConical />}
        actions={<span className="ce-label">{msg("本机离线")}</span>}
      >
        {!result ? (
          <Empty
            kind="sandbox"
            title={
              task.busy ? msg("正在分析输入…") : msg("输入样本，检查检测依据")
            }
            description={msg(
              "只在本机使用当前策略的副本进行测试，不访问目标地址、不记录样本、不执行阻断。",
            )}
          />
        ) : (
          <>
            <div className="ce-line">
              <b>{result.method}</b>
              <small>
                {result.bytes}
                {msg(" B · 整体耗时 ")}
                {(result.micros / 1000).toFixed(2)} ms
              </small>
            </div>
            {result.observation ? (
              <LiveTrace observation={result.observation} local={{}} />
            ) : (
              <Note>{msg("当前构建未启用 HTTP 字段归因。")}</Note>
            )}
            <h3>
              {msg("检测记录 · ")}
              {result.matches.length}
            </h3>
            {!result.matches.length && (
              <small>
                {msg("当前样本未命中 SecVec 或已启用的自定义规则。")}
              </small>
            )}
            {result.matches.map(({ result: r }, i) => (
              <div key={i} className="ce-slab">
                <b>{categoryName(r.secvec?.classCn) || r.evidence.rule}</b>
                <KV
                  items={[
                    [
                      r.secvec ? msg("语义分类") : msg("规则编号"),
                      r.evidence.rule,
                    ],
                    [msg("严重度"), label(r.evidence.severity)],
                    [msg("拦截模式预判"), label(r.suggested || r.action)],
                    ...(r.secvec
                      ? ([
                          [<Credibility />, <Tier value={r.secvec.tier} />],
                          ["CWE", r.secvec.cwe || "—"],
                        ] as [React.ReactNode, React.ReactNode][])
                      : []),
                  ]}
                />
              </div>
            ))}
          </>
        )}
      </Panel>
    </div>
  );
}
const exampleRule = perLocale(() =>
  msg(
    "schema: firebreak-tpl/v1\nid: local-docs\nmeta:\n  name: 记录文档预览访问\n  severity: medium\n  priority: 100\nrequest:\n  matchers:\n    - type: regex\n      part: path\n      regex: ['^/docs/preview$']\nmitigation:\n  action: observe\n  mode: observe\n",
  ),
);
function Editor({
  rule,
  generation,
  quick,
  close,
}: {
  rule: Rule | null;
  generation: number;
  quick?: boolean;
  close: () => void;
}) {
  const { admin, reload, toast } = useEdge(),
    task = useTask();
  const [source, edit] = useState(rule?.source ?? exampleRule()),
    [enabled, enable] = useState(rule?.enabled ?? false),
    [verified, verify] = useState(""),
    [confirm, remove] = useState(false);
  const editable = admin;
  function changeSource(text: string) {
    edit(text);
    verify("");
    task.clear();
    remove(false);
  }
  function save(action: string) {
    void task.run(async () => {
      const result = await api<{ name: string; action: string }>("rule", {
        action,
        source,
        enabled,
        id: rule?.id || "",
        generation,
      });
      if (action === "validate") {
        verify(result.name + " · " + label(result.action));
        return;
      }
      toast(
        action === "remove"
          ? msg("已移除该规则")
          : enabled
            ? msg("已保存并加载规则")
            : msg("已保存为停用规则"),
      );
      reload();
      close();
    });
  }
  return (
    <DetailDrawer
      title={rule?.name || msg("新建止血检测规则")}
      className="ce-wide ce-rule-drawer fb-density"
      description={
        rule?.description || msg("仅在当前网站生效，保存后可随时停用。")
      }
      onClose={close}
    >
      {rule && (
        <div className="ce-line ce-rule-meta">
          <code>{rule.id}</code>
          <span>v{rule.revision}</span>
          <span>{label(rule.action)}</span>
          <Status tone={rule.enabled ? "success" : "neutral"}>
            {rule.enabled ? msg("已启用") : msg("停用")}
          </Status>
        </div>
      )}
      <div className={admin ? "ce-rule-panes" : "ce-stack"}>
        {admin && (
          <section className="ce-stack ce-rule-edit">
            <Authoring source={source} example={exampleRule()} />
            <textarea
              className="ce-code"
              readOnly={!editable || task.busy}
              aria-label="FireTpl YAML"
              value={source}
              spellCheck={false}
              onPaste={(e) => {
                if (!editable || task.busy) return;
                const fenced = e.clipboardData
                  .getData("text")
                  .trim()
                  .match(/^```(?:ya?ml)?\s*\n([\s\S]*?)\n```$/i);
                if (!fenced) return;
                e.preventDefault();
                const el = e.currentTarget;
                changeSource(
                  source.slice(0, el.selectionStart) +
                    fenced[1] +
                    source.slice(el.selectionEnd),
                );
              }}
              onChange={(e) => changeSource(e.target.value)}
            />
          </section>
        )}
        <RuleTest
          id={rule?.id}
          source={editable ? source : undefined}
          example={examples().http}
          quick={quick}
        />
      </div>
      {editable && (
        <>
          <div className="ce-line">
            <Toggle
              disabled={task.busy}
              label={msg("启用此规则")}
              checked={enabled}
              onCheckedChange={enable}
            />
            {verified && (
              <Status tone="success">
                {msg("已校验 · ")}
                {verified}
              </Status>
            )}
          </div>
          {enabled && (
            <Note>
              {msg("网站处于拦截模式时，启用的规则将按 YAML 指定的动作执行。")}
            </Note>
          )}
          <Note error={task.error} />
          <div className="ce-line">
            <Button
              variant="outline"
              disabled={task.busy}
              onClick={() => save("validate")}
            >
              {msg("校验规则")}
            </Button>
            <Button
              onClick={() => save("save")}
              disabled={task.busy || !verified}
            >
              {msg("保存规则")}
            </Button>
            {rule && (
              <Button
                variant="destructive"
                disabled={task.busy}
                onClick={() => remove(!confirm)}
              >
                {confirm ? msg("取消") : msg("移除…")}
              </Button>
            )}
          </div>
          {confirm && (
            <Confirm
              label={msg("确认移除")}
              danger
              busy={task.busy}
              summary={msg("移除 ") + rule?.id + msg(" 将立即停止匹配")}
              onConfirm={() => save("remove")}
            />
          )}
        </>
      )}
    </DetailDrawer>
  );
}
function Rules() {
  const { s, admin } = useEdge(),
    [q, search] = useState(""),
    [page, jump] = useState(1);
  const [editing, open] = useState<{
    rule: Rule | null;
    generation: number;
    quick?: boolean;
  }>();
  const { data, notice, reload } = useLoad<RuleList>("rules", s.generation);
  const filter =
    data?.rules.filter((r) =>
      [r.name, r.id, r.description]
        .join(" ")
        .toLowerCase()
        .includes(q.trim().toLowerCase()),
    ) || [];
  const offset =
    10 * (Math.min(page, Math.max(1, Math.ceil(filter.length / 10))) - 1);
  return (
    <Panel
      title={msg("止血检测规则")}
      icon={<Braces />}
      actions={
        <>
          <small>FireTpl · YAML</small>
          {admin && data && (
            <Button
              onClick={() => open({ rule: null, generation: data.generation })}
            >
              <Plus />
              {msg("新建规则")}
            </Button>
          )}
        </>
      }
      flush
    >
      {!!data?.rules.length && (
        <div className="ce-line ce-tools">
          <Input
            aria-label={msg("搜索规则")}
            placeholder={msg("规则名称、编号或说明")}
            value={q}
            onChange={(e) => {
              search(e.target.value);
              jump(1);
            }}
          />
          <small>
            {msg("共 {0} 条 · 已启用 {1} 条", data.rules.length, s.rules)}
          </small>
        </div>
      )}
      {notice}
      {data &&
        (filter.length ? (
          <>
            <div className="ce-table">
              <table>
                <thead>
                  <tr>
                    <th>{msg("规则")}</th>
                    <th className="ce-optional">{msg("严重度")}</th>
                    <th>{msg("动作")}</th>
                    <th>{msg("状态")}</th>
                    <th>{msg("操作")}</th>
                  </tr>
                </thead>
                <tbody>
                  {filter.slice(offset, offset + 10).map((r) => (
                    <tr key={r.id} onClick={openRowDetail}>
                      <td title={r.id}>
                        <b className="ce-truncate">{r.name}</b>
                      </td>
                      <td className="ce-optional">{label(r.severity)}</td>
                      <td>{label(r.action)}</td>
                      <td>
                        <Status tone={r.enabled ? "success" : "neutral"}>
                          {r.enabled ? msg("启用") : msg("停用")}
                        </Status>
                      </td>
                      <td>
                        <div className="ce-line ce-rule-actions">
                          <button
                            className="ce-link"
                            onClick={() =>
                              open({
                                rule: r,
                                generation: data.generation,
                                quick: true,
                              })
                            }
                          >
                            {msg("快速测试")}
                          </button>
                          <button
                            className="ce-link"
                            data-row-detail
                            onClick={() =>
                              open({ rule: r, generation: data.generation })
                            }
                          >
                            {admin ? msg("编辑") : msg("详情")}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination
              total={filter.length}
              pageSize={10}
              page={page}
              onPage={jump}
            />
          </>
        ) : data.rules.length ? (
          <Empty
            kind="firewall"
            title={msg("没有匹配的规则")}
            description={msg("请换个关键词或清除筛选。")}
          >
            <Button
              variant="outline"
              onClick={() => {
                search("");
                jump(1);
              }}
            >
              {msg("清除筛选")}
            </Button>
          </Empty>
        ) : (
          <Empty
            kind="firewall"
            title={msg("暂无自定义规则")}
            description={
              admin
                ? msg(
                    "SecVec 独立运行。需要补充业务规则时，可新建 FireTpl，使用请求报文测试后再手动启用。",
                  )
                : msg("SecVec 独立运行。管理员可按需添加 FireTpl 规则。")
            }
          />
        ))}
      {editing && (
        <Editor
          {...editing}
          close={() => {
            open(undefined);
            reload();
          }}
        />
      )}
    </Panel>
  );
}
