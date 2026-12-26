import { categoryName } from "@/i18n/labels";
import { msg, perLocale } from "@/i18n";
import { Tier, Credibility } from "./Credibility";
import { useEffect, useState } from "react";
import { ClipboardCopy, FileQuestion, Flag } from "lucide-react";
import {
  Button,
  DetailDrawer,
  Input,
  NativeSelect,
  Pagination,
  Status,
} from "@/components/density";
import { openRowDetail } from "@/components/DetailDrawer";
import { RequestPacket, useSemanticDetail } from "./RequestPacket";
import { ResultTabs } from "@/detection/secvec/RawResult";
import { LiveTrace } from "@/detection/secvec/LiveTrace";
import { api, date, label, type EventRow } from "./api";
import { Action, Empty, KV, Note, useEdge, useTask } from "./ui";

const kindNames = perLocale(() => ({
  detection: msg("检测命中"),
  honeypot: msg("蜜罐访问"),
  config: msg("配置变更"),
}));
const causes = perLocale(() => ({
  unknown: msg("未确认"),
  not_captured: msg("未采集"),
  skipped: msg("跳过检测"),
  truncated: msg("采样截断"),
  no_match: msg("已检测，未命中"),
  observe: msg("仅观察"),
  unreported: msg("未上报"),
}));
export function Review({ row, close }: { row?: EventRow; close: () => void }) {
  const task = useTask(),
    [coverage, set] = useState("unknown"),
    [preview, show] = useState(""),
    [portal, link] = useState("");
  const { toast } = useEdge();
  useEffect(() => {
    void fetch("/portal.json")
      .then((r) => r.json())
      .then((v) => {
        if (v.url && new URL(v.url).protocol === "https:") link(v.url);
      })
      .catch(() => {});
  }, []);
  return (
    <DetailDrawer
      title={row ? msg("标注误报") : msg("标注漏报")}
      description={msg("只保存本机反馈。摘要不含 IP、域名、报文或凭据。")}
      onClose={close}
    >
      {preview ? (
        <>
          <pre>{preview}</pre>
          <Button
            onClick={() =>
              void task.run(async () => {
                await navigator.clipboard.writeText(preview);
                toast(msg("已复制反馈摘要"));
              })
            }
          >
            <ClipboardCopy />
            {msg("复制摘要")}
          </Button>
          {portal && (
            <a
              target="_blank"
              href={portal}
              rel="noopener noreferrer"
              className="ce-link"
            >
              {msg("前往社区，手动提交摘要 ↗")}
            </a>
          )}
        </>
      ) : (
        <>
          {row ? (
            <KV
              items={[
                [msg("命中规则"), row.result.evidence.rule],
                [msg("研判时间"), date(row.time)],
              ]}
            />
          ) : (
            <label>
              {msg("检测覆盖")}
              <NativeSelect
                value={coverage}
                onChange={(e) => set(e.target.value)}
              >
                {Object.entries(causes()).map(([k, v]) => (
                  <option value={k} key={k}>
                    {v}
                  </option>
                ))}
              </NativeSelect>
            </label>
          )}
          <Button
            disabled={task.busy}
            onClick={() =>
              void task.run(async () => {
                const v = await api(
                  "review",
                  row
                    ? { label: "false_positive", eventId: row.id }
                    : { label: "false_negative", coverage },
                );
                show(JSON.stringify(v, null, 2));
              })
            }
          >
            {msg("保存并预览摘要")}
          </Button>
        </>
      )}
      <Note error={task.error} />
    </DetailDrawer>
  );
}
export function EventEvidence({
  row,
  inlineLog = false,
}: {
  row: EventRow;
  inlineLog?: boolean;
}) {
  const v = row.result,
    sv = v.secvec,
    ev = v.evidence;
  return (
    <>
      <div className="ce-event-decision">
        <KV
          items={[
            [msg("实际动作"), label(v.action)],
            ...(v.suggested
              ? ([
                  [
                    sv ? msg("拦截模式预判") : msg("规则建议"),
                    label(v.suggested),
                  ],
                ] as [string, string][])
              : []),
            [
              msg("命中对象"),
              ev.rule || row.session?.id || kindNames()[row.kind],
            ],
          ]}
        />
      </div>
      {sv && (
        <>
          <section className="ce-semantic-read fb-density">
            <div className="ce-line">
              <strong>{msg("SecVec 解读")}</strong>
              {sv.classCn && <span>{categoryName(sv.classCn)}</span>}
              <Credibility /> <Tier value={sv.tier} />
              <small className="ce-spacer">
                {[sv.cwe, categoryName(sv.attackTacticCn), sv.attackId]
                  .filter(Boolean)
                  .join(" · ")}
              </small>
            </div>
          </section>
          {sv.httpObservation ? (
            <LiveTrace
              observation={sv.httpObservation}
              local={{ action: label(v.action) }}
              showRaw={!inlineLog}
            />
          ) : (
            <Note>{msg("该事件仅保留语义摘要，未记录字段归因。")}</Note>
          )}
        </>
      )}
    </>
  );
}
function SemanticEvidence({
  row,
  onReview,
}: {
  row: EventRow;
  onReview?: () => void;
}) {
  const { admin } = useEdge();
  const { data, error, retry } = useSemanticDetail(admin ? row.id : undefined);
  // The dashboard already has a summary. Keep it usable if the packet has rotated.
  const result = data?.event.result ?? row.result;
  const sv = result.secvec;
  const obs = sv?.httpObservation;
  return (
    <>
      <div className="ce-event-facts">
        <span>
          {msg("实际动作")}{" "}
          <Status
            tone={
              result.action === "block" || result.action === "blocked"
                ? "success"
                : "neutral"
            }
          >
            {label(result.action)}
          </Status>
        </span>
        <span>
          <Credibility /> <Tier value={sv?.tier} />
        </span>
        {result.evidence.rule && (
          <span>
            {msg("命中对象")} <code>{result.evidence.rule}</code>
          </span>
        )}
        {result.suggested && (
          <span>
            {msg("拦截模式预判")} <b>{label(result.suggested)}</b>
          </span>
        )}
        <small>
          {[sv?.cwe, categoryName(sv?.attackTacticCn), sv?.attackId]
            .filter(Boolean)
            .join(" · ")}
        </small>
        {onReview && (
          <Button variant="outline" size="sm" onClick={onReview}>
            <Flag />
            {msg("标注误报")}
          </Button>
        )}
      </div>
      <div className="ce-event-report">
        {admin && error ? (
          <Note error={error} retry={retry} />
        ) : admin && !data ? (
          <div role="status" className="ce-muted">
            {msg("正在读取归因证据…")}
          </div>
        ) : (
          <RequestPacket packet={data?.packet} obs={obs} />
        )}
        {obs ? (
          <ResultTabs
            data={obs}
            local
            leading={{
              title: msg("语义归因"),
              content: (
                <LiveTrace
                  observation={obs}
                  local={{ action: label(result.action) }}
                  showRaw={false}
                />
              ),
            }}
          />
        ) : admin && !data ? null : (
          <Note>{msg("该事件仅保留语义摘要，未记录字段归因。")}</Note>
        )}
      </div>
    </>
  );
}

function Detail({ row, close }: { row: EventRow; close: () => void }) {
  const [review, set] = useState(false),
    { admin } = useEdge();
  const sv = row.result.secvec;
  return (
    <DetailDrawer
      className={sv ? "ce-wide ce-event-view fb-density" : "ce-wide"}
      title={categoryName(sv?.classCn) || kindNames()[row.kind]}
      description={date(row.time) + " · " + row.id}
      onClose={close}
    >
      {sv ? (
        <SemanticEvidence
          row={row}
          onReview={
            admin && row.kind === "detection" ? () => set(true) : undefined
          }
        />
      ) : (
        <EventEvidence row={row} />
      )}
      {row.kind === "honeypot" && (
        <Note>
          {msg(
            "本机按来源与 UTC 日期生成匿名标识，重启或重建蜜罐后变更。访问本身不能证明攻击。",
          )}
        </Note>
      )}
      {!sv && row.kind === "detection" && admin && (
        <Button variant="outline" onClick={() => set(true)}>
          <Flag />
          {msg("标注误报")}
        </Button>
      )}
      {review && <Review row={row} close={() => set(false)} />}
    </DetailDrawer>
  );
}
export function EventList({
  rows,
  observe = false,
  trap = false,
}: {
  rows: EventRow[];
  observe?: boolean;
  trap?: boolean;
}) {
  const [selected, select] = useState<EventRow>(),
    [page, jump] = useState(1),
    [query, search] = useState(""),
    [filter, choose] = useState("");
  const match = rows.filter(
    (r) =>
      (filter === "" ||
        (filter === "secvec"
          ? r.result.secvec
          : filter === "rules"
            ? !r.result.secvec
            : r.result.secvec?.httpObservation?.fieldSq8?.length === 128)) &&
      [
        r.session?.id,
        r.result.evidence.rule,
        r.result.secvec?.classCn,
        categoryName(r.result.secvec?.classCn),
        r.result.secvec?.cwe,
      ]
        .join(" ")
        .toLowerCase()
        .includes(query.toLowerCase()),
  );
  const size = 10,
    offset =
      (Math.min(page, Math.max(1, Math.ceil(match.length / size))) - 1) * size;
  return (
    <>
      {(observe || trap) && (
        <div className="ce-line ce-tools">
          <Input
            placeholder={
              trap ? msg("搜索匿名会话") : msg("搜索类别、规则 ID 或 CWE")
            }
            aria-label={msg("搜索记录")}
            value={query}
            onChange={(e) => {
              jump(1);
              search(e.target.value);
            }}
          />
          {observe && (
            <NativeSelect
              aria-label={msg("检测类型")}
              value={filter}
              onChange={(e) => {
                jump(1);
                choose(e.target.value);
              }}
            >
              <option value="">{msg("所有检测")}</option>
              <option value="secvec">SecVec</option>
              <option value="vector">{msg("含字段指纹")}</option>
              <option value="rules">{msg("规则记录")}</option>
            </NativeSelect>
          )}
          <small>
            {msg("本机最近 60 条事件中匹配 ")}
            {match.length}
            {msg(" 条")}
          </small>
        </div>
      )}
      {!match.length ? (
        <Empty
          kind={trap ? "honeypot" : "scanner"}
          title={
            rows.length
              ? msg("没有匹配的记录")
              : trap
                ? msg("尚无蜜罐访问")
                : msg("当前记录窗口暂无事件")
          }
          description={
            rows.length
              ? msg("调整关键词或清除筛选。")
              : trap
                ? msg("开启独立蜜罐或诱导路径后，符合条件的访问会出现在这里。")
                : msg(
                    "事件由本机业务入口产生。可先离线验证规则，测试不写入事件。",
                  )
          }
        >
          {rows.length ? (
            <Button
              variant="outline"
              onClick={() => {
                choose("");
                search("");
              }}
            >
              {msg("清除筛选")}
            </Button>
          ) : trap ? (
            <Action to="trap">{msg("查看布防")}</Action>
          ) : (
            <Action to="secvec/test">{msg("WAF 测试")}</Action>
          )}
        </Empty>
      ) : (
        <div className="ce-table">
          <table>
            <thead>
              <tr>
                <th>{msg("时间")}</th>
                <th>{trap ? msg("匿名会话") : msg("事件 / 规则")}</th>
                {!trap && (
                  <>
                    <th className="ce-optional">{msg("类型")}</th>
                    <th className="ce-optional">
                      <Credibility />
                    </th>
                  </>
                )}
                <th>{msg("动作")}</th>
                <th>{msg("操作")}</th>
              </tr>
            </thead>
            <tbody>
              {match.slice(offset, offset + size).map((row) => {
                const r = row.result,
                  sv = r.secvec,
                  name =
                    categoryName(sv?.classCn) ||
                    r.evidence.rule ||
                    row.session?.id ||
                    kindNames()[row.kind];
                return (
                  <tr key={row.id} onClick={openRowDetail}>
                    <td>
                      <time>{date(row.time)}</time>
                    </td>
                    <td title={name}>
                      <strong className="ce-truncate">{name}</strong>
                    </td>
                    {!trap && (
                      <>
                        <td className="ce-optional">
                          {sv
                            ? "SecVec"
                            : row.kind === "detection"
                              ? "FireTpl"
                              : kindNames()[row.kind]}
                        </td>
                        <td className="ce-optional">
                          <Tier value={sv?.tier} />
                        </td>
                      </>
                    )}
                    <td>
                      <Status
                        tone={
                          r.action === "block"
                            ? "danger"
                            : r.action === "isolated"
                              ? "success"
                              : "neutral"
                        }
                      >
                        {label(r.action)}
                      </Status>
                    </td>
                    <td>
                      <button
                        data-row-detail
                        className="ce-link"
                        onClick={() => select(row)}
                      >
                        {msg("详情")}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {match.length > size && (
        <Pagination
          total={match.length}
          pageSize={size}
          page={page}
          onPage={jump}
        />
      )}
      {selected && (
        <Detail
          key={selected.id}
          row={selected}
          close={() => select(undefined)}
        />
      )}
    </>
  );
}
export function Miss() {
  const [visible, toggle] = useState(false);
  return (
    <>
      <Button variant="outline" onClick={() => toggle(true)}>
        <FileQuestion />
        {msg("标注漏报")}
      </Button>
      {visible && <Review close={() => toggle(false)} />}
    </>
  );
}
