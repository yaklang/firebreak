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
import { LiveTrace } from "@/detection/secvec/LiveTrace";
import { api, date, label, type EventRow } from "./api";
import { Action, Empty, KV, Note, useEdge, useTask } from "./ui";

const kindNames = {
  detection: "检测命中",
  honeypot: "蜜罐访问",
  config: "配置变更",
};
const causes = {
  unknown: "未确认",
  not_captured: "未采集",
  skipped: "跳过检测",
  truncated: "采样截断",
  no_match: "已检测，未命中",
  observe: "仅观察",
  unreported: "未上报",
};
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
      title={row ? "标注误报" : "标注漏报"}
      description="只保存本机反馈。摘要不含 IP、域名、报文或凭据。"
      onClose={close}
    >
      {preview ? (
        <>
          <pre>{preview}</pre>
          <Button
            onClick={() =>
              void task.run(async () => {
                await navigator.clipboard.writeText(preview);
                toast("已复制反馈摘要");
              })
            }
          >
            <ClipboardCopy />
            复制摘要
          </Button>
          {portal && (
            <a
              target="_blank"
              href={portal}
              rel="noopener noreferrer"
              className="ce-link"
            >
              前往社区，手动提交摘要 ↗
            </a>
          )}
        </>
      ) : (
        <>
          {row ? (
            <KV
              items={[
                ["命中规则", row.result.evidence.rule],
                ["研判时间", date(row.time)],
              ]}
            />
          ) : (
            <label>
              检测覆盖
              <NativeSelect
                value={coverage}
                onChange={(e) => set(e.target.value)}
              >
                {Object.entries(causes).map(([k, v]) => (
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
            保存并预览摘要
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
            ["实际动作", label(v.action)],
            ...(v.suggested
              ? ([[sv ? "拦截模式预判" : "规则建议", label(v.suggested)]] as [
                  string,
                  string,
                ][])
              : []),
            ["命中对象", ev.rule || row.session?.id || kindNames[row.kind]],
          ]}
        />
      </div>
      {sv && (
        <>
          <section className="ce-semantic-read fb-density">
            <div className="ce-line">
              <strong>SecVec 解读</strong>
              {sv.classCn && <span>{sv.classCn}</span>}
              <Credibility /> <Tier value={sv.tier} />
              <small className="ce-spacer">
                {[sv.cwe, sv.attackTacticCn, sv.attackId]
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
            <Note>该事件仅保留语义摘要，未记录字段归因。</Note>
          )}
        </>
      )}
    </>
  );
}
function Detail({ row, close }: { row: EventRow; close: () => void }) {
  const [review, set] = useState(false),
    { admin } = useEdge();
  const sv = row.result.secvec;
  return (
    <DetailDrawer
      className="ce-wide"
      title={sv?.classCn || kindNames[row.kind]}
      description={date(row.time) + " · " + row.id}
      onClose={close}
    >
      <EventEvidence row={row} />
      {row.kind === "honeypot" && (
        <Note>
          本机按来源与 UTC
          日期生成匿名标识，重启或重建蜜罐后变更。访问本身不能证明攻击。
        </Note>
      )}
      {row.kind === "detection" && admin && (
        <Button variant="outline" onClick={() => set(true)}>
          <Flag />
          标注误报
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
            placeholder={trap ? "搜索匿名会话" : "搜索类别、规则 ID 或 CWE"}
            aria-label="搜索记录"
            value={query}
            onChange={(e) => {
              jump(1);
              search(e.target.value);
            }}
          />
          {observe && (
            <NativeSelect
              aria-label="检测类型"
              value={filter}
              onChange={(e) => {
                jump(1);
                choose(e.target.value);
              }}
            >
              <option value="">所有检测</option>
              <option value="secvec">SecVec</option>
              <option value="vector">含字段指纹</option>
              <option value="rules">规则记录</option>
            </NativeSelect>
          )}
          <small>本机最近 60 条事件中匹配 {match.length} 条</small>
        </div>
      )}
      {!match.length ? (
        <Empty
          kind={trap ? "honeypot" : "scanner"}
          title={
            rows.length
              ? "没有匹配的记录"
              : trap
                ? "尚无蜜罐访问"
                : "当前记录窗口暂无事件"
          }
          description={
            rows.length
              ? "调整关键词或清除筛选。"
              : trap
                ? "开启独立蜜罐或诱导路径后，符合条件的访问会出现在这里。"
                : "事件由本机业务入口产生。可先离线验证规则，测试不写入事件。"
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
              清除筛选
            </Button>
          ) : trap ? (
            <Action to="trap">查看布防</Action>
          ) : (
            <Action to="secvec/test">WAF 测试</Action>
          )}
        </Empty>
      ) : (
        <div className="ce-table">
          <table>
            <thead>
              <tr>
                <th>时间</th>
                <th>{trap ? "匿名会话" : "事件 / 规则"}</th>
                {!trap && (
                  <>
                    <th className="ce-optional">类型</th>
                    <th className="ce-optional">
                      <Credibility />
                    </th>
                  </>
                )}
                <th>动作</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {match.slice(offset, offset + size).map((row) => {
                const r = row.result,
                  sv = r.secvec,
                  name =
                    sv?.classCn ||
                    r.evidence.rule ||
                    row.session?.id ||
                    kindNames[row.kind];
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
                              : kindNames[row.kind]}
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
                        详情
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
      {selected && <Detail row={selected} close={() => select(undefined)} />}
    </>
  );
}
export function Miss() {
  const [visible, toggle] = useState(false);
  return (
    <>
      <Button variant="outline" onClick={() => toggle(true)}>
        <FileQuestion />
        标注漏报
      </Button>
      {visible && <Review close={() => toggle(false)} />}
    </>
  );
}
