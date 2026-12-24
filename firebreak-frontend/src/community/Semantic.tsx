import { Credibility, Tier } from "./Credibility";
import {
  memo,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import {
  Copy,
  Crosshair,
  FileCode2,
  Fingerprint,
  Flag,
  RefreshCw,
  ScanLine,
} from "lucide-react";
import {
  Button,
  Input,
  NativeSelect,
  Panel,
  Status,
  Tooltip,
  TooltipTrigger,
  TooltipContent,
} from "@/components/density";
import { LiveTrace } from "@/detection/secvec/LiveTrace";
import type { LiveObservation } from "@/detection/secvec/SecVecTrace";
import { api, current, date, errText, label, num, type EventRow } from "./api";
import { Action, Empty, Note, useEdge } from "./ui";
import {
  periods,
  Range,
  type Period,
  type Group,
  type Entry,
} from "./insights";
import { EventEvidence, Review } from "./Samples";
import {
  useSplitList,
  SplitScroll,
  SelectionActions,
  type Steps,
} from "./SplitList";
import { BanIP } from "./Access";
import { explanation } from "./explain";

const verdicts = {
  alert: ["原生告警", "danger"],
  review: ["建议复核", "warning"],
  clear: ["未告警", "neutral"],
  summary: ["仅摘要", "neutral"],
} as const;
type Hit = Entry & {
  tier: string;
  cwe?: string;
  request?: {
    target: string;
    targetOffset?: number;
    location?: string;
    payload?: string;
    localized?: boolean;
  };
  hasPacket?: boolean;
  http: keyof typeof verdicts;
};
type Page = {
  rows: Hit[];
  next?: string;
  stats?: {
    total: number;
    blocked: number;
    sources: number;
    categories: Group[];
    packets?: number;
  };
};
type Packet = {
  wire: string;
  wireBytes?: string;
  partial: boolean;
  demo?: boolean;
  original?: boolean;
};
export type Detail = { event: EventRow; packet?: Packet };

export function RequestPacket({
  packet,
  obs,
}: {
  packet?: Packet;
  obs?: LiveObservation;
}) {
  const { admin, toast } = useEdge();
  const box = useRef<HTMLPreElement>(null);
  const evidence = obs?.result.evidence;
  const bytes = packet?.wireBytes
    ? Uint8Array.from(atob(packet.wireBytes), (c) => c.charCodeAt(0))
    : new TextEncoder().encode(packet?.wire || "");
  const start = evidence?.start ?? -1,
    end = evidence?.end ?? -1;
  const valid =
    !!(evidence?.field || evidence?.localized) &&
    start >= 0 &&
    end > start &&
    end <= bytes.length &&
    (packet?.partial || obs?.result.coverage.input_bytes === bytes.length);
  const decode = (a: number, b: number) =>
    new TextDecoder(undefined, { ignoreBOM: true }).decode(
      bytes.subarray(a, b),
    );
  const locate = useCallback(() => {
    const pre = box.current,
      mark = pre?.querySelector("mark");
    if (pre && mark)
      pre.scrollTop =
        mark.offsetTop - (pre.clientHeight - mark.offsetHeight) / 2;
  }, []);
  useLayoutEffect(locate, [locate, packet, start, end]);
  const where = evidence?.field?.location;
  const match = valid ? decode(start, end) : "";
  const readable = readableValue(match, where);
  const legacy = packet && !packet.demo && !packet.original;
  return (
    <section className="ce-packet" aria-label="原始命中报文">
      <div className="ce-line ce-packet-head">
        <FileCode2 size={15} />
        <strong>原始命中报文</strong>
        {packet && (
          <small>
            {packet.demo ? "模拟报文 · " : legacy ? "历史脱敏 · " : ""}
            <span>{num(bytes.length)} B</span>
            {packet.partial && " · 仅部分"}
          </small>
        )}
        <span className="ce-spacer" />
        {valid && (
          <Button
            size="sm"
            variant="ghost"
            aria-label={evidence?.localized ? "定位 Payload" : "定位字段"}
            title={evidence?.localized ? "定位 Payload" : "定位字段"}
            onClick={locate}
          >
            <Crosshair />
            <span>{evidence?.localized ? "定位 Payload" : "定位字段"}</span>
          </Button>
        )}
        {packet && (
          <Button
            variant="ghost"
            size="sm"
            aria-label="复制报文"
            title="复制已留存的报文"
            onClick={() =>
              void navigator.clipboard.writeText(packet.wire).then(
                () => toast("已复制报文"),
                () => toast("复制失败，请手动选择报文"),
              )
            }
          >
            <Copy />
          </Button>
        )}
      </div>
      {packet ? (
        <>
          {valid && (
            <div className="ce-match">
              <b>{evidence?.localized ? "Payload" : "命中字段"}</b>
              <code dir="ltr">{readable}</code>
              {readable !== match && <small>URL 解码</small>}
            </div>
          )}
          <pre className="ce-wire" ref={box} tabIndex={0}>
            {valid ? (
              <>
                {decode(0, start)}
                <mark>{match}</mark>
                {decode(end, bytes.length)}
              </>
            ) : (
              packet.wire
            )}
          </pre>
          {valid ? (
            <div className="ce-location">
              <b>
                {where ? where.toUpperCase() : "HTTP"} · [{start}, {end})
              </b>
              <span>
                {evidence?.localized
                  ? "高亮区间为引擎定位的 Payload 片段。"
                  : "高亮整个归因字段，未定位到更小的 Payload 片段。"}
              </span>
            </div>
          ) : (
            <small>
              {end > bytes.length && packet.partial
                ? "归因区间超出已保留的报文。"
                : "本次研判未返回可核对的字节区间。"}
            </small>
          )}
          {legacy && (
            <small>旧版仅保存了脱敏报文，星号覆盖的内容无法恢复。</small>
          )}
          {packet.wireBytes && (
            <small>报文含非 UTF-8 字节，定位使用原始字节偏移。</small>
          )}
        </>
      ) : (
        <div className="ce-missing-packet">
          {admin
            ? "没有可用报文。本机保留近 24 小时内最近 512 份命中报文，历史摘要无法还原。"
            : "仅管理员可查看原始报文。"}
        </div>
      )}
    </section>
  );
}

function Findings({
  row,
  period,
  steps,
}: {
  row: Hit;
  period: Period;
  steps: Steps;
}) {
  const { admin } = useEdge();
  const [data, put] = useState<Detail>(),
    [error, warn] = useState(""),
    [retry, again] = useState(0),
    [review, flag] = useState(false);
  useEffect(() => {
    const ctl = new AbortController();
    warn("");
    api<Detail>("secvec", { id: row.id }, ctl.signal)
      .then((v) => {
        if (!ctl.signal.aborted) put(v);
      })
      .catch((e) => {
        if (!ctl.signal.aborted) warn(errText(e));
      });
    return () => ctl.abort();
  }, [row.id, retry]);
  const v = data?.event.result.secvec,
    obs = v?.httpObservation;
  const explain = explanation(v?.cwe);
  return (
    <Panel
      flush
      className="ce-findings"
      icon={<Fingerprint />}
      title={
        <>
          语义归因{" "}
          <small>
            {row.category} · {row.ip || "未知来源"}
          </small>
        </>
      }
      actions={
        <SelectionActions steps={steps} closeLabel="收起研判详情">
          <BanIP ip={row.ip} source="secvec" reason={row.category} />
          {admin && (
            <Button
              size="sm"
              variant="outline"
              disabled={!data}
              onClick={() => flag(true)}
            >
              <Flag />
              标注误报
            </Button>
          )}
        </SelectionActions>
      }
    >
      {error ? (
        <Note error={error} retry={() => again((n) => n + 1)} />
      ) : !data ? (
        <div className="ce-tools ce-muted">正在读取归因证据…</div>
      ) : (
        <div className="ce-proof">
          <div className="ce-proof-trace ce-stack">
            {obs ? (
              <LiveTrace
                observation={obs}
                local={{ action: label(row.action) }}
              />
            ) : (
              <EventEvidence row={data.event} />
            )}
          </div>
          <div className="ce-proof-context ce-stack">
            <RequestPacket packet={data.packet} obs={obs} />
            <div className="ce-reading">
              <div className="ce-line">
                <strong>判定解读</strong>
                <small>
                  {[v?.cwe, v?.attackTacticCn, v?.attackId]
                    .filter(Boolean)
                    .join(" · ")}
                </small>
                {row.ip && (
                  <a
                    href={
                      "#analysis/ip?period=" +
                      period +
                      "&ip=" +
                      encodeURIComponent(row.ip)
                    }
                    className="ce-link ce-spacer"
                  >
                    查看 IP 记录
                  </a>
                )}
              </div>
              <p>
                {explain ||
                  "结合请求来源、参数用途和业务日志核对这次命中。模型分类本身不能证明攻击成功。"}
              </p>
              {obs && (
                <div className="ce-line ce-outcome">
                  <Credibility />
                  <Tier value={v?.tier || row.tier} />
                  <span>实际动作</span>
                  <b>{label(data.event.result.action)}</b>
                </div>
              )}
              {obs && !obs.result.coverage.complete && (
                <Note>本次分析未完全覆盖输入，建议结合上下文复核。</Note>
              )}
            </div>
          </div>
        </div>
      )}
      {review && data && <Review row={data.event} close={() => flag(false)} />}
    </Panel>
  );
}

// Keep the wire available verbatim. Decode a second, human-readable view
// only for HTTP fields where URL escaping has a defined meaning.
function readableValue(value: string, location?: string) {
  const kind = location?.toLowerCase();
  if (kind !== "query" && kind !== "path") return value;
  try {
    return decodeURIComponent(
      kind === "query" ? value.replace(/\+/g, " ") : value,
    );
  } catch {
    return value;
  }
}

function RequestCell({ row }: { row: Hit }) {
  const request = row.request;
  const target = request?.target || row.path || "—";
  const payload = request?.payload;
  const location = request?.location?.toLowerCase();
  const offset = request?.targetOffset;
  const at =
    offset == null
      ? -1
      : new TextDecoder().decode(
          new TextEncoder().encode(target).subarray(0, offset),
        ).length;
  const readable = payload ? readableValue(payload, location) : "";
  const split = target.indexOf("?");
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <button
          className="ce-resource"
          type="button"
          aria-label={row.method + " " + target}
        >
          <small>{row.method}</small>
          <code dir="ltr">
            {payload && at >= 0 && target.startsWith(payload, at) ? (
              <>
                {target.slice(0, at)}
                <mark>{payload}</mark>
                {target.slice(at + payload.length)}
              </>
            ) : split < 0 ? (
              target
            ) : (
              <>
                {target.slice(0, split)}
                <span>{target.slice(split)}</span>
              </>
            )}
          </code>
          {payload && at < 0 && (
            <span className="ce-payload">
              <b>{location || "Payload"}</b>
              <code dir="ltr">{readable}</code>
            </span>
          )}
          {row.hasPacket && <FileCode2 size={13} aria-label="可查看报文" />}
        </button>
      </TooltipTrigger>
      <TooltipContent
        side="bottom"
        align="start"
        sideOffset={5}
        collisionPadding={12}
        className="ce-request-tip"
      >
        <span>
          <code dir="ltr">
            {row.method} {target}
          </code>
          {payload && (
            <span>
              <b>
                {location?.toUpperCase()}{" "}
                {request?.localized ? "Payload" : "命中字段"}
              </b>
              <code dir="ltr">{readable}</code>
            </span>
          )}
        </span>
      </TooltipContent>
    </Tooltip>
  );
}

const AlertRow = memo(function AlertRow({
  row,
  selected,
  pick,
}: {
  row: Hit;
  selected: boolean;
  pick: (id: string) => void;
}) {
  const [verdict, tone] = verdicts[row.http];
  return (
    <tr
      aria-selected={selected}
      onClick={(e) => {
        if (
          e.target instanceof Element &&
          !e.target.closest("button") &&
          window.getSelection()?.type === "Range"
        )
          return;
        pick(row.id);
      }}
    >
      <td>{date(row.stamp * 1000)}</td>
      <td title={[row.cwe, row.rule].filter(Boolean).join(" · ")}>
        <strong>{row.category}</strong>
      </td>
      <td className="ce-request-ip" title={row.ip}>
        {row.ip || "—"}
      </td>
      <td className="ce-request-cell">
        <RequestCell row={row} />
      </td>
      <td className="ce-optional">
        <Status tone={tone}>{verdict}</Status>
      </td>
      <td className="ce-score">
        <Tier value={row.tier} />
      </td>
      <td>
        {row.action === "block" || row.action === "blocked" ? (
          <Status tone="success">已拦截</Status>
        ) : (
          label(row.action)
        )}
      </td>
      <td>
        <button className="ce-link" aria-expanded={selected}>
          {selected ? "收起" : "研判"}
        </button>
      </td>
    </tr>
  );
});

export function Semantic({
  range,
  path,
}: {
  range: string | null;
  path: string;
}) {
  const { s } = useEdge(),
    { active, trap } = current(s);
  if (!active || trap)
    return (
      <Panel title="语义命中" icon={<ScanLine />}>
        <Empty
          kind="scanner"
          title={active ? "当前为独立蜜罐" : "尚未接入网站"}
          description={
            active
              ? "隔离的蜜罐会话不经过 WAF。可查看访问记录或离线测试请求。"
              : "网站接入后，这里会显示 SecVec 命中记录和字段证据。"
          }
        >
          <Action to={active ? "trap/sessions" : "site"}>
            {active ? "访问记录" : "网站接入"}
          </Action>
          <Action to="secvec/test">离线测试</Action>
        </Empty>
      </Panel>
    );
  return (
    <AlertTable
      path={path.startsWith("/") && path.length <= 96 ? path : ""}
      initial={
        range && Object.hasOwn(periods, range) ? (range as Period) : "24h"
      }
    />
  );
}

const hitID = (row: Hit) => row.id;
function AlertTable({ initial, path }: { initial: Period; path: string }) {
  const { admin } = useEdge();
  const [period, setPeriod] = useState(initial),
    [term, type] = useState(path),
    [search, apply] = useState(path),
    [category, filter] = useState(""),
    [withPacket, onlyPackets] = useState(false);
  useEffect(() => {
    const id = setTimeout(() => apply(term.trim()), 230);
    return () => clearTimeout(id);
  }, [term]);
  const fetchPage = useCallback(
    (cursor: string | undefined, signal: AbortSignal) =>
      api<Page>(
        "secvec",
        {
          period,
          category,
          search,
          cursor,
          withPacket: withPacket || undefined,
        },
        signal,
      ),
    [period, category, search, withPacket],
  );
  const { rows, row, stats, selected, pick, busy, steps, refresh, scroll } =
    useSplitList(fetchPage, hitID);
  // A link from the order demo can reach the console before the next
  // telemetry batch. Retry once and expand only the exact requested path.
  const opened = useRef(false);
  const retried = useRef(false);
  useEffect(() => {
    if (
      !path ||
      opened.current ||
      busy ||
      !stats ||
      term !== path ||
      search !== path
    )
      return;
    const exact = rows.find((r) => r.path === path);
    if (exact) {
      opened.current = true;
      if (!selected) pick(exact.id);
    } else if (!retried.current && !stats.total) {
      const timer = setTimeout(() => {
        retried.current = true;
        refresh();
      }, 1300);
      return () => clearTimeout(timer);
    }
  }, [path, busy, rows, stats, term, search, selected, pick, refresh]);
  const reset = () => {
    type("");
    apply("");
    filter("");
    onlyPackets(false);
  };
  return (
    <>
      <Panel
        className="ce-alerts"
        flush
        icon={<ScanLine />}
        title={
          <>
            语义命中 <b>{num(stats?.total)}</b>
            {stats && (
              <small>
                已拦截 {num(stats.blocked)}{" "}
                <span>· {num(stats.sources)} 个来源 IP</span>
              </small>
            )}
          </>
        }
        actions={
          <>
            {admin && (
              <Button
                variant={withPacket ? "default" : "outline"}
                size="sm"
                aria-pressed={withPacket}
                aria-label="只看有报文的命中"
                title={withPacket ? "显示所有命中" : "只看有报文的命中"}
                onClick={() => onlyPackets((v) => !v)}
                className="ce-available"
              >
                有报文 {stats ? num(stats.packets || 0) : "—"}
              </Button>
            )}
            <Input
              type="search"
              aria-label="搜索语义命中"
              placeholder={
                admin ? "IP、路径、Payload…" : "IP、路径、类型或规则"
              }
              value={term}
              onChange={(e) => type(e.target.value)}
              maxLength={96}
            />
            <NativeSelect
              aria-label="攻击类型"
              value={category}
              onChange={(e) => filter(e.target.value)}
            >
              <option value="">全部攻击类型</option>
              {category &&
                !stats?.categories.some((g) => g.name === category) && (
                  <option>{category}</option>
                )}
              {stats?.categories.map((g) => (
                <option key={g.name} value={g.name}>
                  {g.name} · {num(g.hits)}
                </option>
              ))}
            </NativeSelect>
            <Range value={period} change={setPeriod} />
            <Button
              variant="ghost"
              size="sm"
              disabled={busy}
              title="返回最新命中"
              aria-label="返回最新命中"
              onClick={refresh}
            >
              <RefreshCw />
            </Button>
          </>
        }
      >
        <SplitScroll
          state={scroll}
          name="语义命中列表"
          unit="条命中"
          empty={
            <Empty
              kind="scanner"
              title={
                search || category || withPacket
                  ? "没有符合条件的命中"
                  : "当前时段没有语义命中"
              }
              description={
                path && search === path
                  ? "正在查找本次请求。若由 IP 名单或自定义规则提前拦截，请到安全分析核对。"
                  : "可扩大时间范围。自定义规则命中请查看安全分析，离线测试不写入此列表。"
              }
            >
              {search || category || withPacket ? (
                <Button variant="outline" onClick={reset}>
                  清除筛选
                </Button>
              ) : (
                <Action to="secvec/test">离线测试</Action>
              )}
            </Empty>
          }
        >
          <table aria-label="语义告警">
            <thead>
              <tr>
                <th>命中时间</th>
                <th>攻击类型</th>
                <th>来源 IP</th>
                <th>
                  请求
                  {admin && <span className="ce-request-hint"> / Payload</span>}
                </th>
                <th className="ce-optional">HTTP 研判</th>
                <th>
                  <Credibility />
                </th>
                <th>实际动作</th>
                <th>详情</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <AlertRow
                  key={r.id}
                  row={r}
                  selected={selected === r.id}
                  pick={pick}
                />
              ))}
            </tbody>
          </table>
        </SplitScroll>
      </Panel>
      {row && (
        <Findings
          key={row.id}
          row={row}
          steps={steps(stats?.total || rows.length)}
          period={period}
        />
      )}
    </>
  );
}
