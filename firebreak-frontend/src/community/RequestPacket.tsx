import { msg } from "@/i18n";
import { useError } from "./useError";
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  Copy,
  Crosshair,
  Download,
  FileCode2,
  Maximize2,
  Minimize2,
} from "lucide-react";
import { Button } from "@/components/density";
import type { LiveObservation } from "@/detection/secvec/SecVecTrace";
import { api, num, type EventRow } from "./api";
import { useEdge } from "./ui";
import { packetContent, type Packet } from "./packetContent";

export type Detail = { event: EventRow; packet?: Packet };

export function useSemanticDetail(id?: string) {
  const [data, put] = useState<Detail>(),
    [error, warn] = useError(),
    [retry, again] = useState(0);
  useEffect(() => {
    put(undefined);
    if (!id) return;
    const ctl = new AbortController();
    warn("");
    api<Detail>("secvec", { id }, ctl.signal)
      .then((v) => {
        if (ctl.signal.aborted) return;
        if (v.event.id !== id) throw new Error(msg("事件不匹配，请重新加载。"));
        put(v);
      })
      .catch((e) => {
        if (!ctl.signal.aborted) warn(e);
      });
    return () => ctl.abort();
  }, [id, retry]);
  return {
    data: data?.event.id === id ? data : undefined,
    error,
    retry: () => again((n) => n + 1),
  };
}

export function RequestPacket({
  packet: retained,
  obs,
  inTab,
}: {
  packet?: Packet;
  obs?: LiveObservation;
  inTab?: boolean;
}) {
  const { admin, toast } = useEdge();
  const packet = admin ? retained : undefined;
  const [expanded, expand] = useState(false);
  const [overflow, setOverflow] = useState(false);
  const box = useRef<HTMLPreElement>(null);
  const evidence = obs?.result.evidence;
  const { bytes, range, start, end } = useMemo(
    () => packetContent(packet, obs),
    [packet, obs],
  );
  const locate = useCallback(() => {
    const pre = box.current,
      mark = pre?.querySelector("mark");
    if (!pre || !mark) return;
    if (pre.scrollHeight <= pre.clientHeight) {
      mark.scrollIntoView?.({ block: "nearest" });
    } else {
      pre.scrollTop =
        mark.offsetTop -
        Math.max(0, (pre.clientHeight - mark.offsetHeight) / 2);
    }
  }, []);
  // Open on the request line. Jump to body evidence only on explicit demand.
  useLayoutEffect(() => {
    const pre = box.current;
    if (!pre || expanded) return;
    pre.scrollTop = 0;
    const measure = () => setOverflow(pre.scrollHeight > pre.clientHeight + 1);
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(pre);
    return () => observer.disconnect();
  }, [packet, expanded, obs]);
  function download() {
    const link = document.createElement("a");
    const url = URL.createObjectURL(
      new Blob([bytes], { type: "application/octet-stream" }),
    );
    link.href = url;
    link.download = "request.http";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  const where = evidence?.field?.location;
  const legacy = packet && !packet.demo && !packet.original;
  return (
    <section className="ce-packet" aria-label={msg("原始命中报文")}>
      <div className="ce-line ce-packet-head">
        <FileCode2 size={15} />
        <strong>{inTab ? msg("HTTP 请求") : msg("数据包原文")}</strong>
        {packet && (
          <small>
            {num(bytes.length)} B{packet.demo && <> · {msg("模拟报文")}</>}
            {legacy && <> · {msg("历史脱敏")}</>}
            {packet.partial && <> · {msg("已截断")}</>}
          </small>
        )}
        <span className="ce-spacer" />
        {range && (
          <Button
            size="sm"
            variant="ghost"
            aria-label={
              evidence?.localized ? msg("定位 Payload") : msg("定位字段")
            }
            title={evidence?.localized ? msg("定位 Payload") : msg("定位字段")}
            onClick={locate}
          >
            <Crosshair />
            <span>
              {evidence?.localized ? msg("定位 Payload") : msg("定位字段")}
            </span>
          </Button>
        )}
        {(expanded || overflow) && packet && (
          <Button
            variant="ghost"
            size="sm"
            aria-expanded={expanded}
            aria-label={expanded ? msg("收起报文") : msg("展开全部报文")}
            title={expanded ? msg("收起报文") : msg("展开全部报文")}
            onClick={() => expand(!expanded)}
          >
            {expanded ? <Minimize2 /> : <Maximize2 />}
          </Button>
        )}
        {packet && (
          <Button
            variant="ghost"
            size="sm"
            aria-label={msg("下载报文")}
            title={msg("下载报文")}
            onClick={download}
          >
            <Download />
          </Button>
        )}
        {packet && (
          <Button
            variant="ghost"
            size="sm"
            aria-label={msg("复制报文")}
            title={msg("复制已留存的报文")}
            onClick={() =>
              void Promise.resolve()
                .then(() => navigator.clipboard.writeText(packet.wire))
                .then(
                  () => toast(msg("已复制报文")),
                  () => toast(msg("复制失败，请手动选择报文")),
                )
            }
          >
            <Copy />
          </Button>
        )}
      </div>
      {packet ? (
        <>
          {range && range.readable !== range.match && (
            <div className="ce-match">
              <b>{evidence?.localized ? "Payload" : msg("命中字段")}</b>
              <code dir="ltr">{range.readable}</code>
              <small>{msg("URL 解码")}</small>
            </div>
          )}
          <pre
            className="ce-wire"
            data-expanded={expanded}
            ref={box}
            tabIndex={0}
          >
            {range ? (
              <>
                {range.before}
                <mark>{range.match}</mark>
                {range.after}
              </>
            ) : (
              packet.wire
            )}
          </pre>
          {range ? (
            <div className="ce-location">
              <b>
                {where ? where.toUpperCase() : "HTTP"} · [{start}, {end})
              </b>
              <span>
                {evidence?.localized
                  ? msg("高亮区间为引擎定位的 Payload 片段。")
                  : msg("高亮整个归因字段，未定位到更小的 Payload 片段。")}
              </span>
            </div>
          ) : (
            <small>
              {end > bytes.length && packet.partial
                ? msg("归因区间超出已保留的报文。")
                : msg("本次研判未返回可核对的字节区间。")}
            </small>
          )}
          {legacy && (
            <small>
              {msg("旧版仅保存了脱敏报文，星号覆盖的内容无法恢复。")}
            </small>
          )}
          {packet.wireBytes && (
            <small>{msg("报文含非 UTF-8 字节，定位使用原始字节偏移。")}</small>
          )}
        </>
      ) : (
        <div className="ce-missing-packet">
          {admin
            ? msg(
                "没有可用报文。本机保留近 24 小时内最近 512 份命中报文，历史摘要无法还原。",
              )
            : msg("仅管理员可查看原始报文。")}
        </div>
      )}
    </section>
  );
}
