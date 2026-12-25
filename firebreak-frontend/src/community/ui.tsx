import { useError } from "./useError";
import { diagnostic } from "@/i18n/diagnostics";
import { locale, msg } from "@/i18n";
import {
  createContext,
  useContext,
  useEffect,
  useState,
  useRef,
  type ReactNode,
} from "react";
import { ArrowRight, Check, Info, RefreshCw } from "lucide-react";
import {
  Tabs,
  TabsList,
  TabsTrigger,
  TabsContent,
  Button,
} from "@/components/density";
import { IsoDevice } from "@/iso-devices";
import type { DeviceKind } from "@/device-kinds";
import { api, type Snapshot, type EventRow } from "./api";
export type Workspace = {
  s: Snapshot;
  events: EventRow[];
  admin: boolean;
  at: number;
  reload: () => void;
  ask: (seed?: string) => void;
  toast: (value: string) => void;
};
export const Context = createContext<Workspace | null>(null);
export function useEdge() {
  const edge = useContext(Context);
  if (!edge) throw Error(msg("本机会话不可用"));
  return edge;
}
export function useTask() {
  const [busy, pending] = useState(false),
    [error, setError] = useError();
  const lock = useRef(false);
  const run = async (fn: () => Promise<void>) => {
    if (lock.current) return;
    lock.current = true;
    pending(true);
    setError("");
    try {
      await fn();
    } catch (e) {
      setError(e);
    } finally {
      pending(false);
      lock.current = false;
    }
  };
  return { busy, error, run, clear: () => setError("") };
}
export function useLoad<T>(url: string, revision = 0) {
  const [data, set] = useState<T>(),
    [error, fail] = useError(),
    [key, refetch] = useState(0);
  useEffect(() => {
    const ctl = new AbortController();
    api<T>(url, undefined, ctl.signal)
      .then((x) => {
        if (!ctl.signal.aborted) {
          set(x);
          fail("");
        }
      })
      .catch((e) => {
        if (!ctl.signal.aborted) fail(e);
      });
    return () => ctl.abort();
  }, [key, url, revision]);
  return {
    data,
    reload: () => refetch((v) => v + 1),
    notice: error ? (
      <Note error={error} retry={() => refetch((v) => v + 1)} />
    ) : !data ? (
      <p className="ce-loading">{msg("正在读取本机数据…")}</p>
    ) : null,
  };
}
export function CommunityWordmark() {
  return (
    <span className="ce-wordmark">
      <span className={locale() === "en" ? "brand-name-en" : "brand-name-zh"}>
        {msg("万径 · 止戈")}
      </span>
      <span>{msg("FireBreak CE - 社区版")}</span>
    </span>
  );
}

export function Heading({
  title,
  tag,
  children,
}: {
  title: string;
  tag?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="ce-head">
      <div className="ce-line">
        <h1>{title}</h1>
        {tag}
      </div>
      <div className="ce-line">{children}</div>
    </div>
  );
}
export function Note({
  error,
  retry,
  children,
}: {
  error?: string;
  children?: ReactNode;
  retry?: () => void;
}) {
  if (!error && !children) return null;
  return (
    <div
      className={"ce-note" + (error ? " is-error" : "")}
      role={error ? "alert" : "note"}
    >
      <Info size={15} />
      <div>{error ? diagnostic(error) : children}</div>
      {retry && (
        <Button size="sm" variant="outline" onClick={retry}>
          {msg("重试")}
        </Button>
      )}
    </div>
  );
}
export function Switcher({
  items,
  value,
  onChange,
  children,
  extra,
}: {
  items: Record<string, ReactNode>;
  value: string;
  onChange: (value: string) => void;
  children: ReactNode;
  extra?: ReactNode;
}) {
  return (
    <Tabs value={value} onValueChange={onChange} className="ce-tabs">
      <div className="ce-tabline">
        <TabsList>
          {Object.entries(items).map(([k, v]) => (
            <TabsTrigger key={k} value={k}>
              {v}
            </TabsTrigger>
          ))}
        </TabsList>
        {extra}
      </div>
      <TabsContent value={value} className="ce-stack">
        {children}
      </TabsContent>
    </Tabs>
  );
}
export function Metrics({
  items,
}: {
  items: [string, ReactNode, ReactNode?][];
}) {
  return (
    <div className="ce-metrics">
      {items.map(([name, value, desc]) => (
        <div key={name}>
          <div>
            <span>{name}</span>
            <strong>{value}</strong>
          </div>
          {desc && <small>{desc}</small>}
        </div>
      ))}
    </div>
  );
}
export function KV({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="ce-kv">
      {items.map(([k, v], i) => (
        <div key={typeof k === "string" ? k : i}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}
export function Action({
  to,
  children,
  primary = false,
}: {
  to: string;
  children: ReactNode;
  primary?: boolean;
}) {
  return (
    <Button asChild variant={primary ? "default" : "outline"}>
      <a href={"#" + to}>
        {children}
        <ArrowRight />
      </a>
    </Button>
  );
}
export function IconDevice({ kind }: { kind: DeviceKind }) {
  return (
    <svg className="ce-device" aria-hidden viewBox="-42 -61 84 90">
      <IsoDevice kind={kind} />
    </svg>
  );
}
export function Empty({
  kind,
  title,
  description,
  children,
}: {
  kind: DeviceKind;
  title: string;
  description: string;
  children?: ReactNode;
}) {
  return (
    <div className="ce-empty">
      <IconDevice kind={kind} />
      <div>
        <h3>{title}</h3>
        <p>{description}</p>
      </div>
      {children}
    </div>
  );
}
export function Confirm({
  label,
  summary,
  onConfirm,
  busy = false,
  danger = false,
}: {
  label: string;
  summary: string;
  onConfirm: () => void;
  busy?: boolean;
  danger?: boolean;
}) {
  const [ok, tick] = useState(false);
  return (
    <div className="ce-confirm">
      <label className="ce-check">
        <input
          type="checkbox"
          checked={ok}
          onChange={(e) => tick(e.target.checked)}
        />
        {summary}
      </label>
      <Button
        onClick={onConfirm}
        disabled={!ok || busy}
        variant={danger ? "destructive" : "default"}
      >
        {busy ? <RefreshCw className="animate-spin" /> : <Check />}
        {label}
      </Button>
    </div>
  );
}
