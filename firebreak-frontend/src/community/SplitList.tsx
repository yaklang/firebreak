import { useError } from "./useError";
import { msg } from "@/i18n";
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { ChevronDown, ChevronUp, X } from "lucide-react";
import { Button } from "@/components/density";
import { num } from "./api";
import { Note, useEdge } from "./ui";

type Page<Row, Stats> = { rows: Row[]; next?: string; stats?: Stats };
type Load<Row, Stats> = (
  cursor: string | undefined,
  signal: AbortSignal,
) => Promise<Page<Row, Stats>>;

export type Steps = {
  previous?: () => void;
  next?: () => void;
  close: () => void;
  index: number;
  total: number;
};

// Same scrolling and selection model for sources, raw events and SecVec.
// Swapping the loader changes the query and invalidates all in-flight pages.
export function useSplitList<Row, Stats>(
  fetchPage: Load<Row, Stats>,
  keyOf: (r: Row) => string,
  initial = "",
  auto = true,
) {
  const { at } = useEdge();
  const [data, put] = useState<Page<Row, Stats>>(),
    [error, warn] = useError(),
    [busy, wait] = useState(false);
  const [selected, select] = useState(initial);
  const view = useRef<HTMLDivElement>(null),
    request = useRef<AbortController | null>(null);
  const pick = useCallback(
    (id: string) => select((v) => (v === id ? "" : id)),
    [],
  );
  const rows = data?.rows || [],
    index = rows.findIndex((r) => keyOf(r) === selected),
    row = rows[index];
  const load = useCallback(
    async (cursor?: string, advanceFrom?: string, background = false) => {
      if (request.current) return;
      const ctl = new AbortController();
      request.current = ctl;
      wait(true);
      warn("");
      try {
        const page = await fetchPage(cursor, ctl.signal);
        if (
          ctl.signal.aborted ||
          (background &&
            (view.current?.scrollTop ||
              view.current?.querySelector('tr[aria-selected="true"]')))
        )
          return;
        put((prev) =>
          cursor && prev
            ? { ...prev, rows: prev.rows.concat(page.rows), next: page.next }
            : page,
        );
        if (advanceFrom && page.rows[0])
          select((id) => (id === advanceFrom ? keyOf(page.rows[0]) : id));
      } catch (e) {
        if (!ctl.signal.aborted) warn(e);
      } finally {
        if (request.current === ctl) {
          request.current = null;
          wait(false);
        }
      }
    },
    [fetchPage, keyOf],
  );
  useEffect(() => {
    if (view.current) view.current.scrollTop = 0;
    put(undefined);
    select(initial);
    void load();
    return () => {
      request.current?.abort();
      request.current = null;
    };
  }, [load, initial]);
  const lastRefresh = useRef(at);
  useEffect(() => {
    if (lastRefresh.current === at) return;
    lastRefresh.current = at;
    if (auto && !selected && !view.current?.scrollTop && !error)
      void load(undefined, undefined, true);
  }, [at, auto, selected, error, load]);
  useLayoutEffect(() => {
    const el = view.current,
      tr = el?.querySelector<HTMLTableRowElement>('tr[aria-selected="true"]');
    if (!el || !tr) return;
    const top = tr.getBoundingClientRect().top - el.getBoundingClientRect().top;
    const header = el.querySelector("thead")?.clientHeight || 0;
    if (top < header) el.scrollTop += top - header;
    else if (top + tr.clientHeight > el.clientHeight)
      el.scrollTop += top + tr.clientHeight - el.clientHeight;
  }, [selected, index]);
  useEffect(() => {
    const el = view.current;
    if (
      el &&
      el.clientHeight &&
      el.scrollHeight <= el.clientHeight &&
      data?.next &&
      !busy &&
      !error
    )
      void load(data.next);
  }, [data, busy, error, load, selected]);
  function refresh() {
    select("");
    if (view.current) view.current.scrollTop = 0;
    void load();
  }
  const previous = index > 0 ? () => select(keyOf(rows[index - 1])) : undefined;
  const next = rows[index + 1]
    ? () => select(keyOf(rows[index + 1]))
    : data?.next && !busy
      ? () => void load(data.next, selected)
      : undefined;
  const close = () => select("");
  const steps = (total: number): Steps => ({
    previous,
    next,
    index,
    total,
    close,
  });
  return {
    rows,
    row,
    stats: data?.stats,
    selected,
    select,
    pick,
    steps,
    refresh,
    busy,
    scroll: {
      view,
      busy,
      error,
      active: !!row,
      loaded: !!data,
      length: rows.length,
      more: data?.next ? () => void load(data.next) : undefined,
      retry: () => void load(data?.next),
      up: previous,
      down: next,
      close,
    },
  };
}

export function SplitScroll({
  state,
  name,
  children,
  empty,
  className = "",
  unit = msg("条记录"),
}: {
  state: ReturnType<typeof useSplitList>["scroll"];
  name: string;
  children: ReactNode;
  empty?: ReactNode;
  className?: string;
  unit?: string;
}) {
  const {
    view,
    busy,
    error,
    active,
    loaded,
    length,
    more,
    retry,
    up,
    down,
    close,
  } = state;
  return (
    <div
      className={
        "ce-table ce-alert-scroll " + className + (active ? " is-split" : "")
      }
      ref={view}
      role="region"
      aria-label={name}
      tabIndex={0}
      onScroll={(e) => {
        const el = e.currentTarget;
        if (
          el.scrollHeight - el.scrollTop - el.clientHeight < 110 &&
          !error &&
          !busy
        )
          more?.();
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape" && active) {
          e.preventDefault();
          e.stopPropagation();
          close();
        }
        if (e.key === "ArrowDown" || e.key === "ArrowUp") {
          e.preventDefault();
          if (!active || e.key === "ArrowDown") down?.();
          else up?.();
        }
      }}
    >
      {children}
      {error ? (
        <Note error={error} retry={retry} />
      ) : !length && loaded ? (
        empty
      ) : (
        (busy || more || length > 8) && (
          <div className="ce-page-tail">
            {busy ? (
              msg("正在加载…")
            ) : more ? (
              <button className="ce-link" onClick={more}>
                {msg("加载更多")}
              </button>
            ) : (
              msg("已显示全部 ") + num(length) + " " + unit
            )}
          </div>
        )
      )}
    </div>
  );
}

export function SelectionActions({
  steps,
  closeLabel,
  children,
}: {
  steps: Steps;
  closeLabel: string;
  children?: ReactNode;
}) {
  const { previous, next, close, index, total } = steps;
  const counter = useRef<HTMLElement>(null);
  useEffect(() => {
    const escape = (e: KeyboardEvent) => {
      if (
        e.key !== "Escape" ||
        e.defaultPrevented ||
        counter.current?.closest("[hidden]") ||
        document.querySelector('[role="dialog"],[role="menu"]') ||
        (e.target instanceof Element &&
          e.target.closest("input,select,textarea"))
      )
        return;
      e.preventDefault();
      close();
    };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, [close]);
  return (
    <>
      <small ref={counter}>
        {num(index + 1)} / {num(total)}
      </small>
      <Button
        size="sm"
        variant="ghost"
        aria-label={msg("上一条")}
        title={msg("上一条")}
        disabled={!previous}
        onClick={previous}
      >
        <ChevronUp />
      </Button>
      <Button
        size="sm"
        variant="ghost"
        aria-label={msg("下一条")}
        title={msg("下一条")}
        disabled={!next}
        onClick={next}
      >
        <ChevronDown />
      </Button>
      {children}
      <Button
        size="sm"
        variant="ghost"
        aria-label={closeLabel}
        title={closeLabel}
        onClick={close}
      >
        <X />
      </Button>
    </>
  );
}
