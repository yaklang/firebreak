import { msg } from "@/i18n";
import {
  Children,
  Fragment,
  isValidElement,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { Popover } from "radix-ui";
import { MoreHorizontal, X } from "lucide-react";
import { Button } from "./ui/button";

const HEADER_SELECTOR =
  ".page-heading, .aw-overview-primary-heading, .workspace-panel-head, .panel-heading, .setup-intro, .connection-review-heading, .edge-admission > header";
const FALLBACK_ITEM_GAP = 8;
const MORE_BUTTON_WIDTH = 34;
const FALLBACK_ITEM_WIDTH = 96;

function flattenActionItems(nodes: ReactNode): ReactNode[] {
  const result: ReactNode[] = [];
  for (const child of Children.toArray(nodes)) {
    if (
      isValidElement<{ children?: ReactNode }>(child) &&
      child.type === Fragment
    ) {
      result.push(...flattenActionItems(child.props.children));
    } else {
      result.push(child);
    }
  }
  return result;
}

/** Right-to-left Priority+ overflow: moves lowest-priority leftmost items into a popover as space narrows. */
export function HeaderActions({
  children,
  primary,
  threshold = 760,
}: {
  children: ReactNode;
  primary?: ReactNode;
  threshold?: number;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const primaryRef = useRef<HTMLDivElement>(null);
  const itemRefs = useRef<(HTMLDivElement | null)[]>([]);
  const measuredWidthsRef = useRef<number[]>([]);
  const hasRealGeometryRef = useRef(false);

  const items = flattenActionItems(children);
  const itemCount = items.length;
  if (measuredWidthsRef.current.length !== itemCount) {
    measuredWidthsRef.current = measuredWidthsRef.current.slice(0, itemCount);
  }

  const [overflowCount, setOverflowCount] = useState(0);
  const [primaryCompact, setPrimaryCompact] = useState(false);

  useLayoutEffect(() => {
    const header = ref.current?.closest(HEADER_SELECTOR);
    if (!(header instanceof HTMLElement)) return;

    const measure = () => {
      if (!header.clientWidth) {
        if (!hasRealGeometryRef.current) {
          const fallbackAll =
            typeof window !== "undefined" && window.innerWidth < threshold
              ? itemCount
              : 0;
          setOverflowCount((prev) =>
            prev === fallbackAll ? prev : fallbackAll,
          );
          setPrimaryCompact((prev) =>
            prev === (fallbackAll === itemCount && itemCount > 0)
              ? prev
              : fallbackAll === itemCount && itemCount > 0,
          );
        }
        return;
      }

      for (let i = 0; i < itemCount; i++) {
        const el = itemRefs.current[i];
        if (!el) continue;
        const width = Math.ceil(el.getBoundingClientRect().width);
        if (width > 0) {
          measuredWidthsRef.current[i] = width;
        }
      }
      const primaryW = primaryRef.current
        ? Math.ceil(primaryRef.current.getBoundingClientRect().width)
        : 0;
      const hasGeometry =
        measuredWidthsRef.current.some((w) => w > 0) || primaryW > 0;
      hasRealGeometryRef.current = hasGeometry;

      if (!hasGeometry) {
        const nextOverflow = header.clientWidth < threshold ? itemCount : 0;
        const nextCompact = nextOverflow === itemCount && itemCount > 0;
        setOverflowCount((prev) =>
          prev === nextOverflow ? prev : nextOverflow,
        );
        setPrimaryCompact((prev) =>
          prev === nextCompact ? prev : nextCompact,
        );
        return;
      }

      const cs = getComputedStyle(header);
      const padX =
        (parseFloat(cs.paddingLeft) || 0) + (parseFloat(cs.paddingRight) || 0);
      const innerW = Math.max(0, header.clientWidth - padX);
      const titleEl = header.querySelector(
        "h1, h2, h3, :scope > [role='tablist']",
      );
      const rawTitleW =
        titleEl instanceof HTMLElement
          ? Math.ceil(
              titleEl.scrollWidth || titleEl.getBoundingClientRect().width,
            )
          : 0;
      const titleW =
        titleEl?.getAttribute("role") === "tablist"
          ? rawTitleW
          : Math.min(rawTitleW, Math.max(88, Math.floor(innerW * 0.45)));
      const extra = header.querySelector<HTMLElement>(".heading-extra");
      const extraWidth = extra
        ? Math.ceil(extra.getBoundingClientRect().width) + 12
        : 0;
      const available = Math.max(
        0,
        innerW - titleW - extraWidth - (titleW > 0 ? 16 : 0),
      );

      const gap = ref.current
        ? parseFloat(getComputedStyle(ref.current).columnGap)
        : NaN;
      const itemGap = Number.isFinite(gap) ? gap : FALLBACK_ITEM_GAP;
      let totalAll = primaryW;
      for (let i = 0; i < itemCount; i++) {
        const w = measuredWidthsRef.current[i] || FALLBACK_ITEM_WIDTH;
        totalAll += (totalAll > 0 ? itemGap : 0) + w;
      }

      let nextOverflow = 0;
      if (totalAll > available) {
        let used = primaryW + (primaryW > 0 ? itemGap : 0) + MORE_BUTTON_WIDTH;
        let kept = 0;
        for (let i = itemCount - 1; i >= 0; i--) {
          const w = measuredWidthsRef.current[i] || FALLBACK_ITEM_WIDTH;
          if (used + itemGap + w <= available) {
            used += itemGap + w;
            kept += 1;
          } else {
            break;
          }
        }
        nextOverflow = itemCount - kept;
      }

      const nextCompact =
        nextOverflow === itemCount &&
        itemCount > 0 &&
        primaryW > 0 &&
        primaryW + itemGap + MORE_BUTTON_WIDTH > available;

      setOverflowCount((prev) => (prev === nextOverflow ? prev : nextOverflow));
      setPrimaryCompact((prev) => (prev === nextCompact ? prev : nextCompact));
    };

    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(header);
    // Changing density or revealing a filter reset can resize a group without resizing the header.
    for (const item of itemRefs.current) {
      if (item) observer.observe(item);
    }
    return () => observer.disconnect();
  }, [threshold, itemCount, Boolean(primary), overflowCount]);

  const clampedOverflow = Math.min(overflowCount, itemCount);
  const overflowItems = items.slice(0, clampedOverflow);
  const inlineItems = items.slice(clampedOverflow);
  const isCompactAttr = hasRealGeometryRef.current
    ? primaryCompact
    : clampedOverflow === itemCount && itemCount > 0;

  return (
    <div ref={ref} className="header-actions" data-compact={isCompactAttr}>
      {overflowItems.length > 0 && (
        <Popover.Root>
          <Popover.Trigger asChild>
            <Button
              variant="outline"
              size="icon-sm"
              aria-label={msg("更多页面操作")}
              title={msg("更多页面操作")}
            >
              <MoreHorizontal size={17} />
            </Button>
          </Popover.Trigger>
          <Popover.Portal>
            <Popover.Content
              className="header-controls-popover"
              align="end"
              sideOffset={8}
              collisionPadding={10}
              aria-label={msg("页面操作")}
              onInteractOutside={(event) => {
                if (
                  event.target instanceof Element &&
                  event.target.closest('[role="dialog"]')
                )
                  event.preventDefault();
              }}
            >
              <div className="header-controls-title">
                <strong>{msg("页面操作")}</strong>
                <Popover.Close asChild>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    aria-label={msg("关闭页面操作")}
                  >
                    <X size={15} />
                  </Button>
                </Popover.Close>
              </div>
              {overflowItems.map((item, idx) => (
                <div key={`ha-pop-${idx}`} className="header-action-item">
                  {item}
                </div>
              ))}
            </Popover.Content>
          </Popover.Portal>
        </Popover.Root>
      )}
      {inlineItems.map((item, idx) => {
        const originalIndex = clampedOverflow + idx;
        return (
          <div
            key={`ha-item-${originalIndex}`}
            className="header-action-item"
            ref={(el) => {
              itemRefs.current[originalIndex] = el;
            }}
          >
            {item}
          </div>
        );
      })}
      {primary && (
        <div ref={primaryRef} className="header-action-item">
          {primary}
        </div>
      )}
    </div>
  );
}
