import { msg } from "@/i18n";
import { useRef, type ReactNode, type MouseEvent } from "react";
import { Dialog } from "radix-ui";
import { X } from "lucide-react";
import { Button } from "@/components/ui/button";

// Some browsers leave mouse-activated buttons unfocused. Capture the actual
// opener before a portal mounts, without scrolling its table into view.
function focusDialogTrigger(event: MouseEvent<HTMLElement>) {
  const trigger =
    event.target instanceof Element
      ? event.target.closest<HTMLElement>(
          '[aria-haspopup="dialog"], [data-row-detail]',
        )
      : null;
  if (
    trigger &&
    event.currentTarget.contains(trigger) &&
    trigger !== document.activeElement
  ) {
    trigger.focus({ preventScroll: true });
  }
}

// Controlled Radix dialogs have no Dialog.Trigger to restore focus to.
export function useDialogReturnFocus(returnFocusTo?: HTMLElement | null) {
  const origin = useRef<HTMLElement | null>(null);
  const content = useRef<HTMLDivElement | null>(null);
  const fallbackArea = useRef<Element | null>(null);
  return {
    ref: content,
    onClickCapture: focusDialogTrigger,
    onEscapeKeyDown(event: KeyboardEvent) {
      // Radix registers its top layer in an effect. A fast Escape can still
      // reach the previous layer just after a second dialog receives focus.
      if (event.defaultPrevented) return;
      const dialogs = document.querySelectorAll<HTMLElement>(
        '[role="dialog"][data-state="open"]:not([aria-hidden="true"])',
      );
      const top = dialogs[dialogs.length - 1];
      if (top && content.current && top !== content.current) {
        event.preventDefault();
        top.querySelector<HTMLButtonElement>("[data-dialog-dismiss]")?.click();
      }
    },
    onOpenAutoFocus() {
      const active = document.activeElement;
      origin.current =
        returnFocusTo || (active instanceof HTMLElement ? active : null);
      fallbackArea.current =
        origin.current?.closest(".rd-panel, .rules-workbench, main") ?? null;
    },
    onCloseAutoFocus(event: Event) {
      // A drill-down can switch tabs while closing. Focusing the previous tab
      // would reactivate it, so resolve the selected tab after the transition.
      const target =
        origin.current?.isConnected &&
        origin.current !== document.body &&
        !origin.current.closest("[hidden]")
          ? origin.current
          : fallbackArea.current?.querySelector<HTMLElement>(
              ".rd-panel-head :is(button,a), [role=tab][aria-selected=true]",
            );
      if (
        !target ||
        target === document.body ||
        !target.isConnected ||
        target.closest('[inert], [aria-hidden="true"]')
      )
        return;
      const currentDialog = document.activeElement?.closest('[role="dialog"]');
      if (currentDialog && currentDialog !== target.closest('[role="dialog"]'))
        return;
      event.preventDefault();
      target.focus({ preventScroll: true });
    },
  };
}

// Keep native buttons for keyboard users and allow clicking a non-interactive cell.
export function openRowDetail(event: MouseEvent<HTMLTableRowElement>) {
  focusDialogTrigger(event);
  const target = event.target;
  if (
    !(target instanceof Element) ||
    !event.currentTarget.contains(target) ||
    target.closest("a, button, input, select, textarea") ||
    window.getSelection()?.type === "Range"
  )
    return;
  const button = event.currentTarget.querySelector<HTMLButtonElement>(
    "button[data-row-detail]",
  );
  button?.focus({ preventScroll: true });
  button?.click();
}

type DrawerControl =
  | { trigger: ReactNode; onClose?: never }
  | { trigger?: never; onClose: () => void };

export function DetailDrawer({
  title,
  description,
  trigger,
  children,
  onClose,
  returnFocusTo,
  className = "",
  closeLabel,
}: DrawerControl & {
  title: string;
  description: ReactNode;
  children: ReactNode;
  returnFocusTo?: HTMLElement | null;
  className?: string;
  closeLabel?: string;
}) {
  const focus = useDialogReturnFocus(returnFocusTo);
  const triggerRef = useRef<HTMLButtonElement>(null);
  return (
    <Dialog.Root
      open={onClose ? true : undefined}
      onOpenChange={(open) => {
        if (!open) onClose?.();
      }}
    >
      {trigger && (
        <Dialog.Trigger ref={triggerRef} asChild>
          {trigger}
        </Dialog.Trigger>
      )}
      <Dialog.Portal>
        <Dialog.Overlay className="inventory-drawer-overlay" />
        <Dialog.Content
          className={`inventory-drawer ${className}`.trim()}
          {...focus}
          onCloseAutoFocus={
            trigger
              ? (event) => {
                  if (triggerRef.current?.isConnected) {
                    event.preventDefault();
                    triggerRef.current.focus({ preventScroll: true });
                  }
                }
              : focus.onCloseAutoFocus
          }
        >
          <header>
            <div>
              <Dialog.Title>{title}</Dialog.Title>
              <Dialog.Description>{description}</Dialog.Description>
            </div>
            <Dialog.Close asChild>
              <Button
                variant="ghost"
                size="icon-sm"
                data-dialog-dismiss
                aria-label={closeLabel || msg("关闭{0}", title)}
              >
                <X size={18} />
              </Button>
            </Dialog.Close>
          </header>
          <div className="inventory-drawer-body">{children}</div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
