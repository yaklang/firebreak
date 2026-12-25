import { msg } from "@/i18n";
import { useId, type ReactNode } from "react";
import { Dialog } from "radix-ui";
import { Search, X, CheckCircle2, Info, Inbox } from "lucide-react";
import { Button } from "./ui/button";
import { Input } from "./ui/input";
import { HeaderActions } from "./HeaderActions";

export function WorkspacePanel({
  title,
  description,
  actions,
  children,
  className = "",
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={"workspace-panel " + className}>
      <div className="workspace-panel-head">
        <div>
          <h2>{title}</h2>
          {description && <p title={description}>{description}</p>}
        </div>
        {actions && (
          <HeaderActions threshold={520}>
            <div className="workspace-actions">{actions}</div>
          </HeaderActions>
        )}
      </div>
      {children}
    </section>
  );
}
export function WorkspaceStats({
  items,
}: {
  items: { label: string; value: ReactNode; hint: string; tone?: string }[];
}) {
  return (
    <div className="workspace-stats">
      {items.map((item) => (
        <div key={item.label}>
          <span>{item.label}</span>
          <strong data-tone={item.tone}>{item.value}</strong>
          <small>{item.hint}</small>
        </div>
      ))}
    </div>
  );
}
export function StatePill({
  children,
  tone = "neutral",
}: {
  children: ReactNode;
  tone?: string;
}) {
  return (
    <span className="workspace-pill" data-tone={tone}>
      <i />
      {children}
    </span>
  );
}
export function WorkspaceSearch({
  value,
  onChange,
  label = msg("搜索名称或路径"),
}: {
  value: string;
  onChange: (value: string) => void;
  label?: string;
}) {
  return (
    <label className="workspace-search">
      <Search size={16} />
      <Input
        aria-label={label}
        placeholder={label}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    </label>
  );
}
export interface WorkspaceEmptyStep {
  badge?: string;
  title: string;
  detail: string;
}

export function WorkspaceEmpty({
  title = msg("没有符合条件的记录"),
  icon,
  tone = "neutral",
  compact = false,
  steps,
  actions,
  children,
}: {
  title?: string;
  icon?: ReactNode;
  tone?: "neutral" | "success" | "accent";
  compact?: boolean;
  steps?: WorkspaceEmptyStep[];
  actions?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div
      className="workspace-empty"
      data-tone={tone}
      data-compact={compact ? "true" : "false"}
    >
      <div className="workspace-empty-icon" aria-hidden="true">
        {icon ?? <Inbox size={22} />}
      </div>
      <h3>{title}</h3>
      <p>{children || msg("尝试调整筛选条件，或创建第一条记录。")}</p>
      {steps && steps.length > 0 && (
        <div className="workspace-empty-steps">
          {steps.map((step, index) => (
            <div className="workspace-empty-step" key={step.title + index}>
              <div className="workspace-empty-step-head">
                <span className="workspace-empty-step-badge">
                  {step.badge || String(index + 1).padStart(2, "0")}
                </span>
                <strong>{step.title}</strong>
              </div>
              <span>{step.detail}</span>
            </div>
          ))}
        </div>
      )}
      {actions && <div className="workspace-empty-actions">{actions}</div>}
    </div>
  );
}
export function WorkspaceNotice({
  children,
  error = false,
  onClose,
}: {
  children: ReactNode;
  error?: boolean;
  onClose?: () => void;
}) {
  return (
    <div
      className="workspace-notice"
      data-error={error}
      role={error ? "alert" : "status"}
    >
      {error ? <Info size={17} /> : <CheckCircle2 size={17} />}
      <span>{children}</span>
      {onClose && (
        <Button
          size="icon-sm"
          variant="ghost"
          aria-label={msg("关闭提示")}
          onClick={onClose}
        >
          <X size={16} />
        </Button>
      )}
    </div>
  );
}
export function WorkspaceModal({
  title,
  description,
  children,
  onClose,
  wide = false,
}: {
  title: string;
  description: string;
  children: ReactNode;
  onClose: () => void;
  wide?: boolean;
}) {
  return (
    <Dialog.Root
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay className="workspace-overlay" />
        <Dialog.Content className={"workspace-modal" + (wide ? " wide" : "")}>
          <div className="workspace-modal-head">
            <div>
              <Dialog.Title>{title}</Dialog.Title>
              <Dialog.Description>{description}</Dialog.Description>
            </div>
            <Dialog.Close asChild>
              <Button
                size="icon-sm"
                variant="ghost"
                aria-label={msg("关闭窗口")}
              >
                <X size={18} />
              </Button>
            </Dialog.Close>
          </div>
          <div className="workspace-modal-body">{children}</div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
export function WorkspaceField({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: (id: string) => ReactNode;
}) {
  const id = useId();
  return (
    <div className="workspace-field">
      <label htmlFor={id}>{label}</label>
      {children(id)}
      {hint && <p>{hint}</p>}
    </div>
  );
}
export function WorkspaceFooter({
  count,
  children,
}: {
  count?: number;
  children?: ReactNode;
}) {
  return (
    <div className="workspace-foot">
      <span>
        {count === undefined ? msg("演示数据") : msg("共 {0} 条记录", count)}
      </span>
      <span>{children || msg("模拟数据 · 当前会话内生效 · 刷新后重置")}</span>
    </div>
  );
}
