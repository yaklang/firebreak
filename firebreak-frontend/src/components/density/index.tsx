import { msg } from "@/i18n";
import {
  createContext,
  useContext,
  useId,
  type ComponentProps,
  type ReactNode,
} from "react";
import { Switch } from "radix-ui";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { Button } from "../ui/button";
import { type Density } from "./tokens";
import {
  baseSkin,
  componentVariables,
  effectiveSizes,
  normalizeSkin,
  type ComponentSkin,
} from "./finish";
import "./density.css";

export * from "./tokens";
export * from "./finish";
export { Button } from "../ui/button";
export { Input } from "../ui/input";
export { NativeSelect } from "../ui/native-select";
export { Badge } from "../ui/badge";
export * from "../ui/card";
export * from "../ui/table";
export * from "../ui/tabs";
export * from "../ui/tooltip";
export { DetailDrawer } from "../DetailDrawer";
export {
  WorkspaceEmpty,
  WorkspaceNotice,
  WorkspaceModal,
} from "../WorkspaceUI";
export { SecVecFingerprint } from "./SecVecFingerprint";

const ModeContext = createContext({
  mode: "standard" as Density,
  skin: baseSkin,
});
export function useDensity() {
  const { mode, skin } = useContext(ModeContext);
  return { mode, skin, tokens: effectiveSizes(mode, skin) };
}

/** Scope to a content area. Portals can use a nested scope that inherits the mode. */
export function DensityScope({
  mode,
  skin: overrides,
  style,
  className = "",
  ...props
}: ComponentProps<"div"> & { mode?: Density; skin?: Partial<ComponentSkin> }) {
  const parent = useContext(ModeContext);
  const current = mode ?? parent.mode;
  const skin = overrides
    ? normalizeSkin({ ...parent.skin, ...overrides })
    : parent.skin;
  return (
    <ModeContext.Provider value={{ mode: current, skin }}>
      <div
        {...props}
        className={"fb-density " + className}
        data-density={current}
        data-motion={skin.motion}
        data-glow={skin.glow}
        data-square={skin.square}
        style={{ ...componentVariables(current, skin), ...style }}
      />
    </ModeContext.Provider>
  );
}
export function Stack({ className = "", ...props }: ComponentProps<"div">) {
  return <div className={"fb-stack " + className} {...props} />;
}
export function Toolbar({ className = "", ...props }: ComponentProps<"div">) {
  return <div className={"fb-toolbar " + className} {...props} />;
}
export function Panel({
  title,
  icon,
  actions,
  children,
  flush = false,
  className = "",
  ...props
}: Omit<ComponentProps<"section">, "title"> & {
  title: ReactNode;
  icon?: ReactNode;
  actions?: ReactNode;
  flush?: boolean;
}) {
  const titleId = useId();
  return (
    <section
      aria-labelledby={titleId}
      data-slot="card"
      className={"fb-panel " + className}
      {...props}
    >
      <header className="fb-panel-head">
        <h2 id={titleId}>
          {icon}
          {title}
        </h2>
        {actions && <Toolbar>{actions}</Toolbar>}
      </header>
      {flush ? children : <Stack className="fb-panel-body">{children}</Stack>}
    </section>
  );
}
type FieldBinding = {
  id: string;
  "aria-invalid"?: boolean;
  "aria-describedby"?: string;
};
export function Field({
  label,
  hint,
  error,
  children,
}: {
  label: ReactNode;
  hint?: ReactNode;
  error?: string;
  children: (props: FieldBinding) => ReactNode;
}) {
  const id = useId();
  return (
    <div className="fb-field">
      <label htmlFor={id}>{label}</label>
      {children({
        id,
        "aria-invalid": error ? true : undefined,
        "aria-describedby": error || hint ? id + "-hint" : undefined,
      })}
      {(error || hint) && (
        <span role={error ? "alert" : undefined} id={id + "-hint"}>
          {error || hint}
        </span>
      )}
    </div>
  );
}
export function Toggle({
  label,
  hideLabel = false,
  ...props
}: ComponentProps<typeof Switch.Root> & {
  label: string;
  hideLabel?: boolean;
}) {
  const id = useId();
  return (
    <label className="fb-toggle" htmlFor={id}>
      <Switch.Root {...props} className="fb-switch" id={id}>
        <Switch.Thumb />
      </Switch.Root>
      <span className={hideLabel ? "sr-only" : undefined}>{label}</span>
    </label>
  );
}
export type Tone = "neutral" | "success" | "warning" | "danger" | "info";
export function Status({
  tone = "neutral",
  children,
}: {
  tone?: Tone;
  children: ReactNode;
}) {
  return (
    <span className="fb-status" data-tone={tone}>
      <i />
      {children}
    </span>
  );
}
export function Severity({ level }: { level: "high" | "medium" | "low" }) {
  return (
    <span
      className="fb-severity"
      data-tone={{ high: "danger", medium: "warning", low: "info" }[level]}
    >
      {{ high: msg("高危"), medium: msg("中危"), low: msg("低危") }[level]}
    </span>
  );
}
export function Meter({
  label,
  value,
  max = 100,
  tone = "info",
}: {
  label: string;
  value: number;
  max?: number;
  tone?: Tone;
}) {
  const total = Math.max(1, max);
  const n = Math.max(0, Math.min(total, value));
  return (
    <div
      className="fb-meter"
      role="meter"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={total}
      aria-valuenow={n}
      data-tone={tone}
    >
      <span style={{ width: (n / total) * 100 + "%" }} />
    </div>
  );
}
export function Metric({
  label,
  value,
  unit,
  hint,
  graphic,
}: {
  label: string;
  value: ReactNode;
  unit?: string;
  hint?: ReactNode;
  graphic?: ReactNode;
}) {
  return (
    <div className="fb-metric">
      <span>{label}</span>
      <div>
        <strong>{value}</strong>
        {unit && <small>{unit}</small>}
        {graphic}
      </div>
      {hint && <small>{hint}</small>}
    </div>
  );
}
export function Pagination({
  page,
  pageSize,
  total,
  onPage,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPage: (next: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / Math.max(1, pageSize)));
  const shown = Math.min(pages, Math.max(1, page));
  return (
    <Toolbar className="fb-pagination" role="group" aria-label={msg("分页")}>
      <span aria-live="polite">
        {total > 0 ? (shown - 1) * pageSize + 1 : 0}–
        {Math.min(shown * pageSize, total)} / {total}
        {msg(" 条")}
      </span>
      <Button
        size="icon-sm"
        variant="outline"
        disabled={shown === 1}
        aria-label={msg("上一页")}
        onClick={() => onPage(shown - 1)}
      >
        <ChevronLeft />
      </Button>
      <span>
        {shown} / {pages}
      </span>
      <Button
        size="icon-sm"
        variant="outline"
        disabled={shown === pages}
        aria-label={msg("下一页")}
        onClick={() => onPage(shown + 1)}
      >
        <ChevronRight />
      </Button>
    </Toolbar>
  );
}

export function Timeline({
  items,
}: {
  items: readonly { time: string; title: ReactNode; detail?: ReactNode }[];
}) {
  return (
    <ol className="fb-timeline">
      {items.map(({ time, title, detail }, i) => (
        <li key={time + "-" + i}>
          <time>{time}</time>
          <b>{title}</b>
          {detail && <span>{detail}</span>}
        </li>
      ))}
    </ol>
  );
}
