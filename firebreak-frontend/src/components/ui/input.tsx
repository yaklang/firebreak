import { msg } from "@/i18n";
import * as React from "react";
import { cn } from "@/lib/utils";

function Input({
  className,
  type,
  onInvalid,
  onInput,
  ...props
}: React.ComponentProps<"input">) {
  return (
    <input
      type={type}
      onInvalid={(event) => {
        const el = event.currentTarget;
        el.setCustomValidity("");
        const state = el.validity;
        if (state.valueMissing) el.setCustomValidity(msg("请填写此字段。"));
        else if (state.typeMismatch && type === "url")
          el.setCustomValidity(msg("请输入完整的网址。"));
        else if (state.patternMismatch && el.pattern === "[0-9]{5}")
          el.setCustomValidity(msg("请输入 5 位数字。"));
        onInvalid?.(event);
      }}
      onInput={(event) => {
        event.currentTarget.setCustomValidity("");
        onInput?.(event);
      }}
      data-slot="input"
      className={cn(
        "h-8 w-full min-w-0 rounded-lg border border-input bg-transparent px-2.5 py-1 text-base transition-colors outline-none file:inline-flex file:h-6 file:border-0 file:bg-transparent file:text-sm file:font-medium file:text-foreground placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 disabled:pointer-events-none disabled:cursor-not-allowed disabled:bg-input/50 disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 md:text-sm dark:bg-input/30 dark:disabled:bg-input/80 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40",
        className,
      )}
      {...props}
    />
  );
}

export { Input };
