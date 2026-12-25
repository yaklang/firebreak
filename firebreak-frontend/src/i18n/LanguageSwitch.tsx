import { useSyncExternalStore } from "react";
import { Languages } from "lucide-react";
import { Button } from "@/components/density";
import { locale, setLocale, subscribe } from "./locale";

export function useLocale() {
  return useSyncExternalStore(subscribe, locale);
}

export function LanguageSwitch() {
  const next = useLocale() === "en" ? "zh-CN" : "en";
  const title = next === "en" ? "Switch to English" : "切换到简体中文";
  return (
    <Button
      type="button"
      variant="ghost"
      className="ce-language"
      lang={next}
      title={title}
      aria-label={title}
      onClick={() => setLocale(next)}
    >
      <Languages aria-hidden="true" />
      <span>{next === "en" ? "EN" : "中文"}</span>
    </Button>
  );
}
