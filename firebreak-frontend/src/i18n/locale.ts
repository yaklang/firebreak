export const localeKey = "firebreak.ce.locale";
export type Locale = "zh-CN" | "en";

export function chooseLocale(
  saved: string | null,
  languages: readonly string[],
): Locale {
  if (saved === "en" || saved === "zh-CN") return saved;
  for (const language of languages) {
    if (/^zh(?:-|$)/i.test(language)) return "zh-CN";
    if (/^en(?:-|$)/i.test(language)) return "en";
  }
  return "en";
}

function preferredLocale() {
  let saved = null;
  try {
    saved = localStorage.getItem(localeKey);
  } catch {
    // Language switching also works in browsers with storage disabled.
  }
  const languages =
    typeof navigator === "undefined"
      ? []
      : navigator.languages || [navigator.language];
  return chooseLocale(saved, languages);
}

let current = preferredLocale();
export const locale = () => current;
const listeners = new Set<() => void>();

function updateDocument() {
  if (typeof document === "undefined") return;
  document.documentElement.lang = current;
  document.title =
    current === "en"
      ? "FireBreak CE | Community Edition"
      : "万径 · 止戈 | FireBreak CE - 社区版";
}

function select(next: Locale) {
  if (next === current) return;
  current = next;
  updateDocument();
  for (const listener of listeners) listener();
}

export function setLocale(next: Locale) {
  try {
    localStorage.setItem(localeKey, next);
  } catch {
    // The in-memory preference still lasts for the lifetime of this tab.
  }
  select(next);
}

function onStorage(event: StorageEvent) {
  if (event.key === localeKey || event.key === null) select(preferredLocale());
}
export function subscribe(listener: () => void) {
  if (!listeners.size) window.addEventListener("storage", onStorage);
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
    if (!listeners.size) window.removeEventListener("storage", onStorage);
  };
}
updateDocument();

// Keep static tables referentially stable for the lifetime of each locale.
export function perLocale<T>(build: () => T): () => T {
  const cache = new Map<Locale, T>();
  return () => {
    if (!cache.has(current)) cache.set(current, build());
    return cache.get(current)!;
  };
}
