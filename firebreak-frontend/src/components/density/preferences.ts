import { msg, perLocale } from "@/i18n";
import { useEffect, useState } from "react";
import { baseSkin, normalizeSkin, type ComponentSkin } from "./finish";
import { modes, type Density } from "./tokens";

export const looks = perLocale(() => [
  { name: msg("经典"), hint: msg("跟随主题 · 轻投影"), skin: baseSkin },
  {
    name: msg("精密直角"),
    hint: msg("直角 · 无阴影"),
    skin: normalizeSkin({
      square: true,
      shadow: "none",
      accent: "#375679",
    }),
  },
  {
    name: msg("柔和悬浮"),
    hint: msg("12 px · 弹性"),
    skin: normalizeSkin({
      radius: 12,
      shadow: "raised",
      motion: "spring",
      accent: "#6452bc",
      gap: 2,
      gutter: 4,
      inset: 2,
    }),
  },
  {
    name: msg("青色辉光"),
    hint: msg("微光 · 弹性"),
    skin: normalizeSkin({
      radius: 6,
      glow: true,
      intensity: 70,
      motion: "spring",
      accent: "#007e88",
    }),
  },
]);

type Selection = { mode: Density; skin: ComponentSkin };
type Workspace = Selection & { saved?: Selection };
const initial: Selection = { mode: "compact", skin: baseSkin };
const standard: Selection = { mode: "standard", skin: baseSkin };
export const consoleStyleKey = "firebreak-console-style-v1";
export const storageKey = "firebreak-component-studio-v1";
function selection(input: Partial<Selection>, fallback: Density): Selection {
  return {
    mode: input.mode && modes.includes(input.mode) ? input.mode : fallback,
    skin: normalizeSkin(input.skin ?? {}),
  };
}
function read(key: string, defaults: Selection): Workspace {
  try {
    const data = JSON.parse(localStorage.getItem(key) || "null");
    if (!data || typeof data !== "object") return defaults;
    return {
      ...selection(data, defaults.mode),
      saved: data.saved ? selection(data.saved, defaults.mode) : undefined,
    };
  } catch {
    return defaults;
  }
}

export function useStyleKit(studio = true) {
  const key = studio ? storageKey : consoleStyleKey;
  const defaults = studio ? initial : standard;
  const [value, set] = useState(() => read(key, defaults));
  const [local, setLocal] = useState(true);
  useEffect(() => {
    try {
      const next = JSON.stringify(value);
      if (localStorage.getItem(key) !== next) localStorage.setItem(key, next);
      setLocal(true);
    } catch {
      setLocal(false);
    }
  }, [value, key]);
  useEffect(() => {
    function sync(event: StorageEvent) {
      if (event.key === key) set(read(key, defaults));
    }
    window.addEventListener("storage", sync);
    return () => window.removeEventListener("storage", sync);
  }, [key, defaults]);
  const { skin, mode, saved } = value;
  const signature = JSON.stringify(skin);
  const current = looks().find(
    (look) => JSON.stringify(look.skin) === signature,
  );
  const matchesSaved =
    saved?.mode === mode && JSON.stringify(saved.skin) === signature;
  return {
    mode,
    skin,
    current,
    local,
    saved,
    matchesSaved,
    label: current?.name ?? (matchesSaved ? msg("我的方案") : msg("自定义")),
    change: (mode: Density) => set((prev) => ({ ...prev, mode })),
    edit: (patch: Partial<ComponentSkin>) =>
      set((prev) => ({
        ...prev,
        skin: normalizeSkin({ ...prev.skin, ...patch }),
      })),
    apply: (skin: ComponentSkin) => set((prev) => ({ ...prev, skin })),
    reset: () => set((prev) => ({ ...prev, ...defaults })),
    save: () =>
      set((prev) => ({ ...prev, saved: { mode: prev.mode, skin: prev.skin } })),
    recall: () =>
      set((prev) => (prev.saved ? { ...prev, ...prev.saved } : prev)),
  };
}
export type StyleKit = ReturnType<typeof useStyleKit>;
