import { appearanceTokens, DEFAULT_APPEARANCE } from "./appearance.ts";

// Concept 04, rebuilt on a 64 × 60 grid. The transparent channel stays open.
export const brandGeometry = {
  viewBox: "0 0 64 60",
  main: "M0 0H64V16H32V31H14V60H0Z",
  accent: "M40 24H64V60H24V40H40Z",
} as const;

function defaultBrand(theme: "light" | "dark") {
  const tokens = appearanceTokens(theme, DEFAULT_APPEARANCE);
  return {
    background: tokens["--background"].toUpperCase(),
    main: tokens["--brand-main"].toUpperCase(),
    accent: theme === "light" ? "#D1242F" : "#F43F5E",
  };
}

export const brandPalettes = [
  {
    id: "indigo",
    name: "暮山靛 · 绯红",
    character: "与控制台默认配色一致",
    light: defaultBrand("light"),
    dark: defaultBrand("dark"),
  },
  {
    id: "carbon",
    name: "墨黑 · 朱红",
    character: "鲜明，更有冲击力",
    light: { background: "#F6F5F1", main: "#171A18", accent: "#D24B45" },
    dark: { background: "#111313", main: "#F0F0E9", accent: "#F06159" },
  },
  {
    id: "wine",
    name: "暖黑 · 酒红",
    character: "克制，更偏企业品牌",
    light: { background: "#F1EEE8", main: "#272523", accent: "#9D3444" },
    dark: { background: "#191517", main: "#DFD8CE", accent: "#CD697C" },
  },
] as const;
