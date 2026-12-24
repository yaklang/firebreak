export type Theme = "light" | "dark";
export type Appearance = { color: string; tint: number };
export const APPEARANCE_KEY = "firebreak-appearance";
// Paired colors keep hue and contrast deliberate in both polarities.
export const palettePresets = [
  {
    name: "暮山靛",
    english: "Dusk Indigo",
    color: "#494fa8",
    night: "#afb7ff",
  },
  {
    name: "鸢尾紫",
    english: "Iris Violet",
    color: "#69419d",
    night: "#ceb0fa",
  },
  { name: "赤陶棕", english: "Terracotta", color: "#a34d36", night: "#f5b39f" },
  {
    name: "群青蓝",
    english: "Ultramarine",
    color: "#265cb4",
    night: "#9bbffd",
  },
  {
    name: "海湾蓝",
    english: "Harbor Blue",
    color: "#166989",
    night: "#8ccfe8",
  },
  { name: "岩板灰", english: "Slate", color: "#49566e", night: "#b9c7df" },
  { name: "桑葚紫", english: "Mulberry", color: "#843f80", night: "#e8b1e4" },
  { name: "玫瑰木", english: "Rosewood", color: "#9e405c", night: "#f4acc2" },
  {
    name: "琥珀褐",
    english: "Amber Umber",
    color: "#8f591b",
    night: "#edc58d",
  },
] as const;
export const DEFAULT_APPEARANCE: Appearance = {
  color: palettePresets[0].color,
  tint: 2,
};
const retiredColor = "#153e3b";
export function validColor(value: unknown): value is string {
  return (
    typeof value === "string" &&
    /^#[\da-f]{6}$/i.test(value) &&
    value.toLowerCase() !== retiredColor
  );
}
export function readAppearance(): Appearance {
  try {
    const value = JSON.parse(localStorage.getItem(APPEARANCE_KEY) || "null");
    if (
      typeof value?.color === "string" &&
      value.color.toLowerCase() === retiredColor
    ) {
      return {
        ...DEFAULT_APPEARANCE,
        tint:
          Number.isFinite(value.tint) && value.tint !== 4
            ? Math.min(12, Math.max(0, value.tint))
            : DEFAULT_APPEARANCE.tint,
      };
    }
    if (value && validColor(value.color) && Number.isFinite(value.tint)) {
      return {
        color: value.color.toLowerCase(),
        tint: Math.min(12, Math.max(0, value.tint)),
      };
    }
  } catch {
    /* Use the default when storage is unavailable or invalid. */
  }
  return { ...DEFAULT_APPEARANCE };
}
export function readTheme(): Theme {
  try {
    return localStorage.getItem("firebreak-theme") === "dark"
      ? "dark"
      : "light";
  } catch {
    return "light";
  }
}
function channels(hex: string) {
  return [1, 3, 5].map((start) => parseInt(hex.slice(start, start + 2), 16));
}
export function mixColor(a: string, b: string, ratio: number): string {
  const second = channels(b);
  return (
    "#" +
    channels(a)
      .map((value, i) =>
        Math.round(value * (1 - ratio) + second[i] * ratio)
          .toString(16)
          .padStart(2, "0"),
      )
      .join("")
  );
}
function luminance(color: string) {
  return channels(color)
    .map((value) => {
      const linear = value / 255;
      return linear <= 0.04045
        ? linear / 12.92
        : ((linear + 0.055) / 1.055) ** 2.4;
    })
    .reduce(
      (total, value, i) => total + value * [0.2126, 0.7152, 0.0722][i],
      0,
    );
}
export function contrastRatio(a: string, b: string) {
  const [high, low] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (high + 0.05) / (low + 0.05);
}
export function paletteScale(color: string) {
  return [
    mixColor(color, "#ffffff", 0.92),
    mixColor(color, "#ffffff", 0.74),
    mixColor(color, "#ffffff", 0.48),
    mixColor(color, "#ffffff", 0.23),
    color,
    mixColor(color, "#090e22", 0.32),
    mixColor(color, "#090e22", 0.6),
  ];
}
/** Theme colors never change the meaning of protection, attack or warning. */
export function appearanceTokens(
  theme: Theme,
  appearance: Appearance,
): Record<string, string> {
  const dark = theme === "dark";
  const seed = validColor(appearance.color)
    ? appearance.color.toLowerCase()
    : DEFAULT_APPEARANCE.color;
  const text = dark ? "#13172b" : "#ffffff";
  const preset = palettePresets.find((p) => p.color === seed);
  let primary = dark
    ? (preset?.night ?? mixColor(seed, "#ffffff", 0.62))
    : seed;
  const tint = Number.isFinite(appearance.tint)
    ? Math.max(0, Math.min(12, appearance.tint)) / 100
    : DEFAULT_APPEARANCE.tint / 100;
  const soft = mixColor(
    dark ? "#141824" : "#ffffff",
    primary,
    dark ? 0.145 : 0.09,
  );
  const background = mixColor(dark ? "#0d1015" : "#f6f7fa", seed, tint);
  const hover = mixColor(dark ? "#1d2432" : "#eef2f6", seed, tint / 2);
  // Check actual selection and surface colors, including maximum custom tint.
  for (
    let i = 0;
    i < 32 &&
    [text, soft, background, hover].some(
      (surface) => contrastRatio(primary, surface) < 4.5,
    );
    i++
  ) {
    primary = mixColor(primary, dark ? "#ffffff" : "#000000", 0.08);
  }
  return {
    "--primary": primary,
    "--brand-main": primary,
    "--primary-foreground": text,
    "--primary-fill": primary,
    "--primary-fill-foreground": text,
    "--ring": primary,
    "--sidebar-ring": primary,
    "--sidebar-primary": primary,
    "--sidebar-primary-foreground": text,
    "--accent": soft,
    "--accent-foreground": primary,
    "--sidebar-accent": soft,
    "--sidebar-accent-foreground": primary,
    "--surface-selected": soft,
    "--background": background,
    "--sidebar": mixColor(dark ? "#11151c" : "#f6f7f9", seed, tint / 2),
    "--surface-hover": hover,
  };
}
