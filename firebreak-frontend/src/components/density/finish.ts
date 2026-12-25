import { msg, perLocale } from "@/i18n";
import { appearanceTokens, validColor } from "../../appearance";
import { densityTokens, densityVariables, type Density } from "./tokens";

export const shadows = perLocale(
  () =>
    ({
      none: msg("无阴影"),
      soft: msg("轻投影"),
      raised: msg("悬浮"),
    }) as const,
);
export const motions = perLocale(
  () =>
    ({ off: msg("关闭"), smooth: msg("轻快"), spring: msg("弹性") }) as const,
);
export const spacingLimits = {
  gap: [-2, 4],
  inset: [-4, 6],
  gutter: [-4, 8],
} as const;
export type SpaceKey = keyof typeof spacingLimits;
export type ComponentSkin = {
  accent: string | null;
  square: boolean;
  radius: number | null;
  shadow: keyof ReturnType<typeof shadows>;
  glow: boolean;
  intensity: number;
  motion: keyof ReturnType<typeof motions>;
  // Adjustments in pixels relative to each density's spacing.
  gap: number;
  inset: number;
  gutter: number;
};

export const baseSkin: ComponentSkin = {
  accent: null,
  square: false,
  radius: null,
  shadow: "soft",
  glow: false,
  intensity: 50,
  motion: "smooth",
  gap: 0,
  inset: 0,
  gutter: 0,
};

function clamp(value: unknown, min: number, max: number, fallback = 0) {
  return typeof value === "number" && Number.isFinite(value)
    ? Math.max(min, Math.min(max, Math.round(value)))
    : fallback;
}
// Accept only known properties, including when restoring a saved workspace.
export function normalizeSkin(
  input: Partial<ComponentSkin> = {},
): ComponentSkin {
  return {
    accent: validColor(input.accent) ? input.accent : null,
    square: input.square === true,
    radius:
      typeof input.radius === "number" && Number.isFinite(input.radius)
        ? clamp(input.radius, 1, 14)
        : null,
    shadow:
      typeof input.shadow === "string" && Object.hasOwn(shadows(), input.shadow)
        ? input.shadow
        : baseSkin.shadow,
    glow: input.glow === true,
    intensity: clamp(input.intensity, 5, 100, baseSkin.intensity),
    motion:
      typeof input.motion === "string" && Object.hasOwn(motions(), input.motion)
        ? input.motion
        : baseSkin.motion,
    gap: clamp(input.gap, ...spacingLimits.gap),
    inset: clamp(input.inset, ...spacingLimits.inset),
    gutter: clamp(input.gutter, ...spacingLimits.gutter),
  };
}

export function effectiveSizes(mode: Density, skin: ComponentSkin) {
  const base = densityTokens[mode];
  return {
    ...base,
    radius: skin.square ? 0 : (skin.radius ?? base.radius),
    gap: base.gap + skin.gap,
    inset: Math.min(22, base.inset + skin.inset),
    gutter: base.gutter + skin.gutter,
  };
}

function accentVariables(accent: string | null): Record<string, string> {
  if (!accent) return {};
  const seed = { color: accent, tint: 0 };
  const light = appearanceTokens("light", seed);
  const dark = appearanceTokens("dark", seed);
  // Accent choices are local. Never replace risk colors, the canvas or sidebar.
  return Object.fromEntries(
    [
      "--primary",
      "--primary-foreground",
      "--primary-fill",
      "--primary-fill-foreground",
      "--ring",
      "--accent",
      "--accent-foreground",
      "--surface-selected",
    ].map((key) => [key, "light-dark(" + light[key] + ", " + dark[key] + ")"]),
  );
}

export function componentVariables(mode: Density, skin: ComponentSkin) {
  const sizes = effectiveSizes(mode, skin);
  const { radius } = sizes;
  const { shadow, motion } = skin;
  const strength = skin.glow ? skin.intensity : 0;
  const raised =
    "0 2px 3px light-dark(rgb(12 21 37 / 12%), rgb(0 0 0 / 40%)), 0 5px 10px -3px light-dark(rgb(12 21 37 / 22%), rgb(0 0 0 / 50%))";
  const elevation = (base: string) =>
    shadow === "none"
      ? "none"
      : "var(" + base + ")" + (shadow === "raised" ? ", " + raised : "");
  return {
    ...densityVariables(mode, sizes),
    ...accentVariables(skin.accent),
    "--fb-panel-radius": (radius ? radius + 4 : 0) + "px",
    "--fb-small-radius": Math.max(0, radius - 2) + "px",
    "--fb-switch-radius": radius ? "999px" : "0px",
    "--fb-btn-shadow": elevation("--sh-btn"),
    "--fb-btn-primary-shadow": elevation("--sh-btn-pri"),
    "--fb-btn-highlight": shadow === "none" ? "none" : "var(--pri-sheen)",
    "--fb-btn-surface": shadow === "none" ? "none" : "var(--btn-sheen)",
    "--fb-glow": strength + "%",
    "--fb-light":
      "color-mix(in oklab, " +
      (skin.accent ?? "var(--primary)") +
      " 78%, white)",
    "--fb-bloom": strength
      ? "drop-shadow(0 0 " +
        Math.round(2 + strength * 0.09) +
        "px color-mix(in srgb, var(--fb-light) var(--fb-glow), transparent))"
      : "none",
    "--fb-duration": { off: "0ms", smooth: "145ms", spring: "260ms" }[motion],
    "--fb-ease":
      motion === "spring"
        ? "cubic-bezier(.18,1.55,.35,1)"
        : "var(--optic-ease)",
    "--fb-lift": { off: "0px", smooth: "-1px", spring: "-2px" }[motion],
    "--fb-press": motion === "off" ? "0px" : "1px",
  };
}
