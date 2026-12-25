import { locale, msg } from "@/i18n";
import {
  createContext,
  useContext,
  useEffect,
  useLayoutEffect,
  useState,
  type ReactNode,
} from "react";
import {
  Check,
  Moon,
  Palette,
  RotateCcw,
  Sun,
  X,
  Pipette,
  SlidersHorizontal,
  SwatchBook,
  Copy,
  Square,
  Radius,
} from "lucide-react";
import { Popover } from "radix-ui";
import { Button } from "@/components/ui/button";
import { useStyleKit, type StyleKit } from "./components/density/preferences";
import {
  Effects,
  Options,
  SpacingControls,
} from "./components/density/StyleControls";
import { componentVariables } from "./components/density/finish";
import {
  APPEARANCE_KEY,
  DEFAULT_APPEARANCE,
  appearanceTokens,
  paletteScale,
  palettePresets,
  readAppearance,
  readTheme,
  validColor,
  type Appearance,
  type Theme,
} from "./appearance";

const ThemeContext = createContext({
  theme: "light" as Theme,
  change: (_theme: Theme) => {},
  appearance: DEFAULT_APPEARANCE,
  customize: (_value: Appearance) => {},
  kit: undefined as StyleKit | undefined,
  persisted: true,
});
export function useTheme() {
  return useContext(ThemeContext);
}
export function useComponentSettings() {
  const { kit } = useTheme();
  if (!kit) throw new Error("Component settings require ThemeProvider");
  return kit;
}
export function ThemeProvider({
  children,
  studio = false,
}: {
  children: ReactNode;
  studio?: boolean;
}) {
  const [theme, setTheme] = useState<Theme>(readTheme);
  const [appearance, setAppearance] = useState<Appearance>(readAppearance);
  const [persisted, persist] = useState(true);
  const kit = useStyleKit(studio);
  const { mode, skin } = kit;
  useLayoutEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = theme;
    root.style.colorScheme = theme;
    root.classList.toggle("dark", theme === "dark");
    const tokens = appearanceTokens(theme, appearance);
    Object.entries(tokens).forEach(([key, value]) =>
      root.style.setProperty(key, value),
    );
    document
      .getElementById("firebreak-favicon")
      ?.setAttribute("href", `/brand/firebreak-mark-${theme}.svg`);
    document
      .querySelector('meta[name="theme-color"]')
      ?.setAttribute("content", tokens["--background"]);
  }, [theme, appearance]);
  useLayoutEffect(() => {
    const root = document.documentElement;
    const variables = componentVariables(mode, { ...skin, accent: null });
    Object.entries(variables).forEach(([key, value]) =>
      root.style.setProperty(key, value),
    );
    if (!studio) {
      root.dataset.consoleDensity = mode;
      root.dataset.consoleMotion = skin.motion;
      root.dataset.consoleSquare = String(skin.square);
    }
    return () => {
      for (const key of Object.keys(variables)) root.style.removeProperty(key);
      delete root.dataset.consoleDensity;
      delete root.dataset.consoleMotion;
      delete root.dataset.consoleSquare;
    };
  }, [mode, skin, studio]);
  useEffect(() => {
    try {
      const stored = localStorage.getItem(APPEARANCE_KEY);
      const current = JSON.stringify(appearance);
      if (stored !== current) localStorage.setItem(APPEARANCE_KEY, current);
      if (readTheme() !== theme) localStorage.setItem("firebreak-theme", theme);
      persist(true);
    } catch {
      persist(false);
    }
  }, [theme, appearance]);
  useEffect(() => {
    const sync = (event: StorageEvent) => {
      if (event.key === APPEARANCE_KEY) setAppearance(readAppearance());
      if (event.key === "firebreak-theme") setTheme(readTheme());
    };
    window.addEventListener("storage", sync);
    return () => window.removeEventListener("storage", sync);
  }, []);
  function customize(value: Appearance) {
    if (!validColor(value.color) || !Number.isFinite(value.tint)) return;
    if (skin.accent) kit.edit({ accent: null });
    setAppearance({
      color: value.color.toLowerCase(),
      tint: Math.min(12, Math.max(0, value.tint)),
    });
  }
  return (
    <ThemeContext.Provider
      value={{
        theme,
        change: setTheme,
        appearance,
        customize,
        kit,
        persisted: persisted && kit.local,
      }}
    >
      {children}
    </ThemeContext.Provider>
  );
}

function ColorControls({ inline }: { inline: boolean }) {
  const { appearance, customize, theme } = useTheme();
  const [draft, setDraft] = useState<string>();
  const [error, fail] = useState(false);
  const [copied, mark] = useState(false);
  const selected = palettePresets.find(
    (item) => item.color === appearance.color,
  );
  const applied = appearanceTokens(theme, appearance)[
    "--primary-fill"
  ].toUpperCase();
  const id = inline ? "settings-tint" : "appearance-tint";
  const english = locale() === "en";
  const name = (english ? selected?.english : selected?.name) ?? msg("自定义");
  useEffect(() => {
    setDraft(undefined);
    fail(false);
    mark(false);
  }, [appearance, theme]);
  function choose(color: string) {
    if (!validColor(color)) {
      fail(true);
      return;
    }
    customize({ ...appearance, color });
  }
  function submit() {
    if (draft !== undefined) choose(draft.trim().replace(/^#?/, "#"));
  }
  return (
    <div className="appearance-colors">
      <div className="appearance-current">
        <div>
          <strong>{name}</strong>
          {!english && selected && <span lang="en">{selected.english}</span>}
        </div>
        <button
          type="button"
          aria-label={msg("复制当前色值 ") + applied}
          title={msg("复制实际主题色")}
          onClick={async (event) => {
            const code = event.currentTarget.querySelector("code");
            try {
              await navigator.clipboard.writeText(applied);
              mark(true);
              setTimeout(() => mark(false), 1400);
            } catch {
              if (code) window.getSelection()?.selectAllChildren(code);
            }
          }}
        >
          <code aria-live="polite">{copied ? msg("已复制") : applied}</code>
          {copied ? <Check size={13} /> : <Copy size={13} />}
        </button>
      </div>
      <div
        className="appearance-presets"
        role="group"
        aria-label={msg("主题配色")}
      >
        {palettePresets.map((item) => {
          const active = item.color === appearance.color;
          const scale = paletteScale(item.color);
          return (
            <button
              type="button"
              key={item.color}
              aria-label={english ? item.english : item.name}
              title={
                item.english +
                " · " +
                item.color.toUpperCase() +
                " / " +
                item.night.toUpperCase()
              }
              aria-pressed={active}
              onClick={() => choose(item.color)}
            >
              <span className="appearance-ramp" aria-hidden>
                {scale.map((tone, i) => (
                  <i key={i} style={{ backgroundColor: tone }} />
                ))}
              </span>
              <span className="appearance-name">
                {english ? item.english : item.name}
                {item.color === DEFAULT_APPEARANCE.color && (
                  <small>{msg("默认")}</small>
                )}
                {active && <Check size={14} />}
              </span>
            </button>
          );
        })}
      </div>
      <div className="appearance-custom">
        <span>{msg("自定义颜色")}</span>
        <div>
          <label
            className="appearance-pick"
            style={{ background: appearance.color }}
            title={msg("打开取色器")}
          >
            <Pipette size={14} />
            <input
              aria-label={
                inline ? msg("页面自定义主题色") : msg("自定义主题色")
              }
              type="color"
              value={appearance.color}
              onChange={(e) => choose(e.target.value)}
            />
          </label>
          <input
            type="text"
            className="appearance-hex"
            spellCheck={false}
            maxLength={7}
            aria-label={msg("十六进制颜色")}
            aria-invalid={error}
            value={draft ?? appearance.color.toUpperCase()}
            onChange={(e) => {
              setDraft(e.target.value);
              fail(false);
            }}
            onFocus={(e) => e.currentTarget.select()}
            onBlur={submit}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                e.currentTarget.blur();
              }
              if (e.key === "Escape" && draft !== undefined) {
                e.preventDefault();
                setDraft(undefined);
                fail(false);
              }
            }}
          />
        </div>
      </div>
      {error && (
        <p role="alert">{msg("此颜色不可用，请选择其他六位十六进制色值。")}</p>
      )}
      <label className="appearance-tint" htmlFor={id}>
        {msg("背景色彩浓度 ")}
        <span>{appearance.tint}%</span>
      </label>
      <input
        id={id}
        type="range"
        min="0"
        max="12"
        step="1"
        value={appearance.tint}
        onChange={(e) =>
          customize({ ...appearance, tint: e.target.valueAsNumber })
        }
      />
    </div>
  );
}

function ComponentControls() {
  const kit = useComponentSettings();
  return (
    <div className="studio-console appearance-dimensions">
      <Options
        label={msg("信息密度")}
        items={{
          compact: msg("紧凑"),
          standard: msg("标准"),
          relaxed: msg("宽松"),
        }}
        value={kit.mode}
        set={kit.change}
      />
      <div className="studio-section">
        <strong>{msg("轮廓与反馈")}</strong>
        <button
          type="button"
          aria-pressed={kit.skin.square}
          onClick={() => kit.edit({ square: !kit.skin.square })}
        >
          {kit.skin.square ? <Square size={14} /> : <Radius size={14} />}
          {msg("直角模式")}
        </button>
      </div>
      <Effects kit={kit} />
      <SpacingControls kit={kit} />
    </div>
  );
}

export function AppearanceControls({ inline = false }: { inline?: boolean }) {
  const { change, customize, kit, persisted } = useTheme();
  const [tab, select] = useState<"color" | "component">("color");
  return (
    <div
      className={inline ? "appearance-editor is-inline" : "appearance-editor"}
    >
      {!inline && (
        <div
          className="appearance-modes"
          role="group"
          aria-label={msg("外观选项")}
        >
          <button
            type="button"
            aria-pressed={tab === "color"}
            onClick={() => select("color")}
          >
            <SwatchBook size={15} />
            {msg("主题配色")}
          </button>
          <button
            type="button"
            aria-pressed={tab === "component"}
            onClick={() => select("component")}
          >
            <SlidersHorizontal size={14} />
            {msg("组件与间距")}
          </button>
        </div>
      )}
      <div className="appearance-sections">
        {(inline || tab === "color") && (
          <section>
            {inline && (
              <h3>
                <SwatchBook size={16} />
                {msg("主题配色")}
              </h3>
            )}
            <ColorControls inline={inline} />
          </section>
        )}
        {kit && (inline || tab === "component") && (
          <section>
            {inline && (
              <h3>
                <SlidersHorizontal size={16} />
                {msg("组件与间距")}
              </h3>
            )}
            <ComponentControls />
          </section>
        )}
      </div>
      <div className="appearance-footer">
        <span>
          {persisted
            ? msg("自动保存到当前浏览器")
            : msg("无法本地存储，仅本页生效")}
        </span>
        <Button
          type="button"
          size="sm"
          variant="ghost"
          onClick={() => {
            change("light");
            customize({ ...DEFAULT_APPEARANCE });
            kit?.reset();
          }}
        >
          <RotateCcw size={14} />
          {inline ? msg("恢复默认外观") : msg("恢复默认")}
        </Button>
      </div>
    </div>
  );
}

export function ThemeToggle() {
  const { theme, change } = useTheme();
  return (
    <div className="appearance-controls">
      <div className="theme-toggle" role="group" aria-label={msg("界面主题")}>
        {(["light", "dark"] as const).map((mode) => (
          <Button
            key={mode}
            type="button"
            variant="ghost"
            size="icon-sm"
            aria-label={
              mode === "light" ? msg("切换为明色") : msg("切换为暗色")
            }
            aria-pressed={theme === mode}
            onClick={() => change(mode)}
            title={mode === "light" ? msg("亮色主题") : msg("暗色主题")}
          >
            {mode === "light" ? <Sun size={16} /> : <Moon size={16} />}
          </Button>
        ))}
      </div>
      <Popover.Root>
        <Popover.Trigger asChild>
          <Button
            className="appearance-trigger"
            type="button"
            variant="ghost"
            size="icon-sm"
            aria-label={msg("外观设置")}
            title={msg("外观设置")}
          >
            <Palette size={17} />
          </Button>
        </Popover.Trigger>
        <Popover.Portal>
          <Popover.Content
            className="appearance-popover"
            align="end"
            sideOffset={10}
            collisionPadding={12}
            aria-label={msg("外观设置")}
          >
            <div className="appearance-title">
              <strong>{msg("外观设置")}</strong>
              <Popover.Close asChild>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  aria-label={msg("关闭外观设置")}
                >
                  <X size={16} />
                </Button>
              </Popover.Close>
            </div>
            <AppearanceControls />
          </Popover.Content>
        </Popover.Portal>
      </Popover.Root>
    </div>
  );
}
