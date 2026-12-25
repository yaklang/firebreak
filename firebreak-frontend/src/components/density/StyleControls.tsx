import { msg } from "@/i18n";
import { useState, type CSSProperties } from "react";
import { SunMedium } from "lucide-react";
import {
  Toggle,
  effectiveSizes,
  densityTokens,
  sizeInfo,
  shadows,
  motions,
  spacingLimits,
  type SpaceKey,
} from "./index";
import type { StyleKit } from "./preferences";
import "./controls.css";

type Props = { kit: StyleKit };
export function Options<T extends string>({
  label,
  items,
  value,
  set,
}: {
  label: string;
  items: Record<T, string>;
  value: T;
  set: (key: T) => void;
}) {
  return (
    <div className="studio-line">
      <span>{label}</span>
      <div className="studio-options" role="group" aria-label={label}>
        {(Object.keys(items) as T[]).map((key) => (
          <button
            key={key}
            aria-pressed={value === key}
            onClick={() => set(key)}
          >
            {items[key]}
          </button>
        ))}
      </div>
    </div>
  );
}

function Slider({
  label,
  value,
  min = 0,
  max,
  unit = "px",
  set,
  disabled = false,
}: {
  label: string;
  value: number;
  min?: number;
  max: number;
  unit?: string;
  set: (n: number) => void;
  disabled?: boolean;
}) {
  const [draft, setDraft] = useState<string>();
  return (
    <div className="studio-line studio-range" data-disabled={disabled}>
      <span>{label}</span>
      <input
        type="range"
        aria-label={label}
        min={min}
        max={max}
        value={value}
        disabled={disabled}
        aria-valuetext={value + " " + unit}
        onChange={(e) => set(e.target.valueAsNumber)}
        style={
          {
            "--fill": ((value - min) / (max - min)) * 100 + "%",
          } as CSSProperties
        }
      />
      <label className="studio-number">
        <input
          type="number"
          inputMode="numeric"
          aria-label={msg("{0}数值", label)}
          min={min}
          max={max}
          disabled={disabled}
          value={draft ?? value}
          onFocus={(e) => e.currentTarget.select()}
          onChange={(e) => setDraft(e.target.value)}
          onBlur={(e) => {
            const n = e.currentTarget.valueAsNumber;
            if (draft !== undefined && Number.isFinite(n))
              set(Math.min(max, Math.max(min, Math.round(n))));
            setDraft(undefined);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter") e.currentTarget.blur();
            if (e.key === "Escape") setDraft(undefined);
          }}
        />
        <small>{unit}</small>
      </label>
    </div>
  );
}

export function Effects({ kit, quick = false }: Props & { quick?: boolean }) {
  const { skin, edit, mode } = kit;
  const sizes = effectiveSizes(mode, skin);
  return (
    <>
      <Slider
        label={msg("控件圆角")}
        max={14}
        value={sizes.radius}
        set={(radius) =>
          edit(radius ? { radius, square: false } : { square: true })
        }
      />
      <Options
        label={msg("按钮阴影")}
        value={skin.shadow}
        items={shadows()}
        set={(shadow) => edit({ shadow })}
      />
      <Options
        label={msg("交互动效")}
        value={skin.motion}
        items={motions()}
        set={(motion) => edit({ motion })}
      />
      <div className="studio-line studio-bloom">
        <span>{msg("发光效果")}</span>
        <SunMedium size={15} />
        <span>{msg("主按钮、状态与焦点")}</span>
        <Toggle
          hideLabel
          label={msg("发光效果")}
          checked={skin.glow}
          onCheckedChange={(glow) => edit({ glow })}
        />
      </div>
      {(!quick || skin.glow) && (
        <Slider
          label={msg("发光强度")}
          min={5}
          max={100}
          unit="%"
          disabled={!skin.glow}
          value={skin.intensity}
          set={(intensity) => edit({ intensity })}
        />
      )}
    </>
  );
}

export function SpacingControls({ kit }: Props) {
  const { mode, skin, edit } = kit;
  const tokens = effectiveSizes(mode, skin);
  const sizes = densityTokens[mode];
  return (
    <>
      {" "}
      <div className="studio-section">
        <strong>{msg("间距微调")}</strong>
        <button onClick={() => edit({ gap: 0, inset: 0, gutter: 0 })}>
          {msg("跟随密度")}
        </button>
      </div>
      {(Object.keys(spacingLimits) as SpaceKey[]).map((key) => (
        <Slider
          key={key}
          label={sizeInfo()[key][0]}
          value={tokens[key]}
          min={sizes[key] + spacingLimits[key][0]}
          max={Math.min(
            key === "inset" ? 22 : Infinity,
            sizes[key] + spacingLimits[key][1],
          )}
          set={(v) => edit({ [key]: v - sizes[key] })}
        />
      ))}
    </>
  );
}
