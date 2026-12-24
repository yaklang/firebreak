import { useId, type SVGProps } from "react";
import { brandGeometry } from "../brand";

type Props = SVGProps<SVGSVGElement> & {
  title?: string;
  mainColor?: string;
  accentColor?: string;
};

export function BrandMark({
  title,
  mainColor,
  accentColor,
  className = "",
  ...props
}: Props) {
  const titleId = useId();
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox={brandGeometry.viewBox}
      width="32"
      height="30"
      className={`brand-mark ${className}`.trim()}
      aria-hidden={title ? undefined : true}
      aria-labelledby={title ? titleId : undefined}
      role={title ? "img" : undefined}
      focusable="false"
      {...props}
    >
      {title && <title id={titleId}>{title}</title>}
      <path
        d={brandGeometry.main}
        fill={mainColor ?? "var(--brand-main, currentColor)"}
      />
      <path
        d={brandGeometry.accent}
        fill={accentColor ?? "var(--brand-accent, currentColor)"}
      />
    </svg>
  );
}
