import { msg } from "@/i18n";
import { countryName, type geographyProjection } from "./map-geography";

type Projectable = {
  id: string;
  source: {
    longitude: number;
    latitude: number;
    city?: string;
    country: string;
  };
};
type Project = ReturnType<typeof geographyProjection>["project"];

export const placeLabel = ({ source }: Projectable) =>
  source.city || countryName(source.country) || msg("未知地区");

// Prefer the most active cities. Reserve space around every visible pin and
// omit a label when a dense group would obscure adjacent locations.
export function projectLocations<T extends Projectable>(
  rows: T[],
  project: Project,
  width: number,
  height: number,
  selected: string,
) {
  const pins = rows.flatMap((row) => {
    const point = project([row.source.longitude, row.source.latitude]);
    if (
      !point ||
      point[0] < 0 ||
      point[0] > width ||
      point[1] < 0 ||
      point[1] > height
    )
      return [];
    return [{ ...row, x: point[0], y: point[1] }];
  });
  const occupied = pins.map(({ x, y }) => ({
    x: x - 6,
    y: y - 6,
    w: 12,
    h: 12,
  }));
  const labels = new Map<string, { dx: number; dy: number; text: string }>();
  for (const pin of [...pins].sort(
    (a, b) => Number(b.id === selected) - Number(a.id === selected),
  )) {
    if (labels.size >= Math.max(3, Math.min(9, Math.floor(width / 77)))) break;
    const text = placeLabel(pin);
    const w = Array.from(text).reduce(
      (sum, c) => sum + (c.charCodeAt(0) > 255 ? 12 : 7),
      8,
    );
    if (w > width * 0.36) continue;
    const h = 18;
    const offsets = [
      [10, -10],
      [-w - 10, -10],
      [10, 10],
      [-w - 10, 10],
      [-w / 2, -28],
      [-w / 2, 10],
    ];
    for (const [dx, dy] of offsets) {
      const x = pin.x + dx,
        y = pin.y + dy;
      if (x < 3 || x + w > width - 3 || y < 6 || y + h > height - 5) continue;
      if (
        occupied.some(
          (r) => x < r.x + r.w && x + w > r.x && y < r.y + r.h && y + h > r.y,
        )
      )
        continue;
      labels.set(pin.id, { dx: dx + 4, dy: dy + 13, text });
      occupied.push({ x, y, w, h });
      break;
    }
  }
  return pins.map((pin) => ({ ...pin, label: labels.get(pin.id) }));
}
