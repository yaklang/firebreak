export type GridPoint = { u: number; v: number };
export type ScreenPoint = { x: number; y: number };
export type GridSide = "u+" | "u-" | "v+" | "v-";
export const ISO = {
  x: 56,
  y: 56 / Math.sqrt(3),
  originX: 500,
  originY: 10,
  step: 0.5,
} as const;
export const GRID_DIRECTIONS = {
  "u+": { u: 1, v: 0 },
  "u-": { u: -1, v: 0 },
  "v+": { u: 0, v: 1 },
  "v-": { u: 0, v: -1 },
} as const;
export function project(point: GridPoint): ScreenPoint {
  return {
    x: ISO.originX + (point.u - point.v) * ISO.x,
    y: ISO.originY + (point.u + point.v) * ISO.y,
  };
}
export function unproject(point: ScreenPoint): GridPoint {
  const x = (point.x - ISO.originX) / ISO.x,
    y = (point.y - ISO.originY) / ISO.y;
  return { u: (x + y) / 2, v: (y - x) / 2 };
}
export function gridPort(center: GridPoint, side: GridSide): GridPoint {
  const d = GRID_DIRECTIONS[side];
  return { u: center.u + d.u * 0.5, v: center.v + d.v * 0.5 };
}
export function tilePoints(center: GridPoint, size = 1) {
  return [
    [-0.5, -0.5],
    [0.5, -0.5],
    [0.5, 0.5],
    [-0.5, 0.5],
  ]
    .map(([u, v]) => {
      const p = project({ u: center.u + u * size, v: center.v + v * size });
      return p.x + "," + p.y;
    })
    .join(" ");
}
export function gridLines(major: boolean) {
  let d = "";
  for (let k = -12; k <= 12; k += 0.5) {
    if (Number.isInteger(k) !== major) continue;
    for (const [a, b] of [
      [
        { u: k, v: -12 },
        { u: k, v: 12 },
      ],
      [
        { u: -12, v: k },
        { u: 12, v: k },
      ],
    ]) {
      const p = project(a),
        q = project(b);
      d += "M" + p.x + " " + p.y + "L" + q.x + " " + q.y;
    }
  }
  return d;
}
