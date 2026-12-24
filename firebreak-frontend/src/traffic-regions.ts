/** Display groups are separate from the region codes reported by IP telemetry. */
export const chinaRegions = ["CN", "HK", "MO", "TW"];
export const chinaChoices = ["CN", "CN-MAINLAND", "CN-HMT"];
const regionNames = new Intl.DisplayNames(["zh-CN"], { type: "region" });
export function sourceRegionName(code: string) {
  const localized: Record<string, string> = {
    CN: "中国大陆",
    HK: "中国香港",
    MO: "中国澳门",
    TW: "中国台湾",
  };
  return (
    localized[code] ||
    (/^[A-Z]{2}$/.test(code) ? regionNames.of(code) || code : code)
  );
}
export function trafficRegionName(code: string) {
  if (code === "CN") return "中国（全部）";
  if (code === "CN-MAINLAND") return "中国大陆";
  if (code === "CN-HMT") return "中国港澳台";
  return sourceRegionName(code);
}
export function expandTrafficRegions(
  selection: string | readonly string[],
): string[] {
  const choices =
    typeof selection === "string"
      ? selection.split(",").filter(Boolean)
      : selection;
  return [
    ...new Set(
      choices.flatMap((choice) =>
        choice === "CN"
          ? chinaRegions
          : choice === "CN-MAINLAND"
            ? ["CN"]
            : choice === "CN-HMT"
              ? ["HK", "MO", "TW"]
              : [choice],
      ),
    ),
  ];
}
export function trafficRegionLabel(selection: string | readonly string[]) {
  const codes =
    typeof selection === "string"
      ? selection.split(",").filter(Boolean)
      : selection;
  return codes.length ? codes.map(trafficRegionName).join("、") : "全球";
}
export function regionSelected(selection: readonly string[], choice: string) {
  const selected = new Set(expandTrafficRegions(selection));
  return expandTrafficRegions([choice]).every((code) => selected.has(code));
}
export function toggleTrafficRegion(
  selection: readonly string[],
  choice: string,
) {
  const checked = regionSelected(selection, choice);
  let next = [...selection];
  if (chinaChoices.includes(choice)) {
    const mainland = regionSelected(selection, "CN-MAINLAND");
    const hmt = regionSelected(selection, "CN-HMT");
    next = next.filter(
      (code) => !chinaChoices.includes(code) && !chinaRegions.includes(code),
    );
    if (choice === "CN") return checked ? next : [...next, "CN"];
    const includeMainland = choice === "CN-MAINLAND" ? !checked : mainland;
    const includeHmt = choice === "CN-HMT" ? !checked : hmt;
    if (includeMainland && includeHmt) return [...next, "CN"];
    if (includeMainland) next.push("CN-MAINLAND");
    if (includeHmt) next.push("CN-HMT");
    return next;
  }
  return checked ? next.filter((code) => code !== choice) : [...next, choice];
}
export function currentTrafficRegion(language: string) {
  try {
    const region =
      new Intl.Locale(language || "zh-CN").maximize().region || "CN";
    return chinaRegions.includes(region) ? "CN" : region;
  } catch {
    return "CN";
  }
}
