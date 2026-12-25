import { msg, perLocale } from "@/i18n";
export const modes = ["compact", "standard", "relaxed"] as const;
export type Density = (typeof modes)[number];

export const densityInfo = perLocale(
  () =>
    ({
      compact: {
        label: msg("紧凑"),
        use: msg("告警研判、日志排查"),
        tip: msg("压缩行距与留白，保留完整的 IP、时间和判定结果。"),
      },
      standard: {
        label: msg("标准"),
        use: msg("网站管理、规则编辑"),
        tip: msg("同一组控件靠近，字段之间留出一个清晰的阅读间隔。"),
      },
      relaxed: {
        label: msg("宽松"),
        use: msg("接入配置、低频操作"),
        tip: msg("增大点击区域和组间距，为输入说明与错误提示留出空间。"),
      },
    }) as const,
);

// Values are CSS pixels. The same dictionary drives the React scope, rulers and exports.
export const densityTokens = {
  compact: {
    control: 28,
    row: 32,
    header: 28,
    gap: 6,
    inset: 12,
    gutter: 10,
    stack: 10,
    label: 4,
    body: 13,
    leading: 20,
    caption: 12,
    icon: 14,
    radius: 6,
  },
  standard: {
    control: 32,
    row: 40,
    header: 32,
    gap: 8,
    inset: 16,
    gutter: 16,
    stack: 14,
    label: 6,
    body: 13,
    leading: 20,
    caption: 12,
    icon: 16,
    radius: 6,
  },
  relaxed: {
    control: 40,
    row: 48,
    header: 36,
    gap: 12,
    inset: 20,
    gutter: 24,
    stack: 20,
    label: 8,
    body: 14,
    leading: 22,
    caption: 12,
    icon: 16,
    radius: 8,
  },
} as const;
export type SizeToken = keyof typeof densityTokens.compact;
export const sizeKeys = Object.keys(densityTokens.compact) as SizeToken[];
export const sizeInfo = perLocale<Record<SizeToken, [string, string]>>(() => ({
  control: [msg("控件高度"), msg("按钮、输入框和下拉框对齐同一基线。")],
  row: [msg("表格行高"), msg("单行数据的最小高度。多行内容自然撑开。")],
  header: [msg("表头高度"), msg("列名与排序入口共用一行。")],
  gap: [msg("控件间距"), msg("同一操作组内保留最小可辨间隔。")],
  inset: [msg("面板内边距"), msg("标题、工具栏与首列共用左右起点。")],
  gutter: [msg("面板间距"), msg("独立业务区块之间的水平和垂直间距。")],
  stack: [msg("字段间距"), msg("垂直排列的表单项或内容组。")],
  label: [msg("标签间距"), msg("标签紧贴所属字段，避免误读相邻输入框。")],
  body: [msg("正文字号"), msg("优先调整留白，保留正文识别度。")],
  leading: [msg("正文行距"), msg("单行文本的行框高度。")],
  caption: [msg("辅助字号"), msg("用于单位、来源、时间与辅助说明。")],
  icon: [msg("图标尺寸"), msg("图标在按钮内居中，点击区由控件高度决定。")],
  radius: [msg("控件圆角"), msg("同一密度的输入与操作使用一致轮廓。")],
}));
export function densityVariables(
  mode: Density,
  sizes: Record<SizeToken, number> = densityTokens[mode],
) {
  return Object.fromEntries(
    sizeKeys.map((key) => ["--fb-" + key, sizes[key] + "px"]),
  ) as Record<`--fb-${SizeToken}`, string>;
}
export function densityCSS(
  mode: Density,
  variables: Record<string, string> = densityVariables(mode),
) {
  const declarations = Object.entries(variables)
    .map(([key, value]) => "  " + key + ": " + value + ";")
    .join("\n");
  return '.fb-density[data-density="' + mode + '"] {\n' + declarations + "\n}";
}
export function visibleRows(height: number, mode: Density) {
  return Math.max(0, Math.floor(height / densityTokens[mode].row));
}
