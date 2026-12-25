import { MessageError, msg } from "@/i18n";
import type { FileEntry } from "@zip.js/zip.js";

const MiB = 1024 * 1024;
export const maxHoneypotArchiveBytes = 8 * MiB;
const maxContentBytes = 16 * MiB;
const maxAssetBytes = 4 * MiB;
const scriptNames = ["honeypot.yak", "honeypot.yakc"];
const encoder = new TextEncoder();

export type HoneypotPackage = {
  id: string;
  name: string;
  version: string;
  hash: string;
  entry: string;
  entryDetail: string;
  trigger: string;
  category: string;
  size: string;
  routing?: {
    entry: {
      mode: "html-comment" | "header";
      headerName?: string;
      pathScope: string;
    };
    router: { basePath: string; trigger: { sources: string[] } };
  };
  archive?: {
    filename: string;
    script: string;
    assets: string[];
    sampleCount: number;
  };
};

export function shortPackageHash(hash: string) {
  return hash.length === 64 ? `${hash.slice(0, 8)}…${hash.slice(-4)}` : hash;
}

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function textField(value: unknown) {
  return typeof value === "string" ? value : "";
}

function checkPath(name: string) {
  if (
    /[\\:\x00-\x1f\x7f]/u.test(name) ||
    name.split("/").some((part) => !part || part === "." || part === "..")
  ) {
    throw new MessageError("ZIP 包含不安全路径：{0}", name);
  }
}

function sizeLimit(name: string) {
  if (name === "meta.json") return MiB;
  if (scriptNames.includes(name)) return 256 * 1024;
  if (name === "README.md" || name.startsWith("assets/")) return maxAssetBytes;
  throw new MessageError(
    "安装包根目录包含未知文件：{0}。请用开发节点打包。",
    name,
  );
}

async function readFile(entry: FileEntry) {
  const bytes = new Uint8Array(entry.uncompressedSize);
  let offset = 0;
  try {
    await entry.getData(
      new WritableStream<Uint8Array>({
        write(chunk) {
          if (offset + chunk.length > bytes.length)
            throw new MessageError("ZIP 解压大小超限");
          bytes.set(chunk, offset);
          offset += chunk.length;
        },
      }),
    );
  } catch {
    throw new MessageError(
      "无法校验 {0} 的内容，请重新生成安装包。",
      entry.filename,
    );
  }
  if (offset !== bytes.length)
    throw new MessageError("文件大小与 ZIP 目录不一致：{0}", entry.filename);
  return bytes;
}

function compareBytes(left: Uint8Array, right: Uint8Array) {
  const length = Math.min(left.length, right.length);
  for (let index = 0; index < length; index++) {
    if (left[index] !== right[index]) return left[index] - right[index];
  }
  return left.length - right.length;
}

async function contentHash(
  files: Map<string, Uint8Array>,
  script: string,
  assets: string[],
) {
  const assetNames = assets.map((name) => ({
    name,
    bytes: encoder.encode(name),
  }));
  assetNames.sort((a, b) => compareBytes(a.bytes, b.bytes));
  const content = [
    "meta.json",
    script,
    ...assetNames.map(({ name }) => name),
  ].map((name) => ({
    name: encoder.encode(name),
    data: files.get(name)!,
  }));
  const buffer = new Uint8Array(
    content.reduce(
      (size, file) => size + file.name.length + 9 + file.data.length,
      0,
    ),
  );
  const sizes = new DataView(buffer.buffer);
  let offset = 0;
  // Match internal/honeypot.packageHash: name, NUL, big-endian size, raw bytes.
  for (const { name, data } of content) {
    buffer.set(name, offset);
    offset += name.length + 1;
    sizes.setBigUint64(offset, BigInt(data.length));
    offset += 8;
    buffer.set(data, offset);
    offset += data.length;
  }
  const hash = await crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(hash), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}

export async function inspectHoneypotPackage(
  file: File,
  onFiles?: (files: ReadonlyMap<string, Uint8Array>) => void,
): Promise<HoneypotPackage> {
  if (!/\.(zip|fbh)$/i.test(file.name))
    throw new MessageError("请选择 .zip 或 .fbh 安装包。");
  if (!file.size || file.size > maxHoneypotArchiveBytes)
    throw new MessageError("安装包大小须在 1 字节至 8 MiB 之间。");
  const { BlobReader, ZipReader } = await import("@zip.js/zip.js");
  const reader = new ZipReader(new BlobReader(file), {
    checkCrc32: true,
    checkLocalFilename: true,
    useWebWorkers: false,
  });
  const files = new Map<string, Uint8Array>();
  const assets: string[] = [];
  let total = 0;
  try {
    for await (const entry of reader.getEntriesGenerator()) {
      const name = entry.directory
        ? entry.filename.replace(/\/$/, "")
        : entry.filename;
      checkPath(name);
      if (entry.encrypted || ((entry.unixMode ?? 0) & 0o170000) === 0o120000)
        throw new MessageError("安装包包含加密条目或符号链接：{0}", name);
      if (entry.directory) {
        if (name !== "assets" && !name.startsWith("assets/"))
          throw new MessageError(
            "meta.json 与 Yak 脚本须直接位于 ZIP 根目录。",
          );
        continue;
      }
      if (files.has(name))
        throw new MessageError("安装包含有重复文件：{0}", name);
      if (
        !Number.isSafeInteger(entry.uncompressedSize) ||
        entry.uncompressedSize < 0 ||
        entry.uncompressedSize > sizeLimit(name)
      )
        throw new MessageError("解压后的文件超过大小限制：{0}", name);
      total += entry.uncompressedSize;
      if (total > maxContentBytes)
        throw new MessageError("安装包解压后超过 16 MiB。");
      if (name.startsWith("assets/")) {
        assets.push(name);
        if (assets.length > 64)
          throw new MessageError("安装包最多包含 64 个资源。");
      }
      files.set(name, await readFile(entry));
    }
  } finally {
    await reader.close();
  }

  const metaBytes = files.get("meta.json");
  if (!metaBytes?.length) throw new MessageError("ZIP 根目录缺少 meta.json。");
  const scripts = scriptNames.filter((name) => files.has(name));
  if (scripts.length !== 1 || !files.get(scripts[0])?.length)
    throw new MessageError(
      "ZIP 根目录须包含一个非空的 honeypot.yak 或 honeypot.yakc。",
    );

  let meta: Record<string, unknown>;
  try {
    meta = record(
      JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(metaBytes)),
    );
  } catch {
    throw new MessageError("meta.json 须为有效的 UTF-8 JSON。");
  }
  const id = textField(meta.id);
  const name = textField(meta.name).trim();
  const version = textField(meta.version);
  if (meta.schema !== "firebreak.honeypot.v1")
    throw new MessageError("meta.json 的 schema 须为 firebreak.honeypot.v1。");
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(id))
    throw new MessageError(
      "meta.json 的 id 应使用小写字母、数字、点、下划线或连字符。",
    );
  if (
    !name ||
    encoder.encode(name).length > 160 ||
    !/^[0-9A-Za-z][0-9A-Za-z._+-]{0,39}$/.test(version)
  )
    throw new MessageError("请检查 meta.json 的 name 和 version。");
  const listed = meta.assets == null ? [] : meta.assets;
  if (
    !Array.isArray(listed) ||
    listed.length !== assets.length ||
    new Set(listed).size !== assets.length ||
    listed.some((value) => !assets.includes(value))
  ) {
    throw new MessageError("meta.assets 与 ZIP 中的资源文件不一致。");
  }
  const entry = record(meta.entry);
  if (entry.mode !== "html-comment" && entry.mode !== "header")
    throw new MessageError("entry.mode 须为 html-comment 或 header。");
  const router = record(meta.router);
  const trigger = record(router.trigger);
  if (
    !Array.isArray(trigger.sources) ||
    !trigger.sources.length ||
    trigger.sources.some((source) => source !== "path" && source !== "header")
  ) {
    throw new MessageError("router.trigger.sources 仅支持 path 和 header。");
  }
  const category = textField(record(meta.vulnerability).type);
  if (!category || !textField(router.basePath))
    throw new MessageError("请检查漏洞类型和 router.basePath。");
  const hash = await contentHash(files, scripts[0], assets);
  onFiles?.(files);
  return {
    id,
    name,
    version,
    hash,
    entry: entry.mode === "header" ? msg("响应头") : msg("HTML 注释"),
    entryDetail: textField(entry.headerName) || textField(entry.pathScope),
    trigger: [...new Set(trigger.sources)]
      .map((source) => (source === "path" ? "Path" : "Header"))
      .join(" + "),
    category,
    size: `${(file.size / 1024).toFixed(1)} KB`,
    routing: {
      entry: {
        mode: entry.mode,
        headerName: textField(entry.headerName) || undefined,
        pathScope: textField(entry.pathScope) || "/",
      },
      router: {
        basePath: textField(router.basePath),
        trigger: { sources: [...new Set(trigger.sources)] },
      },
    },
    archive: {
      filename: file.name,
      script: scripts[0],
      assets,
      sampleCount: Array.isArray(meta.tests) ? meta.tests.length : 0,
    },
  };
}
