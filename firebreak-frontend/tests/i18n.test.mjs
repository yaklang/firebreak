import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import ts from "typescript";
import { runInNewContext } from "node:vm";
import {
  chooseLocale,
  locale,
  localeKey,
  subscribe,
} from "../src/i18n/locale.ts";
import { MessageError, msg, perLocale, setLocale } from "../src/i18n/index.ts";
import { diagnostic } from "../src/i18n/diagnostics.ts";
import { builtInLabel, categoryName } from "../src/i18n/labels.ts";
import { en } from "../src/i18n/en.ts";

test("boot and React use the same preference even if assets fail", () => {
  const html = readFileSync(
    new URL("../static/index.html", import.meta.url),
    "utf8",
  );
  const script = html.match(
    /<script nonce="__STYLE_NONCE__">([\s\S]*?)<\/script>/,
  )[1];
  for (const [saved, languages, expected] of [
    [null, ["zh-Hans"], "zh-CN"],
    ["bad", ["fr", "zh-TW", "en-GB"], "zh-CN"],
    [null, ["en-US", "zh-CN"], "en"],
    ["zh-CN", ["en"], "zh-CN"],
    ["en", ["zh-CN"], "en"],
    [null, ["ja"], "en"],
    [null, [], "en"],
  ]) {
    assert.equal(chooseLocale(saved, languages), expected);
    const button = {},
      label = {};
    const start = {
      isConnected: true,
      querySelector: (name) => (name === "button" ? button : label),
    };
    const document = {
      documentElement: { lang: "zh-CN" },
      getElementById: () => start,
      createElement: () => ({}),
      head: { append: (style) => style.onerror() },
    };
    runInNewContext(script, {
      navigator: { languages },
      document,
      localStorage: { getItem: (key) => (key === localeKey ? saved : null) },
      setTimeout() {},
      clearTimeout() {},
    });
    assert.equal(document.documentElement.lang, expected);
    assert.match(label.textContent, expected === "en" ? /styles/ : /样式/);
    assert.equal(button.hidden, false);
  }
});

test("English messages are complete, including count forms and placeholders", () => {
  const parameters = (text) =>
    Array.from(text.matchAll(/\{(\d+)\}/g), (match) => match[1]).sort();
  for (const [source, entry] of Object.entries(en)) {
    for (const translated of [entry].flat()) {
      assert.ok(translated.trim(), source);
      assert.doesNotMatch(translated, /\p{Script=Han}/u, source);
      assert.deepEqual(parameters(translated), parameters(source), source);
    }
  }
});

test("live language changes preserve literal arguments and refresh open errors", () => {
  const table = perLocale(() => [msg("安全分析")]);
  setLocale("zh-CN");
  const original = table();
  assert.equal(original[0], "安全分析");
  const path = "用户/{1}/$&.txt";
  const problem = new MessageError("ZIP 包含不安全路径：{0}", path);
  assert.equal(problem.message, "ZIP 包含不安全路径：" + path);
  setLocale("en");
  assert.equal(problem.message, "Unsafe path in ZIP archive: " + path);
  assert.equal(table()[0], "Security analysis");
  assert.equal(msg("{0} 条", 1), "1 record");
  assert.equal(msg("{0} 条", 0), "0 records");
  assert.equal(msg("{0} 条", 2), "2 records");
  setLocale("zh-CN");
  assert.equal(table(), original);
  assert.equal(msg("{0} 条", 1), "1 条");
});

test("translate only recognized service labels and diagnostics", () => {
  const source = "SQL 注入";
  setLocale("en");
  assert.equal(categoryName(source), "SQL injection");
  assert.equal(builtInLabel("文档服务"), "Documentation service");
  assert.equal(
    diagnostic("用户名或密码错误"),
    "Incorrect username or password.",
  );
  assert.equal(diagnostic("原网站返回 HTTP 502"), "Origin returned HTTP 502");
  assert.equal(
    diagnostic("include 文件不存在：自定义.conf"),
    "Included file not found: 自定义.conf",
  );
  for (const value of [
    "自定义原文",
    "constructor",
    "__proto__",
    "SQL 注入 demo",
    "raw {0}",
  ]) {
    assert.equal(categoryName(value), value);
    assert.equal(builtInLabel(value), value);
    assert.equal(diagnostic(value), value);
  }
  setLocale("zh-CN");
  assert.equal(categoryName(source), source);
  assert.equal(diagnostic("用户名或密码错误"), "用户名或密码错误");
});

// Check UI sources, leaving protocol values, sample data and language
// selectors in their dedicated modules. Comments are not visible strings.
test("React views use catalog messages with the right arguments", () => {
  const src = fileURLToPath(new URL("../src/", import.meta.url));
  const issues = [];
  for (const path of readdirSync(src, { recursive: true })) {
    if (!path.endsWith(".tsx") || /^i18n[\\/]/.test(path)) continue;
    const file = ts.createSourceFile(
      path,
      readFileSync(join(src, path), "utf8"),
      ts.ScriptTarget.Latest,
      true,
    );
    function visit(node) {
      const call = node.parent;
      if (ts.isJsxText(node) || ts.isStringLiteralLike(node)) {
        const message =
          (ts.isCallExpression(call) || ts.isNewExpression(call)) &&
          call.arguments?.[0] === node &&
          ["msg", "MessageError"].includes(call.expression.getText(file));
        if (message) {
          const params = Array.from(node.text.matchAll(/\{(\d+)\}/g), (m) =>
            Number(m[1]),
          );
          if (Math.max(-1, ...params) + 1 !== call.arguments.length - 1)
            issues.push([path, "placeholder count", node.text]);
        } else if (/\p{Script=Han}/u.test(node.text)) {
          const { line } = file.getLineAndCharacterOfPosition(
            node.getStart(file),
          );
          issues.push([path, line + 1, "untranslated UI text", node.text]);
        }
      }
      ts.forEachChild(node, visit);
    }
    visit(file);
  }
  assert.deepEqual(issues, []);
});

test("a setting from another tab updates the view only while subscribed", () => {
  const window = new EventTarget();
  const stored = new Map();
  const previous = locale();
  const saved = ["window", "localStorage"].map((name) => [
    name,
    Object.getOwnPropertyDescriptor(globalThis, name),
  ]);
  const storage = {
    getItem: (key) => stored.get(key),
    setItem: (key, value) => stored.set(key, value),
  };
  Object.defineProperty(globalThis, "window", {
    value: window,
    configurable: true,
  });
  Object.defineProperty(globalThis, "localStorage", {
    value: storage,
    configurable: true,
  });
  const changes = [];
  setLocale("zh-CN");
  const unsubscribe = subscribe(() => changes.push(locale()));
  try {
    assert.equal(stored.get(localeKey), "zh-CN");
    const notify = () =>
      window.dispatchEvent(
        Object.assign(new Event("storage"), { key: localeKey }),
      );
    stored.set(localeKey, "en");
    notify();
    notify();
    assert.deepEqual(changes, ["en"]);
    unsubscribe();
    stored.set(localeKey, "zh-CN");
    notify();
    assert.equal(locale(), "en");
    storage.setItem = () => {
      throw new Error("blocked");
    };
    setLocale("zh-CN");
    assert.equal(locale(), "zh-CN");
  } finally {
    unsubscribe();
    setLocale(previous);
    for (const [name, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  }
});
