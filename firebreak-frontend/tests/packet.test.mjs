import test from "node:test";
import assert from "node:assert/strict";
import { packetContent } from "../src/community/packetContent.ts";

const head =
  "POST /orders?order=1 HTTP/1.1\r\nHost: local.test\r\nContent-Type: text/plain\r\n\r\n备注：";
const wire = head + "中文示例\r\n";
const start = Buffer.byteLength(head);
const end = start + Buffer.byteLength("中文示例");
const observe = (
  from = start,
  to = end,
  input = Buffer.byteLength(wire),
  location = "body",
) => ({
  result: {
    coverage: { input_bytes: input },
    evidence: { start: from, end: to, field: { location } },
  },
});

test("preserves the request line, headers, separators and body around a UTF-8 byte range", () => {
  const { bytes, range } = packetContent({ wire }, observe());
  assert.equal(range.before, head);
  assert.equal(range.match, "中文示例");
  assert.equal(range.after, "\r\n");
  assert.equal(Buffer.from(bytes).toString(), wire);
});

test("decodes a query preview without changing the original request", () => {
  const query = "GET /?q=one+two%2B HTTP/1.1\r\n\r\n";
  const { range } = packetContent(
    { wire: query },
    observe(8, 18, query.length, "query"),
  );
  assert.equal(range.readable, "one two+");
  assert.equal(range.before + range.match + range.after, query);
});

test("does not highlight stale offsets or split a multi-byte character", () => {
  for (const obs of [
    observe(start + 1),
    observe(start, end - 1),
    observe(start, end, 1),
    observe(-1),
    observe(end, start),
    observe(start, end + 3),
    undefined,
  ])
    assert.equal(packetContent({ wire }, obs).range, undefined);
  assert.equal(packetContent(undefined, observe()).range, undefined);
});

test("only highlights a retained region of a partial packet", () => {
  assert.equal(
    packetContent({ wire, partial: true }, observe(start, end, 999)).range
      .match,
    "中文示例",
  );
  assert.equal(
    packetContent({ wire, partial: true }, observe(start, end + 15, 999)).range,
    undefined,
  );
});

test("download preserves non-UTF-8 octets even when display text is lossy", () => {
  const raw = Buffer.from([255, 0, 65, 66]);
  const { bytes, range } = packetContent(
    { wire: raw.toString(), wireBytes: raw.toString("base64") },
    observe(2, 4, 4),
  );
  assert.deepEqual(Buffer.from(bytes), raw);
  assert.equal(range.match, "AB");
});
