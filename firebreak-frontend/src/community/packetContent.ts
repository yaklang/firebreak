import type { LiveObservation } from "@/detection/secvec/SecVecTrace";

export type Packet = {
  wire: string;
  wireBytes?: string;
  partial: boolean;
  demo?: boolean;
  original?: boolean;
};

// Keep the wire available verbatim. Decode a second, human-readable view
// only for HTTP fields where URL escaping has a defined meaning.
export function readableValue(value: string, location?: string) {
  const kind = location?.toLowerCase();
  if (kind !== "query" && kind !== "path") return value;
  try {
    return decodeURIComponent(
      kind === "query" ? value.replace(/\+/g, " ") : value,
    );
  } catch {
    return value;
  }
}

// SecVec reports byte offsets, not JS string indices. Retain the packet as-is
// when an offset is missing, outside the capture or inside a UTF-8 character.
export function packetContent(packet?: Packet, obs?: LiveObservation) {
  const bytes = packet?.wireBytes
    ? Uint8Array.from(atob(packet.wireBytes), (c) => c.charCodeAt(0))
    : new TextEncoder().encode(packet?.wire || "");
  const evidence = obs?.result.evidence;
  const start = evidence?.start ?? -1,
    end = evidence?.end ?? -1;
  const valid =
    !!(evidence?.field || evidence?.localized) &&
    Number.isInteger(start) &&
    Number.isInteger(end) &&
    start >= 0 &&
    end > start &&
    end <= bytes.length &&
    (bytes[start] & 0xc0) !== 0x80 &&
    (bytes[end] & 0xc0) !== 0x80 &&
    (packet?.partial || obs?.result.coverage.input_bytes === bytes.length);
  if (!valid) return { bytes, start, end };
  const decoder = new TextDecoder(undefined, { ignoreBOM: true });
  const before = decoder.decode(bytes.subarray(0, start));
  const match = decoder.decode(bytes.subarray(start, end));
  const after = decoder.decode(bytes.subarray(end));
  return {
    bytes,
    start,
    end,
    range: {
      before,
      match,
      after,
      readable: readableValue(match, evidence?.field?.location),
    },
  };
}
