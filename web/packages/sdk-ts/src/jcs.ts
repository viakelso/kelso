// JSON Canonicalization Scheme (RFC 8785). The step-up request hash (05 Human authentication) is SHA-256 over the
// JCS form, so the admin and the gateway must produce identical bytes for the same value: object members sorted by
// their UTF-16 code units, no whitespace, numbers in ECMAScript form and strings escaped as JSON.stringify does.

/** JSONValue is the value space JCS accepts. */
export type JSONValue = null | boolean | number | string | JSONValue[] | { [k: string]: JSONValue };

/** JCSError reports a value JCS can't encode (a non-finite number, a non-JSON type, a cycle). */
export class JCSError extends Error {
  constructor(reason: string) {
    super(`jcs: ${reason}`);
    this.name = "JCSError";
  }
}

/** canonicalize returns the RFC 8785 serialisation of v. Members whose value is undefined are dropped. */
export function canonicalize(v: unknown): string {
  return enc(v, new Set());
}

function enc(v: unknown, seen: Set<object>): string {
  if (v === null) return "null";
  switch (typeof v) {
    case "boolean":
      return v ? "true" : "false";
    case "number":
      if (!Number.isFinite(v)) throw new JCSError("non-finite number");
      return JSON.stringify(v); // ECMAScript Number serialisation, which RFC 8785 §3.2.2.3 adopts; -0 becomes 0
    case "string":
      if (hasLoneSurrogate(v)) throw new JCSError("lone surrogate in string");
      return JSON.stringify(v);
    case "object": {
      if (seen.has(v)) throw new JCSError("cycle");
      seen.add(v);
      let out: string;
      if (Array.isArray(v)) {
        out = "[" + v.map((x) => enc(x === undefined ? null : x, seen)).join(",") + "]";
      } else {
        const proto = Object.getPrototypeOf(v) as unknown;
        if (proto !== Object.prototype && proto !== null) throw new JCSError("not a plain object");
        const rec = v as Record<string, unknown>;
        const keys = Object.keys(rec)
          .filter((k) => rec[k] !== undefined)
          .sort(compareUTF16);
        for (const k of keys) if (hasLoneSurrogate(k)) throw new JCSError("lone surrogate in key");
        out = "{" + keys.map((k) => JSON.stringify(k) + ":" + enc(rec[k], seen)).join(",") + "}";
      }
      seen.delete(v);
      return out;
    }
    default:
      throw new JCSError(`unsupported type ${typeof v}`);
  }
}

/** compareUTF16 orders strings by UTF-16 code units, as RFC 8785 §3.2.3 requires (not by locale). */
export function compareUTF16(a: string, b: string): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const d = a.charCodeAt(i) - b.charCodeAt(i);
    if (d !== 0) return d;
  }
  return a.length - b.length;
}

function hasLoneSurrogate(s: string): boolean {
  return /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(s);
}
