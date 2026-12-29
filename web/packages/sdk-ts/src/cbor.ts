// A strict decoder and a deterministic encoder for the subset of CBOR (RFC 8949) that kelso's signed formats use:
// unsigned and negative integers, byte and text strings, arrays, maps with text keys, false, true and null.
//
// decode accepts only the deterministic encoding (RFC 8949 §4.2.1): shortest-form heads, definite lengths, map keys
// in bytewise order of their encodings, no duplicate keys. Tags, floats, undefined and indefinite lengths are
// refused. The approval page decodes the exact statement bytes it asks the passkey to sign, so a second, different
// reading of the same bytes must be impossible. Errors never echo input bytes.

/** CBORValue is a decoded value. Integers beyond ±2^53 are refused rather than rounded. */
export type CBORValue = number | string | Uint8Array<ArrayBuffer> | boolean | null | CBORValue[] | CBORMap;

/** CBORMap is a decoded map; keys are text strings in encoded order. */
export type CBORMap = Map<string, CBORValue>;

/** CBORError reports malformed or non-deterministic input, with the byte offset. */
export class CBORError extends Error {
  readonly offset: number;
  constructor(reason: string, offset: number) {
    super(`cbor: ${reason} at offset ${offset}`);
    this.name = "CBORError";
    this.offset = offset;
  }
}

/** Limits bound the work decode does on untrusted input. */
export interface Limits {
  maxDepth: number;
  maxItems: number;
}

const defaultLimits: Limits = { maxDepth: 16, maxItems: 4096 };
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** decode parses exactly one deterministic CBOR item that spans all of b. */
export function decode(b: Uint8Array<ArrayBuffer>, limits: Limits = defaultLimits): CBORValue {
  const r = new Reader(b, limits);
  const v = r.item(0);
  if (r.pos !== b.length) throw new CBORError("trailing bytes", r.pos);
  return v;
}

class Reader {
  pos = 0;
  private items = 0;
  constructor(
    private readonly b: Uint8Array<ArrayBuffer>,
    private readonly limits: Limits,
  ) {}

  private byte(): number {
    if (this.pos >= this.b.length) throw new CBORError("unexpected end", this.pos);
    return this.b[this.pos++]!;
  }

  // head returns the major type and argument, refusing non-shortest forms and indefinite lengths.
  private head(): [number, number] {
    const start = this.pos;
    const ib = this.byte();
    const major = ib >> 5;
    const ai = ib & 31;
    if (ai < 24) return [major, ai];
    let n: number;
    let min: number;
    switch (ai) {
      case 24:
        n = this.byte();
        min = 24;
        break;
      case 25:
        n = (this.byte() << 8) | this.byte();
        min = 0x100;
        break;
      case 26:
        n = ((this.byte() << 24) >>> 0) + ((this.byte() << 16) | (this.byte() << 8) | this.byte());
        min = 0x10000;
        break;
      case 27: {
        const hi = ((this.byte() << 24) >>> 0) + ((this.byte() << 16) | (this.byte() << 8) | this.byte());
        const lo = ((this.byte() << 24) >>> 0) + ((this.byte() << 16) | (this.byte() << 8) | this.byte());
        if (hi > 0x1fffff) throw new CBORError("integer beyond 2^53", start);
        n = hi * 0x100000000 + lo;
        min = 0x100000000;
        break;
      }
      case 31:
        throw new CBORError("indefinite length", start);
      default:
        throw new CBORError("reserved additional information", start);
    }
    if (n < min) throw new CBORError("non-shortest head", start);
    return [major, n];
  }

  private take(n: number): Uint8Array<ArrayBuffer> {
    if (n > this.b.length - this.pos) throw new CBORError("length beyond input", this.pos);
    const out = this.b.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  item(depth: number): CBORValue {
    if (depth > this.limits.maxDepth) throw new CBORError("nesting too deep", this.pos);
    if (++this.items > this.limits.maxItems) throw new CBORError("too many items", this.pos);
    const start = this.pos;
    const [major, n] = this.head();
    switch (major) {
      case 0:
        return n;
      case 1:
        if (n >= Number.MAX_SAFE_INTEGER) throw new CBORError("integer beyond 2^53", start);
        return -1 - n;
      case 2:
        return this.take(n).slice();
      case 3: {
        const raw = this.take(n);
        try {
          return utf8.decode(raw);
        } catch {
          throw new CBORError("invalid UTF-8", start);
        }
      }
      case 4: {
        if (n > this.b.length - this.pos) throw new CBORError("length beyond input", start);
        const out: CBORValue[] = [];
        for (let i = 0; i < n; i++) out.push(this.item(depth + 1));
        return out;
      }
      case 5: {
        if (n * 2 > this.b.length - this.pos) throw new CBORError("length beyond input", start);
        const out: CBORMap = new Map();
        let prev: Uint8Array<ArrayBuffer> | undefined;
        for (let i = 0; i < n; i++) {
          const keyStart = this.pos;
          const k = this.item(depth + 1);
          if (typeof k !== "string") throw new CBORError("map key is not a text string", keyStart);
          const keyBytes = this.b.subarray(keyStart, this.pos);
          if (prev !== undefined) {
            const c = compareBytes(prev, keyBytes);
            if (c === 0) throw new CBORError("duplicate map key", keyStart);
            if (c > 0) throw new CBORError("map keys out of order", keyStart);
          }
          prev = keyBytes;
          out.set(k, this.item(depth + 1));
        }
        return out;
      }
      case 6:
        throw new CBORError("tags are not accepted", start);
      default: // 7
        if (n === 20) return false;
        if (n === 21) return true;
        if (n === 22) return null;
        throw new CBORError("unsupported simple value or float", start);
    }
  }
}

/** compareBytes orders byte strings lexicographically. */
export function compareBytes(a: Uint8Array<ArrayBuffer>, b: Uint8Array<ArrayBuffer>): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

/** EncodableValue is what encode accepts: CBORValue, plus plain objects as maps. */
export type EncodableValue = CBORValue | { [k: string]: EncodableValue };

/** encode returns the deterministic encoding of v (map keys sorted bytewise by their encodings). */
export function encode(v: EncodableValue): Uint8Array<ArrayBuffer> {
  const out: number[] = [];
  put(out, v);
  return Uint8Array.from(out);
}

function putHead(out: number[], major: number, n: number): void {
  if (!Number.isSafeInteger(n) || n < 0) throw new CBORError("integer out of range", out.length);
  const m = major << 5;
  if (n < 24) out.push(m | n);
  else if (n < 0x100) out.push(m | 24, n);
  else if (n < 0x10000) out.push(m | 25, n >> 8, n & 0xff);
  else if (n < 0x100000000) out.push(m | 26, (n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
  else {
    const hi = Math.floor(n / 0x100000000);
    const lo = n >>> 0;
    out.push(m | 27, (hi >>> 24) & 0xff, (hi >> 16) & 0xff, (hi >> 8) & 0xff, hi & 0xff);
    out.push((lo >>> 24) & 0xff, (lo >> 16) & 0xff, (lo >> 8) & 0xff, lo & 0xff);
  }
}

function put(out: number[], v: EncodableValue): void {
  if (v === null) out.push(0xf6);
  else if (v === false) out.push(0xf4);
  else if (v === true) out.push(0xf5);
  else if (typeof v === "number") {
    if (v >= 0) putHead(out, 0, v);
    else putHead(out, 1, -1 - v);
  } else if (typeof v === "string") {
    const b = new TextEncoder().encode(v);
    putHead(out, 3, b.length);
    for (const x of b) out.push(x);
  } else if (v instanceof Uint8Array) {
    putHead(out, 2, v.length);
    for (const x of v) out.push(x);
  } else if (Array.isArray(v)) {
    putHead(out, 4, v.length);
    for (const x of v) put(out, x);
  } else {
    const entries: [string, EncodableValue][] = v instanceof Map ? [...v.entries()] : Object.entries(v);
    const encoded = entries.map(([k, x]) => [encode(k), x] as const).sort((a, b) => compareBytes(a[0], b[0]));
    putHead(out, 5, encoded.length);
    for (const [k, x] of encoded) {
      for (const y of k) out.push(y);
      put(out, x);
    }
  }
}
