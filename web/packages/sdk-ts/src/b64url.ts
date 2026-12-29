// base64url without padding (RFC 4648 §5), the encoding of every binary value in the public API (OpenAPI `Bytes`
// and `Hash`). decode is strict: it refuses padding, characters outside the alphabet and non-zero trailing bits, so
// one byte string has exactly one accepted encoding.

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const lookup = new Int16Array(128).fill(-1);
for (let i = 0; i < alphabet.length; i++) lookup[alphabet.charCodeAt(i)] = i;

/** encode returns the unpadded base64url form of bytes. */
export function encode(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out += alphabet[n >> 18]! + alphabet[(n >> 12) & 63]! + alphabet[(n >> 6) & 63]! + alphabet[n & 63]!;
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i]! << 16;
    out += alphabet[n >> 18]! + alphabet[(n >> 12) & 63]!;
  } else if (rest === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out += alphabet[n >> 18]! + alphabet[(n >> 12) & 63]! + alphabet[(n >> 6) & 63]!;
  }
  return out;
}

/** Base64urlError reports malformed input. It never echoes the input, which may be a secret. */
export class Base64urlError extends Error {
  constructor(reason: string) {
    super(`base64url: ${reason}`);
    this.name = "Base64urlError";
  }
}

/** decode parses unpadded base64url strictly. */
export function decode(s: string): Uint8Array<ArrayBuffer> {
  if (s.length % 4 === 1) throw new Base64urlError("bad length");
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let o = 0;
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const v = c < 128 ? lookup[c]! : -1;
    if (v < 0) throw new Base64urlError("character outside the alphabet");
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
      acc &= (1 << bits) - 1;
    }
  }
  if (acc !== 0) throw new Base64urlError("non-zero trailing bits");
  return out;
}

/** encodeText returns base64url of the UTF-8 bytes of s. */
export function encodeText(s: string): string {
  return encode(new TextEncoder().encode(s));
}
