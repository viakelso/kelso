// Audit log verification as the CLI does it (cli/cmd/audit, pkg/tlog; 12 Verification, 11 Rotation), pinned by
// api/testvectors/tlog.json. Trust rests on what the client keeps outside the gateway's database: the log keys it
// pinned (each with the window of checkpoint sizes it may sign) and the last checkpoint it verified. Every
// checkpoint fetched later must extend that one: the gateway's RFC 6962 consistency proof from the stored size to
// the new one is checked on every fetch. A smaller tree is a rollback; another root for the same size, or a proof
// that fails, is a fork.
//
// Checkpoints are C2SP signed notes (golang.org/x/mod/sumdb/note): the text, a blank line, then signature lines
// "— <name> <base64(key hash ‖ Ed25519 signature)>". Nothing here throws anything but TlogError on untrusted input,
// and no error quotes the input.

import { decode as b64urlDecode, encode as b64urlEncode } from "./b64url";

/** KeyPin is one pinned log key and its window of checkpoint sizes (tlog.KeyPin, OpenAPI AuditLogKey). */
export interface KeyPin {
  /** C2SP note verifier key "<origin>+<key hash>+<base64(0x01 ‖ Ed25519 public key)>". */
  vkey: string;
  /** The smallest checkpoint size the key may sign. */
  from: number;
  /** The largest checkpoint size it may sign; absent or 0 while in use. */
  until?: number;
}

/** ServedKey is a key as discovery serves it: the pin and, for a key that joined by rotation, its rotation checkpoint. */
export interface ServedKey extends KeyPin {
  checkpoint?: string;
}

export type TlogErrorCode =
  | "malformed" // a malformed note, checkpoint, key or proof
  | "origin" // another log
  | "signature" // no pinned key signed, or a pinned key's signature fails
  | "window" // signed only by pinned keys outside their windows
  | "proof" // a proof that doesn't verify
  | "pins_changed" // discovery's keys don't extend the pinned ones; the pins are kept
  | "checkpoint" // the fetched checkpoint doesn't open under the pins
  | "state" // ALARM: the stored checkpoint no longer opens under the pins
  | "rollback" // ALARM: the log is shorter than the checkpoint verified before
  | "fork"; // ALARM: the log doesn't extend the checkpoint verified before

/** TlogError is every refusal of this module. Its message never quotes the input. */
export class TlogError extends Error {
  constructor(
    readonly code: TlogErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "TlogError";
  }
  /** alarm reports a rollback, fork or tampered state: the gateway served a log inconsistent with one verified before. */
  get alarm(): boolean {
    return this.code === "rollback" || this.code === "fork" || this.code === "state";
  }
}

const fail = (code: TlogErrorCode, msg: string): never => {
  throw new TlogError(code, msg);
};

/** MaxNoteBytes caps a signed checkpoint note. */
export const MaxNoteBytes = 64 << 10;
/** MaxTreeSize bounds every tree size (pkg/tlog). */
export const MaxTreeSize = 2 ** 52;
const MaxPins = 64;

const enc = new TextEncoder();
const bytesOf = (s: string) => enc.encode(s);

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", b as BufferSource));

/** equal compares two byte strings in time independent of where they differ. */
export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

const stdAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const stdLookup = new Int16Array(128).fill(-1);
for (let i = 0; i < stdAlphabet.length; i++) stdLookup[stdAlphabet.charCodeAt(i)] = i;

/** stdDecode decodes padded standard base64 as Go's base64.StdEncoding does (strict: also refuse non-zero trailing
 * bits). Returns undefined when malformed. */
function stdDecode(s: string, strict = false): Uint8Array | undefined {
  if (s.length % 4 !== 0) return undefined;
  let pad = 0;
  if (s.endsWith("==")) pad = 2;
  else if (s.endsWith("=")) pad = 1;
  const body = s.slice(0, s.length - pad);
  const out = new Uint8Array((body.length * 6) >> 3);
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < body.length; i++) {
    const c = body.charCodeAt(i);
    const v = c < 128 ? stdLookup[c]! : -1;
    if (v < 0) return undefined;
    acc = ((acc << 6) | v) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  if (pad && body.length % 4 !== 4 - pad) return undefined;
  if (strict && bits > 0 && (acc & ((1 << bits) - 1)) !== 0) return undefined;
  return out.subarray(0, o);
}

function stdEncode(b: Uint8Array): string {
  const u = b64urlEncode(b).replaceAll("-", "+").replaceAll("_", "/");
  return u + "=".repeat((4 - (u.length % 4)) % 4);
}

/** validOrigin reports whether s can be a log origin and note key name (tlog.ValidOrigin). */
export function validOrigin(s: string): boolean {
  if (s === "" || bytesOf(s).length > 512) return false;
  for (const ch of s) {
    const r = ch.codePointAt(0)!;
    if (r <= 0x20 || r === 0x2b || r === 0x7f || r === 0xfffd || (r >= 0xd800 && r <= 0xdfff)) return false;
  }
  return true;
}

// Go's unicode.IsSpace.
const spaceRE = /[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/u;
const validName = (n: string) => n !== "" && !spaceRE.test(n) && !n.includes("+") && !/[\ud800-\udfff]/u.test(n);

async function keyHash(name: string, key: Uint8Array): Promise<number> {
  const h = await sha256(concat(bytesOf(name), bytesOf("\n"), key));
  return ((h[0]! << 24) | (h[1]! << 16) | (h[2]! << 8) | h[3]!) >>> 0;
}

/** Verifier is a parsed note verifier key. */
export interface Verifier {
  name: string;
  hash: number;
  key: CryptoKey;
}

/** parseVerifierKey parses a C2SP Ed25519 note verifier key (note.NewVerifier). */
export async function parseVerifierKey(vkey: string): Promise<Verifier> {
  const [name = "", rest = ""] = cut(vkey, "+");
  const [hash16, key64] = cut(rest, "+");
  const key = stdDecode(key64);
  if (hash16.length !== 8 || !/^[0-9a-fA-F]{8}$/.test(hash16) || !key || !validName(name) || key.length === 0) fail("malformed", "a malformed log key");
  const hash = parseInt(hash16, 16);
  if (hash !== (await keyHash(name, key!))) fail("malformed", "a log key whose hash doesn't match");
  if (key![0] !== 1 || key!.length !== 33) fail("malformed", "a log key that isn't Ed25519");
  let ck: CryptoKey;
  try {
    ck = await crypto.subtle.importKey("raw", key!.slice(1) as BufferSource, { name: "Ed25519" }, false, ["verify"]);
  } catch {
    return fail("malformed", "a log key that isn't Ed25519");
  }
  return { name, hash, key: ck };
}

/** vkeyHash returns the key hash part of a verifier key, for display; "" when malformed. */
export function vkeyHash(vkey: string): string {
  // The name has no '+', but the standard base64 key often does: only the first two separate fields.
  const a = vkey.indexOf("+");
  const b = a < 0 ? -1 : vkey.indexOf("+", a + 1);
  return b < 0 ? "" : vkey.slice(a + 1, b);
}

function cut(s: string, sep: string): [string, string] {
  const i = s.indexOf(sep);
  return i < 0 ? [s, ""] : [s.slice(0, i), s.slice(i + sep.length)];
}

/** Checkpoint is a C2SP tlog-checkpoint body. */
export interface Checkpoint {
  origin: string;
  size: number;
  root: Uint8Array;
  extensions: string[];
}

/** parseCheckpoint parses checkpoint note text strictly (tlog.ParseCheckpoint). */
export function parseCheckpoint(text: string): Checkpoint {
  if (bytesOf(text).length > MaxNoteBytes || !text.endsWith("\n")) fail("malformed", "a malformed checkpoint");
  for (const ch of text) {
    const r = ch.codePointAt(0)!;
    if ((r < 0x20 && r !== 0x0a) || r === 0x7f || (r >= 0xd800 && r <= 0xdfff)) fail("malformed", "a malformed checkpoint");
  }
  const lines = text.slice(0, -1).split("\n");
  if (lines.length < 3 || !validOrigin(lines[0]!)) fail("malformed", "a malformed checkpoint");
  const size = lines[1]!;
  if (!/^(0|[1-9][0-9]{0,15})$/.test(size) || Number(size) > MaxTreeSize) fail("malformed", "a malformed checkpoint size");
  const root = stdDecode(lines[2]!, true);
  if (!root || root.length !== 32 || stdEncode(root) !== lines[2]) fail("malformed", "a malformed checkpoint root");
  const extensions = lines.slice(3);
  if (extensions.some((e) => e === "")) fail("malformed", "a malformed checkpoint");
  return { origin: lines[0]!, size: Number(size), root: root!, extensions };
}

/** Opened is a checkpoint whose note verified. */
export interface Opened extends Checkpoint {
  /** Key hashes of the pinned keys that signed it. */
  signers: number[];
  /** Signature lines of keys not pinned (cosignatures, unknown keys), verbatim. */
  other: string[];
}

const sigPrefix = "— ";

/** KeyPins is a set of pinned log keys for one origin (tlog.KeyPins). */
export class KeyPins {
  private constructor(
    readonly origin: string,
    readonly pins: readonly KeyPin[],
    private readonly keys: readonly Verifier[],
  ) {}

  /** create parses pins for a log origin. Every key must be an Ed25519 note key named origin. */
  static async create(origin: string, pins: readonly KeyPin[]): Promise<KeyPins> {
    if (!validOrigin(origin)) fail("origin", "an invalid log origin");
    if (pins.length > MaxPins) fail("malformed", "too many log keys");
    const keys: Verifier[] = [];
    for (const p of pins) {
      if (!Number.isSafeInteger(p.from) || p.from < 0 || (p.until !== undefined && (!Number.isSafeInteger(p.until) || p.until < 0))) fail("malformed", "a malformed key window");
      const v = await parseVerifierKey(p.vkey);
      if (v.name !== origin) fail("origin", "a log key for another origin");
      if (p.until && p.until < p.from) fail("malformed", "a pinned key window ends before it starts");
      keys.push(v);
    }
    return new KeyPins(origin, pins.map((p) => ({ vkey: p.vkey, from: p.from, ...(p.until ? { until: p.until } : {}) })), keys);
  }

  /** open verifies a signed checkpoint under the pins: the signatures, the origin and the signing key's window
   * (tlog.OpenPinned). At least one pinned key must have signed; a pinned key's signature that fails refuses it. */
  async open(signed: string): Promise<Opened> {
    const msg = bytesOf(signed);
    if (msg.length > MaxNoteBytes) fail("malformed", "a malformed checkpoint note");
    for (const ch of signed) {
      const r = ch.codePointAt(0)!;
      if (r < 0x20 && r !== 0x0a) fail("malformed", "a malformed checkpoint note");
    }
    const split = signed.lastIndexOf("\n\n");
    if (split < 0) fail("malformed", "a malformed checkpoint note");
    const text = signed.slice(0, split + 1);
    let sigs = signed.slice(split + 2);
    if (sigs === "" || !sigs.endsWith("\n")) fail("malformed", "a malformed checkpoint note");
    const signers: number[] = [];
    const other: string[] = [];
    const seen = new Set<string>();
    const seenOther = new Set<string>();
    let n = 0;
    const textBytes = bytesOf(text);
    while (sigs.length > 0) {
      const i = sigs.indexOf("\n");
      const full = sigs.slice(0, i);
      sigs = sigs.slice(i + 1);
      if (!full.startsWith(sigPrefix)) fail("malformed", "a malformed signature line");
      const line = full.slice(sigPrefix.length);
      const [name, b64] = cut(line, " ");
      const sig = stdDecode(b64);
      if (!sig || !validName(name) || b64 === "" || sig.length < 5) fail("malformed", "a malformed signature line");
      if (++n > 100) fail("malformed", "too many signatures");
      const hash = ((sig![0]! << 24) | (sig![1]! << 16) | (sig![2]! << 8) | sig![3]!) >>> 0;
      const v = name === this.origin ? this.keys.find((k) => k.hash === hash) : undefined;
      if (!v) {
        if (!seenOther.has(line)) {
          seenOther.add(line);
          other.push(sigPrefix + name + " " + b64);
        }
        continue;
      }
      const id = `${name}\n${hash}`;
      if (seen.has(id)) continue;
      seen.add(id);
      const ok = await crypto.subtle.verify({ name: "Ed25519" }, v.key, sig!.slice(4) as BufferSource, textBytes as BufferSource).catch(() => false);
      if (!ok) fail("signature", "a log key signature is invalid");
      signers.push(hash);
    }
    if (signers.length === 0) fail("signature", "the checkpoint is not signed by a pinned log key");
    const c = parseCheckpoint(text);
    if (c.origin !== this.origin) fail("origin", "the checkpoint is for another log");
    const allowed = this.keys.some((k, i) => signers.includes(k.hash) && contains(this.pins[i]!, c.size));
    if (!allowed) fail("window", "the checkpoint is signed only by keys outside their pinned windows");
    return { ...c, signers, other };
  }
}

/** contains reports whether a key may sign a checkpoint of the given size. */
export const contains = (p: KeyPin, size: number) => size >= p.from && (!p.until || size <= p.until);

const nodeHash = (l: Uint8Array, r: Uint8Array) => sha256(concat(Uint8Array.of(1), l, r));
// Bit operations on sizes up to 2^52, past 32-bit integers.
const odd = (n: number) => n % 2 === 1;
const half = (n: number) => Math.floor(n / 2);
const powerOfTwo = (n: number) => {
  while (n > 1 && !odd(n)) n = half(n);
  return n === 1;
};

/** verifyConsistency checks an RFC 6962/9162 consistency proof: the tree of size to and root toRoot extends the tree
 * of size from and root fromRoot (tlog.VerifyConsistency). Equal sizes need equal roots and an empty proof. */
export async function verifyConsistency(from: number, to: number, fromRoot: Uint8Array, toRoot: Uint8Array, proof: readonly Uint8Array[]): Promise<void> {
  if (!Number.isSafeInteger(from) || !Number.isSafeInteger(to) || from <= 0 || from > to || to > MaxTreeSize || proof.length > 128) fail("malformed", "tree sizes out of range");
  if (proof.some((h) => h.length !== 32) || fromRoot.length !== 32 || toRoot.length !== 32) fail("malformed", "a malformed hash");
  if (from === to) {
    if (proof.length !== 0 || !equal(fromRoot, toRoot)) fail("proof", "the consistency proof doesn't verify");
    return;
  }
  // RFC 9162 §2.1.4.2.
  let path = [...proof];
  if (powerOfTwo(from)) path = [fromRoot, ...path];
  if (path.length === 0) fail("proof", "the consistency proof doesn't verify");
  let fn = from - 1;
  let sn = to - 1;
  while (odd(fn)) {
    fn = half(fn);
    sn = half(sn);
  }
  let fr = path[0]!;
  let sr = path[0]!;
  for (const c of path.slice(1)) {
    if (sn === 0) fail("proof", "the consistency proof doesn't verify");
    if (odd(fn) || fn === sn) {
      fr = await nodeHash(c, fr);
      sr = await nodeHash(c, sr);
      if (!odd(fn)) {
        do {
          fn = half(fn);
          sn = half(sn);
        } while (!odd(fn) && fn !== 0);
      }
    } else {
      sr = await nodeHash(sr, c);
    }
    fn = half(fn);
    sn = half(sn);
  }
  if (!(equal(fr, fromRoot) && equal(sr, toRoot) && sn === 0)) fail("proof", "the consistency proof doesn't verify");
}

/** PinChange says what mergePins changed. */
export interface PinChange {
  first: boolean;
  added: KeyPin[];
  narrowed: KeyPin[];
}

const pinOf = (s: KeyPin): KeyPin => ({ vkey: s.vkey, from: s.from, ...(s.until ? { until: s.until } : {}) });

/** mergePins merges the keys discovery serves for origin into the pinned ones (audit.MergePins). The first pin for
 * an origin takes the served keys (the caller tells the user). After that a new key joins only through its rotation
 * checkpoint (size from, at least the stored size, signed by a key pinned before and by the new key); a pinned
 * key's window may only get an end or an earlier one, and the merged pins must still open the stored checkpoint. A
 * pinned key that is gone, a window that moves or grows, or another origin is refused ("pins_changed"). */
export async function mergePins(pinnedOrigin: string, pinned: readonly KeyPin[], origin: string, served: readonly ServedKey[], stored: string): Promise<{ pins: KeyPin[]; change: PinChange }> {
  const change: PinChange = { first: false, added: [], narrowed: [] };
  if (served.length > MaxPins || served.some((s) => s.checkpoint !== undefined && bytesOf(s.checkpoint).length > MaxNoteBytes)) fail("malformed", "discovery's audit log keys are malformed");
  try {
    await KeyPins.create(origin, served);
  } catch (e) {
    if (e instanceof TlogError) fail(e.code === "origin" ? "pins_changed" : e.code, "discovery's audit log keys: " + e.message);
    throw e;
  }
  if (pinned.length === 0) {
    change.first = served.length > 0;
    return { pins: served.map(pinOf), change };
  }
  if (pinnedOrigin !== origin) fail("pins_changed", "the log origin changed");
  let before: KeyPins;
  try {
    before = await KeyPins.create(origin, pinned);
  } catch {
    return fail("state", "the pinned keys are malformed");
  }
  let storedSize = 0;
  if (stored !== "") {
    try {
      storedSize = (await before.open(stored)).size;
    } catch {
      stored = ""; // already invalid: advance reports it
    }
  }
  const same = (a: KeyPin, b: KeyPin) => a.vkey === b.vkey && a.from === b.from;
  const out: KeyPin[] = [];
  for (const p of pinned) {
    const s = served.find((x) => same(x, p));
    if (!s) fail("pins_changed", "a pinned key or its window start is gone");
    const su = s!.until ?? 0;
    const pu = p.until ?? 0;
    if (su === pu) {
      // unchanged
    } else if (su !== 0 && (pu === 0 || su < pu)) change.narrowed.push(pinOf(s!));
    else fail("pins_changed", "a pinned key's window would grow");
    out.push(pinOf(s!));
  }
  for (const s of served) {
    if (out.some((p) => same(p, s))) continue;
    await rotationCheckpoint(origin, before, s, storedSize);
    out.push(pinOf(s));
    change.added.push(pinOf(s));
  }
  if (stored !== "") {
    const ok = await KeyPins.create(origin, out)
      .then((k) => k.open(stored))
      .then(
        () => true,
        () => false,
      );
    if (!ok) fail("pins_changed", `the new windows would no longer cover the checkpoint verified before (size ${storedSize})`);
  }
  return { pins: out, change };
}

async function rotationCheckpoint(origin: string, before: KeyPins, s: ServedKey, storedSize: number): Promise<void> {
  if (!s.checkpoint) fail("pins_changed", `a new key comes without the checkpoint a pinned key co-signed (key ${vkeyHash(s.vkey)})`);
  if (s.from < storedSize || s.from === 0) fail("pins_changed", `a new key's window starts at ${s.from}, before the checkpoint verified before (size ${storedSize})`);
  let o: Opened | undefined;
  try {
    o = await before.open(s.checkpoint!);
  } catch {
    o = undefined;
  }
  if (!o || o.size !== s.from) fail("pins_changed", `a new key's rotation checkpoint isn't signed by a pinned key for size ${s.from}`);
  try {
    await (await KeyPins.create(origin, [{ vkey: s.vkey, from: s.from, until: s.from }])).open(s.checkpoint!);
  } catch {
    fail("pins_changed", "the new key didn't sign its rotation checkpoint");
  }
}

/** Advanced is the outcome of advance. */
export interface Advanced {
  checkpoint: Opened;
  /** The size verified before; undefined on the first fetch. */
  previous?: number;
  /** A consistency proof from previous to the new size was checked. */
  proven: boolean;
  /** The checkpoint to store from now on. */
  next: string;
}

/** advance checks a fetched checkpoint against the pins and the checkpoint verified before, stored (may be ""),
 * as audit.Advance does: the first fetch takes it; the same size needs the same root; a larger size needs the
 * gateway's consistency proof (fetchProof) to verify; a smaller one is a rollback. On error, keep stored. */
export async function advance(pins: KeyPins, stored: string, fetched: string, fetchProof: (from: number, to: number) => Promise<Uint8Array[]>): Promise<Advanced> {
  let o: Opened;
  try {
    o = await pins.open(fetched);
  } catch (e) {
    return fail("checkpoint", "the checkpoint doesn't verify under the pinned audit log keys: " + (e instanceof TlogError ? e.message : "invalid"));
  }
  if (stored === "") return { checkpoint: o, proven: false, next: fetched };
  let prev: Opened;
  try {
    prev = await pins.open(stored);
  } catch {
    return fail("state", "ALARM: the checkpoint verified before doesn't verify under the pinned audit log keys");
  }
  if (o.size < prev.size) fail("rollback", `ALARM: the gateway's log is shorter (size ${o.size}) than the checkpoint verified before (size ${prev.size})`);
  if (o.size === prev.size) {
    if (!equal(o.root, prev.root)) fail("fork", `ALARM: two signed roots for size ${o.size}`);
    return { checkpoint: o, previous: prev.size, proven: false, next: stored };
  }
  if (prev.size === 0) return { checkpoint: o, previous: 0, proven: false, next: fetched };
  const proof = await fetchProof(prev.size, o.size);
  try {
    await verifyConsistency(prev.size, o.size, prev.root, o.root, proof);
  } catch {
    fail("fork", `ALARM: the consistency proof ${prev.size}→${o.size} doesn't verify`);
  }
  return { checkpoint: o, previous: prev.size, proven: true, next: fetched };
}

/** decodeHashes decodes API hashes (base64url, 32 bytes). */
export function decodeHashes(hashes: readonly string[]): Uint8Array[] {
  return hashes.map((h) => {
    let b: Uint8Array | undefined;
    try {
      b = b64urlDecode(h);
    } catch {
      b = undefined;
    }
    if (!b || b.length !== 32) fail("malformed", "a malformed proof hash");
    return b!;
  });
}

/** workspaceOf returns the workspace of a log origin "<host>/t/<workspace>", or "". */
export function workspaceOf(origin: string): string {
  const i = origin.lastIndexOf("/t/");
  if (i < 0 || i + 3 === origin.length || origin.slice(i + 3).includes("/")) return "";
  return origin.slice(i + 3);
}

/** checkOrigin checks a log origin before it is pinned (audit.CheckOrigin): "<gateway host>/t/<workspace>", with the
 * gateway's host (with or without the port) and the signed-in workspace. */
export function checkOrigin(origin: string, gatewayURL: string, workspace: string): void {
  let u: URL;
  try {
    u = new URL(gatewayURL);
  } catch {
    return fail("origin", "invalid gateway URL");
  }
  const t = workspaceOf(origin);
  if (!t || !workspace || t !== workspace) fail("origin", "the audit log origin names another workspace than the signed-in one");
  const host = origin.slice(0, origin.length - ("/t/" + t).length).toLowerCase();
  if (host !== u.host.toLowerCase() && host !== u.hostname.toLowerCase()) fail("origin", "the audit log origin names another host than the gateway");
}
