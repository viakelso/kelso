// Approval statements (06 Approval statement, api/cddl/approval.cddl). The approval page decodes the exact statement
// bytes the gateway asks the passkey to sign, renders what they say, and checks that the WebAuthn challenge it is
// given is SHA-256("kelso-approval-v2" || st). A statement with fields the page doesn't know is refused: the page
// must be able to show everything it signs.

import { decode as b64decode, encode as b64encode } from "./b64url";
import { type CBORMap, type CBORValue, decode as cborDecode } from "./cbor";

/** The challenge domain-separation tag (pkg/evidence.ChallengeTag). */
export const challengeTag = "kelso-approval-v2";
/** The longest a statement may live, exp - iat (pkg/evidence.MaxLifetimeSeconds). */
export const maxLifetimeSeconds = 600;

/** Effects as classified (api/cddl/approval.cddl `effect`). */
export const effects = ["outward", "money", "destructive", "security", "irreversible", "cost"] as const;
export type Effect = (typeof effects)[number];

/** Statement is a decoded approval-statement. Binary fields stay bytes; the view encodes them for display. */
export interface Statement {
  v: 2;
  ten: string;
  aid: string;
  nonce: Uint8Array<ArrayBuffer>;
  iat: number;
  exp: number;
  brk: string;
  con: string;
  op: string;
  eff: Effect[];
  root: string;
  ch: Uint8Array<ArrayBuffer>;
  dh: Uint8Array<ArrayBuffer>;
  rh?: Uint8Array<ArrayBuffer>;
  bind: Record<string, string>;
  bh?: Record<string, Uint8Array<ArrayBuffer>>;
  n: number;
  /** ADR-0027 §7: the statement is a floor action's. Absent otherwise, never false. */
  floor?: true;
  /** An approval, or a person's answer to a service's own question: its bind then names what was chosen. */
  dec: "approve" | "answer";
}

/** Decoded is a single statement or a batch, with its items in signing order. */
export type Decoded = { kind: "statement"; items: [Statement] } | { kind: "batch"; items: Statement[] };

/** StatementError reports bytes that are not a valid statement or batch. */
export class StatementError extends Error {
  constructor(reason: string) {
    super(`approval statement: ${reason}`);
    this.name = "StatementError";
  }
}

const statementKeys = new Set(["v", "ten", "aid", "nonce", "iat", "exp", "brk", "con", "op", "eff", "root", "ch", "dh", "rh", "bind", "bh", "n", "floor", "dec"]);

/** decodeStatement parses dCBOR statement or batch bytes strictly. */
export function decodeStatement(st: Uint8Array<ArrayBuffer>): Decoded {
  let v: CBORValue;
  try {
    v = cborDecode(st);
  } catch (e) {
    throw new StatementError(e instanceof Error ? e.message : "malformed CBOR");
  }
  const m = asMap(v, "statement");
  if (m.has("items")) {
    for (const k of m.keys()) if (k !== "v" && k !== "items") throw new StatementError(`unknown batch field ${JSON.stringify(k)}`);
    if (m.get("v") !== 2) throw new StatementError("batch version is not 2");
    const items = m.get("items");
    if (!Array.isArray(items) || items.length === 0) throw new StatementError("batch items must be a non-empty array");
    if (items.length > 20) throw new StatementError("batch has more than 20 items");
    const out = items.map((x, i) => statementFrom(asMap(x, `items[${i}]`)));
    if (out.some((s) => s.dec === "answer")) throw new StatementError("an answer to a service is signed on its own, never in a batch");
    return { kind: "batch", items: out };
  }
  return { kind: "statement", items: [statementFrom(m)] };
}

function statementFrom(m: CBORMap): Statement {
  for (const k of m.keys()) if (!statementKeys.has(k)) throw new StatementError(`unknown field ${JSON.stringify(k)}`);
  if (m.get("v") !== 2) throw new StatementError("version is not 2");
  const dec = m.get("dec");
  if (dec !== "approve" && dec !== "answer") throw new StatementError('dec is not "approve" or "answer"');
  const iat = uint(m, "iat");
  const exp = uint(m, "exp");
  if (exp < iat || exp - iat > maxLifetimeSeconds) throw new StatementError("exp - iat outside 0..600");
  const eff = m.get("eff");
  if (!Array.isArray(eff)) throw new StatementError("eff is not an array");
  const effOut = eff.map((e) => {
    if (typeof e !== "string" || !(effects as readonly string[]).includes(e)) throw new StatementError("unknown effect");
    return e as Effect;
  });
  const bind: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const [k, x] of asMap(m.get("bind"), "bind")) {
    if (typeof x !== "string") throw new StatementError("bind value is not text");
    bind[k] = x;
  }
  const s: Statement = {
    v: 2,
    ten: text(m, "ten"),
    aid: text(m, "aid"),
    nonce: bytes(m, "nonce", 16),
    iat,
    exp,
    brk: text(m, "brk"),
    con: text(m, "con"),
    op: text(m, "op"),
    eff: effOut,
    root: text(m, "root"),
    ch: bytes(m, "ch", 32),
    dh: bytes(m, "dh", 32),
    bind,
    n: uint(m, "n"),
    dec,
  };
  if (m.has("rh")) s.rh = bytes(m, "rh", 32);
  if (m.has("floor")) {
    if (m.get("floor") !== true) throw new StatementError("floor is present but not true");
    s.floor = true;
  }
  if (m.has("bh")) {
    const bh: Record<string, Uint8Array<ArrayBuffer>> = Object.create(null) as Record<string, Uint8Array<ArrayBuffer>>;
    for (const [k, x] of asMap(m.get("bh"), "bh")) {
      if (!(x instanceof Uint8Array) || x.length !== 32) throw new StatementError("bh value is not 32 bytes");
      bh[k] = x;
    }
    s.bh = bh;
  }
  return s;
}

function asMap(v: CBORValue | undefined, what: string): CBORMap {
  if (!(v instanceof Map)) throw new StatementError(`${what} is not a map`);
  return v;
}
function text(m: CBORMap, k: string): string {
  const v = m.get(k);
  if (typeof v !== "string") throw new StatementError(`${k} is not text`);
  return v;
}
function uint(m: CBORMap, k: string): number {
  const v = m.get(k);
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) throw new StatementError(`${k} is not an unsigned integer`);
  return v;
}
function bytes(m: CBORMap, k: string, size: number): Uint8Array<ArrayBuffer> {
  const v = m.get(k);
  if (!(v instanceof Uint8Array) || v.length !== size) throw new StatementError(`${k} is not ${size} bytes`);
  return v;
}

/** challenge returns SHA-256("kelso-approval-v2" || st). */
export async function challenge(st: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const tag = new TextEncoder().encode(challengeTag);
  const msg = new Uint8Array(tag.length + st.length);
  msg.set(tag);
  msg.set(st, tag.length);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", msg));
}

/** ChallengeMismatchError means the options the gateway sent would sign something other than the shown statement. */
export class ChallengeMismatchError extends Error {
  constructor() {
    super("approval statement: the passkey challenge does not match the statement shown");
    this.name = "ChallengeMismatchError";
  }
}

/**
 * checkStatement decodes the base64url statement, checks that optionsChallenge (base64url, from the WebAuthn
 * options) is the statement's challenge, and that the statement names the expected approvals and has not expired.
 * It returns the decoded statement for display. The page signs only after this returns.
 */
export async function checkStatement(
  statementB64: string,
  optionsChallenge: string,
  expect: { approvals: readonly string[]; now: Date },
): Promise<Decoded> {
  const st = b64decode(statementB64);
  const d = decodeStatement(st);
  const want = b64encode(await challenge(st));
  if (!constantTimeEqual(want, optionsChallenge)) throw new ChallengeMismatchError();
  const aids = d.items.map((s) => s.aid);
  if (aids.length !== expect.approvals.length || aids.some((a, i) => a !== expect.approvals[i])) {
    throw new StatementError("the statement names other approvals than the ones opened");
  }
  const now = Math.floor(expect.now.getTime() / 1000);
  for (const s of d.items) if (s.exp <= now) throw new StatementError("the statement has expired; build a new one");
  return d;
}

/** constantTimeEqual compares two strings without an early exit on the first difference. */
export function constantTimeEqual(a: string, b: string): boolean {
  let d = a.length ^ b.length;
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) d |= (a.charCodeAt(i) | 0) ^ (b.charCodeAt(i) | 0);
  return d === 0;
}
