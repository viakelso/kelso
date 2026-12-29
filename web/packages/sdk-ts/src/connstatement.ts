// Connection statements (26 Owner-confirmed connections, api/cddl/broker-local.cddl connection-statement). The
// admin decodes the exact statement bytes an owner confirms with a passkey, shows the host and where the credential
// will be sent from them (not from what the gateway says alongside), and checks that the WebAuthn challenge it is
// given is SHA-256("kelso-connection-v1" || st). A statement or record with fields the page doesn't know, or with
// fields only the broker host sets, is refused.

import { decode as b64decode, encode as b64encode } from "./b64url";
import { type CBORMap, type CBORValue, decode as cborDecode } from "./cbor";
import { constantTimeEqual } from "./statement";

/** The challenge domain-separation tag (pkg/brokerlocal.ConfirmationTag). */
export const confirmationTag = "kelso-connection-v1";
/** The longest a statement may live, exp - iat (pkg/brokerlocal.MaxConfirmationLifetime). */
export const maxLifetimeSeconds = 600;

/** FenceEntry is one resolved fence entry: where a credential may be sent. */
export interface FenceEntry {
  scheme: string;
  host: string;
  port?: number;
  pathPrefix: string;
}

/** ConnectionRecord is the part of a connection record the confirmation shows. */
export interface ConnectionRecord {
  id: string;
  connector: string;
  major: number;
  config: Record<string, string>;
  /** The fence per slot. */
  fence: Record<string, FenceEntry[]>;
  slots: string[];
  scope: "shared" | "personal";
  owner?: string;
  access: string;
  /** The rest of the ceiling the owner confirms (api/cddl/broker-local.cddl ceiling). */
  ceiling: ConfirmedCeiling;
}

/** ConfirmedCeiling is a record's ceiling as the statement carries it. */
export interface ConfirmedCeiling {
  access: string;
  ops: string[];
  raw: string;
  mcp: string;
  rootPrincipals: string[];
  rate: { rps: number; burst: number; concurrency: number };
  files?: string;
  maxFileBytes?: number;
}

/** ConnectionStatement is a decoded connection-statement. */
export interface ConnectionStatement {
  v: 1;
  ten: string;
  brk: string;
  rec: ConnectionRecord;
  label: string;
  iat: number;
  exp: number;
}

/** ConnectionStatementError reports bytes that are not a valid connection statement. */
export class ConnectionStatementError extends Error {
  constructor(reason: string) {
    super(`connection statement: ${reason}`);
    this.name = "ConnectionStatementError";
  }
}

const statementKeys = new Set(["v", "ten", "brk", "rec", "label", "iat", "exp"]);
// The record fields a proposal may carry; account, allow_shared_account and the ceiling's file_hosts are set only by
// the broker or its local operator, so a statement carrying them is refused.
const recordKeys = new Set(["v", "id", "connector", "major", "config", "fence", "slots", "scope", "owner", "ceiling", "status"]);
const ceilingKeys = new Set(["access", "ops", "raw", "mcp", "root_principals", "rate", "files", "max_file_bytes"]);
const rateKeys = new Set(["rps", "burst", "concurrency"]);
const entryKeys = new Set(["scheme", "host", "port", "path_prefix"]);

/** decodeConnectionStatement parses dCBOR statement bytes strictly, the record inside them too. */
export function decodeConnectionStatement(st: Uint8Array<ArrayBuffer>): ConnectionStatement {
  const m = asMap(decodeCBOR(st), "statement");
  only(m, statementKeys, "statement");
  if (m.get("v") !== 1) throw new ConnectionStatementError("version is not 1");
  const iat = uint(m, "iat");
  const exp = uint(m, "exp");
  if (exp <= iat || exp - iat > maxLifetimeSeconds) throw new ConnectionStatementError("exp - iat outside 1..600");
  const rec = m.get("rec");
  if (!(rec instanceof Uint8Array)) throw new ConnectionStatementError("rec is not bytes");
  return { v: 1, ten: text(m, "ten"), brk: text(m, "brk"), rec: recordFrom(asMap(decodeCBOR(rec), "rec")), label: text(m, "label"), iat, exp };
}

function recordFrom(m: CBORMap): ConnectionRecord {
  only(m, recordKeys, "rec");
  if (m.get("v") !== 1) throw new ConnectionStatementError("record version is not 1");
  if (m.get("status") !== "active") throw new ConnectionStatementError("record status is not active");
  const scope = m.get("scope");
  if (scope !== "shared" && scope !== "personal") throw new ConnectionStatementError("record scope");
  const config: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const [k, x] of asMap(m.get("config"), "config")) {
    if (typeof x !== "string") throw new ConnectionStatementError("config value is not text");
    config[k] = x;
  }
  const fence: Record<string, FenceEntry[]> = Object.create(null) as Record<string, FenceEntry[]>;
  for (const [slot, entries] of asMap(m.get("fence"), "fence")) {
    if (!Array.isArray(entries) || entries.length === 0) throw new ConnectionStatementError("fence slot is not a non-empty array");
    fence[slot] = entries.map((e) => entryFrom(asMap(e, "fence entry")));
  }
  const slots = m.get("slots");
  if (!Array.isArray(slots) || slots.length === 0 || slots.some((s) => typeof s !== "string")) {
    throw new ConnectionStatementError("slots is not a non-empty array of text");
  }
  const ceiling = asMap(m.get("ceiling"), "ceiling");
  only(ceiling, ceilingKeys, "ceiling");
  const out: ConnectionRecord = {
    id: text(m, "id"),
    connector: text(m, "connector"),
    major: uint(m, "major"),
    config,
    fence,
    slots: slots as string[],
    scope,
    access: text(ceiling, "access"),
    ceiling: ceilingFrom(ceiling),
  };
  if (m.has("owner")) out.owner = text(m, "owner");
  return out;
}

function texts(v: CBORValue | undefined, what: string): string[] {
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string")) throw new ConnectionStatementError(`${what} is not an array of text`);
  return v as string[];
}

function ceilingFrom(m: CBORMap): ConfirmedCeiling {
  const rate = asMap(m.get("rate"), "ceiling rate");
  only(rate, rateKeys, "ceiling rate");
  const c: ConfirmedCeiling = {
    access: text(m, "access"),
    ops: texts(m.get("ops"), "ceiling ops"),
    raw: text(m, "raw"),
    mcp: text(m, "mcp"),
    rootPrincipals: m.has("root_principals") ? texts(m.get("root_principals"), "ceiling root_principals") : [],
    rate: { rps: uint(rate, "rps"), burst: uint(rate, "burst"), concurrency: uint(rate, "concurrency") },
  };
  if (m.has("files")) c.files = text(m, "files");
  if (m.has("max_file_bytes")) c.maxFileBytes = uint(m, "max_file_bytes");
  return c;
}

function entryFrom(m: CBORMap): FenceEntry {
  only(m, entryKeys, "fence entry");
  const e: FenceEntry = { scheme: text(m, "scheme"), host: text(m, "host"), pathPrefix: text(m, "path_prefix") };
  if (e.scheme !== "https") throw new ConnectionStatementError("fence entry scheme is not https");
  if (m.has("port")) {
    const p = uint(m, "port");
    if (p === 0 || p > 65535) throw new ConnectionStatementError("fence entry port");
    e.port = p;
  }
  return e;
}

/** fenceURLs lists a record's fence as URLs, without duplicates, sorted. */
export function fenceURLs(rec: ConnectionRecord): string[] {
  const out = new Set<string>();
  for (const entries of Object.values(rec.fence)) {
    for (const e of entries) out.add(`${e.scheme}://${e.host}${e.port === undefined ? "" : `:${e.port}`}${e.pathPrefix}`);
  }
  return [...out].sort();
}

/** challenge returns SHA-256("kelso-connection-v1" || st). */
export async function challenge(st: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const tag = new TextEncoder().encode(confirmationTag);
  const msg = new Uint8Array(tag.length + st.length);
  msg.set(tag);
  msg.set(st, tag.length);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", msg));
}

/** ChallengeMismatchError means the options the gateway sent would sign something other than the shown statement. */
export class ChallengeMismatchError extends Error {
  constructor() {
    super("connection statement: the passkey challenge does not match the statement shown");
    this.name = "ChallengeMismatchError";
  }
}

/**
 * checkConnectionStatement decodes the base64url statement, checks that optionsChallenge (base64url, from the
 * WebAuthn options) is the statement's challenge, that the statement is for the connection the person asked for
 * (label, connector and config) and that it has not expired. It returns the decoded statement for display; the page
 * asks for the passkey only after this returns.
 */
export async function checkConnectionStatement(
  statementB64: string,
  optionsChallenge: string,
  expect: { label: string; connector: string; config: Readonly<Record<string, string>>; now: Date },
): Promise<ConnectionStatement> {
  const st = b64decode(statementB64);
  const s = decodeConnectionStatement(st);
  const want = b64encode(await challenge(st));
  if (!constantTimeEqual(want, optionsChallenge)) throw new ChallengeMismatchError();
  const keys = Object.keys(s.rec.config).sort();
  const wantKeys = Object.keys(expect.config).sort();
  if (
    s.label !== expect.label ||
    s.rec.connector !== expect.connector ||
    keys.length !== wantKeys.length ||
    keys.some((k, i) => k !== wantKeys[i] || s.rec.config[k] !== expect.config[k])
  ) {
    throw new ConnectionStatementError("the statement is for another connection than the one entered");
  }
  if (s.exp <= Math.floor(expect.now.getTime() / 1000)) throw new ConnectionStatementError("the statement has expired; start again");
  return s;
}

/**
 * checkRefreshStatement checks a statement for refreshing an existing connection to its connector's current
 * defaults (09 Connector updates): the options' challenge is the statement's, the statement names the connection
 * (its id, label and connector), its fence is the fence the refresh plan showed, and it has not expired.
 */
export async function checkRefreshStatement(
  statementB64: string,
  optionsChallenge: string,
  expect: { connection: string; label: string; connector: string; fence: readonly string[]; now: Date },
): Promise<ConnectionStatement> {
  const st = b64decode(statementB64);
  const s = decodeConnectionStatement(st);
  const want = b64encode(await challenge(st));
  if (!constantTimeEqual(want, optionsChallenge)) throw new ChallengeMismatchError();
  const got = fenceURLs(s.rec);
  const fence = [...new Set(expect.fence)].sort();
  if (s.rec.id !== expect.connection || s.label !== expect.label || s.rec.connector !== expect.connector) {
    throw new ConnectionStatementError("the statement is for another connection than the one refreshed");
  }
  if (got.length !== fence.length || got.some((u, i) => u !== fence[i])) {
    throw new ConnectionStatementError("the statement's fence is not the one shown");
  }
  if (s.exp <= Math.floor(expect.now.getTime() / 1000)) throw new ConnectionStatementError("the statement has expired; start again");
  return s;
}

/** The check code's domain-separation tag (pkg/brokerlocal.ConfirmationCheckCode). */
export const checkCodeTag = "kelso connection check\0";

const base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/**
 * checkCode is the short code the CLI prints beside a statement it hands to the browser (28):
 * base32(SHA-256("kelso connection check\0" || challenge))[:6], shown as XXX-XXX. The page asks the person to type
 * it, so they confirm the statement their own terminal shows, not a link someone else sent.
 */
export async function checkCode(ch: Uint8Array<ArrayBuffer>): Promise<string> {
  const tag = new TextEncoder().encode(checkCodeTag);
  const msg = new Uint8Array(tag.length + ch.length);
  msg.set(tag);
  msg.set(ch, tag.length);
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", msg));
  // Six base32 characters are the first 30 bits.
  const bits = ((h[0]! << 24) | (h[1]! << 16) | (h[2]! << 8) | h[3]!) >>> 0;
  let c = "";
  for (let i = 0; i < 6; i++) c += base32[(bits >>> (27 - 5 * i)) & 31];
  return `${c.slice(0, 3)}-${c.slice(3)}`;
}

/** sameCheckCode compares a typed code with the expected one, ignoring case, spaces and the dash. */
export function sameCheckCode(typed: string, want: string): boolean {
  const norm = (x: string) => x.toUpperCase().replace(/[\s-]/g, "");
  return norm(typed).length === 6 && constantTimeEqual(norm(typed), norm(want));
}

/**
 * checkHandOffStatement is checkConnectionStatement for a statement the CLI handed to the browser (28): there is no
 * request on the page to compare it with, so it decodes the statement, checks the options' challenge and the
 * expiry, and returns the statement with the check code the page asks the person to type.
 */
export async function checkHandOffStatement(statementB64: string, optionsChallenge: string, now: Date): Promise<{ statement: ConnectionStatement; code: string }> {
  const st = b64decode(statementB64);
  const s = decodeConnectionStatement(st);
  const ch = await challenge(st);
  if (!constantTimeEqual(b64encode(ch), optionsChallenge)) throw new ChallengeMismatchError();
  if (s.exp <= Math.floor(now.getTime() / 1000)) throw new ConnectionStatementError("the statement has expired; run the command again");
  return { statement: s, code: await checkCode(ch) };
}

function decodeCBOR(b: Uint8Array<ArrayBuffer>): CBORValue {
  try {
    return cborDecode(b);
  } catch (e) {
    throw new ConnectionStatementError(e instanceof Error ? e.message : "malformed CBOR");
  }
}
function only(m: CBORMap, keys: ReadonlySet<string>, what: string): void {
  for (const k of m.keys()) if (!keys.has(k)) throw new ConnectionStatementError(`unknown ${what} field ${JSON.stringify(k)}`);
}
function asMap(v: CBORValue | undefined, what: string): CBORMap {
  if (!(v instanceof Map)) throw new ConnectionStatementError(`${what} is not a map`);
  return v;
}
function text(m: CBORMap, k: string): string {
  const v = m.get(k);
  if (typeof v !== "string") throw new ConnectionStatementError(`${k} is not text`);
  return v;
}
function uint(m: CBORMap, k: string): number {
  const v = m.get(k);
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) throw new ConnectionStatementError(`${k} is not an unsigned integer`);
  return v;
}
