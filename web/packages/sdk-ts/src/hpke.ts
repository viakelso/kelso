// HPKE (RFC 9180) base mode with kelso's fixed suite (pkg/hpke/params.go): DHKEM(X25519, HKDF-SHA256),
// HKDF-SHA256, AES-256-GCM. The web admin seals a credential to the target broker's X25519 sealing key in the
// browser (22 Security requirements, 06 Putting a credential in); the gateway forwards the blob and can't open it.
//
// The sealed blob is enc ‖ ciphertext (32 bytes of encapsulated key, then AES-GCM output with its 16-byte tag), the
// single-shot form of Go's crypto/hpke Seal/Open. info binds the blob to one number of the broker, workspace, broker,
// connection and slot and to the connection's destination: "kelso-entry-v1" ‖ frame(number) ‖ frame(ten) ‖ frame(brk) ‖ frame(con) ‖ frame(slot) ‖ frame(line)
// for each destination line, frame(x) = uint32_be(len(x)) ‖ x.
//
// Built only on WebCrypto (X25519, HMAC-SHA-256, AES-GCM), with no third-party code, and checked against RFC 9180's
// test vectors and against Go's crypto/hpke.

/** Suite identifiers (pkg/hpke.KEM, KDF, AEAD). */
export const kemID = 0x0020;
export const kdfID = 0x0001;
export const aeadID = 0x0002;
/** The info domain-separation prefix (pkg/hpke.EntryTag). */
export const infoTag = "kelso-entry-v1";
/** The size of the broker's number (pkg/hpke.NumberSize). */
export const numberSize = 16;
/** suiteName is how the API names the suite (OpenAPI SealTarget.suite). */
export const suiteName = "DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/AES-256-GCM";

const Nsecret = 32;
const Nk = 32;
const Nn = 12;
const Nenc = 32;
const te = new TextEncoder();

function i2osp(n: number, w: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(w);
  for (let i = w - 1, x = n; i >= 0; i--, x = Math.floor(x / 256)) out[i] = x & 0xff;
  return out;
}

function concat(...parts: Uint8Array<ArrayBuffer>[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** info returns the HPKE info for a sealed credential, byte-identical to pkg/hpke.EntryInfo. */
export function info(number: Uint8Array<ArrayBuffer>, ten: string, brk: string, con: string, slot: string, ...destination: readonly string[]): Uint8Array<ArrayBuffer> {
  const parts: Uint8Array<ArrayBuffer>[] = [te.encode(infoTag), i2osp(number.length, 4), number];
  for (const s of [ten, brk, con, slot, ...destination]) {
    const b = te.encode(s);
    parts.push(i2osp(b.length, 4), b);
  }
  return concat(...parts);
}

const kemSuite = concat(te.encode("KEM"), i2osp(kemID, 2));
const hpkeSuite = concat(te.encode("HPKE"), i2osp(kemID, 2), i2osp(kdfID, 2), i2osp(aeadID, 2));
const version = te.encode("HPKE-v1");

async function hmac(key: Uint8Array<ArrayBuffer>, msg: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  // An empty HMAC key is equivalent to HashLen zero bytes (keys are zero-padded to the block size); WebCrypto
  // refuses empty keys, so use the zeros.
  const k = await crypto.subtle.importKey("raw", key.length ? key : new Uint8Array(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, msg));
}

async function expand(prk: Uint8Array<ArrayBuffer>, inf: Uint8Array<ArrayBuffer>, L: number): Promise<Uint8Array<ArrayBuffer>> {
  const out = new Uint8Array(L);
  let t = new Uint8Array(0);
  for (let i = 1, o = 0; o < L; i++) {
    t = await hmac(prk, concat(t, inf, Uint8Array.of(i)));
    out.set(t.subarray(0, Math.min(t.length, L - o)), o);
    o += t.length;
  }
  return out;
}

const labeledExtract = (suite: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>, label: string, ikm: Uint8Array<ArrayBuffer>) =>
  hmac(salt, concat(version, suite, te.encode(label), ikm));
const labeledExpand = (suite: Uint8Array<ArrayBuffer>, prk: Uint8Array<ArrayBuffer>, label: string, inf: Uint8Array<ArrayBuffer>, L: number) =>
  expand(prk, concat(i2osp(L, 2), version, suite, te.encode(label), inf), L);

async function dh(sk: CryptoKey, pkRaw: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const pk = await crypto.subtle.importKey("raw", pkRaw, { name: "X25519" }, false, []);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: pk }, sk, 256));
}

async function sharedSecret(dhOut: Uint8Array<ArrayBuffer>, enc: Uint8Array<ArrayBuffer>, pkR: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const prk = await labeledExtract(kemSuite, new Uint8Array(0), "eae_prk", dhOut);
  return labeledExpand(kemSuite, prk, "shared_secret", concat(enc, pkR), Nsecret);
}

async function keySchedule(ss: Uint8Array<ArrayBuffer>, inf: Uint8Array<ArrayBuffer>): Promise<{ key: Uint8Array<ArrayBuffer>; nonce: Uint8Array<ArrayBuffer> }> {
  const empty = new Uint8Array(0);
  const pskIDHash = await labeledExtract(hpkeSuite, empty, "psk_id_hash", empty);
  const infoHash = await labeledExtract(hpkeSuite, empty, "info_hash", inf);
  const ctx = concat(Uint8Array.of(0), pskIDHash, infoHash); // mode_base
  const secret = await labeledExtract(hpkeSuite, ss, "secret", empty);
  return {
    key: await labeledExpand(hpkeSuite, secret, "key", ctx, Nk),
    nonce: await labeledExpand(hpkeSuite, secret, "base_nonce", ctx, Nn),
  };
}

async function aesGCM(op: "encrypt" | "decrypt", key: Uint8Array<ArrayBuffer>, nonce: Uint8Array<ArrayBuffer>, aad: Uint8Array<ArrayBuffer>, data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const k = await crypto.subtle.importKey("raw", key, { name: "AES-GCM" }, false, [op]);
  const p = { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 };
  return new Uint8Array(op === "encrypt" ? await crypto.subtle.encrypt(p, k, data) : await crypto.subtle.decrypt(p, k, data));
}

/** HPKEError reports a bad key, a wrong info or a tampered blob. It never carries key or plaintext bytes. */
export class HPKEError extends Error {
  constructor(reason: string) {
    super(`hpke: ${reason}`);
    this.name = "HPKEError";
  }
}

/** Ephemeral is an X25519 key pair for one seal; tests pass a fixed one to reproduce RFC 9180 vectors. */
export interface Ephemeral {
  privateKey: CryptoKey;
  publicRaw: Uint8Array<ArrayBuffer>;
}

async function freshEphemeral(): Promise<Ephemeral> {
  const kp = (await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])) as CryptoKeyPair;
  return { privateKey: kp.privateKey, publicRaw: new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey)) };
}

/**
 * seal encrypts plaintext to the 32-byte X25519 public key pkR with the given info and returns enc ‖ ciphertext.
 * The caller clears plaintext afterwards; seal never keeps a reference.
 */
/** maxPlaintext is pkg/hpke.MaxPlaintext: the broker refuses a larger sealed credential. */
export const maxPlaintext = 64 << 10;

/**
 * sealCredential seals a credential the way pkg/hpke.SealEntry does: every binding value set, the plaintext at most
 * maxPlaintext bytes, info = info(number, ten, brk, con, slot, ...destination), no AAD. The broker opens it with pkg/hpke.OpenEntry,
 * under its own record's destination: pass the one the person saw when typing the credential (SealTarget.destination), and
 * the number of a target fetched just before.
 */
export async function sealCredential(pkR: Uint8Array<ArrayBuffer>, number: Uint8Array<ArrayBuffer>, ten: string, brk: string, con: string, slot: string, destination: readonly string[], plaintext: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  if (!ten || !brk || !con || !slot || !destination.length) throw new HPKEError("every binding value must be set");
  if (number.length !== numberSize) throw new HPKEError("the seal target's number is malformed");
  if (plaintext.length > maxPlaintext) throw new HPKEError("the credential is larger than 64 KiB");
  return seal(pkR, info(number, ten, brk, con, slot, ...destination), plaintext);
}

/** Bounds of an app credential (pkg/brokerlocal). */
export const maxClientID = 256;
export const maxAppSecret = 4096;

/**
 * appCredential is the plaintext of an app slot: the OAuth app's client id and secret together, the
 * deterministic CBOR map {client_id, secret} of api/cddl/broker-local.cddl (pkg/brokerlocal.MarshalAppCredential;
 * "secret" sorts first). It is built straight into one buffer so the caller can clear every copy of the secret.
 */
export function appCredential(clientId: string, secret: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  if (!/^[\x21-\x7e]{1,256}$/.test(clientId)) throw new HPKEError(`client id: 1 to ${maxClientID} printable characters without spaces`);
  if (secret.length < 1 || secret.length > maxAppSecret) throw new HPKEError(`client secret: 1 to ${maxAppSecret} bytes`);
  const head = (major: number, n: number) => (n < 24 ? [(major << 5) | n] : n < 0x100 ? [(major << 5) | 24, n] : [(major << 5) | 25, n >> 8, n & 0xff]);
  const id = new TextEncoder().encode(clientId);
  const parts: ArrayLike<number>[] = [[0xa2], [0x66], new TextEncoder().encode("secret"), head(2, secret.length), secret, [0x69], new TextEncoder().encode("client_id"), head(3, id.length), id];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** isAppSlot reports whether slot holds an OAuth app's client id and secret: the connection's, or its MCP servers' own. */
export const isAppSlot = (slot: string): boolean => slot === "app" || slot === "mcp_app";

/** sealAppCredential seals an OAuth app's client id and secret for one of the connection's app slots; it clears its copy. */
export async function sealAppCredential(pkR: Uint8Array<ArrayBuffer>, number: Uint8Array<ArrayBuffer>, ten: string, brk: string, con: string, slot: string, destination: readonly string[], clientId: string, secret: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  if (!isAppSlot(slot)) throw new HPKEError("not an app slot");
  const pt = appCredential(clientId, secret);
  try {
    return await sealCredential(pkR, number, ten, brk, con, slot, destination, pt);
  } finally {
    pt.fill(0);
  }
}

/**
 * destinationServers are the URL prefixes a seal target's destination sends slot's credential to, as sdk/go/seal's
 * Target.Servers: the slot's own fence entries (the token endpoint's for an OAuth app), or all of them for a slot that
 * has none. The page shows them, with destinationFileServers, where the credential is typed. It throws when there is none
 * to show, or when one holds a character that could make it look like another.
 */
export function destinationServers(destination: readonly string[], slot: string): string[] {
  const all = destinationLines(destination, "fence");
  if (!all.length) throw new HPKEError("the seal target names no server");
  const own = all.filter((l) => l.slot === ownSlot(slot));
  return [...new Set((own.length ? own : all).map((l) => l.url))];
}

/**
 * destinationFileServers are the URL prefixes of the service's file hosts that get slot's credential too, for uploads and
 * downloads, as Target.FileServers: those destinationServers doesn't name. It throws as destinationServers does.
 */
export function destinationFileServers(destination: readonly string[], slot: string): string[] {
  const servers = destinationServers(destination, slot);
  return destinationLines(destination, "files").filter((l) => l.slot === ownSlot(slot) && !servers.includes(l.url)).map((l) => l.url);
}

const ownSlot = (slot: string) => (isAppSlot(slot) ? "oauth" : slot);

function destinationLines(destination: readonly string[], kind: "fence" | "files"): { slot: string; url: string }[] {
  return destination.flatMap((l) => {
    const m = /^([a-z]+) ([^ ]*) (.*)$/su.exec(l);
    if (m?.[1] !== kind) return [];
    if (!/^[\x21-\x7e]+$/.test(m[3]!)) throw new HPKEError("the seal target's destination is malformed");
    return [{ slot: m[2]!, url: m[3]! }];
  });
}

export async function seal(pkR: Uint8Array<ArrayBuffer>, inf: Uint8Array<ArrayBuffer>, plaintext: Uint8Array<ArrayBuffer>, aad: Uint8Array<ArrayBuffer> = new Uint8Array(0), ephemeral?: Ephemeral): Promise<Uint8Array<ArrayBuffer>> {
  if (pkR.length !== Nenc) throw new HPKEError("recipient key is not 32 bytes");
  const e = ephemeral ?? (await freshEphemeral());
  let dhOut: Uint8Array<ArrayBuffer>;
  try {
    dhOut = await dh(e.privateKey, pkR);
  } catch {
    throw new HPKEError("invalid recipient key");
  }
  if (dhOut.every((x) => x === 0)) throw new HPKEError("invalid recipient key");
  const ss = await sharedSecret(dhOut, e.publicRaw, pkR);
  const { key, nonce } = await keySchedule(ss, inf);
  const ct = await aesGCM("encrypt", key, nonce, aad, plaintext);
  key.fill(0);
  ss.fill(0);
  dhOut.fill(0);
  return concat(e.publicRaw, ct);
}

/**
 * open decrypts enc ‖ ciphertext with the recipient's private key and its raw public key. The admin never opens
 * blobs (only brokers do); open exists for tests and for the mock API.
 */
export async function open(skR: CryptoKey, pkR: Uint8Array<ArrayBuffer>, inf: Uint8Array<ArrayBuffer>, blob: Uint8Array<ArrayBuffer>, aad: Uint8Array<ArrayBuffer> = new Uint8Array(0)): Promise<Uint8Array<ArrayBuffer>> {
  if (blob.length < Nenc + 16) throw new HPKEError("blob too short");
  const enc = blob.subarray(0, Nenc);
  let dhOut: Uint8Array<ArrayBuffer>;
  try {
    dhOut = await dh(skR, enc);
  } catch {
    throw new HPKEError("invalid encapsulated key");
  }
  const ss = await sharedSecret(dhOut, enc, pkR);
  const { key, nonce } = await keySchedule(ss, inf);
  try {
    return await aesGCM("decrypt", key, nonce, aad, blob.subarray(Nenc));
  } catch {
    throw new HPKEError("open failed");
  }
}

/** importX25519Private imports a raw 32-byte X25519 private key (for tests and the mock API). */
export async function importX25519Private(raw: Uint8Array<ArrayBuffer>, usages: KeyUsage[] = ["deriveBits"]): Promise<CryptoKey> {
  if (raw.length !== 32) throw new HPKEError("private key is not 32 bytes");
  const pkcs8 = concat(Uint8Array.of(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20), raw);
  return crypto.subtle.importKey("pkcs8", pkcs8, { name: "X25519" }, false, usages);
}
