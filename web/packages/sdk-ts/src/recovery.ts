// The gateway's recovery key (ADR-0045; 16 Backup and restore), made in the browser. The web admin generates an
// X25519 key pair with WebCrypto, shows the private half once as text (copy, download, "I saved it") and sends only
// the public half to the gateway. The private half lives in memory for that one screen: it is never stored, logged
// or sent. The text form and the fingerprint are those of kelso-gateway (cmd/kelso-gateway/recovery.go):
//
//   key          kelso-recovery-v1- + lowercase base32 (RFC 4648, no padding) of the 32-byte private key
//   fingerprint  lowercase base32 of the first 10 bytes of SHA-256(public key), as four groups of four
//
// Built only on WebCrypto (X25519, SHA-256) like hpke.ts, with no third-party code: browsers without X25519 get
// unsupported() and the host command instead.

import { encode as b64u } from "./b64url";

export const prefix = "kelso-recovery-v1-";

/** RecoveryKey is a fresh key pair in its shown forms. */
export interface RecoveryKey {
  /** The private half as text: what the owner saves. */
  key: string;
  /** The public half, base64url: what the gateway keeps (PUT /v1/admin/recovery-key). */
  publicKey: string;
  fingerprint: string;
}

const b32 = "abcdefghijklmnopqrstuvwxyz234567";

/** base32 is lowercase RFC 4648 base32 without padding. */
export function base32(bytes: Uint8Array): string {
  let out = "";
  let bits = 0;
  let acc = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += b32[(acc >>> (bits - 5)) & 31]!;
      bits -= 5;
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += b32[(acc << (5 - bits)) & 31]!;
  return out;
}

/** fingerprint names a public half for people (the same as kelso-gateway recovery-key show). */
export async function fingerprint(pub: Uint8Array<ArrayBuffer>): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", pub));
  const s = base32(h.subarray(0, 10));
  return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}`;
}

/** supported says whether this browser's WebCrypto has X25519 (Chrome 133, Firefox 130, Safari since early 2025; never outside a secure context). */
export async function supported(): Promise<boolean> {
  try {
    await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    return true;
  } catch {
    return false;
  }
}

function fromJWK(jwk: JsonWebKey): { priv: Uint8Array<ArrayBuffer>; pub: Uint8Array<ArrayBuffer> } {
  const d = (s: string | undefined) => {
    if (!s) throw new Error("recovery key: the browser exported no key");
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    if (out.length !== 32) throw new Error("recovery key: not a 32-byte X25519 key");
    return out;
  };
  return { priv: d(jwk.d), pub: d(jwk.x) };
}

async function shown(priv: Uint8Array, pub: Uint8Array<ArrayBuffer>): Promise<RecoveryKey> {
  return { key: prefix + base32(priv), publicKey: b64u(pub), fingerprint: await fingerprint(pub) };
}

/** generate makes a new recovery key pair. The private half is exported once, to show it, and kept nowhere. */
export async function generate(): Promise<RecoveryKey> {
  const kp = (await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
  const { priv, pub } = fromJWK(await crypto.subtle.exportKey("jwk", kp.privateKey));
  return shown(priv, pub);
}

/** fromPrivate gives the shown forms of a known private half (for tests against kelso-gateway's vector). */
export async function fromPrivate(raw: Uint8Array<ArrayBuffer>): Promise<RecoveryKey> {
  if (raw.length !== 32) throw new Error("recovery key: not 32 bytes");
  const pkcs8 = new Uint8Array(48);
  pkcs8.set([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);
  pkcs8.set(raw, 16);
  const k = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "X25519" }, true, ["deriveBits"]);
  const { priv, pub } = fromJWK(await crypto.subtle.exportKey("jwk", k));
  return shown(priv, pub);
}

/**
 * file is the text of the download: what the key is, how to use it, and the key on the one line that isn't a #
 * comment, so kelso-gateway keys restore reads the file as it is (KELSO_RECOVERY_KEY_FILE or standard input).
 */
export function file(k: RecoveryKey, gateway: string, savedAt: Date): string {
  return [
    "# Kelso gateway recovery key",
    "#",
    `# Gateway      ${gateway}`,
    `# Fingerprint  ${k.fingerprint}`,
    `# Made         ${savedAt.toISOString().slice(0, 16).replace("T", " ")} UTC, in the web admin`,
    "#",
    "# This key opens the gateway's keyring exports (kelso-gateway keys export --to-recovery-key). Without it, a",
    "# lost or broken gateway host can't be restored from backup: the database backup alone can't decrypt the",
    "# connection credentials. The gateway keeps only the public half; nobody can show you this key again.",
    "#",
    "# Keep it offline and apart from the backups, for example in a password manager or printed in a safe.",
    "#",
    "# To restore, on the new host with an empty state directory and the database restored:",
    "#",
    "#   KELSO_RECOVERY_KEY_FILE=/path/to/this-file kelso-gateway keys restore --from keyring-export.json",
    "#",
    "# Then start the gateway and check that kelso-gateway recovery-key show prints the fingerprint above.",
    "# Guide: docs/design/16-operations.md, Backup and restore.",
    "",
    k.key,
    "",
  ].join("\n");
}
