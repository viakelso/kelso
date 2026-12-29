// DPoP keys for apps outside a browser (RFC 9449; 05 Registered apps: DPoP is required for every app token). An app
// token is bound to the thumbprint of the app's DPoP key, so the key must outlive a process restart for as long as
// the refresh token does. A browser keeps a non-extractable CryptoKey in IndexedDB (../keystore.ts); a Node process
// has no such store, so the private half is kept as a JWK in a file only the app's user can read (0600 in a 0700
// directory, created atomically), or in whatever secret store the app has (DPoPKeyStore is the interface). The
// CryptoKey the app signs with is always imported non-extractable.

import { constants } from "node:fs";
import { chmod, link, lstat, mkdir, open, rm } from "node:fs/promises";
import { dirname } from "node:path";

import type { DPoPKey } from "../dpop";
import { sameKey } from "../keystore";

const ecdsa = { name: "ECDSA", namedCurve: "P-256" } as const;

/** StoredKey is the persisted form of a DPoP key: the private JWK. */
export interface StoredKey {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
  d: string;
}

/** isStoredKey checks a parsed value is a P-256 private JWK with 32-byte coordinates. */
export function isStoredKey(v: unknown): v is StoredKey {
  if (typeof v !== "object" || v === null) return false;
  const k = v as Partial<StoredKey>;
  return k.kty === "EC" && k.crv === "P-256" && [k.x, k.y, k.d].every((s) => typeof s === "string" && /^[A-Za-z0-9_-]{43}$/.test(s));
}

/** importStoredKey turns a stored private JWK into a non-extractable signing key. */
export async function importStoredKey(k: StoredKey): Promise<DPoPKey> {
  const privateKey = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: k.x, y: k.y, d: k.d }, ecdsa, false, ["sign"]);
  return { privateKey, jwk: { kty: "EC", crv: "P-256", x: k.x, y: k.y } };
}

/** generateStoredKey makes a new key pair and returns its stored form and the usable key. */
export async function generateStoredKey(): Promise<{ stored: StoredKey; key: DPoPKey }> {
  const kp = (await crypto.subtle.generateKey(ecdsa, true, ["sign", "verify"])) as CryptoKeyPair;
  const j = await crypto.subtle.exportKey("jwk", kp.privateKey);
  const stored: StoredKey = { kty: "EC", crv: "P-256", x: j.x!, y: j.y!, d: j.d! };
  return { stored, key: await importStoredKey(stored) };
}

/** DPoPKeyStore keeps an app's one DPoP key. */
export interface DPoPKeyStore {
  /** loadOrCreate returns the stored key, or makes, stores and returns a new one. */
  loadOrCreate(): Promise<DPoPKey>;
  /** clear deletes the stored key; with mine, only if the stored key is that one. Tokens bound to it stop working. */
  clear(mine?: DPoPKey): Promise<void>;
}

/**
 * fileKeyStore keeps one DPoP key as a private JWK in path. The file is created exclusively, so two processes that
 * start together end up with the same key. A file that is not a valid key is an error (never echoed): deleting it
 * would orphan the tokens bound to the key it held, so that is left to the operator.
 *
 * On POSIX systems the store trusts only what the process's user alone controls: the key file must be a regular
 * file (not a symlink: it is opened with O_NOFOLLOW), owned by the user, with no group or other permission bits
 * (0600 or tighter); its directory must be a directory (not a symlink), owned by the user, with no group or other
 * permission bits (0700 or tighter). Anything else is refused with an error naming what is wrong, never used:
 * someone who could plant or read the key could use the tokens bound to it. Point path into a directory of its own
 * (the store creates a missing one 0700), not into a shared one such as /tmp.
 */
export function fileKeyStore(path: string): DPoPKeyStore {
  const posix = typeof process.getuid === "function";
  const uid = posix ? process.getuid!() : -1;
  const refuse = (what: string) => new Error(`fileKeyStore: refusing the key ${what}`);
  const checkOwned = (st: { uid: number; mode: number }, what: string, max: string) => {
    if (!posix) return;
    if (st.uid !== uid) throw refuse(`${what}: it is not owned by this process's user`);
    if ((st.mode & 0o077) !== 0) throw refuse(`${what}: its mode is looser than ${max}`);
  };
  const checkDir = async () => {
    const st = await lstat(dirname(path));
    if (st.isSymbolicLink()) throw refuse("directory: it is a symlink");
    if (!st.isDirectory()) throw refuse("directory: it is not a directory");
    checkOwned(st, "directory", "0700");
  };
  const read = async (): Promise<StoredKey | undefined> => {
    let text: string;
    try {
      await checkDir();
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined;
      throw e;
    }
    let fh;
    try {
      fh = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === "ENOENT") return undefined;
      if (code === "ELOOP" || code === "EMLINK") throw refuse("file: it is a symlink");
      throw new Error(`fileKeyStore: can't read the key file (${code ?? "error"})`, { cause: e });
    }
    try {
      const st = await fh.stat();
      if (!st.isFile()) throw refuse("file: it is not a regular file");
      checkOwned(st, "file", "0600");
      if (st.size > 4096) throw refuse("file: it is too large to be a key");
      text = await fh.readFile("utf8");
    } finally {
      await fh.close();
    }
    let v: unknown;
    try {
      v = JSON.parse(text);
    } catch {
      v = undefined;
    }
    if (!isStoredKey(v)) throw new Error("fileKeyStore: the key file does not hold a P-256 private JWK");
    return v;
  };
  return {
    async loadOrCreate() {
      const cur = await read();
      if (cur) return importStoredKey(cur);
      const g = await generateStoredKey();
      await mkdir(dirname(path), { recursive: true, mode: 0o700 });
      await checkDir(); // an existing directory keeps its mode: it must be the user's alone
      const tmp = `${path}.${process.pid}.${crypto.randomUUID()}.tmp`;
      const fh = await open(tmp, "wx", 0o600);
      try {
        await fh.writeFile(JSON.stringify(g.stored));
        await fh.sync();
      } finally {
        await fh.close();
      }
      try {
        await chmod(tmp, 0o600);
        await link(tmp, path); // fails with EEXIST when another process stored its key first
        return g.key;
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
        const other = await read();
        if (!other) throw new Error("fileKeyStore: the key file vanished", { cause: e });
        return importStoredKey(other);
      } finally {
        await rm(tmp, { force: true });
      }
    },
    async clear(mine) {
      if (mine) {
        let cur: StoredKey | undefined;
        try {
          cur = await read();
        } catch {
          return; // not a key this process could have made
        }
        if (!cur || !sameKey({ jwk: { kty: "EC", crv: "P-256", x: cur.x, y: cur.y } }, mine)) return;
      }
      await rm(path, { force: true });
    },
  };
}

/** memoryKeyStore keeps a DPoP key in memory only (tests, short-lived processes). */
export function memoryKeyStore(): DPoPKeyStore {
  let value: Promise<DPoPKey> | undefined;
  return {
    loadOrCreate() {
      value ??= generateStoredKey().then((g) => g.key);
      return value;
    },
    async clear(mine) {
      if (!mine || sameKey(await value, mine)) value = undefined;
    },
  };
}
