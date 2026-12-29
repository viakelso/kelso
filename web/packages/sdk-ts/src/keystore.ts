// The web session's DPoP key across reloads (22 Browser storage). The key is a non-extractable WebCrypto key:
// IndexedDB stores the CryptoKey object itself (structured clone keeps extractable=false), so page script can't
// export the private half. That is an API rule, not storage protection: the browser writes the key material into the
// profile's IndexedDB files, so a copied profile plus the cookie is a working session until it ends (04 TB1). The
// session's idle and absolute expiry bound that, and privileged actions still take a passkey step-up. Nothing else is
// stored: no token, no cookie value, no API data.
//
// The key is deleted on sign-out and when a load finds the session over (the gateway's session end already makes it
// useless). Storage is optional: when IndexedDB is unavailable (private windows of some browsers, blocked site data)
// every call degrades to "nothing stored", and a reload signs out as before.

import type { DPoPKey } from "./dpop";

/** KeyStore keeps at most one session key. */
export interface KeyStore {
  load(): Promise<DPoPKey | undefined>;
  save(key: DPoPKey): Promise<void>;
  /**
   * clear deletes the stored key. With mine, only if the stored key is that one: another tab may have signed in since
   * and stored a newer key, which a tab ending its own, older session must leave alone.
   */
  clear(mine?: DPoPKey): Promise<void>;
}

/** sameKey compares two session keys by their public JWK. */
export function sameKey(a: Pick<DPoPKey, "jwk"> | undefined, b: Pick<DPoPKey, "jwk"> | undefined): boolean {
  return !!a && !!b && a.jwk.x === b.jwk.x && a.jwk.y === b.jwk.y;
}

const dbName = "kelso";
const storeName = "session-key";
const slot = "dpop";

function open(idb: IDBFactory): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const r = idb.open(dbName, 1);
    r.onupgradeneeded = () => {
      if (!r.result.objectStoreNames.contains(storeName)) r.result.createObjectStore(storeName);
    };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error ?? new Error("keystore: open failed"));
    r.onblocked = () => reject(new Error("keystore: blocked"));
  });
}

async function tx<T>(idb: IDBFactory, mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T> | undefined): Promise<T | undefined> {
  const db = await open(idb);
  try {
    return await new Promise<T | undefined>((resolve, reject) => {
      const t = db.transaction(storeName, mode);
      const req = fn(t.objectStore(storeName));
      t.oncomplete = () => resolve(req?.result);
      t.onerror = () => reject(t.error ?? new Error("keystore: transaction failed"));
      t.onabort = () => reject(t.error ?? new Error("keystore: transaction aborted"));
    });
  } finally {
    db.close();
  }
}

/** isSessionKey checks a stored value is a usable, non-extractable ES256 signing key with its public JWK. */
export function isSessionKey(v: unknown): v is DPoPKey {
  if (typeof v !== "object" || v === null) return false;
  const k = v as Partial<DPoPKey>;
  const pk = k.privateKey as CryptoKey | undefined;
  const jwk = k.jwk;
  return (
    typeof CryptoKey !== "undefined" &&
    pk instanceof CryptoKey &&
    pk.type === "private" &&
    !pk.extractable &&
    pk.usages.includes("sign") &&
    (pk.algorithm as EcKeyAlgorithm).name === "ECDSA" &&
    (pk.algorithm as EcKeyAlgorithm).namedCurve === "P-256" &&
    typeof jwk === "object" &&
    jwk !== null &&
    jwk.kty === "EC" &&
    jwk.crv === "P-256" &&
    typeof jwk.x === "string" &&
    typeof jwk.y === "string"
  );
}

/** indexedDBStore stores the key in this origin's IndexedDB; every failure reads as "no key". */
export function indexedDBStore(idb: IDBFactory | undefined = globalThis.indexedDB): KeyStore {
  return {
    async load() {
      if (!idb) return undefined;
      try {
        const v = await tx<unknown>(idb, "readonly", (s) => s.get(slot));
        if (isSessionKey(v)) return { privateKey: v.privateKey, jwk: { kty: "EC", crv: "P-256", x: v.jwk.x, y: v.jwk.y } };
        if (v !== undefined) await tx(idb, "readwrite", (s) => s.delete(slot));
        return undefined;
      } catch {
        return undefined;
      }
    },
    async save(key) {
      if (!idb) return;
      if (key.privateKey.extractable) throw new Error("keystore: refusing to store an extractable key");
      try {
        await tx(idb, "readwrite", (s) => s.put({ privateKey: key.privateKey, jwk: key.jwk }, slot));
      } catch {
        // storage unavailable: the session lasts for this page only
      }
    },
    async clear(mine) {
      if (!idb) return;
      try {
        // One readwrite transaction: the compare and the delete can't interleave with another tab's save.
        await tx(idb, "readwrite", (s) => {
          if (!mine) return s.delete(slot);
          const r = s.get(slot);
          r.onsuccess = () => {
            const v: unknown = r.result;
            if (v === undefined || !isSessionKey(v) || sameKey(v, mine)) s.delete(slot);
          };
          return undefined;
        });
      } catch {
        // nothing stored, or storage gone
      }
    },
  };
}

/** memoryStore is a KeyStore in memory (tests, and pages without storage). */
export function memoryStore(): KeyStore & { value: DPoPKey | undefined } {
  const m: KeyStore & { value: DPoPKey | undefined } = {
    value: undefined,
    load: () => Promise.resolve(m.value),
    save: (k) => {
      m.value = k;
      return Promise.resolve();
    },
    clear: (mine) => {
      if (!mine || sameKey(m.value, mine)) m.value = undefined;
      return Promise.resolve();
    },
  };
  return m;
}
