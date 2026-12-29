import { describe, expect, it } from "vitest";

import { createDPoPKey } from "../src/dpop";
import { indexedDBStore, isSessionKey, memoryStore, sameKey } from "../src/keystore";

describe("session key store", () => {
  it("accepts only a non-extractable P-256 signing key with its public JWK", async () => {
    const k = await createDPoPKey();
    expect(isSessionKey(k)).toBe(true);
    const ext = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    expect(isSessionKey({ privateKey: ext.privateKey, jwk: k.jwk })).toBe(false);
    expect(isSessionKey({ privateKey: k.privateKey })).toBe(false);
    expect(isSessionKey({ privateKey: k.privateKey, jwk: { ...k.jwk, crv: "P-384" } })).toBe(false);
    expect(isSessionKey("key")).toBe(false);
    expect(isSessionKey(null)).toBe(false);
  });

  it("refuses to store an extractable key", async () => {
    const ext = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const pub = await crypto.subtle.exportKey("jwk", ext.publicKey);
    const store = indexedDBStore({} as IDBFactory);
    await expect(store.save({ privateKey: ext.privateKey, jwk: { kty: "EC", crv: "P-256", x: pub.x!, y: pub.y! } })).rejects.toThrow(/extractable/);
  });

  it("without IndexedDB nothing is stored and nothing fails", async () => {
    const store = indexedDBStore(undefined);
    await store.save(await createDPoPKey());
    expect(await store.load()).toBeUndefined();
    await store.clear();
  });

  it("a broken IndexedDB reads as no key", async () => {
    const broken = { open: () => { throw new Error("denied"); } } as unknown as IDBFactory;
    const store = indexedDBStore(broken);
    expect(await store.load()).toBeUndefined();
    await store.save(await createDPoPKey());
    await store.clear();
  });

  it("the memory store round-trips and clears", async () => {
    const m = memoryStore();
    const k = await createDPoPKey();
    await m.save(k);
    expect(await m.load()).toBe(k);
    await m.clear();
    expect(await m.load()).toBeUndefined();
  });

  it("clear with a key deletes only that key", async () => {
    const m = memoryStore();
    const old = await createDPoPKey();
    const newer = await createDPoPKey();
    await m.save(newer);
    await m.clear(old);
    expect(await m.load()).toBe(newer);
    expect(sameKey(old, newer)).toBe(false);
    await m.clear(newer);
    expect(await m.load()).toBeUndefined();
  });
});
