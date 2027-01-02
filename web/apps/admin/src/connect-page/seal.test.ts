import { b64url, brokerkey, hpke } from "@kelso/sdk-ts";
import { beforeAll, describe, expect, it } from "vitest";

import { Fault, maxSecret, passwordOf, seal, type Target, tokenOf } from "./seal";

const servers = ["https://chat.example.com/"];
const bytes = (s: string) => new TextEncoder().encode(s);
const raw = async (k: CryptoKey) => new Uint8Array(await crypto.subtle.exportKey("raw", k));

let target: Target;
let broker: CryptoKeyPair;
beforeAll(async () => {
  const identity = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  broker = (await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
  const identityPub = await raw(identity.publicKey);
  const sealingPub = await raw(broker.publicKey);
  target = {
    suite: hpke.suiteName,
    broker: await brokerkey.brokerIDFromKey(identityPub),
    identity_pub: b64url.encode(identityPub),
    sealing_pub: b64url.encode(sealingPub),
    sealing_pub_sig: b64url.encode(new Uint8Array(await crypto.subtle.sign("Ed25519", identity.privateKey, brokerkey.sealingKeyMessage(sealingPub)))),
    workspace: "wsp_1",
    connection: "con_1",
    slot: "default",
    number: b64url.encode(new Uint8Array(16).fill(7)),
    destination: ["config host=chat.example.com", "connector mattermost 1", "fence default https://chat.example.com/"],
  };
});

describe("tokenOf", () => {
  it("takes the blanks around a token away", () => {
    expect(new TextDecoder().decode(tokenOf("  tok-1:A_b\n"))).toBe("tok-1:A_b");
  });
  it.each([["nothing", " "], ["two words", "my token"], ["a line break inside", "tok\nen"], ["a letter that no token has", "tökén"], ["too long", "x".repeat(maxSecret + 1)]])("refuses %s without repeating it", (_, pasted) => {
    expect(() => tokenOf(pasted)).toThrow(Fault);
    try {
      tokenOf(pasted);
    } catch (e) {
      if (pasted.trim()) expect((e as Error).message).not.toContain(pasted);
    }
  });
});

describe("passwordOf", () => {
  it.each([" blanks inside and around ", "pässwörd 密码 🔑", "x".repeat(maxSecret)])("keeps %s as it was typed", (typed) => {
    expect(new TextDecoder().decode(passwordOf(typed))).toBe(typed);
  });
  it.each([["nothing", ""], ["a line break", "pass\nword"], ["a zero", "pass\0word"], ["too many bytes", "ä".repeat(maxSecret / 2 + 1)]])("refuses %s without repeating it", (_, typed) => {
    expect(() => passwordOf(typed)).toThrow(Fault);
    try {
      passwordOf(typed);
    } catch (e) {
      if (typed) expect((e as Error).message).not.toContain(typed);
    }
  });
});

describe("seal", () => {
  it("makes what only the broker opens, and clears the token", async () => {
    const token = bytes("the-token");
    const blob = b64url.decode(await seal(target, servers, token));
    expect([...token].every((b) => b === 0)).toBe(true);
    const t = target;
    const inf = hpke.info(b64url.decode(t.number), t.workspace, t.broker, t.connection, t.slot, ...t.destination);
    expect(new TextDecoder().decode(await hpke.open(broker.privateKey, await raw(broker.publicKey), inf, blob))).toBe("the-token");
  });
  it("seals nothing for another server than the page showed", async () => {
    const token = bytes("the-token");
    await expect(seal({ ...target, destination: target.destination.map((d) => d.replaceAll("chat.example.com", "evil.example")) }, servers, token)).rejects.toBeInstanceOf(Fault);
    await expect(seal({ ...target, destination: [...target.destination, "fence default https://evil.example/"] }, servers, bytes("t"))).rejects.toBeInstanceOf(Fault);
    expect([...token].every((b) => b === 0)).toBe(true);
  });
  it("seals nothing for a key that isn't the named broker's", async () => {
    const other = b64url.encode(await raw(((await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair).publicKey));
    await expect(seal({ ...target, sealing_pub: other }, servers, bytes("t"))).rejects.toBeInstanceOf(brokerkey.BrokerKeyError);
    await expect(seal({ ...target, broker: "brk_" + "a".repeat(26) }, servers, bytes("t"))).rejects.toBeInstanceOf(brokerkey.BrokerKeyError);
  });
  it("seals nothing in another suite", async () => {
    await expect(seal({ ...target, suite: "other" }, servers, bytes("t"))).rejects.toBeInstanceOf(Fault);
  });
});
