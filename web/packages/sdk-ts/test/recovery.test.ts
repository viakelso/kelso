import { describe, expect, it } from "vitest";

import { decode as b64d } from "../src/b64url";
import { base32, file, fromPrivate, generate, prefix, supported } from "../src/recovery";

// kelso-gateway's vector (gateway/cmd/kelso-gateway/recovery_test.go): the browser and the host write one format.
const vec = {
  priv: "AQgPFh0kKzI5QEdOVVxjanF4f4aNlJuiqbC3vsXM09o",
  key: "kelso-recovery-v1-aeea6fq5eqvteokai5hfkxddnjyxq74grwkjxivjwc335rom2pna",
  pub: "yP7Kgb4ZbN8sreq_E8SQPXYy3OSVWqaLbl2a3vVOJhY",
  fingerprint: "brcc-ccdy-zmet-kzqo",
};

describe("recovery key", () => {
  it("base32 is RFC 4648's, lowercase and unpadded", () => {
    const enc = new TextEncoder();
    // RFC 4648 §10.
    expect(["", "f", "fo", "foo", "foob", "fooba", "foobar"].map((s) => base32(enc.encode(s)))).toEqual(["", "my", "mzxq", "mzxw6", "mzxw6yq", "mzxw6ytb", "mzxw6ytboi"]);
  });

  it("matches kelso-gateway's key text, public half and fingerprint", async () => {
    const k = await fromPrivate(b64d(vec.priv) as Uint8Array<ArrayBuffer>);
    expect(k).toEqual({ key: vec.key, publicKey: vec.pub, fingerprint: vec.fingerprint });
  });

  it("generates a fresh pair each time", async () => {
    expect(await supported()).toBe(true);
    const a = await generate();
    const b = await generate();
    expect(a.key.startsWith(prefix) && a.key.length === prefix.length + 52).toBe(true);
    expect(a.key).not.toBe(b.key);
    expect(b64d(a.publicKey).length).toBe(32);
    expect(a.fingerprint).toMatch(/^[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}$/);
    // The shown key is the private half of the public half sent.
    expect(await fromPrivate(b64d(vecFromKey(a.key)) as Uint8Array<ArrayBuffer>)).toEqual(a);
  });

  it("the download holds the key on its one line that isn't a comment, and says what it is", () => {
    const text = file({ key: vec.key, publicKey: vec.pub, fingerprint: vec.fingerprint }, "kelso-gw:abc", new Date("2026-12-08T10:20:30Z"));
    const lines = text.split("\n").filter((l) => l.trim() !== "" && !l.startsWith("#"));
    expect(lines).toEqual([vec.key]);
    expect(text).toContain("Fingerprint  " + vec.fingerprint);
    expect(text).toContain("kelso-gw:abc");
    expect(text).toContain("2026-12-08 10:20 UTC");
    expect(text).toContain("kelso-gateway keys restore");
  });
});

// vecFromKey turns key text back into the base64url private half (the inverse of base32 for the test).
function vecFromKey(key: string): string {
  const s = key.slice(prefix.length);
  const alpha = "abcdefghijklmnopqrstuvwxyz234567";
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const c of s) {
    acc = (acc << 5) | alpha.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      out.push((acc >>> (bits - 8)) & 255);
      bits -= 8;
      acc &= (1 << bits) - 1;
    }
  }
  return btoa(String.fromCharCode(...out)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
