import fc from "fast-check";
import { describe, expect, it } from "vitest";

import { decode as b64d } from "../src/b64url";
import { appCredential, destinationFileServers, destinationServers, HPKEError, importX25519Private, info, maxPlaintext, open, seal, sealAppCredential, sealCredential } from "../src/hpke";
import { b64u, type GoVectors, hex, type HPKEVectors, testvector, toHex, vector } from "./helpers";

interface RFC {
  info: string;
  skEm: string;
  pkEm: string;
  skRm: string;
  pkRm: string;
  enc: string;
  encryption: { aad: string; ct: string; pt: string };
}
const rfc = vector<RFC>("rfc9180-x25519-sha256-aes256gcm.json");
const go = vector<GoVectors>("go-crosscheck.json").broker;
const number = new Uint8Array(16).fill(7);
const p1 = testvector<HPKEVectors>("hpke.json");

describe("api/testvectors/hpke.json (pkg/hpke)", () => {
  it("names the suite this package implements", () => {
    expect(p1.suite_kem_kdf_aead).toEqual([0x20, 1, 2]);
  });
  it.each(p1.vectors.map((v) => [v.name, v] as const))("%s: info matches, the blob opens, and no other binding opens it", async (_, v) => {
    const dst = v.destination ?? [];
    const n = hex(v.number);
    expect(toHex(info(n, v.ten, v.brk, v.con, v.slot, ...dst))).toBe(v.info);
    const skR = await importX25519Private(hex(v.recipient_sk));
    const pkR = hex(v.recipient_pk);
    expect(toHex(await open(skR, pkR, hex(v.info), hex(v.blob)))).toBe(v.plaintext);
    for (const other of [info(hex(v.number).fill(0), v.ten, v.brk, v.con, v.slot, ...dst), info(n, v.ten + "x", v.brk, v.con, v.slot, ...dst), info(n, v.ten, v.brk + "x", v.con, v.slot, ...dst), info(n, v.ten, v.brk, v.con + "x", v.slot, ...dst), info(n, v.ten, v.brk, v.con, v.slot + "x", ...dst), info(n, v.ten, v.brk, v.con, v.slot, ...dst, "x")]) {
      await expect(open(skR, pkR, other, hex(v.blob))).rejects.toBeInstanceOf(HPKEError);
    }
  });
  it("sealCredential mirrors pkg/hpke.SealEntry's limits", async () => {
    const v = p1.vectors.find((x) => x.destination)!;
    const dst = v.destination!;
    const n = hex(v.number);
    const pk = hex(v.recipient_pk);
    const blob = await sealCredential(pk, n, v.ten, v.brk, v.con, v.slot, dst, hex(v.plaintext));
    expect(toHex(await open(await importX25519Private(hex(v.recipient_sk)), pk, hex(v.info), blob))).toBe(v.plaintext);
    for (const b of [["", v.brk, v.con, v.slot], [v.ten, "", v.con, v.slot], [v.ten, v.brk, "", v.slot], [v.ten, v.brk, v.con, ""]] as const) {
      await expect(sealCredential(pk, n, b[0], b[1], b[2], b[3], dst, hex(v.plaintext))).rejects.toBeInstanceOf(HPKEError);
    }
    await expect(sealCredential(pk, new Uint8Array(0), v.ten, v.brk, v.con, v.slot, dst, hex(v.plaintext))).rejects.toBeInstanceOf(HPKEError);
    await expect(sealCredential(pk, n, v.ten, v.brk, v.con, v.slot, [], hex(v.plaintext))).rejects.toBeInstanceOf(HPKEError);
    await expect(sealCredential(pk, n, v.ten, v.brk, v.con, v.slot, dst, new Uint8Array(maxPlaintext + 1))).rejects.toBeInstanceOf(HPKEError);
    await expect(sealCredential(pk, n, v.ten, v.brk, v.con, v.slot, dst, new Uint8Array(maxPlaintext))).resolves.toHaveLength(maxPlaintext + 32 + 16);
  });
  it.each(p1.vectors.map((v) => [v.name, v] as const))("%s: what this package seals opens with the vector's key", async (_, v) => {
    const skR = await importX25519Private(hex(v.recipient_sk));
    const blob = await seal(hex(v.recipient_pk), hex(v.info), hex(v.plaintext));
    expect(toHex(await open(skR, hex(v.recipient_pk), hex(v.info), blob))).toBe(v.plaintext);
  });
});

describe("destinationServers", () => {
  const dst = ["config host=git.example.org", "connector gitlab 1", "fence default https://git.example.org/api/v4/", "fence oauth https://git.example.org/oauth/token"];
  it("names the slot's own servers, an OAuth app's token endpoint, or every server for a slot without its own", () => {
    expect(destinationServers(dst, "default")).toEqual(["https://git.example.org/api/v4/"]);
    expect(destinationServers(dst, "app")).toEqual(["https://git.example.org/oauth/token"]);
    expect(destinationServers(dst, "mcp_app")).toEqual(["https://git.example.org/oauth/token"]);
    expect(destinationServers(dst, "stream")).toEqual(["https://git.example.org/api/v4/", "https://git.example.org/oauth/token"]);
  });
  it("refuses a destination without a server, and one that could show as another", () => {
    expect(() => destinationServers(dst.slice(0, 2), "default")).toThrow(HPKEError);
    expect(() => destinationServers(["fence default https://git.example.org\u202e/"], "default")).toThrow(HPKEError);
    expect(() => destinationFileServers([...dst, "files default https://files.example.org\u202e/"], "default")).toThrow(HPKEError);
  });
  it("names the file hosts apart, for their own slot, and not one the fence names", () => {
    const files = [...dst, "files default https://files.example.org/", "files default https://git.example.org/api/v4/"];
    expect(destinationServers(files, "default")).toEqual(["https://git.example.org/api/v4/"]);
    expect(destinationFileServers(files, "default")).toEqual(["https://files.example.org/"]);
    expect(destinationFileServers(files, "app")).toEqual([]);
  });
});

describe("HPKE base mode, DHKEM(X25519)/HKDF-SHA256/AES-256-GCM", () => {
  it("reproduces the RFC 9180 vector with its ephemeral key", async () => {
    const ephemeral = { privateKey: await importX25519Private(hex(rfc.skEm)), publicRaw: hex(rfc.pkEm) };
    const out = await seal(hex(rfc.pkRm), hex(rfc.info), hex(rfc.encryption.pt), hex(rfc.encryption.aad), ephemeral);
    expect(toHex(out.subarray(0, 32))).toBe(rfc.enc);
    expect(toHex(out.subarray(32))).toBe(rfc.encryption.ct);
  });

  it("opens the RFC 9180 ciphertext", async () => {
    const skR = await importX25519Private(hex(rfc.skRm));
    const blob = Uint8Array.from([...hex(rfc.enc), ...hex(rfc.encryption.ct)]);
    expect(toHex(await open(skR, hex(rfc.pkRm), hex(rfc.info), blob, hex(rfc.encryption.aad)))).toBe(rfc.encryption.pt);
  });

  it("opens a blob Go's crypto/hpke sealed (enc ‖ ct)", async () => {
    const skR = await importX25519Private(b64u(go.sealing_priv));
    const pt = await open(skR, b64u(go.sealing_pub), b64u(go.info), b64u(go.sealed));
    expect(new TextDecoder().decode(pt)).toBe(go.plaintext);
  });

  it("seals what it opens, with a fresh ephemeral key each time", async () => {
    const skR = await importX25519Private(b64u(go.sealing_priv));
    const pk = b64u(go.sealing_pub);
    const inf = info(number, go.tenant, go.broker, go.connection, go.slot);
    const a = await seal(pk, inf, new TextEncoder().encode("x"));
    const b = await seal(pk, inf, new TextEncoder().encode("x"));
    expect(a.subarray(0, 32)).not.toEqual(b.subarray(0, 32));
    expect(new TextDecoder().decode(await open(skR, pk, inf, a))).toBe("x");
  });

  it("property: a blob never opens under a different workspace, broker, connection or slot", async () => {
    const skR = await importX25519Private(b64u(go.sealing_priv));
    const pk = b64u(go.sealing_pub);
    const ids = fc.tuple(fc.string({ maxLength: 12 }), fc.string({ maxLength: 12 }), fc.string({ maxLength: 12 }), fc.string({ maxLength: 12 }));
    await fc.assert(
      fc.asyncProperty(ids, ids, fc.uint8Array({ maxLength: 64 }), async (a, b, pt) => {
        fc.pre(a.join("\0") !== b.join("\0"));
        const blob = await seal(pk, info(number, ...a), pt);
        await expect(open(skR, pk, info(number, ...b), blob)).rejects.toBeInstanceOf(HPKEError);
        expect(await open(skR, pk, info(number, ...a), blob)).toEqual(pt);
      }),
      { numRuns: 100 },
    );
    // The work is fixed (100 runs: a seal and two opens each, X25519 and AES-GCM); it takes about 0.35 s, and took 5.5 s
    // on a machine at a load of 55 with the other check steps alongside, past vitest's default 5 s. The timeout
    // only has to catch a hang.
  }, 60_000);

  it("frames fields, so moving bytes between them changes info", () => {
    expect(info(number, "ab", "c", "d", "e")).not.toEqual(info(number, "a", "bc", "d", "e"));
  });

  it("refuses a bad recipient key and a short or tampered blob", async () => {
    await expect(seal(new Uint8Array(31), new Uint8Array(0), new Uint8Array(1))).rejects.toBeInstanceOf(HPKEError);
    await expect(seal(new Uint8Array(32), new Uint8Array(0), new Uint8Array(1))).rejects.toBeInstanceOf(HPKEError); // all-zero shared secret
    const skR = await importX25519Private(b64u(go.sealing_priv));
    const blob = b64u(go.sealed);
    await expect(open(skR, b64u(go.sealing_pub), b64u(go.info), blob.subarray(0, 40))).rejects.toBeInstanceOf(HPKEError);
    const t = Uint8Array.from(blob);
    t[t.length - 1]! ^= 1;
    await expect(open(skR, b64u(go.sealing_pub), b64u(go.info), t)).rejects.toBeInstanceOf(HPKEError);
  });

  it("errors carry no key or plaintext bytes", async () => {
    const skR = await importX25519Private(b64u(go.sealing_priv));
    try {
      await open(skR, b64u(go.sealing_pub), b64d("AAAA"), b64u(go.sealed));
    } catch (e) {
      expect(String(e)).not.toContain("KELSOCANARY");
      expect(String(e)).not.toContain(go.sealing_priv);
    }
  });
});

describe("app credential (pkg/brokerlocal.MarshalAppCredential)", () => {
  const te = (x: string) => new TextEncoder().encode(x);
  it("encodes {client_id, secret} exactly as the broker's deterministic CBOR", () => {
    // Go: MarshalAppCredential(AppCredential{ClientID: "Iv1.abc", Secret: []byte("s3cret")}).
    expect(toHex(appCredential("Iv1.abc", te("s3cret")))).toBe("a2667365637265744673336372657469636c69656e745f6964674976312e616263");
    // Longer values take one- and two-byte length heads (a 300-byte secret: 0x59 0x01 0x2c).
    expect(toHex(appCredential("c".repeat(200), te("s".repeat(300)))).slice(0, 40)).toBe("a26673656372657459012c737373737373737373");
  });
  it("refuses a bad client id or secret", () => {
    for (const id of ["", "has space", "c".repeat(257), "é"]) expect(() => appCredential(id, te("s"))).toThrow(HPKEError);
    expect(() => appCredential("x", new Uint8Array(0))).toThrow(HPKEError);
    expect(() => appCredential("x", new Uint8Array(4097))).toThrow(HPKEError);
  });
  it("seals for the app slot: the broker opens it with the app binding", async () => {
    const kp = (await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
    const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
    const blob = await sealAppCredential(pub, number, "wsp_a", "brk_b", "con_c", "mcp_app", ["fence oauth https://git.example.org/oauth/token"], "Iv1.abc", te("s3cret"));
    const pt = await open(kp.privateKey, pub, info(number, "wsp_a", "brk_b", "con_c", "mcp_app", "fence oauth https://git.example.org/oauth/token"), blob);
    expect(toHex(pt)).toBe("a2667365637265744673336372657469636c69656e745f6964674976312e616263");
  });
});
