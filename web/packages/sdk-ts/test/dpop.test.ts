import { describe, expect, it } from "vitest";

import { decode } from "../src/b64url";
import { createDPoPKey, htu, proof, thumbprint } from "../src/dpop";

const part = (jwt: string, i: number) => JSON.parse(new TextDecoder().decode(decode(jwt.split(".")[i]!))) as Record<string, unknown>;

describe("DPoP proofs", () => {
  it("the private key is not extractable", async () => {
    const k = await createDPoPKey();
    expect(k.privateKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey("jwk", k.privateKey)).rejects.toThrow();
  });

  it("builds a verifiable ES256 dpop+jwt bound to method, URL and nonce", async () => {
    const k = await createDPoPKey();
    const jwt = await proof(k, { method: "post", url: "https://kelso.example.org/v1/approvals?status=pending#x", nonce: "n1", now: new Date(1_800_000_000_000) });
    const h = part(jwt, 0);
    const c = part(jwt, 1);
    expect(h).toEqual({ typ: "dpop+jwt", alg: "ES256", jwk: k.jwk });
    expect(c).toMatchObject({ htm: "POST", htu: "https://kelso.example.org/v1/approvals", iat: 1_800_000_000, nonce: "n1" });
    expect(typeof c.jti).toBe("string");
    const pub = await crypto.subtle.importKey("jwk", { ...k.jwk }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const [a, b, s] = jwt.split(".");
    expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, decode(s!), new TextEncoder().encode(`${a}.${b}`))).toBe(true);
    expect(part(await proof(k, { method: "GET", url: "https://kelso.example.org/" }), 1).jti).not.toBe(c.jti);
  });

  it("htu drops query and fragment", () => {
    expect(htu("https://a.example/x/y?z=1#f")).toBe("https://a.example/x/y");
  });

  it("thumbprint is the RFC 7638 form", async () => {
    const jwk = { kty: "EC" as const, crv: "P-256" as const, x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0" };
    const { createHash } = await import("node:crypto");
    const want = createHash("sha256").update(`{"crv":"P-256","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`).digest("base64url");
    expect(await thumbprint(jwk)).toBe(want);
  });
});
