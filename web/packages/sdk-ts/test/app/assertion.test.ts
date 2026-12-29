import { describe, expect, it } from "vitest";

import { decode } from "../../src/b64url";
import { thumbprint } from "../../src/dpop";
import { clientAssertion, clientJWKS, generateClientKey, importClientKey, maxAssertionLifetime } from "../../src/app/assertion";

const part = (jwt: string, i: number) => JSON.parse(new TextDecoder().decode(decode(jwt.split(".")[i]!))) as Record<string, unknown>;

describe("private_key_jwt client assertions", () => {
  it("signs iss = sub = client id, aud = the issuer, a fresh jti and a short exp, verifiable with the registered JWKS", async () => {
    const { key, privateJwk } = await generateClientKey({ exportable: true });
    expect(key.privateKey.extractable).toBe(false);
    expect(key.kid).toBe(await thumbprint(key.publicJwk));
    const now = new Date(1_800_000_000_000);
    const jwt = await clientAssertion(key, { clientId: "app_abc", issuer: "https://kelso.example", now });
    expect(part(jwt, 0)).toEqual({ alg: "ES256", typ: "JWT", kid: key.kid });
    const c = part(jwt, 1);
    expect(c).toMatchObject({ iss: "app_abc", sub: "app_abc", aud: "https://kelso.example", iat: 1_800_000_000, exp: 1_800_000_060 });
    expect(typeof c.jti).toBe("string");
    expect(part(await clientAssertion(key, { clientId: "app_abc", issuer: "https://kelso.example", now }), 1).jti).not.toBe(c.jti);

    const jwks = clientJWKS(key);
    expect(jwks.keys).toEqual([{ ...key.publicJwk, kid: key.kid, use: "sig", alg: "ES256" }]);
    expect(JSON.stringify(jwks)).not.toContain(privateJwk!.d);
    const pub = await crypto.subtle.importKey("jwk", { ...key.publicJwk }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const [a, b, s] = jwt.split(".");
    expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, decode(s!), new TextEncoder().encode(`${a}.${b}`))).toBe(true);
  });

  it("re-imports the private JWK as the same key, non-extractable", async () => {
    const { key, privateJwk } = await generateClientKey({ exportable: true });
    const again = await importClientKey(privateJwk!);
    expect(again.kid).toBe(key.kid);
    expect(again.publicJwk).toEqual(key.publicJwk);
    expect(again.privateKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey("jwk", again.privateKey)).rejects.toThrow();
  });

  it("refuses a lifetime over five minutes, no client id or issuer, and a key that is not P-256", async () => {
    const { key } = await generateClientKey();
    await expect(clientAssertion(key, { clientId: "app_x", issuer: "https://k", lifetime: maxAssertionLifetime + 1 })).rejects.toThrow(/lifetime/);
    await expect(clientAssertion(key, { clientId: "app_x", issuer: "https://k", lifetime: 0 })).rejects.toThrow(/lifetime/);
    await expect(clientAssertion(key, { clientId: "", issuer: "https://k" })).rejects.toThrow(/client id/);
    await expect(clientAssertion(key, { clientId: "app_x", issuer: "" })).rejects.toThrow(/issuer/);
    await expect(importClientKey({ kty: "EC", crv: "P-256", x: "a", y: "b" } as never)).rejects.toThrow(/private JWK/);
  });
});
