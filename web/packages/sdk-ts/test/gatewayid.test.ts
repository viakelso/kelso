// Runs api/testvectors/gatewayid.json and the SAS v2 derivation of sas.json with an independent implementation of
// the checks (ADR-0025): the same bytes must give the same answers in Go and TypeScript.
import { describe, expect, it } from "vitest";

import { type CBORValue, decode, encode } from "../src/cbor";
import { fingerprint } from "../src/gatewayid";
import { type GatewayIDVectors, hex, type SASVectors, testvector, toHex } from "./helpers";

const vectors = testvector<GatewayIDVectors>("gatewayid.json");
const sas = testvector<SASVectors>("sas.json");

const sha256 = async (b: Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));
const eq = (a: Uint8Array, b: Uint8Array) => toHex(a) === toHex(b);
const concat = (...parts: Uint8Array[]) => Uint8Array.from(parts.flatMap((p) => [...p]));
const u32 = (n: number) => Uint8Array.of(n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);

// SAS v2: SHA-256("kelso-sas-v2" ‖ frame(identity_pub) ‖ frame(sealing_pub) ‖ frame(gid) ‖ frame(join_token_id)),
// frame(x) = uint32_be(len) ‖ x; the first 100 bits in Crockford base32, four groups of five.
async function deriveSAS(identityPub: Uint8Array, sealingPub: Uint8Array, gid: Uint8Array, jti: string): Promise<string> {
  const fields = [identityPub, sealingPub, gid, new TextEncoder().encode(jti)];
  const d = await sha256(concat(new TextEncoder().encode("kelso-sas-v2"), ...fields.flatMap((f) => [u32(f.length), f])));
  const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  let out = "";
  for (let i = 0; i < 20; i++) {
    if (i > 0 && i % 5 === 0) out += "-";
    const bit = i * 5;
    out += crockford[(((d[bit >> 3]! << 8) | d[(bit >> 3) + 1]!) >> (11 - (bit % 8))) & 31];
  }
  return out;
}

const ctBinding = "application/kelso-tls-binding+cbor";
const ctRotation = "application/kelso-identity-rotation+cbor";

// openSign1 checks a tagged COSE_Sign1 with protected header {1: -19 (Ed25519, RFC 9864), 3: contentType, 4: kid} (dCBOR, so
// compared as bytes), verifies it under kid and returns kid and the decoded payload (strict dCBOR).
async function openSign1(cose: Uint8Array<ArrayBuffer>, contentType: string) {
  if (cose[0] !== 0xd2) throw new Error("not a tagged COSE_Sign1");
  const [prot, unprot, payload, sig] = decode(cose.slice(1)) as [Uint8Array<ArrayBuffer>, CBORValue, Uint8Array<ArrayBuffer>, Uint8Array<ArrayBuffer>];
  if (!(unprot instanceof Map) || unprot.size !== 0) throw new Error("unprotected header");
  const kid = prot.slice(prot.length - 32);
  const want = concat(Uint8Array.of(0xa3, 0x01, 0x32, 0x03), encode(contentType), Uint8Array.of(0x04), encode(kid));
  if (!eq(prot, want)) throw new Error("protected header");
  const key = await crypto.subtle.importKey("raw", kid, { name: "Ed25519" }, false, ["verify"]);
  if (!(await crypto.subtle.verify({ name: "Ed25519" }, key, sig, encode(["Signature1", prot, new Uint8Array(0), payload])))) throw new Error("signature");
  return { kid, payload: decode(payload) as Map<string, CBORValue> };
}

const origin = (s: string) => {
  const u = new URL(s);
  if (u.protocol !== "https:" || (u.pathname !== "/" && u.pathname !== "") || u.search || u.hash || u.username) throw new Error("origin");
  return u.origin;
};

async function verifyBinding(v: GatewayIDVectors["bindings"][number]): Promise<void> {
  const { kid, payload: b } = await openSign1(hex(v.cose), ctBinding);
  if (!eq(kid, hex(v.identity_pub))) throw new Error("another identity key");
  const [iat, exp, spki] = [b.get("iat") as number, b.get("exp") as number, b.get("spki") as Uint8Array[]];
  if (b.size !== 5 || b.get("v") !== 1 || b.get("origin") !== origin(b.get("origin") as string)) throw new Error("binding shape");
  if (!(iat < exp) || exp - iat > 30 * 86400 || spki.length < 1 || spki.length > 8) throw new Error("binding bounds");
  if (new Set(spki.map(toHex)).size !== spki.length) throw new Error("duplicate SPKI");
  if (b.get("origin") !== origin(v.check_origin)) throw new Error("another origin");
  if (iat > v.now + 300 || v.now >= exp) throw new Error("expired");
  if (!spki.some((h) => toHex(h) === v.presented_spki_sha256)) throw new Error("TLS key not listed");
}

async function verifyChain(v: GatewayIDVectors["chains"][number]): Promise<void> {
  const current = toHex(await sha256(hex(v.current_pub)));
  if (current === v.pinned_gid) return;
  if (v.chain.length === 0) throw new Error("no chain");
  const seen: string[] = [];
  let last: { next: string; iat: number } | undefined;
  let pinned = false;
  for (const s of v.chain) {
    const { kid, payload: r } = await openSign1(hex(s), ctRotation);
    const prev = toHex(r.get("prev") as Uint8Array);
    const next = toHex(await sha256(r.get("next") as Uint8Array<ArrayBuffer>));
    const iat = r.get("iat") as number;
    if (r.size !== 4 || r.get("v") !== 1 || toHex(await sha256(kid)) !== prev) throw new Error("rotation");
    if (last && (prev !== last.next || iat < last.iat)) throw new Error("chain link");
    if (!last) seen.push(prev);
    if (seen.includes(next)) throw new Error("repeated key");
    seen.push(next);
    pinned ||= prev === v.pinned_gid;
    last = { next, iat };
  }
  if (!pinned || last!.next !== current) throw new Error("chain ends");
}

describe("api/testvectors/sas.json: SAS v2", () => {
  it.each(sas.vectors.map((v) => [v.name, v] as const))("%s", async (_, v) => {
    expect(await deriveSAS(hex(v.identity_pub), hex(v.sealing_pub), hex(v.gateway_identity_sha256), v.join_token_id)).toBe(v.sas);
  });
});

describe("api/testvectors/gatewayid.json", () => {
  it.each(vectors.keys.map((v) => [v.name, v] as const))("key %s: gid and fingerprint", async (_, v) => {
    const gid = await sha256(hex(v.identity_pub));
    expect(toHex(gid)).toBe(v.gid);
    expect(fingerprint(gid)).toBe(v.fingerprint);
  });

  it.each(vectors.bindings.map((v) => [v.name, v] as const))("binding %s", async (_, v) => {
    const ok = await verifyBinding(v).then(() => true, () => false);
    expect(ok).toBe(v.valid);
  });

  it.each(vectors.chains.map((v) => [v.name, v] as const))("chain %s", async (_, v) => {
    const ok = await verifyChain(v).then(() => true, () => false);
    expect(ok).toBe(v.valid);
  });
});
