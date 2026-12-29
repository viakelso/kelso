import { describe, expect, it } from "vitest";

import { encode } from "../src/b64url";
import { brokerIDFromKey, BrokerKeyError, sealingKeyMessage, verifySealTarget } from "../src/brokerkey";
import { b64u, type GoVectors, hex, type SASVectors, testvector, toHex, vector } from "./helpers";

const go = vector<GoVectors>("go-crosscheck.json").broker;
const target = { broker: go.broker, identity_pub: go.identity_pub, sealing_pub: go.sealing_pub, sealing_pub_sig: go.sealing_pub_sig };

const sas = testvector<SASVectors>("sas.json");

describe("api/testvectors/sas.json (pkg/sas)", () => {
  it.each(sas.vectors.map((v) => [v.name, v] as const))("%s: the message matches and the seal target verifies", async (_, v) => {
    expect(toHex(sealingKeyMessage(hex(v.sealing_pub)))).toBe(v.sealing_key_message);
    const t = { broker: await brokerIDFromKey(hex(v.identity_pub)), identity_pub: encode(hex(v.identity_pub)), sealing_pub: encode(hex(v.sealing_pub)), sealing_pub_sig: encode(hex(v.sealing_pub_sig)) };
    expect(toHex(await verifySealTarget(t))).toBe(v.sealing_pub);
    const forged = hex(v.sealing_pub_sig);
    forged[0]! ^= 1;
    await expect(verifySealTarget({ ...t, sealing_pub_sig: encode(forged) })).rejects.toBeInstanceOf(BrokerKeyError);
  });
});

describe("seal target checks", () => {
  it("derives the broker id like ids.BrokerIDFromKey", async () => {
    expect(await brokerIDFromKey(b64u(go.identity_pub))).toBe(go.broker);
  });

  it("builds the message like pkg/sas.SealingKeyMessage", () => {
    expect(sealingKeyMessage(b64u(go.sealing_pub))).toEqual(b64u(go.sealing_key_message));
  });

  it("accepts a consistent target and returns the sealing key", async () => {
    expect(await verifySealTarget(target)).toEqual(b64u(go.sealing_pub));
  });

  it.each([
    ["another broker id", { ...target, broker: "brk_aaaaaaaaaaaaaaaaaaaaaaaaaa" }],
    ["a sealing key the identity key didn't sign", { ...target, sealing_pub: encode(new Uint8Array(32).fill(9)) }],
    ["a forged signature", { ...target, sealing_pub_sig: encode(new Uint8Array(64)) }],
    ["a short key", { ...target, identity_pub: encode(new Uint8Array(31)) }],
    ["malformed base64url", { ...target, sealing_pub: "***" }],
  ])("refuses %s", async (_, t) => {
    await expect(verifySealTarget(t)).rejects.toBeInstanceOf(BrokerKeyError);
  });
});
