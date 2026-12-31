import { ApiError, b64url, brokerkey, hpke, type Schemas } from "@kelso/sdk-ts";
import { expect, it } from "vitest";

import { putSealed, sealTarget } from "./sealing";

async function target(): Promise<Schemas["SealTarget"]> {
  const id = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const box = (await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
  const raw = async (k: CryptoKey) => new Uint8Array(await crypto.subtle.exportKey("raw", k));
  const [idPub, sealPub] = [await raw(id.publicKey), await raw(box.publicKey)];
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, id.privateKey, brokerkey.sealingKeyMessage(sealPub)));
  return {
    workspace: "wsp_1",
    broker: await brokerkey.brokerIDFromKey(idPub),
    connection: "con_1",
    destination: ["fence default https://api.github.com/"],
    identity_pub: b64url.encode(idPub),
    sealing_pub: b64url.encode(sealPub),
    sealing_pub_sig: b64url.encode(sig),
    join_gid: "",
    join_token_id: "",
    suite: hpke.suiteName,
    number: "",
  };
}

// Only a retry needs the typed credential after it was sealed. While the person confirms for the last time, the page has the
// sealed bytes alone.
it("clears the credential before the last confirmation, and keeps it until then", async () => {
  const t = await target();
  let numbers = 0;
  let confirm = () => {};
  const asked: { again: boolean; cleared: boolean }[] = [];
  const sent: string[] = [];
  const bytes = new Uint8Array([1, 2, 3]);
  const api: Parameters<typeof putSealed>[0] = {
    getSealTarget: () => Promise.resolve({ ...t, number: b64url.encode(new Uint8Array(16).fill(++numbers)) }),
    putConnectionCredential: async (_con, body, stepUp) => {
      await (stepUp as unknown as Promise<void>);
      sent.push(body.sealed);
      if (sent.length === 1) throw new ApiError(502, { type: "about:blank", title: "broker_refused", status: 502, code: "broker_refused", refusal: "entry_ended" });
      return { slot: "default" } as Schemas["CredentialMetadata"];
    },
  };
  const done = putSealed(api, await sealTarget(api, "con_1", "default"), {
    slot: "default",
    op: "put",
    bytes,
    changed: "changed",
    seal: ({ target: x, pk }, number) => hpke.sealCredential(pk, number, x.workspace, x.broker, x.connection, "default", x.destination, bytes),
    confirm: (again) => {
      asked.push({ again, cleared: bytes.every((b) => b === 0) });
      const answer = again ? new Promise<void>((resolve) => (confirm = resolve)) : Promise.resolve();
      return answer as unknown as ReturnType<Parameters<typeof putSealed>[2]["confirm"]>;
    },
  });
  await expect.poll(() => asked).toEqual([
    { again: false, cleared: false },
    { again: true, cleared: true },
  ]);
  confirm();
  await done;
  expect(new Set(sent).size).toBe(2);
});
