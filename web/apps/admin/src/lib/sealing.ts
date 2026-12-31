import { ApiError, b64url, brokerkey, hpke, type Schemas } from "@kelso/sdk-ts";

import type { useSession } from "./session";

export interface Sealing {
  target: Schemas["SealTarget"];
  pk: Uint8Array<ArrayBuffer>;
}

type API = Pick<ReturnType<typeof useSession>["api"], "getSealTarget" | "putConnectionCredential">;

/** sealTarget fetches the broker key a credential is sealed to and checks it is this connection's broker's (06). */
export async function sealTarget(api: API, con: string, slot: string): Promise<Sealing> {
  const target = await api.getSealTarget(con, slot);
  if (target.connection !== con) throw new Error("The seal target names another connection.");
  if (target.suite !== hpke.suiteName) throw new Error("The broker uses an HPKE suite this page doesn't know.");
  return { target, pk: await brokerkey.verifySealTarget(target) };
}

/**
 * putSealed seals bytes and stores them. The broker's number in the seal is good for a few minutes, so the target is fetched
 * again now that the credential is typed; everything else in it must be what the form showed. If the number ended all the
 * same, it seals and asks for the confirmation once more: that is for the sealed bytes, so the first doesn't count for these.
 * It clears bytes, as soon as they are sealed for the last time.
 */
export async function putSealed(
  api: API,
  shown: Sealing,
  x: {
    slot: string;
    op: "put" | "rotate";
    bytes: Uint8Array<ArrayBuffer>;
    changed: string;
    seal: (now: Sealing, number: Uint8Array<ArrayBuffer>) => Promise<Uint8Array<ArrayBuffer>>;
    confirm: (again: boolean) => Parameters<API["putConnectionCredential"]>[2];
  },
): Promise<Schemas["CredentialMetadata"]> {
  const fixed = (t: Schemas["SealTarget"]) => JSON.stringify(Object.entries({ ...t, number: "" }).sort(([a], [b]) => (a < b ? -1 : 1)));
  const once = async (again: boolean) => {
    const now = await sealTarget(api, shown.target.connection, x.slot);
    if (fixed(now.target) !== fixed(shown.target)) throw new Error(x.changed);
    const { broker, connection, number } = now.target;
    const sealed = b64url.encode(await x.seal(now, b64url.decode(number)));
    if (again) x.bytes.fill(0);
    return api.putConnectionCredential(connection, { broker, slot: x.slot, op: x.op, sealed, number }, x.confirm(again));
  };
  try {
    return await once(false).catch((e: unknown) => {
      if (e instanceof ApiError && e.problem?.refusal === "entry_ended") return once(true);
      throw e;
    });
  } finally {
    x.bytes.fill(0);
  }
}
