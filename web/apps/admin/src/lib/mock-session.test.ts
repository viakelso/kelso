// The mock gateway (mock/world.ts) when a session ends while one of its requests is being answered.
import { getResponse } from "msw";
import { expect, it } from "vitest";

import { dpop } from "@kelso/sdk-ts";

import { handlers, World } from "../../mock/world";

const origin = "http://localhost:4173";

it.each(["/v1/me", "/v1/connections"])("%s: a session that ends while the proof is checked gets a 401, not a 500", async (path) => {
  const w = new World(origin);
  const hs = handlers(w);
  const key = await dpop.createDPoPKey();
  w.sessions.set("s", { user: w.user, jkt: await dpop.thumbprint(key.jwk), created: Date.now() });
  const get = async (nonce?: string) => {
    const proof = await dpop.proof(key, { method: "GET", url: origin + path, nonce });
    return (await getResponse(hs, new Request(origin + path, { headers: { Cookie: "__Host-kelso_session=s", DPoP: proof } })))!;
  };
  const nonce = (await get()).headers.get("DPoP-Nonce")!;
  expect((await get(nonce)).status).toBe(200);

  // The proof's jti is kept after the session was looked up and before the answer is made.
  const add = w.jtis.add.bind(w.jtis);
  w.jtis.add = (jti) => {
    w.sessions.clear();
    return add(jti);
  };
  expect((await get(nonce)).status).toBe(401);
});
