// The client's part of confirmations in either method (ADR-0027) and the Kelso-Request
// header the gateway asks of web-session requests with a body.
import { describe, expect, it, vi } from "vitest";

import { Api } from "../src/api";
import { Client, requestHeader, requestHeaderValue, requestOf, targetOf } from "../src/client";
import { decode } from "../src/b64url";
import { encodeUpstreamStepUp } from "../src/stepup";

const origin = "https://kelso.example.org";

function recorder(answers: Response[]) {
  const calls: { url: string; init: RequestInit }[] = [];
  const f = vi.fn(async (url: URL | string, init?: RequestInit) => {
    calls.push({ url: String(url), init: init ?? {} });
    return answers.shift() ?? new Response(null, { status: 204 });
  });
  return { calls, fetch: f as unknown as typeof fetch };
}
const json = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status, headers: { "Content-Type": "application/json" } });

describe("Kelso-Request", () => {
  it("is sent on every request that isn't a GET, and never on a GET", async () => {
    const r = recorder([json({ url: "https://idp.example/authorize", expires_at: "2026-12-14T10:00:00Z" }), json({ workspace: "wsp_x" })]);
    const api = new Api(new Client({ origin, fetch: r.fetch }));
    await api.beginUpstream({ purpose: "sign_in", return_to: "/" });
    await api.getMe();
    expect(new Headers(r.calls[0]!.init.headers).get(requestHeader)).toBe(requestHeaderValue);
    expect(new Headers(r.calls[1]!.init.headers).has(requestHeader)).toBe(false);
  });
});

describe("held answers", () => {
  it("a 202 is told apart from a 200: the approval that holds the change", async () => {
    const held = { id: "apr_1", status: "pending", op: "kelso.settings.confirmations@1" };
    const r = recorder([json(held, 202), json({ method: "passkey", floor_passkey: false, allow_password_only: false })]);
    const api = new Api(new Client({ origin, fetch: r.fetch, workspace: () => "wsp_x" }));
    const signer = async () => "header";
    const a = await api.putConfirmationSettings({ method: "upstream", floor_passkey: true, allow_password_only: false }, signer);
    expect(a).toEqual({ held: held });
    const b = await api.putConfirmationSettings({ method: "passkey", floor_passkey: false, allow_password_only: false }, signer);
    expect(b).toEqual({ settings: { method: "passkey", floor_passkey: false, allow_password_only: false } });
  });

  it("passkey options held for a second owner or admin answer the approval", async () => {
    const held = { id: "apr_2", status: "pending", op: "kelso.passkey.enrol@1" };
    const r = recorder([json(held, 202)]);
    const api = new Api(new Client({ origin, fetch: r.fetch }));
    expect(await api.addPasskeyOptions()).toEqual({ held });
  });

  it("an addition of the provider held for a second owner or admin answers the approval", async () => {
    const held = { id: "apr_3", status: "pending", op: "kelso.settings.idp@1" };
    const r = recorder([json(held, 202), json({ id: "idp_a" }, 201)]);
    const api = new Api(new Client({ origin, fetch: r.fetch, workspace: () => "wsp_x" }));
    const body = { issuer: "https://idp.example", client_id: "k", client_auth: "private_key_jwt" as const, skew_seconds: 60, allow_private_network: false, signin_prompt_login: true, recheck_interval_seconds: 3600, offline_access: false, reauth_interval_seconds: 3600 };
    expect(await api.createIdentityProvider(body, "key", async () => "h")).toEqual({ held });
    expect(await api.createIdentityProvider(body, "key2", async () => "h")).toEqual({ provider: { id: "idp_a" } });
  });
});

describe("the upstream step-up", () => {
  it("is base64url of {challenge_id, method: upstream} and nothing else", () => {
    const h = encodeUpstreamStepUp("cch_abc");
    expect(JSON.parse(new TextDecoder().decode(decode(h)))).toEqual({ challenge_id: "cch_abc", method: "upstream" });
  });
});

describe("requestOf", () => {
  it("gives back the request a step-up target was made from, path parameters apart from the query", async () => {
    const r: import("../src/client").Request = { method: "PUT", route: "/v1/admin/identity-providers/{idp}", params: { idp: "idp_a" }, query: { locale: "de", n: 3 }, body: { a: 1 }, ifMatch: '"v2"' };
    const target = targetOf(r, "wsp_x");
    const back = requestOf(target);
    expect(back).toEqual({ method: "PUT", route: "/v1/admin/identity-providers/{idp}", params: { idp: "idp_a" }, query: { locale: "de", n: "3" }, body: { a: 1 }, ifMatch: '"v2"' });
    // The same target again: the step-up the gateway checks binds the same hash.
    expect(targetOf(back, "wsp_x")).toEqual(target);
    expect(requestOf({ ...target, body: null, expected_version: null })).not.toHaveProperty("ifMatch");
  });

  it("refuses a method a request can't have", () => {
    expect(() => requestOf({ workspace: "wsp_x", method: "TRACE", route: "/v1/me", params: {}, body: null, expected_version: null })).toThrow();
  });
});

describe("a request kept for a round trip keeps its Idempotency-Key", () => {
  it("the signer is told the request's Idempotency-Key, and requestOf puts it back", async () => {
    const r = recorder([json({ id: "idp_a" }, 201)]);
    const api = new Api(new Client({ origin, fetch: r.fetch, workspace: () => "wsp_x" }));
    const seen: unknown[] = [];
    const signer = async (_t: unknown, info?: unknown) => {
      seen.push(info);
      return "header";
    };
    const body = { issuer: "https://idp.example", client_id: "k", client_auth: "private_key_jwt" as const, skew_seconds: 60, allow_private_network: false, signin_prompt_login: true, recheck_interval_seconds: 3600, offline_access: false, reauth_interval_seconds: 3600 };
    await api.createIdentityProvider(body, "idem-1", signer);
    expect(seen).toEqual([{ idempotencyKey: "idem-1" }]);
    const t = targetOf({ method: "POST", route: "/v1/admin/identity-providers", body }, "wsp_x");
    expect(requestOf(t, { idempotencyKey: "idem-1" })).toMatchObject({ method: "POST", route: "/v1/admin/identity-providers", idempotencyKey: "idem-1" });
    expect(requestOf(t)).not.toHaveProperty("idempotencyKey");
  });
});
