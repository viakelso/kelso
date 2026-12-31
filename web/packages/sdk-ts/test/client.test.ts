import { describe, expect, it, vi } from "vitest";

import { Api } from "../src/api";
import { ApiError, Client, NoKeyError, pathOf, targetOf } from "../src/client";
import { createDPoPKey } from "../src/dpop";
import { requestHash } from "../src/stepup";

const origin = "https://kelso.example.org";

function recorder(answers: Response[]) {
  const calls: { url: string; init: RequestInit }[] = [];
  const f = vi.fn(async (url: URL | string, init?: RequestInit) => {
    calls.push({ url: String(url), init: init ?? {} });
    return answers.shift() ?? new Response(null, { status: 204 });
  });
  return { calls, fetch: f as unknown as typeof fetch };
}

const json = (v: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(v), { status, headers: { "Content-Type": "application/json", ...headers } });

describe("client", () => {
  it("sends the CSRF header, JSON content type on body-less writes, and a DPoP proof", async () => {
    const key = await createDPoPKey();
    const r = recorder([json({ id: "con_1" })]);
    const api = new Api(new Client({ origin, fetch: r.fetch, dpopKey: () => key }));
    await api.disableConnection("con_1");
    const h = new Headers(r.calls[0]!.init.headers);
    expect(r.calls[0]!.url).toBe(`${origin}/v1/admin/connections/con_1/disable`);
    expect(h.get("Kelso-Client")).toBe("web-admin");
    expect(h.get("Content-Type")).toBe("application/json");
    expect(h.get("DPoP")?.split(".")).toHaveLength(3);
    expect(r.calls[0]!.init).toMatchObject({ method: "POST", credentials: "same-origin", cache: "no-store", redirect: "error" });
    expect(r.calls[0]!.init.body).toBeUndefined();
  });

  it("background calls are marked and reported as background; user calls are not", async () => {
    const r = recorder([json({ items: [], complete: true }), json({ items: [], complete: true })]);
    const seen: boolean[] = [];
    const api = new Api(new Client({ origin, fetch: r.fetch, onAnswer: (_, { background }) => seen.push(background) }));
    await api.background.listApprovals({});
    await api.listApprovals({});
    expect(new Headers(r.calls[0]!.init.headers).get("Kelso-Background")).toBe("1");
    expect(new Headers(r.calls[1]!.init.headers).has("Kelso-Background")).toBe(false);
    expect(seen).toEqual([true, false]);
    expect(api.background.background).toBe(api.background);
  });

  it("GET requests carry no content type", async () => {
    const r = recorder([json({ items: [], complete: true })]);
    await new Api(new Client({ origin, fetch: r.fetch })).listApprovals({ status: ["pending", "approved"] });
    const h = new Headers(r.calls[0]!.init.headers);
    expect(h.has("Content-Type")).toBe(false);
    expect(r.calls[0]!.url).toBe(`${origin}/v1/approvals?status=pending%2Capproved`);
  });

  it("retries once with the server's DPoP nonce", async () => {
    const key = await createDPoPKey();
    const r = recorder([
      json({ type: "x", title: "t", status: 401, code: "invalid_dpop" }, 401, { "DPoP-Nonce": "n-42", "WWW-Authenticate": 'DPoP error="use_dpop_nonce"' }),
      json({ workspace: "wsp_1" }),
    ]);
    const me = await new Api(new Client({ origin, fetch: r.fetch, dpopKey: () => key })).getMe();
    expect(me).toEqual({ workspace: "wsp_1" });
    expect(r.calls).toHaveLength(2);
    const second = new Headers(r.calls[1]!.init.headers).get("DPoP")!;
    const claims = JSON.parse(Buffer.from(second.split(".")[1]!, "base64url").toString()) as { nonce: string };
    expect(claims.nonce).toBe("n-42");
  });

  it("a client with a session key sends nothing once the key is gone", async () => {
    let key: Awaited<ReturnType<typeof createDPoPKey>> | undefined = await createDPoPKey();
    const r = recorder([json({ workspace: "wsp_1" })]);
    const api = new Api(new Client({ origin, fetch: r.fetch, dpopKey: () => key }));
    await api.getMe();
    key = undefined;
    await expect(api.getMe()).rejects.toBeInstanceOf(NoKeyError);
    expect(r.calls).toHaveLength(1);
  });

  it("turns problems into ApiError with the code", async () => {
    const r = recorder([new Response(JSON.stringify({ type: "https://viakelso.com/errors/step_up_required", title: "Passkey confirmation required", status: 401, code: "step_up_required" }), { status: 401, headers: { "Content-Type": "application/problem+json" } })]);
    const err = await new Api(new Client({ origin, fetch: r.fetch })).getMe().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).code).toBe("step_up_required");
    expect((err as ApiError).status).toBe(401);
  });

  it("a step-up signs exactly the request it is sent with", async () => {
    const r = recorder([json({ slot: "token" })]);
    const seen: string[] = [];
    const api = new Api(new Client({ origin, fetch: r.fetch, workspace: () => "wsp_1" }));
    await api.putConnectionCredential("con_1", { broker: "brk_1", slot: "token", op: "put", sealed: "AAEC", number: "AA" }, async (t) => {
      seen.push(await requestHash(t));
      return "HEADER";
    });
    const call = r.calls[0]!;
    expect(new Headers(call.init.headers).get("Kelso-Step-Up")).toBe("HEADER");
    const sent = targetOf({ method: "POST", route: "/v1/admin/connections/{connection}/credentials", params: { connection: "con_1" }, body: JSON.parse(call.init.body as string) }, "wsp_1");
    expect(sent.workspace).toBe("wsp_1");
    expect(seen).toEqual([await requestHash(sent)]);
  });

  it("an app change is a PATCH with If-Match, stepped up only when a signer is given", async () => {
    const r = recorder([json({ id: "app_1" }), json({ id: "app_1" })]);
    const targets: string[] = [];
    const api = new Api(new Client({ origin, fetch: r.fetch, workspace: () => "wsp_1" }));
    await api.updateApp("app_1", { automation: "interactive" }, '"3"', async (t) => {
      targets.push(`${t.method} ${t.route} ${t.expected_version} ${JSON.stringify(t.body)}`);
      return "HEADER";
    });
    await api.updateApp("app_1", { automation: "automated" }, undefined);
    const [a, b] = r.calls;
    expect(a!.init.method).toBe("PATCH");
    expect(a!.url).toBe(`${origin}/v1/admin/apps/app_1`);
    expect(new Headers(a!.init.headers).get("If-Match")).toBe('"3"');
    expect(new Headers(a!.init.headers).get("Content-Type")).toBe("application/json");
    expect(targets).toEqual(['PATCH /v1/admin/apps/{app} "3" {"automation":"interactive"}']);
    expect(new Headers(b!.init.headers).has("Kelso-Step-Up")).toBe(false);
    expect(new Headers(b!.init.headers).has("If-Match")).toBe(false);
  });

  it("If-Match becomes expected_version", () => {
    expect(targetOf({ method: "POST", route: "/r", ifMatch: '"7"' }, "wsp_1").expected_version).toBe('"7"');
  });

  it("a step-up without the session's workspace is refused before anything is sent", async () => {
    const r = recorder([json({})]);
    const api = new Api(new Client({ origin, fetch: r.fetch }));
    await expect(api.updateApp("app_1", { automation: "interactive" }, '"3"', async () => "HEADER")).rejects.toThrow(/workspace/);
    expect(r.calls).toHaveLength(0);
  });

  it("encodes path parameters and refuses dot segments", () => {
    expect(pathOf("/v1/connections/{connection}", { connection: "a/b?c" })).toBe("/v1/connections/a%2Fb%3Fc");
    expect(() => pathOf("/v1/connections/{connection}", { connection: ".." })).toThrow();
    expect(() => pathOf("/v1/connections/{connection}", {})).toThrow();
  });

  it("non-JSON success is an error, not a silent value", async () => {
    const r = recorder([new Response("<html>", { status: 200, headers: { "Content-Type": "text/html" } })]);
    await expect(new Api(new Client({ origin, fetch: r.fetch })).getMe()).rejects.toBeInstanceOf(ApiError);
  });
});
