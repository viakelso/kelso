import { dpop, keystore, type Schemas } from "@kelso/sdk-ts";
import { describe, expect, it } from "vitest";

import { Core, deadlineOf, defaultIdleMs, signInReturn } from "./session";

const me = (o: Partial<Schemas["Me"]> = {}): Schemas["Me"] => ({ workspace: "wsp_a", principal: "usr_a", kind: "user", level: "standard", scopes: [], roles: [], use: "without_agent", ...o });
const noCeremonies = { get: () => Promise.reject(new Error("no")), create: () => Promise.reject(new Error("no")) };

function fetcher(status: number, body: unknown = {}) {
  const seen: Request[] = [];
  const f = (input: RequestInfo | URL, init?: RequestInit) => {
    seen.push(new Request(input, init));
    const ctype = status < 300 ? "application/json" : "application/problem+json";
    return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": ctype } }));
  };
  return { f: f as typeof fetch, seen };
}

describe("the way back from a sign-in at the provider", () => {
  it("is the page asked for, or home where the gateway wouldn't take it", () => {
    expect(signInReturn({ pathname: "/connections/new", search: "?app=app_x&connector=github" })).toBe("/connections/new?app=app_x&connector=github");
    expect(signInReturn({ pathname: "/", search: "" })).toBe("/");
    expect(signInReturn({ pathname: "/enrol", search: "" })).toBe("/");
    expect(signInReturn({ pathname: "//evil.example", search: "" })).toBe("/");
    expect(signInReturn({ pathname: "/a", search: "?x=\\" })).toBe("/");
    expect(signInReturn({ pathname: "/a", search: "?".padEnd(511, "x") })).toBe("/");
    expect(signInReturn({ pathname: "/a", search: "?".padEnd(510, "x") })).toHaveLength(512);
  });
});

describe("web session", () => {
  it.each(["none", "503", "network"])("keeps a successful sign-in or enrolment when the session read fails: %s", async (failure) => {
    const bytes = new ArrayBuffer(0);
    const credential = {
      id: "credential", type: "public-key", rawId: bytes,
      response: { clientDataJSON: bytes, authenticatorData: bytes, signature: bytes, attestationObject: bytes },
      getClientExtensionResults: () => ({}),
    } as unknown as PublicKeyCredential;
    const ceremonies = { get: async () => credential, create: async () => credential };
    const install = { compose: true, private_ca: true };
    for (const enrol of [false, true]) {
      const seen: Request[] = [];
      let reads = 0;
      const f = (input: RequestInfo | URL, init?: RequestInit) => {
        const r = new Request(input, init);
        seen.push(r);
        if (r.url.endsWith("/v1/me") && reads++ === 0) {
          if (failure === "network") return Promise.reject(new TypeError("offline"));
          if (failure === "503") return Promise.resolve(new Response(JSON.stringify({ code: "internal", status: 503, title: "Unavailable", type: "about:blank" }), { status: 503, headers: { "Content-Type": "application/problem+json" } }));
        }
        const body = r.url.endsWith("/options") ? {
          challenge_id: "challenge", public_key: { challenge: "YQ", user: { id: "YQ", name: "owner", displayName: "Owner" }, rp: { name: "kelso" }, pubKeyCredParams: [] },
        } : r.url.endsWith("/v1/me") ? me({ install }) : me();
        return Promise.resolve(new Response(JSON.stringify(body), { headers: { "Content-Type": "application/json" } }));
      };
      const store = keystore.memoryStore();
      const c = new Core("https://gw.example", ceremonies, () => {}, store, f as typeof fetch);
      const result = enrol ? await c.enrol("ENR-MOCK-CODE", "Owner", "laptop") : await c.signIn();
      expect(result.principal).toBe("usr_a");
      expect(store.value).toBeDefined();
      if (failure === "none") expect(result.install).toEqual(install);
      else {
        expect(result.install).toBeUndefined();
        expect((await c.api.background.getMe()).install).toEqual(install);
      }
      expect(seen.filter((r) => r.method === "POST" && !r.url.endsWith("/options"))).toHaveLength(1);
      expect(seen.at(-1)?.url).toBe("https://gw.example/v1/me");
      expect(seen.at(-1)?.headers.get("DPoP")).toMatch(/^ey/);
    }
  });

  it("restores from a stored key and proves possession of it", async () => {
    const store = keystore.memoryStore();
    const key = await dpop.createDPoPKey();
    await store.save(key);
    const { f, seen } = fetcher(200, me({ session_idle_timeout: 7200 }));
    const c = new Core("https://gw.example", noCeremonies, () => {}, store, f);
    expect((await c.restore())?.principal).toBe("usr_a");
    expect(seen[0]!.url).toBe("https://gw.example/v1/me");
    expect(seen[0]!.headers.get("DPoP")).toMatch(/^ey/);
    expect(store.value).toBe(key);
  });

  it("deletes the stored key when the session is over", async () => {
    const store = keystore.memoryStore();
    await store.save(await dpop.createDPoPKey());
    const { f } = fetcher(401, { code: "unauthenticated", status: 401, title: "x", type: "x" });
    const c = new Core("https://gw.example", noCeremonies, () => {}, store, f);
    expect(await c.restore()).toBeNull();
    expect(store.value).toBeUndefined();
  });

  it("an ended session leaves a newer key another tab stored alone", async () => {
    const store = keystore.memoryStore();
    const old = await dpop.createDPoPKey();
    await store.save(old);
    const { f } = fetcher(401, { code: "unauthenticated", status: 401, title: "x", type: "x" });
    const c = new Core("https://gw.example", noCeremonies, () => {}, store, f);
    // This tab restores the old key; meanwhile another tab signs in and stores its own.
    const load = store.load.bind(store);
    store.load = async () => {
      const k = await load();
      await store.save(newer);
      return k;
    };
    const newer = await dpop.createDPoPKey();
    expect(c.keyId()).toBeUndefined();
    expect(await c.restore()).toBeNull();
    expect(store.value).toBe(newer);
    expect(c.keyId()).toBeUndefined();
  });

  it("keeps the stored key when the gateway is unreachable", async () => {
    const store = keystore.memoryStore();
    const key = await dpop.createDPoPKey();
    await store.save(key);
    const c = new Core("https://gw.example", noCeremonies, () => {}, store, (() => Promise.reject(new TypeError("offline"))) as typeof fetch);
    expect(await c.restore()).toBeNull();
    expect(store.value).toBe(key);
  });

  it("sign-out says whether the gateway confirmed it, and leaves the key to forget", async () => {
    const answers: [typeof fetch, boolean][] = [
      [(() => Promise.resolve(new Response(null, { status: 204 }))) as typeof fetch, true],
      [fetcher(401, { code: "unauthenticated", status: 401, title: "x", type: "x" }).f, true],
      [fetcher(401, { code: "invalid_dpop", status: 401, title: "x", type: "x" }).f, false],
      [fetcher(503, { code: "internal", status: 503, title: "x", type: "x" }).f, false],
      [(() => Promise.reject(new TypeError("offline"))) as typeof fetch, false],
    ];
    for (const [f, confirmed] of answers) {
      const store = keystore.memoryStore();
      const key = await dpop.createDPoPKey();
      await store.save(key);
      let answer = fetcher(200, me()).f;
      const c = new Core("https://gw.example", noCeremonies, () => {}, store, ((i: RequestInfo | URL, n?: RequestInit) => answer(i, n)) as typeof fetch);
      await c.restore();
      answer = f;
      expect((await c.signOut(false)).confirmed).toBe(confirmed);
      expect(store.value).toBe(key);
      await c.forget();
      expect(store.value).toBeUndefined();
      await expect(c.api.getMe()).rejects.toThrow(/no session key/);
    }
  });

  it("without a stored key nothing is called", async () => {
    const { f, seen } = fetcher(200, me());
    const c = new Core("https://gw.example", noCeremonies, () => {}, keystore.memoryStore(), f);
    expect(await c.restore()).toBeNull();
    expect(seen).toHaveLength(0);
  });

  it("the deadline is the later of local and reported idle expiry, capped by the absolute expiry", () => {
    expect(deadlineOf(null, 0)).toBeNull();
    expect(deadlineOf(me(), 1000)).toBe(1000 + defaultIdleMs);
    expect(deadlineOf(me({ session_idle_timeout: 60 }), 1000)).toBe(61_000);
    const reported = new Date(10_000_000).toISOString();
    expect(deadlineOf(me({ session_idle_timeout: 60, session_idle_expires_at: reported }), 1000)).toBe(10_000_000);
    expect(deadlineOf(me({ session_idle_timeout: 60, session_expires_at: new Date(30_000).toISOString() }), 1000)).toBe(30_000);
  });
});
