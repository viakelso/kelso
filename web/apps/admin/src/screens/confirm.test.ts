// The confirmation engine of screens/confirm.tsx without a browser: how a page waits for its provider's
// answer, when the method notice shows, and the parts of the settings page that read the gateway's answers.
import { type Api, ApiError } from "@kelso/sdk-ts";
import { StepUpCancelled } from "@kelso/ui";
import { describe, expect, it, vi } from "vitest";

import { ConfirmEnded, ConfirmFailed, failureText, failureWords, isReturnMessage, mayContinueInTab, noticeDays, noticeOf, resumeKey, resumeMaxAgeMs, returnTo, saveResume, statementChallenge, takeResume, waitForConfirmation } from "./confirm";
import { ackPhrase, heldReasons, hostsOf, settingName, tradeOffs } from "./settings-identity";
import { leaveTo } from "../lib/session";
import { announce } from "./upstream-return";
import { backTo, challengeOf } from "./upstream-failed";

type Status = "pending" | "upstream_ok" | "confirmed" | "denied" | "expired";

/** fakeApi answers the poll with the statuses given, then the last one forever. */
function fakeApi(statuses: (Status | Error)[]) {
  const calls: string[] = [];
  const getConfirmation = vi.fn(async (id: string) => {
    calls.push(id);
    const s = statuses.length > 1 ? statuses.shift()! : statuses[0]!;
    if (s instanceof Error) throw s;
    return { challenge_id: id, status: s, method: "upstream" as const, expires_at: "2026-12-14T10:05:00Z" };
  });
  const api = { background: { getConfirmation } } as unknown as Api;
  return { api, calls };
}

/** A same-origin channel and window the test posts to. */
function wakers() {
  const channel = new EventTarget() as EventTarget & { close: () => void; post: (d: unknown) => void };
  channel.close = () => undefined;
  channel.post = (d) => channel.dispatchEvent(new MessageEvent("message", { data: d }));
  const win = new EventTarget() as EventTarget & { location: { origin: string } };
  win.location = { origin: "https://kelso.example" };
  return { channel, win, w: { channel: () => channel as unknown as BroadcastChannel, window: win as unknown as Window, origin: "https://kelso.example" } };
}

describe("waitForConfirmation", () => {
  it("answers once the challenge is no longer pending", async () => {
    const { api, calls } = fakeApi(["pending", "pending", "confirmed"]);
    const st = await waitForConfirmation(api, "cch_a", new AbortController().signal, wakers().w, 1);
    expect(st.status).toBe("confirmed");
    expect(calls).toEqual(["cch_a", "cch_a", "cch_a"]);
  });

  it("a floor action's first half answers upstream_ok", async () => {
    const { api } = fakeApi(["upstream_ok"]);
    expect((await waitForConfirmation(api, "cch_a", new AbortController().signal, wakers().w, 1)).status).toBe("upstream_ok");
  });

  it("the return page's message on the channel asks at once, without waiting for the next tick", async () => {
    const { api, calls } = fakeApi(["pending", "confirmed"]);
    const k = wakers();
    const p = waitForConfirmation(api, "cch_a", new AbortController().signal, k.w, 60_000);
    await vi.waitFor(() => expect(calls).toHaveLength(1));
    k.channel.post({ kelsoConfirm: "cch_other" }); // another tab's challenge: no effect
    k.channel.post({ kelsoConfirm: "cch_a" });
    expect((await p).status).toBe("confirmed");
  });

  it("a message to the window counts only from this origin", async () => {
    const { api, calls } = fakeApi(["pending", "confirmed"]);
    const k = wakers();
    const ctl = new AbortController();
    const p = waitForConfirmation(api, "cch_a", ctl.signal, k.w, 60_000);
    await vi.waitFor(() => expect(calls).toHaveLength(1));
    k.win.dispatchEvent(new MessageEvent("message", { data: { kelsoConfirm: "cch_a" }, origin: "https://evil.example" }));
    await new Promise((r) => setTimeout(r, 20));
    expect(calls).toHaveLength(1);
    k.win.dispatchEvent(new MessageEvent("message", { data: { kelsoConfirm: "cch_a" }, origin: "https://kelso.example" }));
    expect((await p).status).toBe("confirmed");
  });

  it("two challenges wait side by side, each for its own message", async () => {
    const a = fakeApi(["pending", "confirmed"]);
    const b = fakeApi(["pending", "confirmed"]);
    const k = wakers();
    const pa = waitForConfirmation(a.api, "cch_a", new AbortController().signal, k.w, 60_000);
    const pb = waitForConfirmation(b.api, "cch_b", new AbortController().signal, k.w, 60_000);
    await vi.waitFor(() => expect(a.calls.length + b.calls.length).toBe(2));
    k.channel.post({ kelsoConfirm: "cch_b" });
    expect((await pb).status).toBe("confirmed");
    expect(a.calls).toHaveLength(1);
    k.channel.post({ kelsoConfirm: "cch_a" });
    expect((await pa).status).toBe("confirmed");
  });

  it("the failure page's message ends the wait with its reason, without another poll", async () => {
    const { api, calls } = fakeApi(["pending"]);
    const k = wakers();
    const p = waitForConfirmation(api, "cch_a", new AbortController().signal, k.w, 60_000);
    await vi.waitFor(() => expect(calls).toHaveLength(1));
    k.channel.post({ kelsoConfirm: "cch_other", failed: "strength" }); // another challenge's failure: no effect
    k.channel.post({ kelsoConfirm: "cch_a", failed: "strength" });
    await expect(p).rejects.toEqual(new ConfirmFailed("strength"));
    expect(calls).toHaveLength(1);
    expect(((await p.catch((e: unknown) => e)) as Error).message).toContain("security key");
  });

  it("a denied or expired challenge ends the wait", async () => {
    for (const s of ["denied", "expired"] as const) {
      const { api } = fakeApi([s]);
      await expect(waitForConfirmation(api, "cch_a", new AbortController().signal, wakers().w, 1)).rejects.toEqual(new ConfirmEnded(s));
    }
  });

  it("a refusal ends the wait; an unanswered poll is asked again", async () => {
    const refused = new ApiError(404, { type: "t", title: "not found", status: 404, code: "not_found" });
    await expect(waitForConfirmation(fakeApi([refused]).api, "cch_a", new AbortController().signal, wakers().w, 1)).rejects.toBe(refused);
    const { api } = fakeApi([new TypeError("network"), new ApiError(503), "confirmed"]);
    expect((await waitForConfirmation(api, "cch_a", new AbortController().signal, wakers().w, 1)).status).toBe("confirmed");
  });

  it("an abort cancels it", async () => {
    const { api } = fakeApi(["pending"]);
    const ctl = new AbortController();
    const p = waitForConfirmation(api, "cch_a", ctl.signal, wakers().w, 60_000);
    ctl.abort();
    await expect(p).rejects.toBeInstanceOf(StepUpCancelled);
  });
});

describe("the return page", () => {
  it("returns to a path of this origin naming the challenge", () => {
    expect(returnTo("cch_abc")).toBe("/upstream/return?challenge=cch_abc");
  });

  it("names the challenge on the channel, and to the opener only while one exists", () => {
    const sent: unknown[] = [];
    const Original = globalThis.BroadcastChannel;
    globalThis.BroadcastChannel = class {
      postMessage(d: unknown) {
        sent.push(d);
      }
      close() {}
    } as unknown as typeof BroadcastChannel;
    try {
      const opener = { postMessage: vi.fn() };
      const w = { opener, location: { origin: "https://kelso.example" } } as unknown as Window;
      announce("cch_a", w);
      expect(sent).toEqual([{ kelsoConfirm: "cch_a" }]);
      expect(opener.postMessage).toHaveBeenCalledWith({ kelsoConfirm: "cch_a" }, "https://kelso.example");
      announce("cch_b", { opener: null, location: { origin: "https://kelso.example" } } as unknown as Window);
      expect(sent).toHaveLength(2);
    } finally {
      globalThis.BroadcastChannel = Original;
    }
    expect(isReturnMessage({ kelsoConfirm: "cch_a" }, "cch_a")).toBe(true);
    expect(isReturnMessage({ kelsoConfirm: "cch_a" }, "cch_b")).toBe(false);
    expect(isReturnMessage("cch_a", "cch_a")).toBe(false);
  });
});

describe("the failure page", () => {
  it("tells a popup's waiting page by the challenge its return path names, and links back only to this origin", () => {
    expect(challengeOf("/upstream/return?challenge=cch_aaaaaaaaaaaaaaaaaaaaaaaaaa")).toBe("cch_aaaaaaaaaaaaaaaaaaaaaaaaaa");
    expect(challengeOf("/upstream/return?challenge=cch_x&more")).toBe("");
    expect(challengeOf("/connections")).toBe("");
    expect(backTo("/connections?x=1")).toBe("/connections?x=1");
    for (const bad of ["", "//evil.example/", "https://evil.example/", "/\\evil", "/a b", "/upstream/return?challenge=cch_a"]) expect(backTo(bad)).toBe("/");
  });

  it("has words for every kind the gateway sends, and reads an unknown one as a refusal", () => {
    for (const k of ["expired", "other_browser", "provider", "strength", "stale", "not_accepted", "unavailable", "rate_limited", "refused"]) expect(failureWords[k]).toBeTruthy();
    expect(failureText("constructor")).toBe(failureWords.refused);
    expect(failureText("nonsense")).toBe(failureWords.refused);
  });

  it("posts the failure on the channel and to the opener", () => {
    const sent: unknown[] = [];
    const Original = globalThis.BroadcastChannel;
    globalThis.BroadcastChannel = class {
      postMessage(d: unknown) {
        sent.push(d);
      }
      close() {}
    } as unknown as typeof BroadcastChannel;
    try {
      const opener = { postMessage: vi.fn() };
      announce("cch_a", { opener, location: { origin: "https://kelso.example" } } as unknown as Window, "stale");
      expect(sent).toEqual([{ kelsoConfirm: "cch_a", failed: "stale" }]);
      expect(opener.postMessage).toHaveBeenCalledWith({ kelsoConfirm: "cch_a", failed: "stale" }, "https://kelso.example");
    } finally {
      globalThis.BroadcastChannel = Original;
    }
  });
});

describe("the method notice", () => {
  const day = 24 * 60 * 60 * 1000;
  const at = Date.parse("2026-12-01T09:00:00Z");
  it("shows for 7 days after the method changed, then not", () => {
    const me = { confirmation_method: "upstream" as const, confirmation_method_changed_at: "2026-12-01T09:00:00Z" };
    expect(noticeOf(me, at + day)).toEqual({ method: "upstream", since: new Date(at) });
    expect(noticeOf(me, at + noticeDays * day)).not.toBeNull();
    expect(noticeOf(me, at + noticeDays * day + 1)).toBeNull();
    expect(noticeOf({ confirmation_method: "passkey" }, at)).toBeNull();
    expect(noticeOf(null, at)).toBeNull();
  });
});

describe("an approval statement's challenge", () => {
  it("asks for the passkey half over the statement's own options only for a floor action", () => {
    const st = { challenge_id: "cch_s", public_key: { challenge: "abc" }, statement: "", fields: {}, broker: "brk", expires_at: "" };
    expect(statementChallenge({ ...st, method: "upstream" })).toEqual({ id: "cch_s", floor: false });
    expect(statementChallenge({ ...st, method: "upstream", floor: true })).toEqual({ id: "cch_s", floor: true, publicKey: { challenge: "abc" } });
  });
});

describe("the settings page", () => {
  it("names every trade-off of ADR-0027 §6 by a stable key, the floor passkey choice among them", () => {
    expect(tradeOffs.map((t) => t.key)).toEqual(["provider_acts_as_user", "phishing", "provider_page", "quorum", "silent_sso", "outage", "evidence", "floor_choice"]);
    expect(ackPhrase).toBe("accept password-only sign-ins");
  });

  it("reads the hosts a changed discovery document names", () => {
    const e = new ApiError(409, { type: "t", title: "t", status: 409, code: "upstream_hosts_changed", detail: "the discovery document names hosts that aren't pinned; accept them with accept_hosts: idp.example, keys.idp.example" });
    expect(hostsOf(e)).toEqual(["idp.example", "keys.idp.example"]);
    expect(hostsOf(new ApiError(409, { type: "t", title: "t", status: 409, code: "conflict" }))).toBeNull();
  });
});

describe("a full-page round trip", () => {
  const store = () => {
    const m = new Map<string, string>();
    return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k), m };
  };
  const entry = { id: "cch_a", path: "/account", floor: false, at: Date.parse("2026-12-14T10:00:00Z"), change: { title: "Unlink", lines: [] } };

  it("is resumed once, on the page it started from, while its challenge can still be confirmed", () => {
    const s = store();
    saveResume(s, entry);
    expect(takeResume(s, "/account", entry.at + 1000)).toEqual(entry);
    expect(takeResume(s, "/account", entry.at + 1000)).toBeNull();
  });

  it("is dropped on another page, once too old, or when unreadable", () => {
    const s = store();
    saveResume(s, entry);
    expect(takeResume(s, "/approvals", entry.at)).toBeNull();
    expect(s.m.size).toBe(0);
    saveResume(s, entry);
    expect(takeResume(s, "/account", entry.at + resumeMaxAgeMs + 1)).toBeNull();
    s.setItem(resumeKey, "{");
    expect(takeResume(s, "/account", entry.at)).toBeNull();
    s.setItem(resumeKey, JSON.stringify({ ...entry, id: "not-a-challenge" }));
    expect(takeResume(s, "/account", entry.at)).toBeNull();
  });
});

describe("which provider changes wait for a second owner or admin", () => {
  const cur = { issuer: "https://idp.example", client_id: "kelso", client_auth: "client_secret_basic" as const, acr_any: [] as string[], amr_any: ["mfa"], skew_seconds: 60 };
  const next = { ...cur, skew_seconds: 60, allow_private_network: false, signin_prompt_login: true, recheck_interval_seconds: 3600, offline_access: false, reauth_interval_seconds: 3600 };
  it("names an addition, a new issuer or client, and what weakens the proof, as the gateway does", () => {
    expect(heldReasons(undefined, next)).toEqual(["create"]);
    expect(heldReasons(cur, next)).toEqual([]);
    expect(heldReasons(cur, { ...next, issuer: "https://other.example", client_id: "x", client_auth: "private_key_jwt" })).toEqual(["issuer", "client_id", "client_auth"]);
    expect(heldReasons(cur, { ...next, amr_any: ["mfa", "pwd"] })).toEqual(["amr_any"]);
    expect(heldReasons(cur, { ...next, amr_any: [] })).toEqual(["amr_any"]);
    expect(heldReasons(cur, { ...next, amr_any: ["mfa"], acr_any: ["any"] })).toEqual([]); // nothing was required of acr
    expect(heldReasons(cur, { ...next, skew_seconds: 61 })).toEqual(["skew_seconds"]);
    expect(heldReasons(cur, next, ["idp.example", "login.idp.example"])).toEqual(["accept_hosts"]);
  });
});

describe("where the page sends the browser at the provider", () => {
  it("is an https address, or http only on this machine's loopback (development and the tests' provider)", () => {
    expect(leaveTo("https://idp.example/authorize?x=1")).toBe("https://idp.example/authorize?x=1");
    expect(leaveTo("http://127.0.0.1:4000/authorize")).toBe("http://127.0.0.1:4000/authorize");
    expect(leaveTo("http://localhost:4000/end")).toBe("http://localhost:4000/end");
    expect(leaveTo("http://[::1]:4000/end")).toBe("http://[::1]:4000/end");
    expect(leaveTo("http://idp.example/authorize")).toBeUndefined();
    expect(leaveTo("javascript:alert(1)")).toBeUndefined();
    expect(leaveTo("data:text/html,x")).toBeUndefined();
    expect(leaveTo(undefined)).toBeUndefined();
  });
});

describe("a request kept across a round trip", () => {
  const t = (method: string, route: string, body: unknown = null) => ({ workspace: "wsp_x", method, route, params: {}, body: body as never, expected_version: null });
  it("is one of the listed routes, with only its listed body fields", () => {
    expect(mayContinueInTab(t("DELETE", "/v1/me/identities/{identity}"))).toBe(true);
    expect(mayContinueInTab(t("PUT", "/v1/admin/settings/confirmations", { method: "upstream", floor_passkey: true, allow_password_only: false }))).toBe(true);
    expect(mayContinueInTab(t("PUT", "/v1/admin/identity-providers/{idp}", { display_name: "Acme", issuer: "https://idp.example", allow_private_network: false }))).toBe(true);
    expect(mayContinueInTab(t("PUT", "/v1/admin/identity-providers/{idp}", { display_name: "Acme", events_jwt: true, events_subject: "/aggregateID" }))).toBe(true);
  });

  it("isn't any other route, nor a listed route with a field it doesn't list, however that field is named", () => {
    expect(mayContinueInTab(t("PUT", "/v1/admin/recovery-key", { public_key: "x" }))).toBe(false);
    expect(mayContinueInTab(t("PUT", "/v1/me/notifications", { webhook: "https://x" }))).toBe(false);
    expect(mayContinueInTab(t("PUT", "/v1/admin/identity-providers/{idp}", { display_name: "Acme", client_secret: "s" }))).toBe(false);
    expect(mayContinueInTab(t("PUT", "/v1/admin/identity-providers/{idp}", { display_name: "Acme", events_secret: "s" }))).toBe(false);
    // A field added to the API later is refused until it is listed, whatever its name says.
    expect(mayContinueInTab(t("PUT", "/v1/admin/identity-providers/{idp}", { display_name: "Acme", signing_material: "s" }))).toBe(false);
    expect(mayContinueInTab(t("DELETE", "/v1/me/identities/{identity}", { anything: 1 }))).toBe(false);
    expect(mayContinueInTab(t("PUT", "/v1/admin/settings/confirmations", ["method"]))).toBe(false);
  });

  it("keeps the request's Idempotency-Key in the record, and the record is refused without its target", () => {
    const s = new Map<string, string>();
    const store = { getItem: (k: string) => s.get(k) ?? null, setItem: (k: string, v: string) => void s.set(k, v), removeItem: (k: string) => void s.delete(k) };
    const target = t("POST", "/v1/admin/identity-providers", { issuer: "https://idp.example" });
    const r = { id: "cch_a", path: "/settings/identity", floor: false, at: 1000, change: { title: "Add", lines: [] }, replay: { target, idempotencyKey: "idem-1" } };
    saveResume(store, r);
    expect(takeResume(store, "/settings/identity", 1000)?.replay).toEqual({ target, idempotencyKey: "idem-1" });
    store.setItem(resumeKey, JSON.stringify({ ...r, replay: target })); // the shape before the key was kept
    expect(takeResume(store, "/settings/identity", 1000)).toBeNull();
  });
});

describe("settingName", () => {
  it("names the three confirmation settings, per_person by default", () => {
    expect(settingName("passkey")).toBe("passkey");
    expect(settingName("upstream")).toBe("identity provider");
    expect(settingName("per_person")).toBe("each person's strongest");
    expect(settingName(undefined)).toBe("each person's strongest");
  });
});
