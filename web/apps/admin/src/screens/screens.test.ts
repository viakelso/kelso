import { describe, expect, it } from "vitest";

import { returnHref } from "./approvals";
import { entryFields } from "./audit";
import { normaliseSAS } from "./brokers";
import { AccountUnknownWarning, AccountWho, AdminTokenWarning, PersonSharedWarning, appCredentialCommand, checkMargin, checkWait, credentialCommand, httpsOnly, maxCheckTimeout, mcpSlotLine } from "./connections";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { authorizeParams, backTo, initialSession, normaliseCheck, recentDevice, sessionChoices, sessionText } from "./consent";
import { shellSafe } from "../lib/ui";
import { cliCode } from "./cli-code";
import { isLoopback } from "./device";
import { normaliseCode } from "./device";

describe("screen helpers", () => {
  it("mcpSlotLine says what fills an MCP server's slot", () => {
    const now = Date.parse("2026-12-10T22:00:00Z");
    expect(mcpSlotLine({}, "mcp", "en", now)).toBeNull();
    expect(mcpSlotLine({ credentials: [{ slot: "default", kind: "token" }] }, "mcp", "en", now)).toBe("Not signed in: the mcp slot is empty.");
    const signedIn = mcpSlotLine({ credentials: [{ slot: "mcp", kind: "oauth2", stored_at: "2026-12-10T21:00:00Z", expires_at: "2026-12-10T23:00:00Z" }] }, "mcp", "en", now);
    expect(signedIn).toMatch(/^Signed in .+\. Its token is valid until .+; the broker renews it before then\.$/);
    const expired = mcpSlotLine({ credentials: [{ slot: "mcp", kind: "oauth2", stored_at: "2026-12-09T21:00:00Z", expires_at: "2026-12-09T22:00:00Z" }] }, "mcp", "en", now);
    expect(expired).toMatch(/expired .+ and was not renewed: sign in again\.$/);
    expect(mcpSlotLine({ credentials: [{ slot: "mcp", kind: "token", stored_at: "2026-12-10T21:00:00Z" }] }, "mcp", "en", now)).toMatch(/^A token for the server was put in /);
  });
  it("sessionChoices offers 15 min, 1 h and 8 h under the cap, with the asked length", () => {
    expect(sessionChoices({ default_s: 900, max_s: 8 * 3600 })).toEqual([900, 3600, 28800]);
    expect(sessionChoices({ default_s: 900, max_s: 3600, requested_s: 1800 })).toEqual([900, 1800, 3600]);
    expect(sessionChoices({ default_s: 900, max_s: 900 })).toEqual([900]);
    expect(sessionChoices({ default_s: 900, max_s: 4 * 3600 })).toEqual([900, 3600, 14400]);
    expect(sessionChoices({ default_s: 900, max_s: 24 * 3600 })).toEqual([900, 3600, 28800, 86400]);
    // The asked length is preselected on every sign-in, a remote one included.
    expect(initialSession({ default_s: 900, max_s: 28800, requested_s: 3600 })).toBe(3600);
    expect(initialSession({ default_s: 900, max_s: 28800, requested_s: 10800 })).toBe(10800);
    expect(initialSession({ default_s: 900, max_s: 28800 })).toBe(900);
    expect(sessionText(900)).toBe("15 min");
    expect(sessionText(5400)).toBe("1 h 30 min");
    expect(sessionText(28800)).toBe("8 h");
    expect(sessionText(90)).toBe("90 s");
  });
  it("authorizeParams reads kelso_ttl as seconds, and garbage as a length the gateway refuses", () => {
    expect(authorizeParams(new URLSearchParams("kelso_ttl=3600")).kelso_ttl).toBe(3600);
    expect(authorizeParams(new URLSearchParams("kelso_ttl=1h")).kelso_ttl).toBe(0);
    expect(authorizeParams(new URLSearchParams("")).kelso_ttl).toBeUndefined();
  });
  it("normaliseCode upper-cases and drops spaces", () => {
    expect(normaliseCode(" wdjb-mjht ")).toBe("WDJB-MJHT");
  });
  it("normaliseSAS ignores case, spaces and hyphens", () => {
    expect(normaliseSAS("tq4m 7kxr-2pwz")).toBe(normaliseSAS("TQ4M-7KXR-2PWZ"));
    expect(normaliseSAS("TQ4M-7KXR-2PWX")).not.toBe(normaliseSAS("TQ4M-7KXR-2PWZ"));
  });
  it.each(["http://github.com/login", "javascript:alert(1)", "data:text/html,x", "file:///etc/passwd"])("httpsOnly refuses %s", (u) => {
    expect(() => httpsOnly(u)).toThrow();
  });
  it.each(["javascript:alert(1)", "data:text/html,x", "file:///etc/passwd"])("backTo refuses %s", (u) => {
    expect(() => backTo(u)).toThrow();
  });
  it("cliCode joins the code and the state for the terminal", () => {
    const c = "A".repeat(43);
    const st = "b_-".repeat(15);
    expect(cliCode(new URLSearchParams({ code: c, state: st, iss: "https://k.example" }), "https://k.example")).toEqual({ kind: "code", paste: `${c}.${st}` });
    expect(cliCode(new URLSearchParams({ code: c, state: st, iss: "https://evil.example" }), "https://k.example").kind).toBe("none");
    expect(cliCode(new URLSearchParams({ code: "x y", state: st }), "https://k.example").kind).toBe("none");
    expect(cliCode(new URLSearchParams({ error: "access_denied", state: st }), "https://k.example")).toMatchObject({ kind: "error", error: "access_denied" });
    expect(cliCode(new URLSearchParams({ error: "see evil.example", error_description: "x" }), "https://k.example")).toMatchObject({ kind: "error", error: "unknown" });
  });
  it("normaliseCheck ignores case, spaces and hyphens; recentDevice is under an hour", () => {
    expect(normaliseCheck(" k7q m2x")).toBe(normaliseCheck("K7Q-M2X"));
    expect(recentDevice(new Date(Date.now() - 600_000).toISOString())).toBe(true);
    expect(recentDevice(new Date(Date.now() - 7200_000).toISOString())).toBe(false);
  });
  it("backTo keeps a loopback callback", () => {
    expect(backTo("http://127.0.0.1:5/callback?code=x").port).toBe("5");
  });
  it("authorizeParams keeps only the authorization request's fields", () => {
    const p = authorizeParams(new URLSearchParams("client_id=kelso-cli&scope=ops%3Aread&evil=1&kelso_level=top"));
    expect(p).toMatchObject({ client_id: "kelso-cli", scope: "ops:read", kelso_level: "top", response_type: "" });
    expect("evil" in p).toBe(false);
  });
  it("httpsOnly keeps https", () => {
    expect(httpsOnly("https://github.com/login/oauth/authorize?x=1").host).toBe("github.com");
  });
  it("returnHref keeps only an https URL on the checked origin", () => {
    const r = (url: string, origin = "https://board.example") => ({ url, origin, app: "app_x", app_name: "Board" });
    expect(returnHref(r("https://board.example/items/7?tab=1"))).toBe("https://board.example/items/7?tab=1");
    for (const u of ["javascript:alert(1)", "http://board.example/", "https://evil.example/", "https://u:p@board.example/", "https://board.example/#x", "not a url"]) expect(returnHref(r(u))).toBeNull();
  });
  it.each([
    ["kelso-broker connection enable con_bbbbbbbbbbbbbbbbbbbbbbbbbb", true],
    ["kelso-broker join --gateway https://kelso.example.org:8443 --token kelso_join_abc_DEF-123", true],
    ["kelso-broker connection enable con_b; rm -rf /", false],
    ["kelso-broker x $(id)", false],
    ["kelso-broker x `id`", false],
    ["kelso-broker x | sh", false],
    ["kelso-broker x\nid", false],
    ["kelso-broker x \u202e", false],
    ["kelso-broker x > /etc/passwd", false],
    ["", false],
  ])("shellSafe(%j) = %s", (cmd, ok) => {
    expect(shellSafe(cmd)).toBe(ok);
  });
  it("credentialCommand fills a checked slot into the API's template", () => {
    const c = { local_credential_command: "kelso-broker credential set --connection con_a --slot {slot}" };
    expect(credentialCommand(c, "app")).toBe("kelso-broker credential set --connection con_a --slot app");
    expect(credentialCommand(c, "a b")).toBeUndefined();
    expect(credentialCommand(c, "x;id")).toBeUndefined();
    expect(credentialCommand({}, "app")).toBeUndefined();
    expect(appCredentialCommand(c)).toBe("kelso-broker credential set --connection con_a --slot app --kind app --client-id CLIENT_ID");
    expect(appCredentialCommand(c, "mcp_app")).toBe("kelso-broker credential set --connection con_a --slot mcp_app --kind app --client-id CLIENT_ID");
  });
  it("entryFields shows an audit entry's own members readably", () => {
    const e = { v: 1, kind: "call", event: "call.completed", time: "t", tenant: "wsp_x", op: "github.issue.get@1", result: { status: "ok" }, connection: "con_a" };
    expect(entryFields(e)).toEqual([
      ["connection", "con_a"],
      ["op", "github.issue.get@1"],
      ["result", '{"status":"ok"}'],
    ]);
  });
});

describe("AccountWho", () => {
  const html = (c: Parameters<typeof AccountWho>[0]["c"], viewer = "usr_me") => renderToStaticMarkup(createElement(AccountWho, { c, viewer }));
  it("says who a connection acts as", () => {
    expect(html({ account_label: "alex", account_kind: "person", account_context: "Acme", owner: "usr_me" })).toMatch(/acts as <strong>you<\/strong>: .*alex.* in .*Acme/);
    // Another member's person connection names its owner, never "you".
    const other = { account_label: "alex", account_kind: "person" as const, account_context: "Acme", owner: "usr_other", owner_name: "Alex K" };
    expect(html(other)).toMatch(/acts as <strong>.*Alex K.*<\/strong>: .*alex.* in .*Acme/);
    expect(html(other)).not.toMatch(/you/);
    expect(html({ ...other, owner_name: undefined })).toMatch(/acts as <strong>its owner<\/strong>/);
    expect(html({ account_label: "alex", account_kind: "person" })).toMatch(/acts as the person <strong>.*alex/);
    expect(html({ account_label: "kelso-bot", account_kind: "bot", account_context: "Acme" })).toMatch(/acts as the bot <strong>.*kelso-bot.*<\/strong> in .*Acme/);
    expect(html({ account_label: "octocat" })).not.toMatch(/acts as/);
    expect(html({ account_label: "octocat" })).toContain("octocat");
    expect(html({})).toBe("");
  });
  it("warns about an administrator's token", () => {
    expect(renderToStaticMarkup(createElement(AdminTokenWarning, { c: { connector: "mattermost", account_admin: true } }))).toMatch(/administrator: it can read and change everything/);
    expect(renderToStaticMarkup(createElement(AdminTokenWarning, { c: { connector: "mattermost" } }))).toBe("");
  });
  it("says that an account's details are unknown, so that no warning isn't read as no administrator", () => {
    const html = (c: Parameters<typeof AccountUnknownWarning>[0]["c"]) => renderToStaticMarkup(createElement(AccountUnknownWarning, { c }));
    expect(html({ account_id: "1" })).toMatch(/doesn&#x27;t mean that it is no administrator.*Only its owner can check a personal connection/);
    for (const known of [{}, { account_id: "1", account_label: "alex" }, { account_id: "1", account_kind: "bot" as const }, { account_id: "1", account_admin: true }]) expect(html(known)).toBe("");
  });
  it("explains a refused shared person account and the ways out", () => {
    const out = renderToStaticMarkup(createElement(PersonSharedWarning, { c: { status: "active", person_token_shared: true } }));
    expect(out).toMatch(/role="alert"/);
    expect(out).toMatch(/every call and event on it is refused/);
    expect(out).toMatch(/connect the account again as that person&#x27;s own connection/);
    expect(out).toContain("person-token-unchecked"); // no account kind: it counts as a person until checked
    expect(renderToStaticMarkup(createElement(PersonSharedWarning, { c: { status: "active", person_token_shared: true, account_kind: "person" } }))).not.toContain("person-token-unchecked");
    expect(renderToStaticMarkup(createElement(PersonSharedWarning, { c: { status: "active" } }))).toBe("");
    expect(renderToStaticMarkup(createElement(PersonSharedWarning, { c: { status: "disabled", person_token_shared: true } }))).toBe("");
  });
});

describe("isLoopback", () => {
  it("marks this machine's own addresses, the ones a proxy that hides the client shows", () => {
    for (const a of ["127.0.0.1", "127.1.2.3", "::1"]) expect(isLoopback(a), a).toBe(true);
    for (const a of ["100.101.102.103", "203.0.113.7", "fd7a:115c:a1e0::1", "127.0.0.1.example", "::ffff:127.0.0.1", ""]) expect(isLoopback(a), a).toBe(false);
  });
});

describe("checkWait", () => {
  it("follows the gateway's check timeout plus the margin", () => {
    expect(checkWait(25_000)).toBe(25_000 + checkMargin);
    expect(checkWait(110_000)).toBe(110_000 + checkMargin); // a --check-timeout above the old fixed 40 s wait
    expect(checkWait(5_000)).toBe(5_000 + checkMargin);
  });
  it("waits the longest a gateway allows while the timeout isn't known", () => {
    expect(checkWait(undefined)).toBe(maxCheckTimeout + checkMargin);
    expect(checkWait(0)).toBe(maxCheckTimeout + checkMargin);
    expect(checkWait(10 * maxCheckTimeout)).toBe(maxCheckTimeout + checkMargin);
  });
});
