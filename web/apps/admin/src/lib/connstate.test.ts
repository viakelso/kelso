import { describe, expect, it } from "vitest";

import { connPageText } from "./connections-i18n";
import { connRef, connState, connText, showsHistory, sortConnections } from "./connstate";

const base = { status: "active", health: "ok", account_label: "octocat", health_checked_at: "2026-01-01T00:00:00Z" } as const;

describe("connState", () => {
  it("does not ask a browser profile for a broker credential", () => {
    expect(connState({ status: "active", health: "unknown", connector: "browser" })).toBe("ready");
    expect(connState({ status: "disabled", health: "unknown", connector: "browser" })).toBe("disabled");
  });
  it("names one state with its next step", () => {
    expect(connState(base)).toBe("ready");
    expect(connState({ ...base, status: "pending" })).toBe("pending");
    expect(connState({ ...base, status: "disabled", health: "failing" })).toBe("disabled");
    expect(connState({ ...base, status: "removed" })).toBe("removed");
    expect(connState({ ...base, health: "offline" })).toBe("broker_offline");
    expect(connState({ status: "active", health: "unknown" })).toBe("needs_credential");
    // An account the broker host set, never checked from here, is usable.
    expect(connState({ status: "active", health: "unknown", account_label: "octocat" })).toBe("ready");
  });

  it("names a shared person account the workspace refuses, whatever its health", () => {
    expect(connState({ ...base, person_token_shared: true })).toBe("shared_person");
    expect(connState({ ...base, health: "failing", health_code: "account_mismatch", person_token_shared: true })).toBe("shared_person");
    expect(connState({ ...base, status: "disabled", person_token_shared: true })).toBe("disabled");
    expect(connText.en.line.shared_person).toMatch(/doesn't allow/);
  });

  it("asks for a reconnect only when a new credential fixes the failure", () => {
    for (const code of ["account_probe_failed", "upstream_error", "change_required", "account_mismatch", "account_renamed", "credential_moved"]) expect(connState({ ...base, health: "failing", health_code: code })).toBe("reconnect");
    for (const code of ["fence_violation", "store_unavailable", "host_oauth_app", undefined]) expect(connState({ ...base, health: "failing", health_code: code })).toBe("attention");
  });
});

describe("showsHistory", () => {
  it("says before anybody tries why whole histories are closed, including unsupported accounts", () => {
    expect(showsHistory({ abilities: { history: { possible: true, permitted: false, reason: "own_app_not_enabled", detail: "whoever runs kelso can open it" } } })).toBe(true);
    expect(showsHistory({ abilities: { history: { possible: true, permitted: true } } })).toBe(true);
    expect(showsHistory({ abilities: { history: { possible: false, permitted: false, reason: "not_supported", detail: "no" } } })).toBe(true);
    expect(showsHistory({})).toBe(false);
  });
});

describe("the check of a connection", () => {
  it("sends people to the pool's host when the host's OAuth app is refused", () => {
    expect(connPageText.en.health.codes.host_oauth_app).toMatch(/Only the host can change that/);
  });
});

describe("sortConnections", () => {
  it("puts what needs the owner first, then groups a service's accounts", () => {
    const cs = [
      { ...base, connector: "slack", label: "slack" },
      { ...base, connector: "github", label: "work" },
      { ...base, connector: "linear", label: "linear", health: "failing", health_code: "account_probe_failed" },
      { ...base, connector: "github", label: "github" },
      { ...base, connector: "google", label: "mail", status: "disabled" },
    ] as const;
    expect(sortConnections(cs).map((c) => c.label)).toEqual(["linear", "github", "work", "slack", "mail"]);
    expect(cs[0].label).toBe("slack");
  });
});

describe("texts", () => {
  it("name a connection as agents do", () => {
    expect(connRef({ connector: "github", label: "work" })).toBe("github@work");
  });

  it("are complete", () => {
    for (const k of Object.keys(connText.en.badge) as (keyof typeof connText.en.badge)[]) {
      expect(connText.en.badge[k]).not.toBe("");
      expect(connText.en.line[k]).not.toBe("");
    }
    expect(connText.en.attentionSummary(1)).toBe("1 connection needs you.");
  });
});
