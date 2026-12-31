import { describe, expect, it } from "vitest";

import githubSetup from "../../../../../api/manifests/github/setup.json" with { type: "json" };
import googleSetup from "../../../../../api/manifests/google/setup.json" with { type: "json" };
import slackSetup from "../../../../../api/manifests/slack/setup.json" with { type: "json" };
import linearSetup from "../../../../../api/manifests/linear/setup.json" with { type: "json" };
import { guideHref } from "./guide-links";
import { askedScopes, describeOutcome } from "./oauth";
import { done, fixPhase, isWizard, openPhase, phases, stepsOf, troubleCode, troubleFor, troubleTitles, type Variant } from "./oauth-wizard";

/** wizardOf splits a real guide's OAuth variant into phases as the gateway does (api/manifests GuideVariant.Phases). */
function wizardOf(g: { variants: { variant: string; steps: Variant["steps"]; troubleshooting?: Variant["troubleshooting"] }[] }, variant: string): Variant {
  const gv = g.variants.find((v) => v.variant === variant)!;
  const at = gv.steps.findIndex((s) => s.show === "app_secret_command");
  return {
    variant,
    kind: "oauth2",
    title: variant,
    steps: gv.steps.map((s, i) => ({ ...s, phase: i < at ? "create" : i === at ? "app" : "sign_in" })),
    ...(gv.troubleshooting ? { troubleshooting: gv.troubleshooting } : {}),
  };
}

const guides = { github: githubSetup, google: googleSetup, slack: slackSetup, linear: linearSetup } as unknown as Record<string, Parameters<typeof wizardOf>[0]>;

describe("the OAuth app setup wizard", () => {
  it("splits every first-party OAuth guide into three phases, the callback URL among the app's creation", () => {
    for (const [id, variant] of [["github", "oauth_app"], ["google", "oauth_app"], ["slack", "oauth_app"], ["slack", "oauth_user"], ["linear", "oauth_app"], ["linear", "oauth_app_read"]] as const) {
      const v = wizardOf(guides[id]!, variant);
      expect(isWizard(v), id).toBe(true);
      for (const ph of phases) expect(stepsOf(v, ph).length, `${id} ${ph}`).toBeGreaterThan(0);
      expect(stepsOf(v, "create").some((s) => s.show === "callback"), id).toBe(true);
      expect(stepsOf(v, "app").map((s) => s.show)).toEqual(["app_secret_command"]);
      // Every troubleshooting entry has a title, and its link is one this bundle carries.
      for (const t of v.troubleshooting ?? []) {
        expect(troubleTitles[t.when]).toBeTruthy();
        if (t.link) expect(guideHref(t.link.url)).toBe(t.link.url);
      }
    }
    expect(isWizard({ variant: "pat", kind: "bearer", title: "", steps: [{ text: "x" }] })).toBe(false);
    expect(isWizard({ variant: "old", kind: "oauth2", title: "", steps: [{ text: "x" }] })).toBe(false);
  });

  it("opens on the first step not done, or where an outcome's cause is fixed", () => {
    const none = { appSet: false, connected: false, created: false };
    expect(openPhase(none, null)).toBe("create");
    expect(openPhase({ ...none, created: true }, null)).toBe("app");
    expect(openPhase({ ...none, appSet: true }, null)).toBe("sign_in");
    expect(done({ ...none, appSet: true })).toEqual({ create: true, app: true, sign_in: false });
    expect(done({ appSet: true, connected: true, created: false }).sign_in).toBe(true);
    const all = { appSet: true, connected: true, created: true };
    expect(openPhase(all, { result: "denied", reason: "redirect_uri_mismatch" })).toBe("create");
    expect(openPhase(all, { result: "refused", reason: "oauth_client_rejected" })).toBe("app");
    expect(openPhase(all, { result: "refused", reason: "oauth_code_rejected" })).toBe("sign_in");
    expect(openPhase(all, { result: "connected", reason: "scopes_missing" })).toBe("create");
    expect(openPhase(none, { result: "error", reason: "broker_unavailable" })).toBe("create");
    expect(fixPhase("oauth_refresh_rejected")).toBe("sign_in");
    expect(fixPhase("made_up")).toBeNull();
  });

  it("finds the guide's troubleshooting entry for an outcome; a bare denial is access_denied", () => {
    const v = wizardOf(guides.google!, "oauth_app");
    expect(troubleCode({ result: "denied" })).toBe("access_denied");
    expect(troubleCode({ result: "connected" })).toBeUndefined();
    expect(troubleCode({ result: "error", reason: "internal" })).toBeUndefined();
    expect(troubleFor(v, { result: "denied" })?.text).toContain("test user");
    expect(troubleFor(v, { result: "denied", reason: "app_blocked" })?.text).toContain("admin_policy_enforced");
    expect(troubleFor(v, { result: "refused", reason: "oauth_client_rejected" })?.text).toContain("client secret");
    expect(troubleFor(v, { result: "connected", reason: "scopes_missing" })?.when).toBe("scopes_missing");
    expect(troubleFor(v, { result: "refused", reason: "made_up" })).toBeUndefined();
  });

  it("explains the new outcomes from codes only", () => {
    expect(describeOutcome({ result: "denied", reason: "redirect_uri_mismatch" })).toMatchObject({ title: "The service stopped the sign-in", ok: false, retry: true });
    expect(describeOutcome({ result: "denied", reason: "redirect_uri_mismatch" }).detail).toContain("callback URL");
    expect(describeOutcome({ result: "denied", reason: "access_denied" }).title).toBe("Sign-in not allowed");
    expect(describeOutcome({ result: "denied", reason: "made_up" }).detail).toContain("ended the sign-in with an error");
    expect(describeOutcome({ result: "refused", reason: "oauth_client_rejected" }).detail).toContain("client ID or secret");
    expect(describeOutcome({ result: "refused", reason: "oauth_redirect_mismatch" }).detail).toContain("redirect URL");
    expect(describeOutcome({ result: "connected", reason: "scopes_missing" })).toMatchObject({ ok: true, warning: true });
  });
});

// The page tells the person what the service is about to ask them for: a scope missing here is one nobody announced.
describe("what a sign-in asks for", () => {
  const asked = (query: string) => askedScopes(new URL(`https://service.example/authorize?${query}`));
  it("reads every way a service writes its scopes", () => {
    expect(asked("scope=repo+read%3Aorg")).toEqual(["repo", "read:org"]);
    expect(asked("scope=read%2Cwrite")).toEqual(["read", "write"]);
    expect(asked("scope=chat%3Awrite&user_scope=im%3Ahistory")).toEqual(["chat:write", "im:history"]);
    expect(asked("scope=openid+https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.modify+https%3A%2F%2Fmail.google.com%2F")).toEqual(["openid", "gmail.modify", "mail.google.com"]);
  });
  it("is empty when the address names none", () => {
    expect(asked("client_id=x")).toEqual([]);
    expect(asked("scope=")).toEqual([]);
  });
});
