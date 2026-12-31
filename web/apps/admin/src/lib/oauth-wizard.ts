// The OAuth app setup wizard (22 Screens: Connections; 06 OAuth apps: the setup wizard). A connector's OAuth variant
// guide (api/manifests/<id>/setup.yaml, via the gateway) is split into three phases: create the app at the service,
// give the broker its client id and secret, sign in. The sign-in is the test: it runs the whole OAuth round trip,
// and when it fails the guide's troubleshooting entry for the outcome says what to fix and where.

import type { Schemas } from "@kelso/sdk-ts";

import { wizardText } from "./connections-i18n";
import type { OAuthOutcome } from "./oauth";

export type Variant = Schemas["ConnectorSetupVariant"];
export type Step = Schemas["ConnectorSetupStep"];
export type Trouble = Schemas["ConnectorSetupTrouble"];
export type Phase = NonNullable<Step["phase"]>;

export const phases: readonly Phase[] = ["create", "app", "sign_in"];

/** phaseTitles name the phases as the guides' troubleshooting text refers to them ("step 1", "step 2"). */
export const phaseTitles: Record<Phase, string> = wizardText.en.phases;

/** stepsOf returns a variant's steps of one phase, in order. */
export function stepsOf(v: Variant, phase: Phase): Step[] {
  return v.steps.filter((s) => s.phase === phase);
}

/** isWizard: the variant is an OAuth variant whose steps the gateway split into phases. */
export function isWizard(v: Variant): boolean {
  return v.kind === "oauth2" && v.steps.length > 0 && v.steps.every((s) => s.phase !== undefined) && v.steps.some((s) => s.phase === "app");
}

/**
 * Kinds are the connector's kinds of sign-in (its OAuth variants), and the one the connection has now: undefined before
 * a first sign-in, null when a sign-in is there and the broker can't tell which kind it is, or isn't connected to say so.
 */
export interface Kinds {
  all: { id: string; title: string }[];
  present: string | null | undefined;
}

export function kindsOf(c: Pick<Schemas["Connection"], "setup" | "credentials" | "account_id">): Kinds {
  const all = (c.setup?.variants ?? []).filter((v) => v.kind === "oauth2").map((v) => ({ id: v.variant, title: v.title }));
  if (!c.credentials) return { all, present: c.account_id ? null : undefined };
  const s = c.credentials.find((x) => x.slot === "default" && x.kind === "oauth2");
  return { all, present: s ? (s.variant ?? null) : undefined };
}

/** mustChoose: signing in again without naming a kind could change it unseen, so the person has to choose one. */
export function mustChoose(k: Kinds): boolean {
  return k.present === null && k.all.length > 1;
}

/** troubleTitles say in a few words what each outcome a troubleshooting entry is about looks like. */
export const troubleTitles: Record<Trouble["when"], string> = wizardText.en.trouble;

/** fixPhase is the phase where the cause of an outcome is fixed: the app's settings, its credentials, or the sign-in itself. */
export function fixPhase(when: string | undefined): Phase | null {
  switch (when) {
    case "no_return":
    case "redirect_uri_mismatch":
    case "oauth_redirect_mismatch":
    case "invalid_scope":
    case "app_blocked":
    case "scopes_missing":
      return "create";
    case "unauthorized_client":
    case "oauth_client_rejected":
      return "app";
    case "access_denied":
    case "provider_error":
    case "oauth_code_rejected":
    case "request_mismatch":
    case "account_probe_failed":
    case "oauth_refresh_rejected":
      return "sign_in";
    default:
      return null;
  }
}

/**
 * troubleCode is the troubleshooting entry an outcome is about: its reason (a denial without one reads as
 * access_denied, as older gateways send it), or none for a plain success or an error of the gateway itself.
 */
export function troubleCode(o: OAuthOutcome | null): string | undefined {
  if (!o) return undefined;
  if (o.result === "denied") return o.reason ?? "access_denied";
  if (o.result === "refused" || (o.result === "connected" && o.reason === "scopes_missing")) return o.reason;
  return undefined;
}

/** troubleFor returns the variant's troubleshooting entry for an outcome, if the guide has one. */
export function troubleFor(v: Variant | undefined, o: OAuthOutcome | null): Trouble | undefined {
  const code = troubleCode(o);
  return code ? v?.troubleshooting?.find((t) => t.when === code) : undefined;
}

export interface Progress {
  /** the broker holds the OAuth app (its client id is reported) */
  appSet: boolean;
  /** the connection holds an account */
  connected: boolean;
  /** the person said the app is made at the service */
  created: boolean;
}

/** done reports which phases are complete: a stored app implies the app was made; an account implies the sign-in worked. */
export function done(p: Progress): Record<Phase, boolean> {
  return { create: p.created || p.appSet, app: p.appSet, sign_in: p.connected && p.appSet };
}

/**
 * openPhase is the phase the wizard opens on: where an outcome's cause is fixed, else the first one not done (the
 * sign-in once everything is).
 */
export function openPhase(p: Progress, o: OAuthOutcome | null): Phase {
  const fix = fixPhase(troubleCode(o));
  if (fix) return fix;
  const d = done(p);
  return phases.find((ph) => !d[ph]) ?? "sign_in";
}
