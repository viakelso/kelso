// The end of a connection's OAuth sign-in (22 Screens: Connections; 06 OAuth apps and callback routing). The
// gateway's /oauth/callback always answers 303 to /oauth-done?result=…[&connection=…][&reason=…] with codes only.
// When the admin opened the sign-in in another window, /oauth-done tells the admin's tab on a BroadcastChannel
// (same origin only, and unaffected by the provider's Cross-Origin-Opener-Policy, which severs window.opener) and
// closes once that tab acknowledges. Otherwise it goes to the connection's page with the result in the query.

import type { Lang } from "./permissions";

export const oauthChannel = "kelso-oauth";

/**
 * askedScopes is what a sign-in asks the service for, read from the address the browser is about to open: the scopes of
 * Slack's user token are in a parameter of their own, Linear separates its scopes with commas, and Google's are
 * addresses, whose last part is the name people know.
 */
export function askedScopes(authorize: URL): string[] {
  const names = ["scope", "user_scope"].flatMap((p) => (authorize.searchParams.get(p) ?? "").split(/[ ,]+/)).filter(Boolean);
  return [...new Set(names.map(shortScope))];
}

function shortScope(s: string): string {
  if (!s.startsWith("https://") || !URL.canParse(s)) return s;
  const u = new URL(s);
  return u.pathname.split("/").filter(Boolean).at(-1) ?? u.host;
}

export type OAuthResult = "connected" | "denied" | "refused" | "error";

export interface OAuthOutcome {
  result: OAuthResult;
  connection?: string;
  reason?: string;
  /** the server the broker couldn't reach and how, for endpoint_unreachable: only from the gateway's record (flowOutcome) */
  detail?: string;
}

/** OAuthMessage is what the result page and the admin's tab say to each other. */
export type OAuthMessage = ({ type: "result"; id: string } & OAuthOutcome) | { type: "ack"; id: string };

const results: readonly string[] = ["connected", "denied", "refused", "error"];
const idPattern = /^con_[a-z0-9]{1,64}$/;
const codePattern = /^[a-z][a-z0-9_]{0,63}$/;

/** outcomeOf reads an outcome from a query (the result page's, or the connection page's after it). */
export function outcomeOf(q: URLSearchParams, resultKey = "result"): OAuthOutcome | null {
  const result = q.get(resultKey) ?? "";
  if (!results.includes(result)) return null;
  const connection = q.get("connection") ?? "";
  const reason = q.get("reason") ?? "";
  return {
    result: result as OAuthResult,
    ...(idPattern.test(connection) ? { connection } : {}),
    ...(codePattern.test(reason) ? { reason } : {}),
  };
}

/** isMessage checks a channel message's shape; anything else on the channel is ignored. */
export function isMessage(m: unknown): m is OAuthMessage {
  if (typeof m !== "object" || m === null) return false;
  const o = m as Record<string, unknown>;
  if (typeof o.id !== "string") return false;
  if (o.type === "ack") return true;
  return (
    o.type === "result" &&
    typeof o.result === "string" &&
    results.includes(o.result) &&
    (o.connection === undefined || (typeof o.connection === "string" && idPattern.test(o.connection))) &&
    (o.reason === undefined || (typeof o.reason === "string" && codePattern.test(o.reason)))
  );
}

export interface OutcomeText {
  title: string;
  detail: string;
  /** retry: offer to start the sign-in again (the cause is gone once the person acts). */
  retry: boolean;
  ok: boolean;
  /** warning: it worked, with a catch the person should fix (fewer scopes granted than asked for). */
  warning?: boolean;
}

// The broker's refusals after it took the state (gateway admin.refusedAfterStateCodes). Nothing was stored.
const refusals: Record<string, string> = {
  account_pinned_elsewhere: "That account is already connected on another connection of this broker. The Connections list shows which one: remove it there first, or let this connection share the account on the broker host.",
  account_mismatch: "The account you signed in with is not the one this connection is pinned to. Sign in with that account, or create a new connection for the other one.",
  account_probe_failed: "The broker could not check the account with the service. The service may be down, or the app lacks the scope the check needs.",
  upstream_error: "The service did not give the broker a usable answer when it exchanged the authorization code. Try again; if it stays, check the OAuth app's client id, secret and redirect URI.",
  endpoint_unreachable: "This is the network of the broker's host, not an answer of the service: check its name resolution, its firewall and its way out.",
  oauth_client_rejected: "The service refused the OAuth app's client ID or secret when the broker exchanged the code: the secret doesn't belong to that client ID, or it was reset. Enter the current client ID and secret again.",
  host_oauth_app: "The host of this workspace's broker pool has no OAuth app that this workspace may use here, or the service doesn't accept it. Only the host can change that.",
  oauth_redirect_mismatch: "The service refused the code because it was issued for another redirect URL. The OAuth app must list this gateway's callback URL exactly.",
  oauth_code_rejected: "The service refused the authorization code: it expired, was used already, or belongs to another sign-in. Start the sign-in again and finish it in one go.",
  credential_moved: "The connection now goes to a server the OAuth app's secret wasn't entered for, so it was not sent. Check the server, then enter the app's client ID and secret again.",
  fence_violation: "The service's token endpoint is outside the hosts the connector may reach. Nothing was sent to it.",
};

// Why the service ended the sign-in itself (the gateway classifies the provider's error, httpapi.ProviderErrorReason).
const denials: Record<string, string> = {
  access_denied: "The service says access was not allowed, so nothing changed. If that was a mistake, start the sign-in again and allow access.",
  redirect_uri_mismatch: "The service says this gateway's callback URL is not one of the OAuth app's redirect URLs. Add it to the app exactly as shown, then try again.",
  invalid_scope: "The service refused a scope the connector asks for. The OAuth app must allow every scope shown in the setup.",
  unauthorized_client: "The service doesn't accept the OAuth app's client ID for this sign-in. Check the client ID you entered against the app's page.",
  app_blocked: "The service blocks this OAuth app for the account: an administrator's policy, an app limited to its own organization, or a suspended app.",
  provider_error: "The service ended the sign-in with an error. Nothing changed.",
};

// The problem codes the callback can end with (13 Errors).
const errors: Record<string, string> = {
  oauth_state_unknown: "This answer from the service doesn't match a sign-in in progress: it was used already, it is older than 10 minutes, or it was not started from this gateway. Start the sign-in again.",
  broker_unavailable: "The broker that holds this connection is offline. Start it, then try again.",
  rate_limited: "Too many sign-in answers reached the gateway. Wait a minute, then try again.",
  invalid_input: "The service answered without an authorization code. Try again.",
  internal: "The gateway could not finish the sign-in. Its log has the cause.",
};

/** The codes' explanations, one entry per locale. */
const codeText: Record<Lang, { refusals: Record<string, string>; denials: Record<string, string>; errors: Record<string, string> }> = { en: { refusals, denials, errors } };

/** describeOutcome is the text shown for an outcome: only known codes are explained, never text from the request. */
export function describeOutcome(o: OAuthOutcome, lang: Lang = "en"): OutcomeText {
  const { refusals, denials, errors } = codeText[lang];
  switch (o.result) {
    case "connected":
      if (o.reason === "scopes_missing") {
        return { title: "Account connected, with fewer permissions than needed", detail: "The broker stored the credential, but the service granted fewer scopes than the sign-in asked for, so the operations that need them will fail. Sign in again and allow every permission.", retry: true, ok: true, warning: true };
      }
      return { title: "Account connected", detail: "The broker stored the credential for this connection.", retry: false, ok: true };
    case "denied":
      return { title: o.reason && o.reason !== "access_denied" ? "The service stopped the sign-in" : "Sign-in not allowed", detail: denials[o.reason ?? "access_denied"] ?? denials.provider_error!, retry: true, ok: false };
    case "refused":
      return {
        title: o.reason === "endpoint_unreachable" ? "The broker couldn't reach the service" : o.reason === "host_oauth_app" ? "No usable OAuth app" : "The broker refused the account",
        detail: `${o.reason === "endpoint_unreachable" ? `The broker could not reach ${o.detail ?? "the service; its log names the server"}. ` : ""}${refusals[o.reason ?? ""] ?? "The broker refused the account."} Nothing was stored.${o.reason ? ` (${o.reason})` : ""}`,
        retry: true,
        ok: false,
      };
    default:
      return {
        title: "Sign-in did not complete",
        detail: `${errors[o.reason ?? ""] ?? "The gateway could not finish the sign-in."}${o.reason ? ` (${o.reason})` : ""}`,
        retry: o.reason !== "internal",
        ok: false,
      };
  }
}

/**
 * Pending is the sign-in this tab started (sessionStorage, so it survives the trip to the service in this tab): which
 * connection, when, and its health_checked_at at that moment. Only a sign-in with pending state can end in an
 * "Account connected" banner, and only once the connection shows a newer check (the broker probed the account when
 * it stored the credential): a link that carries result=connected proves nothing by itself.
 */
export interface Pending {
  connection: string;
  at: number;
  checked: string | null;
  /** the gateway's id for the sign-in (beginConnectionOAuth's flow), whose outcome getConnectionOAuthFlow reports */
  flow?: string;
  /** the kind of sign-in that runs, so that "Try again" runs the same one */
  variant?: string;
}

const variantPattern = /^[a-z][a-z0-9_]{0,63}$/;
const flowPattern = /^oaf_[A-Za-z0-9_-]{22}$/;

/**
 * flowOutcome is the outcome the gateway recorded for a sign-in this principal began, when it is done: the same codes
 * as the result page's address, but from the gateway itself, so they need no corroboration. Null while pending, for
 * an expired flow, and for an answer it can't read.
 */
export function flowOutcome(s: { status: string; result?: string; reason?: string; detail?: string } | null): OAuthOutcome | null {
  if (!s || s.status !== "done" || !s.result || !results.includes(s.result)) return null;
  return { result: s.result as OAuthResult, ...(s.reason && codePattern.test(s.reason) ? { reason: s.reason } : {}), ...(s.detail ? { detail: s.detail } : {}) };
}

const pendingKey = "kelso-oauth-pending";
/** pendingTTL matches the gateway's OAuth state lifetime (10 minutes), with some slack. */
const pendingTTL = 15 * 60 * 1000;

export function savePending(p: Pending): void {
  try {
    sessionStorage.setItem(pendingKey, JSON.stringify(p));
  } catch {
    // no storage: a sign-in in this tab then shows no connected banner, only the connection's state
  }
}

/** pendingFor returns this tab's pending sign-in for connection, if it is recent. */
export function pendingFor(connection: string, now = Date.now()): Pending | null {
  try {
    const v = JSON.parse(sessionStorage.getItem(pendingKey) ?? "null") as Partial<Pending> | null;
    if (!v || v.connection !== connection || typeof v.at !== "number" || now - v.at > pendingTTL || now < v.at) return null;
    return {
      connection: v.connection,
      at: v.at,
      checked: typeof v.checked === "string" ? v.checked : null,
      ...(typeof v.flow === "string" && flowPattern.test(v.flow) ? { flow: v.flow } : {}),
      ...(typeof v.variant === "string" && variantPattern.test(v.variant) ? { variant: v.variant } : {}),
    };
  } catch {
    return null;
  }
}

export function clearPending(): void {
  try {
    sessionStorage.removeItem(pendingKey);
  } catch {
    // nothing stored
  }
}

/** confirmed: the connection was checked since the sign-in began, so "connected" is what the gateway says too. */
export function confirmed(p: Pending | null, c: { health: string; health_checked_at?: string | null; account_label?: string | null }): boolean {
  return !!p && c.health === "ok" && !!c.health_checked_at && c.health_checked_at !== p.checked;
}

/** newChannel opens the channel, or returns null where the browser has none (the page then navigates instead). */
export function newChannel(): BroadcastChannel | null {
  return typeof BroadcastChannel === "function" ? new BroadcastChannel(oauthChannel) : null;
}

/**
 * openSignIn opens the provider's page in a new window without giving it a handle on this one (the window is opened
 * blank, its opener cleared, then sent on), so the admin tab stays put. It returns false when the browser blocked
 * the window; the caller then goes in this tab.
 */
export function openSignIn(href: string): boolean {
  const w = window.open("about:blank", "kelso-oauth", "popup,width=640,height=760");
  if (!w) return false;
  w.opener = null;
  w.location.href = href;
  return true;
}
