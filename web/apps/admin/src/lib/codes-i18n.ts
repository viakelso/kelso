// What the gateway's error codes and the broker's refusal codes mean (api/openapi ErrorCode; pkg/grant Refusal*), one
// table per locale, for the screens that show a call's or a check's failure (Health). The code itself stays
// visible next to the words: it is what the audit log, the CLI and the docs name. A code missing here is shown as
// the code alone.

import type { Lang } from "./permissions";

const en: { errors: Record<string, string>; refusals: Record<string, string> } = {
  errors: {
    invalid_input: "the request was invalid",
    unauthenticated: "the caller wasn't signed in",
    insufficient_scope: "the token lacks the scope",
    level_required: "a higher level is required",
    step_up_required: "a passkey confirmation is required",
    policy_denied: "the policy denied it",
    floor_denied: "the gateway's floor denied it",
    taint_denied: "denied after untrusted content was read",
    not_found: "not found at the service",
    conflict: "it conflicted with the service's state",
    unclassified: "the op isn't classified",
    rate_limited: "rate limited",
    broker_unavailable: "the broker couldn't be reached",
    broker_store_unavailable: "the broker couldn't read its store",
    broker_refused: "the broker refused it",
    unknown_outcome: "the outcome is unknown",
    upstream_error: "the service answered with an error",
    transient: "a temporary failure",
    connection_pending: "the connection isn't adopted yet",
    broker_upgrade_needed: "the broker needs an upgrade",
    target_unresolved: "the target couldn't be resolved",
    withheld_by_filter: "content screening withheld it",
    limit_exceeded: "a limit was exceeded",
    internal: "an internal error",
  },
  refusals: {
    grant_invalid: "the gateway's grant was invalid",
    grant_expired: "the gateway's grant expired",
    grant_replayed: "the gateway's grant was used twice",
    unknown_kid: "the broker doesn't know the gateway's key",
    wrong_audience: "the grant was for another broker",
    connection_unknown: "the broker doesn't know the connection",
    store_unavailable: "the broker couldn't read its store",
    ceiling_denied: "the connection's ceiling refused it",
    rate_limited: "the broker's budget limited it",
    request_mismatch: "the request didn't match what was granted",
    change_required: "no credential is stored",
    route_mismatch: "the call matched none of the connector's routes",
    fence_violation: "the call would leave the connection's allowed hosts",
    ssrf_blocked: "the address is private, so the broker refused it",
    upstream_error: "the service refused the credential",
    response_too_large: "the service's answer was too large",
    account_mismatch: "the credential is for another account",
    account_probe_failed: "the account check failed",
    endpoint_unreachable: "the broker couldn't connect to the server",
    account_pinned_elsewhere: "the account is pinned to another connection",
    local_only: "it can be done on the broker host only",
    seal_mismatch: "the sealed credential doesn't match this broker",
    oauth_client_rejected: "the service refused the OAuth app's client ID or secret",
    oauth_refresh_rejected: "the service wouldn't renew the sign-in",
    oauth_code_rejected: "the service refused the sign-in code",
    oauth_redirect_mismatch: "the sign-in's redirect URI didn't match",
    oauth_state_unknown: "the sign-in wasn't started here or expired",
    conflict: "it conflicted with the broker's state",
    stalled: "the transfer stalled",
    canceled: "it was canceled",
  },
};

export const codesText: Record<Lang, typeof en> = { en };
