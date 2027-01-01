import { ApiError } from "@kelso/sdk-ts";
import { StepUpCancelled } from "@kelso/ui";

import { decided } from "./decided";

const messages: Record<string, string> = {
  unauthenticated: "Your session has ended. Sign in again.",
  step_up_required: "This change needs a fresh passkey confirmation.",
  step_up_denied: "The confirmation was denied. Nothing was changed.",
  insufficient_scope: "Your account may not do this.",
  not_found: "Not found, or not visible to you.",
  conflict: "Someone changed this in the meantime. Reload and try again.",
  broker_unavailable: "The broker is not connected right now.",
  broker_refused: "The broker refused the change.",
  use_not_permitted: "This use of the connection isn't permitted.",
  provider_rule: "The service's own rule doesn't allow this.",
  broker_upgrade_needed: "The broker needs an upgrade for this connector version.",
  approval_expired: "The approval has expired.",
  approval_closed: "The approval is already decided.",
  not_groupable: "One of these requests is approved on its own, not with others. Untick it and approve it from its own page.",
  rate_limited: "Too many requests. Wait a moment and try again.",
  invalid_input: "Some input was not accepted.",
  connection_pending: "The connection is pending: adopt it first.",
  no_eligible_approver: "Nobody may decide this approval.",
  // Confirmations through the identity provider (ADR-0027).
  confirmation_method_mismatch: "This confirmation is made another way here (your passkey, or the identity provider). Reload the page and try again.",
  upstream_unavailable: "The identity provider can't be reached, so nothing can be confirmed right now. Try again later.",
  upstream_auth_failed: "The identity provider's answer was refused. Sign in there again.",
  confirmation_stale: "The sign-in at the identity provider wasn't fresh. Confirm again and sign in there anew when asked.",
  floor_passkey_required: "This floor action needs your passkey as well as the identity provider.",
  host_only: "This change is made on the gateway host.",
  upstream_hosts_changed: "The identity provider now names hosts that aren't pinned. An admin accepts them under Sign-in and confirmations.",
  provider_secret_missing: "The identity provider's client secret isn't set yet, so nobody can sign in or confirm there. An admin sets it under Sign-in and confirmations.",
};

// What a broker refusal code means for the person who asked (06 Refusal codes); a code not listed is shown as is.
const refusals: Record<string, string> = {
  request_mismatch: "the request doesn't match what the connection allows (for example a credential slot its connector doesn't have)",
  invalid_object: "the change is malformed for this connection (for example a credential slot its connector doesn't have)",
  seal_mismatch: "the broker didn't take the credential",
  entry_used: "this entry came before, or a newer one came meanwhile",
  entry_ended: "storing it took too long, or something changed at the connection meanwhile; enter it again",
  account_mismatch: "the credential belongs to another account than the one the connection is pinned to",
  account_renamed: "the account has another address at the service now; sign in again to take it",
  account_pinned_elsewhere: "that account is already connected on another connection of this broker",
  account_probe_failed: "the broker couldn't check the account with the service; check the token",
  endpoint_unreachable: "the broker couldn't connect to the connection's server, so the credential wasn't checked",
  credential_moved: "the connection now goes to a server this credential wasn't entered for; check the server, then enter it again",
  host_oauth_app: "the host of the broker pool looks after its OAuth apps",
  change_required: "the broker holds no matching change; try again",
  local_only: "this is done only on the broker host",
  app_secret_local_only: "the OAuth app secret is set only on the broker host",
  widening_requires_local: "only the broker host may allow this much",
  store_unavailable: "the broker's store is unavailable; check the broker host",
  connection_unknown: "the broker doesn't know this connection",
  ceiling_denied: "the connection's ceiling doesn't allow it",
  oauth_state_unknown: "the broker has no sign-in waiting for this answer; start the sign-in again",
  manifest_unknown: "the broker doesn't have this connector version",
  fence_requires_local: "a self-hosted service's host is confirmed by an owner with a passkey, or set up on the broker host",
  approvers_unpinned: "the broker pins no owner passkey yet; on its host, run kelso-broker approvers show, then kelso-broker approvers pin --expect <its digest>",
  confirmation_invalid: "the passkey confirmation doesn't match this connection, or it expired; confirm again",
  connection_exists: "the broker already has a connection with this id; start again",
  mode_local: "the broker host manages this itself (kelso-broker manage show on the host says how)",
  ceiling_locked: "the broker host locked this connection; it lifts the lock with kelso-broker lock clear",
  confirmation_required: "the broker takes a new connection only with an owner's passkey confirmation",
};

/** describe turns an error into a sentence for the user. It shows codes and paths, never request values. */
export function describe(e: unknown): string {
  if (e instanceof StepUpCancelled) return "Cancelled. Nothing was changed.";
  if (e instanceof ApiError) {
    // A conflict with a detail says what is in the way (a label in use, a pending connection), not a race, unless the
    // detail is about If-Match: then loading the page again is the cure. A transient failure with a detail says what to
    // wait for (a new passkey the audit log hasn't recorded yet), and a stale change set's what changed and what to do now.
    const said = ((e.code === "conflict" && !e.problem?.detail?.startsWith("If-Match ")) || e.code === "transient" || e.code === "change_set_stale") && e.problem?.detail ? `${e.problem.detail.charAt(0).toUpperCase()}${e.problem.detail.slice(1).replace(/\.?$/, ".")}` : undefined;
    const base = said ?? messages[e.code] ?? e.problem?.title ?? `The gateway answered ${e.status}.`;
    const refusal = e.problem?.refusal === e.code ? undefined : e.problem?.refusal;
    // A server the broker couldn't reach, or one the credential wasn't entered for: the broker's detail already says which and how, so it is the explanation,
    // and the code is named once. A credential action's detail starts "The broker could not reach"; a mail op's says
    // nothing was sent.
    const d = e.problem?.detail;
    if ((refusal === "endpoint_unreachable" || refusal === "credential_moved") && e.code === "broker_refused" && d && d !== refusal) {
      const check = d.startsWith("The broker could not reach ") ? " The credential wasn't checked." : "";
      return `${base.replace(/\.$/, "")} (${refusal}): ${d.charAt(0).toLowerCase()}${d.slice(1).replace(/\.$/, "")}.${check}`;
    }
    const by = e.problem?.decided_by && decided(e.problem.decided_by);
    // The sentence about the broker's limit explains the refusal already.
    const explained = refusal && by && e.problem?.decided_by?.layer === "broker" ? `${base.replace(/\.$/, "")} (${refusal}).` : refusal && refusals[refusal] ? `${base.replace(/\.$/, "")}: ${refusals[refusal]} (${refusal}).` : undefined;
    const extra = refusal && !explained ? ` (${refusal})` : "";
    // An invalid input's detail names the field; a broker refusal's may say what to do (account_pinned_elsewhere: which
    // connection holds the account and how to free it).
    const detail = e.problem?.detail && !e.problem?.errors?.length && (e.code === "invalid_input" || e.code === "broker_refused") && e.problem.detail !== refusal ? ` ${e.problem.detail}` : "";
    if ((e.code === "use_not_permitted" || e.code === "provider_rule") && d) return `${base} ${d.charAt(0).toUpperCase()}${d.slice(1)}.`; // who can change it
    const fields = e.problem?.errors?.length ? ` ${e.problem.errors.map((x) => `${x.path}: ${x.message}`).join("; ")}` : "";
    const whole = `${explained ?? base}${extra}${detail}${fields}`;
    return by ? `${whole.replace(/([^.)])$/, "$1.")} ${by.text}` : whole;
  }
  if (e instanceof DOMException && e.name === "NotAllowedError") return "The passkey prompt was closed or timed out.";
  if (e instanceof Error) return e.message;
  return "Something went wrong.";
}
