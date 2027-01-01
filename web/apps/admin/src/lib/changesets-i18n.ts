// The words of agent-driven setup (30 Agent-driven setup), one table per locale: the
// change sets list, the review page of one set, setup mode and its banner. The language follows the browser's
// (pageLang). What an agent wrote (a set's title and notes) and the gateway's own item summaries stay as written and
// are shown as PlainText; the agent's words are always labelled as theirs.

import type { Schemas } from "@kelso/sdk-ts";

import type { Lang } from "./permissions";

type Status = Schemas["ChangeSetStatus"];
type ItemStatus = Schemas["ChangeSetItem"]["status"];
type EndReason = NonNullable<Schemas["SetupMode"]["end_reason"]>;

const en = {
  // The list.
  title: "Changes",
  description: "Changes your agents proposed to how kelso is set up, and what they changed in setup mode. Nothing applies until you confirm it with your passkey.",
  setupMode: "Setup mode",
  loading: "the change sets",
  emptyTitle: "No change proposed.",
  emptyBody: "An agent with the Propose setup changes scope proposes changes here: `kelso --propose …`, then `kelso admin propose`.",
  waiting: "Waiting for you",
  earlier: "Earlier",
  by: "by",
  review: "Review",
  status: {
    proposed: "waiting for you",
    confirmed: "being applied",
    applied: "applied",
    failed: "failed",
    denied: "denied",
    expired: "expired",
    superseded: "narrowed",
    open: "setup mode on",
    ended: "setup mode ended",
    undone: "undone",
  } as Record<Status, string>,
  itemStatus: { pending: "not applied yet", applied: "applied", failed: "failed", skipped: "skipped", undone: "undone" } as Record<ItemStatus, string>,
  // The review page.
  loadingSet: "the change set",
  setTitle: "Review changes",
  allSets: "All changes",
  proposedBy: (who: string, rel: string) => `Proposed by ${who} ${rel}`,
  loggedBy: (who: string) => `What ${who} changed in setup mode`,
  gatewaySays: "What kelso checked",
  gatewaySaysHint: "kelso worked this out from the changes themselves, not from the agent's description.",
  loosens: "This loosens what agents may do:",
  noLoosening: "Nothing here loosens what agents may do.",
  agentWords: (who: string) => `In ${who}'s words`,
  agentWordsHint: "Written by the agent. kelso didn't check it: rely on the changes listed below.",
  changes: (n: number) => (n === 1 ? "1 change" : `${n} changes`),
  include: "Include",
  includeLabel: (n: number) => `Include change ${n}`,
  request: "Request",
  diffLabel: (n: number) => `Policy changes of change ${n}`,
  loosensBadge: "loosens",
  failed: "Failed:",
  confirm: "Confirm with passkey",
  loadingReview: "Loading what you will confirm…",
  confirmSome: (n: number, of: number) => `Confirm ${n} of ${of} with passkey`,
  noneTicked: "Tick at least one change to confirm.",
  deny: "Deny",
  denyTitle: "Deny these changes?",
  denyBody: "Nothing in this set is applied. The agent can propose again.",
  cancel: "Cancel",
  applied: "Applied. Each change is in the audit log with this set.",
  failedAt: (n: number) => `Change ${n} failed; the changes after it weren't applied. The ones before it stay applied: undo them below if you need to.`,
  denied: "Denied: nothing was applied.",
  superseded: "You narrowed this set; the narrowed one replaces it.",
  openNarrowed: "Open the narrowed set",
  expired: "This set expired before anyone confirmed it. The agent can propose it again.",
  stale: "The policy changed since this was proposed, so it can't be applied as shown. Ask the agent to propose it again.",
  toFinish: "To finish",
  joinTokens: "Broker join tokens",
  joinTokensHint: "Shown once, here only. Copy each to the broker's host now.",
  undo: "Undo all",
  undoSome: "Undo",
  undoTitle: "Undo these changes?",
  undoBody: "Connections they renamed get their names back, connections they created are disabled and join tokens they made stop working. If they changed the policy, it goes back to the version before them (to the default settings, if there was none). Changes marked \"undo by hand\" stay as they are.",
  undoWithPasskey: "Undo with passkey",
  othersTitle: "The policy was also changed outside setup mode",
  othersBody: "Undo all goes back to the policy from before setup mode, so it would undo these changes too:",
  you: "You",
  othersChange: (version: number, at: string) => `policy version ${version}, ${at}`,
  othersDiff: (version: number) => `What policy version ${version} changed`,
  undoOthers: "Undo these too, with passkey",
  leaveIt: "Leave everything as it is",
  undone: "Undone.",
  undonePartly: "Undo all undid what it could. The changes still marked applied, undo by hand or failed are as they were: check them and undo them by hand.",
  undoKind: { policy: "rolls back", disable_connection: "disabled on undo", revoke_join_token: "revoked on undo", rename_back: "renamed back on undo", manual: "undo by hand" } as Record<Schemas["ChangeSetItem"]["undo"], string>,
  stepUp: {
    confirm: "Apply these changes",
    undo: "Undo these changes",
    undoOthers: "Also undoes",
    agentTitle: (who: string) => `Title, in ${who}'s words (not checked)`,
    set: "Change set",
    summary: "What kelso checked",
    change: (n: number) => `Change ${n}`,
    added: (n: number) => `Change ${n}, line added`,
    removed: (n: number) => `Change ${n}, line removed`,
  },
  confirmed: "Being applied. If this doesn't change within ten minutes, kelso stopped while applying it, and the set is then shown as failed with the change that was running.",
  // Setup mode.
  modeTitle: "Setup mode",
  modeDescription: "For a short time, one of your agents makes setup changes itself, as you, without asking each time. Everything it changes is listed, and you can undo all of it when it ends.",
  modeOff: "Setup mode is off.",
  agent: "Agent",
  noAgents: "You have no agent yet. Create one on the Devices page, or with `kelso agent token`.",
  duration: "For",
  minutes: (n: number) => `${n} min`,
  mayDo: "While it's on, the agent may:",
  mayDoItems: ["write and activate policy", "change what agents may do", "create, rename and disable connections", "create broker groups and join tokens", "create and change watches"],
  never: "It never may:",
  neverItems: [
    "mark a source or person as trusted, or classify unknown requests",
    "turn the protection against steering off",
    "decide approvals, or confirm change sets",
    "give itself or others new tokens, devices or logins",
    "enter credentials or confirm a connection: you finish those yourself",
  ],
  endsWhen: "It ends when the time is up, when you sign out, when your passkeys change, or when you end it.",
  open: "Turn on with passkey",
  onFor: "Setup mode is on for",
  left: (mmss: string) => `${mmss} left`,
  extend: "Extend",
  extendTo: (n: number) => `Set to ${n} min from now`,
  end: "End now",
  ended: "Setup mode ended.",
  endReason: {
    expired: "Its time was up.",
    signed_out: "You signed out.",
    agent_ended: "The agent's access ended.",
    confirmation_changed: "Your passkeys changed.",
    ended: "It was ended.",
  } as Record<EndReason, string>,
  reviewLog: "Review what it changed",
  modeStepUp: {
    open: (who: string, n: number) => `Turn on setup mode for ${who} for ${n} minutes`,
    extend: (n: number) => `Extend setup mode to ${n} minutes from now`,
  },
};

export type ChangeSetsText = typeof en;

export const changeSetsText: Record<Lang, ChangeSetsText> = { en };

type ChangeSet = Schemas["ChangeSet"];

/** stepUpChange is what the passkey dialog shows for confirming or undoing a set: kelso's own words in its title, the
 * agent's title only as a line labelled as the agent's words, then the gateway's summary and each change's, with each
 * line a policy or activation item adds or removes (the touch is bound to them, through the set's digest). */
export function stepUpChange(t: ChangeSetsText, s: ChangeSet, action: "confirm" | "undo", me?: string): { title: string; lines: { label: string; value: string; code?: boolean }[] } {
  const who = s.proposed_by.name || s.proposed_by.principal;
  const titleLine = s.kind === "proposal" ? { label: t.stepUp.agentTitle(who), value: s.title } : { label: t.stepUp.set, value: s.title };
  return {
    title: action === "confirm" ? t.stepUp.confirm : t.stepUp.undo,
    lines: [
      titleLine,
      { label: t.stepUp.summary, value: s.summary },
      ...(action === "undo" ? (s.policy_changes_by_others ?? []).map((c) => ({ label: t.stepUp.undoOthers, value: `${c.by === me ? t.you : c.name || c.by}: ${t.othersChange(c.version, c.at)}` })) : []),
      ...s.items.flatMap((it) => [
        { label: t.stepUp.change(it.index + 1), value: it.diff.summary },
        ...(it.diff.lines ?? []).filter((l) => l.op !== " ").map((l) => ({ label: l.op === "+" ? t.stepUp.added(it.index + 1) : t.stepUp.removed(it.index + 1), value: l.text, code: true })),
      ]),
    ],
  };
}
