// The Audit page's words (22 Screens: Audit; 12 Verification), one table per locale. The language follows
// the browser's (pageLang), as the connection pages and the Permissions page do. Entry kinds, event names and fields are
// the log's own codes and stay as written; what an entry holds goes through PlainText.

import type { Lang } from "./permissions";

const en = {
  title: "Audit log",
  description: "Every visit checks the gateway's log against the keys and checkpoint this browser verified before.",
  checkAgain: "Check again",
  loading: "the audit log",
  loadingEntries: "entries",
  matching: "Matching entries, oldest first",
  latest: "Latest entries",
  filter: "Filter the entries",
  kind: "Kind",
  anyKind: "Any kind",
  connection: "Connection",
  anyConnection: "Any connection",
  from: "From",
  fromHint: "Written on or after this day.",
  to: "To",
  toHint: "Written on or before this day.",
  rangeError: "From is after To.",
  apply: "Apply filters",
  clear: "Clear filters",
  noMatch: "No entries match these filters.",
  noEntries: "No entries yet.",
  afterCheckpoint: "after the verified checkpoint",
  state: { present: "present", pruned: "pruned", erased: "erased" } as Record<string, string>,
  scopeOwn: "You see your own calls and the workspace's events about you: an owner, admin or auditor sees the whole log.",
  scopeAll: "You see the whole workspace's log. Entries of members' personal connections are metadata only: who, when, which connection and op, never what was read or written.",
  redacted: "Metadata only",
  redactedHint: "A member's personal connection: the log keeps its content from you.",
  loadingMore: "Loading…",
  loadMore: "Load more",
  raw: "Raw entry with ids",
  verified: (n: number) => `Log verified up to entry ${n}`,
  firstCheck: "First check in this browser: this checkpoint is the anchor for the next ones.",
  proven: (n: number) => `Proven to extend the checkpoint verified before (${n} entries).`,
  same: (n: number) => `The same tree as the checkpoint verified before (${n} entries).`,
  /** The first pin's warning, before and after the CLI command. */
  firstPin: (n: number): [string, string] => [
    `Pinned ${n === 1 ? "the gateway's audit log key" : `${n} audit log keys`} for the first time. Compare the key id below with what `,
    " prints on a machine you trust.",
  ],
  keyAdded: "A new audit log key joined through its rotation checkpoint.",
  keyNarrowed: "An audit log key was retired or disabled.",
  log: "Log",
  keys: "Log keys",
  keyId: "key id",
  checkpoints: (from: number, until: number | undefined) => `(checkpoints from ${from}${until ? ` to ${until}` : ", in use"})`,
  pageOnly: "This browser doesn't keep site data, so the anchor lasts for this page only.",
  originNote:
    "The anchor lives on this gateway's origin: it catches history rewritten in the gateway's database, not a gateway serving modified pages. The CLI is the independent check.",
  alarm: "Audit log alarm",
  noVerify: "The audit log doesn't verify",
  alarmBody: "The gateway serves a log that doesn't extend the one this browser verified before. Keep the evidence and check with kelso audit verify before you trust this gateway again.",
  unchanged: "Nothing was changed in this browser's anchors.",
  forget: "Forget this browser's anchors for this gateway",
};

export type AuditText = typeof en;

export const auditText: Record<Lang, AuditText> = { en };
