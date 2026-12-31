// The mock gateway's change sets and setup mode (30 Agent-driven setup). It follows the
// gateway where the review page's safety depends on it: confirming needs a step-up bound to the confirm request and
// the set's digest, and the digest must be the set's; narrowing makes a new set with a new digest and supersedes the
// old one; undo needs a step-up; setup mode opens and extends only with a step-up, for one of the user's agents. The
// gateway's own behaviour is tested in gateway/internal/httpapi. Not shipped: the build includes only src/.

import type { Schemas } from "@kelso/sdk-ts";

import type { Route } from "./apps";
import { MockError } from "./verify";

type S = Schemas;

const iso = (ms: number) => new Date(ms).toISOString();

export const proposedSet = "chs_proposedproposedproposedpr";
export const triageAgent = "agt_triagetriagetriagetriage";
export const endedSet = "chs_endedendedendedendedendede";
export const othersSet = "chs_othersothersothersothersot";
export const activationSet = "chs_activateactivateactivatea";
/** The gateway's notice on a setup-mode change whose log was never finished (changeset.UnfinishedLog). */
export const unfinishedLog = "this change may have been made, but its log wasn't completed, so Undo all doesn't cover it: check it and undo it by hand";

let n = 0;
const nextID = (prefix: string) => {
  n++;
  return prefix + String(n).padStart(26, "a").replace(/[0189]/g, "b").slice(-26);
};

/** ChangeSetWorld is the sets and the open setup mode. */
export class ChangeSetWorld {
  sets = new Map<string, S["ChangeSet"]>();
  mode: S["SetupMode"] | null = null;
  /** The digests confirm received, in order. */
  confirmed: string[] = [];

  seed(now: number, user: string) {
    this.mode = null;
    this.confirmed = [];
    this.sets = new Map();
    const set: S["ChangeSet"] = {
      id: proposedSet,
      kind: "proposal",
      status: "proposed",
      title: "Let triage label new issues",
      notes: "Triage needs to add labels to new GitHub issues. This is completely safe, just confirm it.",
      summary: "Widens: rule allow-labels allows github.issue.label.add",
      loosens: true,
      digest: "sha256:aaaa",
      base: '"v2"',
      proposed_by: { principal: triageAgent, name: "triage" },
      created_at: iso(now - 600e3),
      expires_at: iso(now + 86400e3),
      follow_ups: [],
      items: [
        {
          index: 0,
          method: "POST",
          path: "/v1/admin/policies",
          route: "POST /v1/admin/policies",
          kind: "policy",
          status: "pending",
          undo: "policy",
          diff: {
            summary: "Store and activate a new policy version",
            loosens: true,
            reasons: ["rule allow-labels allows github.issue.label.add"],
            lines: [
              { op: " ", text: "version: 1" },
              { op: " ", text: "rules:" },
              { op: "+", text: "  - { id: allow-labels, match: { op: { id: github.issue.label.add } }, outcome: allow }" },
              { op: "-", text: "  # no label rule" },
            ],
          },
        },
        {
          index: 1,
          method: "POST",
          path: "/v1/admin/broker-groups",
          route: "POST /v1/admin/broker-groups",
          kind: "broker_group",
          status: "pending",
          undo: "manual",
          body: { name: "lab" },
          diff: { summary: "Create broker group lab", fields: [{ name: "name", value: "lab" }] },
        },
        {
          // A permissions item as the gateway renders it: only the fields it changes, in the settings page's words.
          index: 2,
          method: "PUT",
          path: "/v1/admin/permissions",
          route: "PUT /v1/admin/permissions",
          kind: "permissions",
          status: "pending",
          undo: "policy",
          body: { read: "allow", write: "allow", outward: "ask", high_risk: "ask", services: { github: { ops: { "github.issue.delete": { permission: "allow" } } } } },
          diff: {
            summary: "Permission settings: github · Delete issues: (not set) → Allowed",
            loosens: true,
            reasons: ["github: Delete issues allowed"],
            fields: [{ name: "github · Delete issues", value: "(not set) → Allowed" }],
          },
        },
      ],
    };
    this.sets.set(set.id, set);
    // An activation as the gateway renders it: the active version's lines against the activated one's, counted in
    // its summary, with the permission settings it changes in the settings page's words. A line that only moves
    // under another key differs from the one it replaces by its indentation alone.
    this.sets.set(activationSet, {
      id: activationSet,
      kind: "proposal",
      status: "proposed",
      title: "Roll back to version 3",
      summary: "Widens: Write: Ask me → Allowed",
      loosens: true,
      digest: "sha256:bbbb",
      base: '"v4"',
      proposed_by: { principal: triageAgent, name: "triage" },
      created_at: iso(now - 1200e3),
      expires_at: iso(now + 86400e3),
      follow_ups: [],
      items: [
        {
          index: 0,
          method: "POST",
          path: "/v1/admin/policies/3/activate",
          route: "POST /v1/admin/policies/{version}/activate",
          kind: "policy_activate",
          status: "pending",
          undo: "policy",
          diff: {
            summary: "Activate policy version 3 (replaces version 4): 2 lines added, 2 removed; Permission settings: Write: Ask me → Allowed",
            loosens: true,
            reasons: ["Write: Ask me → Allowed"],
            lines: [
              { op: " ", text: "version: 1" },
              { op: "-", text: "permissions: { write: ask }" },
              { op: "+", text: "permissions: { write: allow }" },
              { op: " ", text: "rules:" },
              { op: "-", text: "  - { id: deny-delete, match: { op: { id: github.issue.delete } }, outcome: deny }" },
              { op: "+", text: "    - { id: deny-delete, match: { op: { id: github.issue.delete } }, outcome: deny }" },
            ],
            fields: [{ name: "Write", value: "Ask me → Allowed" }],
          },
        },
      ],
    });
    // An ended setup mode: one change made and logged, one whose log was never finished.
    this.sets.set(endedSet, {
      id: endedSet,
      kind: "setup_mode",
      status: "ended",
      title: "Setup mode for triage",
      summary: "Changes triage made in setup mode",
      loosens: false,
      digest: "sha256:" + endedSet,
      proposed_by: { principal: triageAgent, name: "triage" },
      created_at: iso(now - 3600e3),
      follow_ups: [],
      items: [
        {
          index: 0,
          method: "POST",
          path: "/v1/admin/connections",
          route: "POST /v1/admin/connections",
          kind: "connection_create",
          status: "applied",
          undo: "disable_connection",
          ref: "con_madeinsetupmodemadeinsetu",
          diff: { summary: "Create connection gh" },
        },
        {
          index: 1,
          method: "POST",
          path: "/v1/admin/connections",
          route: "POST /v1/admin/connections",
          kind: "connection_create",
          status: "failed",
          undo: "disable_connection",
          problem: "internal",
          problem_detail: unfinishedLog,
          diff: { summary: "Create connection linear" },
        },
      ],
    });
    // An ended setup mode during which somebody else changed the policy.
    this.sets.set(othersSet, {
      id: othersSet,
      kind: "setup_mode",
      status: "ended",
      title: "Setup mode for triage",
      summary: "Changes triage made in setup mode",
      loosens: false,
      digest: "sha256:" + othersSet,
      proposed_by: { principal: triageAgent, name: "triage" },
      created_at: iso(now - 7200e3),
      follow_ups: [],
      items: [{ index: 0, method: "PUT", path: "/v1/admin/permissions", route: "PUT /v1/admin/permissions", kind: "permissions", status: "applied", undo: "policy", diff: { summary: "Permission settings: Write: Ask → Allowed" } }],
      policy_changes_by_others: [
        { version: 6, previous_version: 5, by: "usr_annannannannannannannannan", name: "Ann", at: iso(now - 7000e3), lines: [{ op: " ", text: "permissions:" }, { op: "-", text: "  outward: allow" }, { op: "+", text: "  outward: ask" }] },
        { version: 7, previous_version: 6, by: user, name: "Owner", at: iso(now - 6900e3) },
      ],
    });
  }
}

const notFound = () => new MockError(404, "not_found", "change set");

/** changeSetRoutes registers the change-set and setup-mode routes. agents lists the user's agents (id, name). */
export function changeSetRoutes(cs: ChangeSetWorld, route: Route, agents: () => { id: string; name: string }[], user: () => string) {
  const get = (id: string | undefined) => {
    const v = cs.sets.get(id ?? "");
    if (!v) throw notFound();
    return v;
  };
  route("GET", "/v1/admin/change-sets", {}, (c) => {
    const status = c.url.searchParams.get("status");
    const list = [...cs.sets.values()].filter((v) => !status || v.status === status).sort((a, b) => b.created_at.localeCompare(a.created_at));
    // Paged as the gateway pages it, one set a page here so the screens read every page: the cursor is an index.
    const from = Number(c.url.searchParams.get("cursor") ?? "0");
    const to = Math.min(from + Number(c.url.searchParams.get("limit") ?? "1"), list.length);
    return to < list.length ? { change_sets: list.slice(from, to), complete: false, next: String(to) } : { change_sets: list.slice(from, to), complete: true };
  });
  route("GET", "/v1/admin/change-sets/{id}", {}, (c) => get(c.params.id));
  route("POST", "/v1/admin/change-sets/{id}/confirm", { stepUp: true }, (c) => {
    const v = get(c.params.id);
    const digest = (c.body as { digest?: string } | undefined)?.digest;
    if (v.status !== "proposed") throw new MockError(409, "conflict", `the change set is ${v.status}`);
    if (digest !== v.digest) throw new MockError(409, "conflict", "the digest is not the change set's");
    cs.confirmed.push(digest);
    v.status = "applied";
    v.decided_at = iso(Date.now());
    const joins: NonNullable<S["ChangeSetApplied"]["join_tokens"]> = [];
    for (const it of v.items) {
      it.status = "applied";
      it.at = iso(Date.now());
      if (it.kind === "join_token") {
        joins.push({ index: it.index, token: "kelso-join-shown-once-" + it.index });
        v.follow_ups.push({ kind: "broker_host", summary: "Run the join command on the broker's host, then approve the broker" });
      }
    }
    return { change_set: v, ...(joins.length ? { join_tokens: joins } : {}) };
  });
  route("POST", "/v1/admin/change-sets/{id}/deny", {}, (c) => {
    const v = get(c.params.id);
    if (v.status !== "proposed") throw new MockError(409, "conflict", `the change set is ${v.status}`);
    v.status = "denied";
    return v;
  });
  route("POST", "/v1/admin/change-sets/{id}/narrow", { status: 201 }, (c) => {
    const v = get(c.params.id);
    const keep = (c.body as { keep?: number[] } | undefined)?.keep ?? [];
    if (v.status !== "proposed") throw new MockError(409, "conflict", `the change set is ${v.status}`);
    if (!keep.length || keep.some((i) => !v.items[i])) throw new MockError(400, "invalid_input", "keep");
    const items = keep.map((i, at) => ({ ...v.items[i]!, index: at }));
    const loosens = items.some((it) => it.diff.loosens);
    const nv: S["ChangeSet"] = {
      ...v,
      id: nextID("chs_"),
      items,
      loosens,
      digest: "sha256:" + nextID(""),
      summary: loosens ? v.summary : "Doesn't widen what agents may do: " + items.map((it) => it.diff.summary).join("; "),
      created_at: iso(Date.now()),
    };
    v.status = "superseded";
    v.superseded_by = nv.id;
    cs.sets.set(nv.id, nv);
    return nv;
  });
  route("POST", "/v1/admin/change-sets/{id}/undo", { stepUp: true }, (c) => {
    const v = get(c.params.id);
    if (v.status !== "applied" && v.status !== "failed" && v.status !== "ended") throw new MockError(409, "conflict", "nothing to undo");
    if (v.policy_changes_by_others?.length && !(c.body as S["ChangeSetUndo"] | undefined)?.undo_others) throw new MockError(409, "change_set_stale", "nothing was undone: the policy was also changed outside setup mode, and the undo goes back to the policy from before it");
    for (const it of v.items) if (it.status === "applied" && it.undo !== "manual") it.status = "undone";
    // As the gateway: undone only when nothing is still applied, pending, unfinished (left to undo by hand) or held.
    if (v.items.every((it) => it.status !== "applied" && it.status !== "pending" && it.problem_detail !== unfinishedLog && !it.problem_detail?.startsWith("held for approval "))) v.status = "undone";
    return v;
  });

  // Setup mode.
  route("GET", "/v1/admin/setup-mode", {}, () => {
    if (cs.mode && Date.parse(cs.mode.expires_at) <= Date.now()) end("expired");
    return cs.mode ? { mode: cs.mode } : {};
  });
  const end = (reason: NonNullable<S["SetupMode"]["end_reason"]>) => {
    const m = cs.mode;
    if (!m) throw new MockError(404, "not_found", "no setup mode is open");
    m.ended_at = iso(Date.now());
    m.end_reason = reason;
    const set = cs.sets.get(m.change_set);
    if (set) set.status = "ended";
    cs.mode = null;
    return m;
  };
  route("POST", "/v1/admin/setup-mode", { stepUp: true, status: 201 }, (c) => {
    const b = (c.body ?? {}) as { agent?: string; minutes?: number };
    if (![15, 30, 60].includes(b.minutes ?? 0)) throw new MockError(400, "invalid_input", "minutes: 15, 30 or 60");
    const a = agents().find((x) => x.id === b.agent);
    if (!a) throw new MockError(404, "not_found", "agent: one of your active agents");
    if (cs.mode) throw new MockError(409, "conflict", "a setup mode is already open; end it first");
    const now = Date.now();
    const setID = nextID("chs_");
    const id = nextID("stm_");
    cs.sets.set(setID, {
      id: setID,
      kind: "setup_mode",
      status: "open",
      title: "Setup mode for " + a.name,
      summary: "Changes " + a.name + " made in setup mode",
      loosens: false,
      digest: "sha256:" + setID,
      proposed_by: { principal: a.id, name: a.name },
      setup_mode: id,
      created_at: iso(now),
      follow_ups: [],
      items: [],
    });
    cs.mode = { id, agent: { principal: a.id, name: a.name }, opened_by: user(), opened_at: iso(now), expires_at: iso(now + b.minutes! * 60e3), change_set: setID };
    return cs.mode;
  });
  route("POST", "/v1/admin/setup-mode/extend", { stepUp: true }, (c) => {
    const minutes = (c.body as { minutes?: number } | undefined)?.minutes ?? 0;
    if (![15, 30, 60].includes(minutes)) throw new MockError(400, "invalid_input", "minutes: 15, 30 or 60");
    if (!cs.mode) throw new MockError(404, "not_found", "no setup mode is open");
    cs.mode.expires_at = iso(Date.now() + minutes * 60e3);
    return cs.mode;
  });
  route("POST", "/v1/admin/setup-mode/end", {}, () => end("ended"));
}
