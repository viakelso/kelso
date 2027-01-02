// The mock gateway behind the admin's dev server and end-to-end tests: MSW handlers over an in-memory world, typed
// against the OpenAPI types in @kelso/sdk-ts. It behaves like the gateway where the admin's security depends on it:
// passkey ceremonies with real signature checks, the session cookie bound to the page's DPoP key with server nonces,
// the CSRF header, content type and Origin checks, step-ups bound to the exact request hash, approval challenges
// over the statement bytes, and HPKE-sealed credentials it opens with the broker's key. It records every exchange so
// the canary tests can search them. Not shipped: the build includes only src/.

import { githubID } from "./ids";
import { mockIssuer } from "./issuer";
import { b64url, canonicalize, cbor, connstatement, display, hpke, recovery, type Schemas, statement, stepup } from "@kelso/sdk-ts";
import { http, HttpResponse } from "msw/http";

import githubManifest from "../../../../api/manifests/github/v1.json" with { type: "json" };
import githubSetup from "../../../../api/manifests/github/setup.json" with { type: "json" };
import googleManifest from "../../../../api/manifests/google/v1.json" with { type: "json" };
import googleSetup from "../../../../api/manifests/google/setup.json" with { type: "json" };
import atlassianManifest from "../../../../api/manifests/atlassian/v1.json" with { type: "json" };
import atlassianSetup from "../../../../api/manifests/atlassian/setup.json" with { type: "json" };
import linearManifest from "../../../../api/manifests/linear/v1.json" with { type: "json" };
import linearSetup from "../../../../api/manifests/linear/setup.json" with { type: "json" };
import slackManifest from "../../../../api/manifests/slack/v1.json" with { type: "json" };
import slackSetup from "../../../../api/manifests/slack/setup.json" with { type: "json" };

import { BrowserProfilesWorld, browserProfileRoutes } from "./browser-profiles";
import { MockAuditLog } from "./audit";
import { accessLimitRoutes, loosensHeading, PermWorld, permissionDetails, permissionRoutes, workspacePermissions } from "./permissions";
import { PolicyWorld, policyRoutes } from "./policy";
import { boardApp, AppsWorld, appRoutes, stepUpCheck } from "./apps";
import { ChangeSetWorld, changeSetRoutes } from "./changesets";
import { missingScope } from "./scopes";
import { bobID, endDrafts, handOverDetails, keptNotice, TeamWorld, teamControl, teamRoutes } from "./team";
import { healthRoutes, pickLocale, stateOf, setActivity } from "./health";
import { IdentityWorld, identityRoutes, isFloorStepUp } from "./identity";
import { checkClientData, MockError, mockWorkspace, type StoredPasskey, verifyAssertion, verifyDPoP } from "./verify";

type S = Schemas;
const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const id = (prefix: string) => prefix + Array.from(rnd(16), (b) => "abcdefghijklmnopqrstuvwxyz234567"[b & 31]).join("").slice(0, 26);
const iso = (ms: number) => new Date(ms).toISOString();
/** gatewayGID is the mock gateway's identity hash (ADR-0025), the same for every join token and broker. */
const gatewayGID = b64url.encode(rnd(32));
const sha = async (s: string) => b64url.encode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))));

/** The broker keys of the Go cross-check vector, so seals made in the browser open here. */
export const brokerKeys = {
  broker: "brk_veyjl4yllhvfba2klxa5lzksmm",
  identity_pub: "YrccHwzHS3O8w0fTU31B9IZt9e8UmX-pBBD48y5dfLE",
  sealing_pub: "sbkNIohgLGGhJk7XxGmSv8qTSYU3vH5DbXK7fmsfyhs",
  sealing_pub_sig: "YKpVNojdidr-vjpztQvXA0bej-SFmdmxMrzUWlMHxTZkABJ6wweAYJ6734tfq_hNtX3EyhSibXeZkFVL3mp3Cw",
  sealing_priv: "VrF9SypDHAJqCzD1ajZnzw4mN4v0YgxkvnLgbYfZa-Q",
};
export const workspace = mockWorkspace;
export { githubID };
export const nonce = "mock-dpop-nonce-1";

export interface Exchange {
  method: string;
  path: string;
  requestBody: string;
  status: number;
  responseBody: string;
  /** The call carried Kelso-Background: 1 (polling); the gateway doesn't count it as activity. */
  background: boolean;
}

interface Challenge {
  kind: "create" | "get" | "stepup" | "approval" | "connection";
  challenge: string;
  requestHash?: string;
  summary?: string;
  approvals?: string[];
  /** The answers to a service's question that the statement binds. */
  answers?: S["ServiceQuestionAnswers"];
  /** A CLI step-up handed off to the browser (/step-up/{id}): its bound request and, once confirmed, the assertion. */
  handOff?: { request: stepup.StepUpTarget; deposited?: stepup.StepUpAssertion; denied?: boolean; expiresAt: string; requestedBy?: S["StepUpRequester"] };
  enrol?: { handle?: string; display_name?: string };
  used?: boolean;
}

interface Session {
  user: string;
  jkt: string;
  created: number;
}

// The broker owns the command syntax; these stand in for what the gateway relays from it.
type Guide = { variants: { variant: string; title: string; steps: S["ConnectorSetupStep"][]; after?: string; troubleshooting?: (S["ConnectorSetupTrouble"] & { texts?: Record<string, string> })[] }[] };
type AuthManifest = {
  auth: { variants: { id: string; kind: string; oauth?: { scopes?: string[] } }[] };
  ops: { id: string; kind: string; risk: number; effects: string[] }[];
  config?: { name: string; description?: string; pattern?: string; well_known?: string[] }[];
  fence?: Record<string, string[]>;
};
const guides: Record<string, [AuthManifest, Guide]> = {
  atlassian: [atlassianManifest as AuthManifest, atlassianSetup as Guide],
  github: [githubManifest as AuthManifest, githubSetup as Guide],
  google: [googleManifest as AuthManifest, googleSetup as Guide],
  linear: [linearManifest as AuthManifest, linearSetup as Guide],
  slack: [slackManifest as AuthManifest, slackSetup as Guide],
};

// Op titles as the connectors' Go code names them (the gateway's registry adds them to the manifest's ops).
const opTitles: Record<string, string> = {
  "github.user.get": "Get the authenticated user",
  "github.repo.list": "List repositories",
  "github.repo.get": "Get a repository",
  "github.link.resolve": "Find what a link (URL) points to",
  "github.repo.activity.list": "Read a repository's activity since a time",
  "github.repo.delete": "Delete a repository",
  "github.issue.list": "List issues",
  "github.issue.get": "Get an issue",
  "github.issue.sub_issue.list": "List sub-issues",
  "github.issue.parent.get": "Get an issue's parent",
  "github.issue.create": "Open an issue",
  "github.issue.comment.list": "List comments on an issue or pull request",
  "github.issue.comment.create": "Comment on an issue or pull request",
  "github.pull.list": "List pull requests",
  "github.pull.get": "Get a pull request",
  "github.pull.merge": "Merge a pull request",
  "github.pull.review.list": "List reviews of a pull request",
  "github.notification.list": "List notifications",
  "github.issue.assignee.add": "Assign people to an issue or pull request",
  "github.issue.assignee.remove": "Unassign people from an issue or pull request",
  "github.issue.close": "Close an issue or pull request",
  "github.issue.reopen": "Reopen an issue or pull request",
  "github.issue.label.add": "Add labels to an issue or pull request",
  "github.issue.label.remove": "Remove a label from an issue or pull request",
  "github.issue.reaction.create": "React to an issue or pull request",
  "github.issue.comment.reaction.create": "React to a comment",
  "github.search.issues": "Search the account's issues and pull requests",
  "github.pull.checks.get": "Get the CI state of a pull request",
  "github.pull.review.create": "Comment on or request changes to a pull request",
  "github.pull.approve": "Approve a pull request",
  "github.release.asset.get": "Get a release asset",
  "github.release.asset.download": "Download a release asset",
  "github.file.get": "Get a file at a ref",
  "github.file.download": "Download a repository file",
  "slack.channel.list": "List channels",
  "slack.channel.get": "Get a channel",
  "slack.link.resolve": "Find what a link (URL) points to",
  "slack.message.list": "List messages of a channel or thread",
  "slack.message.post": "Post a message",
  "google.message.list": "List mail",
  "google.message.search": "Search mail",
  "google.message.get": "Read a mail message",
  "google.message.send": "Send mail",
  "atlassian.jira.user.get": "Get the connected Jira account",
  "atlassian.jira.project.list": "List projects",
  "atlassian.jira.project.get": "Get a project",
  "atlassian.jira.issue.search": "Search issues",
  "atlassian.jira.issue.get": "Get an issue",
  "atlassian.jira.issue.children.list": "List an issue's child issues",
  "atlassian.jira.issue.remote_link.list": "List an issue's remote links",
  "atlassian.jira.issue.comment.list": "List comments on an issue",
  "atlassian.jira.issue.transition.list": "List an issue's transitions",
  "atlassian.jira.attachment.list": "List an issue's attachments",
  "atlassian.jira.attachment.download": "Download an attachment",
  "atlassian.jira.issue.comment.create": "Comment on an issue",
  "atlassian.jira.issue.transition": "Change an issue's status",
  "atlassian.jira.issue.assign": "Assign an issue",
  "atlassian.jira.issue.labels.update": "Add and remove an issue's labels",
  "atlassian.confluence.space.list": "List spaces",
  "atlassian.confluence.space.get": "Get a space",
  "atlassian.confluence.page.get": "Get a page",
  "atlassian.confluence.page.search": "Search pages",
  "atlassian.confluence.page.children.list": "List a page's child pages",
  "atlassian.confluence.page.comment.list": "List comments on a page",
  "atlassian.confluence.attachment.list": "List a page's attachments",
  "atlassian.confluence.attachment.get": "Get an attachment",
  "atlassian.confluence.attachment.download": "Download an attachment",
  "atlassian.confluence.page.create": "Create a page",
  "atlassian.confluence.page.update": "Edit a page",
  "atlassian.confluence.page.comment.create": "Comment on a page",
  "atlassian.confluence.attachment.upload": "Attach a file to a page",
};
const floorEffects = new Set(["money", "destructive", "security", "irreversible"]);
const highRiskEffects = new Set(["money", "destructive", "security", "irreversible", "cost"]);

/** categoriesOf is pkg/manifest OpCategories: an op's action categories from its kind, risk and effects (30 Categories). */
export function categoriesOf(kind: string, risk: number, effects: string[]): S["ConnectorOp"]["categories"] {
  const all: S["ConnectorOp"]["categories"] = ["write", "outward", "high_risk"];
  if (kind === "read") return risk === 1 && !effects.length ? ["read"] : ["read", ...categoriesOf("write", risk, effects)];
  if (kind !== "write") return all;
  let outward = false;
  let high = false;
  for (const e of effects) {
    if (e === "outward") outward = true;
    else if (highRiskEffects.has(e)) high = true;
    else return all;
  }
  if (risk >= 4 || risk < 1) high = true;
  if (risk < 3) outward = false;
  if (risk === 3 && !high) outward = true;
  const out: S["ConnectorOp"]["categories"] = [];
  if (outward) out.push("outward");
  if (high) out.push("high_risk");
  return out.length ? out : ["write"];
}

/** opsOf lists a connector's ops by risk, as the gateway does (admin.connectorOps). */
function opsOf(connector: string): S["ConnectorOp"][] {
  const m = guides[connector]?.[0];
  return (m?.ops ?? [])
    .map((o) => ({ id: o.id, title: opTitles[o.id] ?? o.id, kind: o.kind as "read" | "write", risk: o.risk, critical: o.effects.some((e) => floorEffects.has(e)), categories: categoriesOf(o.kind, o.risk, o.effects), ...("explicit" in o && o.explicit ? { explicit: true } : {}) }))
    .sort((a, b) => a.risk - b.risk || a.id.localeCompare(b.id));
}

/** setupOf joins a connector's real setup guide with its manifest, as the gateway does (admin.setupGuide). */
function setupOf(connector: string): S["ConnectorSetup"] | undefined {
  const g = guides[connector];
  if (!g) return undefined;
  const [m, guide] = g;
  const oauthScopes = m.auth.variants.find((v) => v.oauth?.scopes?.length)?.oauth?.scopes;
  return {
    variants: guide.variants.flatMap((gv) => {
      const mv = m.auth.variants.find((v) => v.id === gv.variant);
      if (!mv) return [];
      const scopes = mv.oauth?.scopes ?? oauthScopes;
      // The wizard's phases (api/manifests GuideVariant.Phases): the steps before the app secret's create the app.
      const at = gv.steps.findIndex((st) => st.show === "app_secret_command");
      const steps = at < 0 ? gv.steps : gv.steps.map((st, i) => ({ ...st, phase: i < at ? ("create" as const) : i === at ? ("app" as const) : ("sign_in" as const) }));
      return [{ variant: gv.variant, kind: mv.kind, title: gv.title, steps, ...(scopes ? { scopes } : {}), ...(gv.after ? { after: gv.after } : {}), ...(gv.troubleshooting?.length ? { troubleshooting: gv.troubleshooting.map((t) => ({ when: t.when, text: t.text, ...(t.link ? { link: t.link } : {}) })) } : {}) }];
    }),
  };
}

const localCommands = (id: string) => ({
  local_ceiling_command: `kelso-broker ceiling apply --connection ${id} --allow-changes`,
  local_credential_command: `kelso-broker credential set --connection ${id} --slot {slot}`,
  local_delete_command: `kelso-broker connection delete --connection ${id}`,
  local_enable_command: `kelso-broker connection enable ${id}`,
});

const ceiling = (access: "read" | "read_write", ops: string[]): S["Ceiling"] => ({ access, ops, raw: "deny", mcp: "deny", rate: { rps: 10, burst: 20, concurrency: 4 } });

export class World {
  origin: string;
  rpID: string;
  user = "usr_dddddddddddddddddddddddddd";
  passkeys: StoredPasskey[] = [];
  /** The passkeys (ids) the active broker reports pinned as owner approvers (26). */
  pinned = new Set<string>();
  /** The recovery key's public half, once the owner set it (ADR-0045); never the private half. */
  recoveryKey: { publicKey: string; fingerprint: string; setAt: string } | null = null;
  // Approval notifications (ADR-0054): the settings as the API shows them, the destinations received, the tests sent.
  notify: S["NotificationSettings"] = { configured: false };
  notifyBodies: S["NotificationSettingsUpdate"][] = [];
  notifyStaged = new Map<string, { n: Partial<S["NotificationSettings"]>; expires: number }>();
  notifyTests = 0;
  sessions = new Map<string, Session>();
  challenges = new Map<string, Challenge>();
  /** asksNext holds, by approval, the service's question its call ends up waiting for. */
  asksNext = new Map<string, string>();
  /** Owner confirmations a CLI handed off to the browser (28), by challenge id. optionsChallenge, when set, is the
   * challenge the page's options carry instead of the statement's (a gateway asking to sign something else). */
  connectionHandOffs = new Map<string, { statement: string; challenge: string; optionsChallenge?: string; expiresAt: string; deposited?: boolean }>();
  jtis = new Set<string>();
  enrolCodes = new Set<string>(["ENR-MOCK-CODE"]);
  approvals = new Map<string, S["Approval"]>();
  connections = new Map<string, S["Connection"]>();
  /** Sign-ins begun here (beginConnectionOAuth's flow), as getConnectionOAuthFlow reports them; the callback ends the newest of its connection. */
  oauthFlows = new Map<string, S["OAuthFlowStatus"]>();
  groups: S["BrokerGroup"][] = [];
  // The workspace's connection settings (chat actors, person_token_shared).
  sharedPersonAccounts = false;
  draftsTried = ""; // kelso goes on trying to delete what a removal leaves (/__mock/connection)
  /** The workspace's limit settings it has set (absent: the default), and each limit's use. */
  limits: Partial<Record<S["WorkspaceLimit"]["setting"], number>> = {};
  limitUsed: Partial<Record<S["WorkspaceLimit"]["setting"], number>> = {};
  /** Whether the two-person rule holds a raise of an approval limit (a second owner or admin to ask). */
  holdsLimitRaises = false;
  checkTimeoutMs = 25_000; // the gateway's --check-timeout (its default)
  /** Labels a rename retired, with the connection that held them: reserved for good, as at the gateway. */
  retiredLabels = new Map<string, string>();
  /** Connections created under an older connector version: what refreshing them adds (09 Connector updates). */
  stale = new Map<string, string[]>();
  brokers = new Map<string, S["Broker"]>();
  devices = new Map<string, S["DeviceAuthorization"]>();
  /** The user's signed-in devices and agents (Devices page). */
  signedIn: S["SignedInDevice"][] = [];
  bundles: S["AccessBundle"][] = [];
  /** The single connections of a login that follows bundles, by agent. */
  beside = new Map<string, string[]>();
  /** Agents registered from the web session, with their key thumbprint. */
  agents = new Map<string, S["Agent"]>();
  /** Policy versions (mock/policy.ts): version 2 is active and version 3 widens it. */
  policy = new PolicyWorld();
  permissions = new PermWorld();
  log: Exchange[] = [];
  stepUps: { summary: string; requestHash: string }[] = [];
  /** The admin session length the last allowed consent sent (kelso_ttl), for tests. */
  decidedTTL: number | undefined;
  opened: string[] = []; // SHA-256 (base64url) of credentials the broker key opened
  /** Apps, consents, watches and subscriptions (mock/apps.ts). */
  appsWorld = new AppsWorld();
  browserProfiles = new BrowserProfilesWorld();
  /** Change sets and setup mode (mock/changesets.ts). */
  changeSets = new ChangeSetWorld();
  /** The confirmation method, the upstream provider and linked identities (mock/identity.ts). */
  identity: IdentityWorld;
  /** Users, invites, connection members, personal entries and the two-person rule (mock/team.ts). */
  team = new TeamWorld();
  audit!: MockAuditLog;
  private auditSeeded?: Promise<void>;
  constructor(origin: string) {
    this.origin = origin;
    this.rpID = new URL(origin).hostname;
    this.identity = new IdentityWorld(origin);
    this.seed();
  }

  /** auditLog returns the audit log, with a few entries from before the tests: one a day for the four days before
   * today, then one now. */
  auditLog(): Promise<MockAuditLog> {
    this.auditSeeded ??= (async () => {
      const seeded = [
        ["system", "bootstrap", { event: "workspace.created" }],
        ["auth", "enrol", { event: "passkey.registered" }],
        ["config", "broker group created", { event: "broker_group.created", group: "home" }],
        ["admin", "broker approved", { event: "broker.approved", broker: brokerKeys.broker }],
        ["admin", "connection created", { event: "connection.created", connection: githubID, label: "work-github" }],
      ] as const;
      for (const [i, [kind, what, entry]] of seeded.entries()) {
        await this.audit.append(kind, { ...entry, what }, new Date(Date.now() - (seeded.length - 1 - i) * 86_400_000));
      }
    })();
    return this.auditSeeded.then(() => this.audit);
  }

  seed() {
    const now = Date.now();
    this.audit = new MockAuditLog(`${new URL(this.origin).host}/t/${workspace}`);
    this.auditSeeded = undefined;
    this.policy.seed(now, this.user);
    this.permissions.seed();
    this.groups = [{ id: "bgr_homehomehomehomehomehome", name: "home", auto_approve: false, required_assurance: "none" }];
    const manifests = [
      { id: "github", version: "1.0.0" },
      { id: "slack", version: "1.0.0" },
      { id: "google", version: "1.0.0" },
      { id: "atlassian", version: "1.0.0" },
    ];
    const cap = ceiling("read", ["*"]);
    this.brokers = new Map([
      [
        brokerKeys.broker,
        { id: brokerKeys.broker, group: this.groups[0]!.id, status: "active", assurance: "self-reported", version: "1.0.0", identity_pub: brokerKeys.identity_pub, sealing_pub: brokerKeys.sealing_pub, sealing_pub_sig: brokerKeys.sealing_pub_sig, join_token_id: "join_aaaaaaaaaaaaaaaaaaaaaaaaaa", join_gid: gatewayGID, sas: "H3KD9-2QXZP-7MA4R-W8C1N", connected: true, last_seen: iso(now - 5000), manifests, settings: { creation_cap: cap, max_inflight: 32 }, local_settings_command: "kelso-broker settings apply", store_mode: "local", management_mode: "remote", created_at: iso(now - 86400e3), approved_at: iso(now - 86000e3) },
      ],
      [
        "brk_pendingpendingpendingpend",
        { id: "brk_pendingpendingpendingpend", group: this.groups[0]!.id, status: "pending", assurance: "none", version: "1.0.0", identity_pub: b64url.encode(rnd(32)), sealing_pub: b64url.encode(rnd(32)), sealing_pub_sig: b64url.encode(rnd(64)), join_token_id: "join_bbbbbbbbbbbbbbbbbbbbbbbbbb", join_gid: gatewayGID, sas: "TQ4M7-KXR2P-WZ9DH-3NF6C", host_claims: { hostname: "nas.local", os: "linux" }, registered_from: "192.0.2.44", connected: true, created_at: iso(now - 60e3) },
      ],
    ]);
    const conn = (c: Partial<S["Connection"]> & Pick<S["Connection"], "id" | "label" | "connector" | "status">): S["Connection"] => ({ connector_major: 1, scope: "shared", broker_group: this.groups[0]!.id, broker: brokerKeys.broker, health: "ok", origin: "tunnel", created_at: iso(now - 3600e3), credential_slots: ["app", "default"], setup: setupOf(c.connector), ...localCommands(c.id), ...c });
    this.retiredLabels = new Map();
    // The inbox was created before the Google connector reached Drive.
    this.stale = new Map([["con_gmailgmailgmailgmailgmailg", ["https://www.googleapis.com/drive/v3/"]]]);
    this.connections = new Map(
      [
        conn({ id: githubID, label: "work-github", connector: "github", status: "active", account_id: "1", account_label: "octocat", health_checked_at: iso(now - 7200e3), requested_ceiling: ceiling("read_write", ["github.issue.*", "github.pull.*"]), stored_ceiling: ceiling("read_write", ["github.issue.*", "github.pull.*"]) }),
        conn({ id: "con_slackslackslackslackslacks", label: "team-slack", connector: "slack", status: "pending", origin: "local", health: "unknown", stored_ceiling: ceiling("read", ["*"]), record_digest: "9d3b6a0c1e7f4a2b8c5d0e6f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b" }),
        conn({ id: "con_gmailgmailgmailgmailgmailg", label: "inbox", connector: "google", status: "disabled", health: "offline", local_enable_command: "kelso-broker connection enable con_gmailgmailgmailgmailgmailg", stored_ceiling: ceiling("read", ["*"]) }),
      ].map((c) => [c.id, c]),
    );
    const ap = (a: Partial<S["Approval"]> & Pick<S["Approval"], "id" | "op" | "summary">): S["Approval"] => ({
      call: id("call_"),
      requester: { root: this.user, root_name: "Owner", leaf: "agt_codingagentcodingagentco", leaf_name: "coding agent", chain: [this.user, "agt_codingagentcodingagentco"] },
      session: "ws_sessionsessionsessionsess",
      connection: githubID,
      target: a.connection === "" ? workspace : (a.connection ?? githubID),
      connection_label: "work-github",
      tier: "op",
      action: "call",
      effects: ["outward"],
      categories: ["write", "outward"],
      critical: false,
      rules: ["writes-need-approval"],
      status: "pending",
      can_decide: true,
      created_at: iso(now - 30e3),
      expires_at: iso(now + 86400e3),
      ...a,
    });
    this.approvals = new Map(
      [
        ap({ id: "apr_mergemergemergemergemerge", op: "github.pull.merge@1", summary: "Merge PR acme/api#412 into main", effects: ["outward", "irreversible"], categories: ["high_risk"], single_reason: "high_risk", critical: true, requester: { root: this.user, root_name: "Owner", leaf: "agt_codingagentcodingagentco", leaf_name: "coding agent", chain: [this.user, "agt_codingagentcodingagentco"], app: boardApp, app_name: "Example app" }, bind: { owner: "acme", repo: "api", number: "412" }, preview: { before: "main @ 3f2a9c1", after: "main @ 3f2a9c1 + 4 commits from fix/login", risk_notes: ["Merges into the default branch."] } }),
        // The two comments share a group (account, service and action) and may be approved together (30 Approving in bulk).
        ap({ id: "apr_commentonecommentonecomm", op: "github.issue.comment@1", summary: "Comment on acme/api#413", created_at: iso(now - 40e3), bind: { owner: "acme", repo: "api", number: "413" }, preview: { text: "Fixed in #412, thanks for the report." } }),
        ap({ id: "apr_commenttwocommenttwocomm", op: "github.issue.comment@1", summary: "Comment on acme/api#414", created_at: iso(now - 35e3), bind: { owner: "acme", repo: "api", number: "414" }, preview: { text: "Duplicate of #413." } }),
        ap({ id: "apr_deceptivedeceptivedecept", op: "github.repo.delete_branch@1", summary: "Delete branch acme/apiі:‮niam", effects: ["destructive"], categories: ["high_risk"], single_reason: "taint", bind: { owner: "acme", repo: "apiі", branch: "‮niam" }, context: { taint: "base" }, rules: ["destructive-needs-approval"] }),
        // History.
        ap({ id: "apr_donedonedonedonedonedonedo", op: "github.issue.comment@1", summary: "Comment on acme/web#9", status: "executed", can_decide: false, created_at: iso(now - 7200e3), executed_at: iso(now - 7100e3), result_summary: "Comment created" }),
        ap({ id: "apr_deniedslackdeniedslackde", op: "slack.chat.post@1", summary: "Post in #general", connection: "con_slackslackslackslackslacks", connection_label: "team-slack", status: "denied", can_decide: false, created_at: iso(now - 3 * 3600e3), bind: { channel: "C024BE91L" }, preview: { text: "Deploying now, hold merges." }, decisions: [{ by: this.user, level: "top", verdict: "deny", at: iso(now - 3 * 3600e3 + 60e3), comment: "Not in #general, use #deploys." }] }),
        ap({ id: "apr_expiredexpiredexpiredexp", op: "github.issue.close@1", summary: "Close acme/api#300", status: "expired", can_decide: false, created_at: iso(now - 3 * 86400e3), expires_at: iso(now - 2 * 86400e3), bind: { owner: "acme", repo: "api", number: "300" } }),
        ap({ id: "apr_cancelledcancelledcancel", op: "github.issue.comment@1", summary: "Comment on acme/web#2", requester: { root: this.user, leaf: "dev_laptoplaptoplaptoplaptop", chain: [this.user, "dev_laptoplaptoplaptoplaptop"] }, status: "cancelled", can_decide: false, created_at: iso(now - 5 * 3600e3), bind: { owner: "acme", repo: "web", number: "2" } }),
      ].map((a) => [a.id, a]),
    );
    this.devices = new Map([["WDJB-MJHT", { user_code: "WDJB-MJHT", client_id: "kelso-cli", client_address: "203.0.113.7", requested_level: "standard", scopes: ["ops:read", "ops:write", "catalog:read", "approvals:wait"], status: "pending", expires_at: iso(now + 600e3) }]]);
    this.signedIn = [
      { id: "dev_laptoplaptoplaptoplaptop", kind: "device", name: "laptop", client_id: "kelso-cli", client_name: "kelso CLI", created_at: iso(now - 86400e3 * 3), last_used_at: iso(now - 600e3), last_address: "203.0.113.7", level: "standard", reach: "all", scopes: ["ops:read", "ops:write", "catalog:read", "approvals:wait"], expires_at: iso(now + 86400e3 * 27), families: 2, access: { ends_at: iso(now + 86400e3 * 30), unless_used: true, soon: false, until_ended: false } },
      { id: "agt_triagetriagetriagetriage", kind: "agent", name: "triage", parent: "dev_laptoplaptoplaptoplaptop", created_at: iso(now - 86400e3), last_used_at: iso(now - 3600e3), last_address: "203.0.113.7", level: "standard", scopes: ["ops:read", "catalog:read"], reach: "fixed", connections: [githubID], connection_labels: { [githubID]: "work-github" }, expires_at: iso(now + 4 * 3600e3), families: 1 },
    ];
    this.agents = new Map();
    this.appsWorld.seed(now);
    this.browserProfiles.seed();
    this.changeSets.seed(now, this.user);
    this.identity.seed(now);
    this.team.seed(now);
  }

  reset() {
    this.passkeys = [];
    this.pinned = new Set();
    this.ended = [];
    this.recoveryKey = null;
    this.notify = { configured: false };
    this.notifyBodies = [];
    this.notifyStaged = new Map();
    this.notifyTests = 0;
    this.sessions.clear();
    this.challenges.clear();
    this.oauthFlows.clear();
    this.jtis.clear();
    this.enrolCodes = new Set(["ENR-MOCK-CODE"]);
    this.log = [];
    this.stepUps = [];
    this.bundles = [];
    this.beside.clear();
    this.opened = [];
    this.decidedTTL = undefined;
    this.seed();
  }

  creationOptions(user: { id: string; name: string; displayName: string }): { challenge_id: string; public_key: Record<string, unknown>; challenge: string } {
    const challenge = b64url.encode(rnd(32));
    return {
      challenge_id: id("cch_"),
      challenge,
      public_key: {
        rp: { id: this.rpID, name: "kelso" },
        user: { id: b64url.encodeText(user.id), name: user.name, displayName: user.displayName },
        challenge,
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        timeout: 60000,
        excludeCredentials: this.passkeys.map((p) => ({ type: "public-key", id: p.credentialID })),
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        attestation: "none",
      },
    };
  }

  requestOptions(challenge: string): Record<string, unknown> {
    return { challenge, rpId: this.rpID, timeout: 60000, userVerification: "required", allowCredentials: this.passkeys.map((p) => ({ type: "public-key", id: p.credentialID })) };
  }

  async register(cred: Record<string, unknown>, ch: Challenge, name: string | undefined): Promise<StoredPasskey> {
    const r = cred.response as { clientDataJSON: string; publicKey?: string };
    checkClientData(r.clientDataJSON, "webauthn.create", ch.challenge, this.origin);
    if (!r.publicKey) throw new MockError(400, "invalid_input", "publicKey missing");
    const pk: StoredPasskey = { id: id("pk_"), credentialID: cred.rawId as string, spki: b64url.decode(r.publicKey), name: name ?? "passkey", createdAt: iso(Date.now()) };
    this.passkeys.push(pk);
    return pk;
  }

  async assertion(credentialID: string, cdj: string, ad: string, sig: string, challenge: string): Promise<StoredPasskey> {
    const pk = this.passkeys.find((p) => p.credentialID === credentialID);
    if (!pk) throw new MockError(401, "unauthenticated", "unknown credential");
    checkClientData(cdj, "webauthn.get", challenge, this.origin);
    await verifyAssertion(pk, this.rpID, ad, cdj, sig);
    return pk;
  }

  take(challengeID: string | undefined, kind: Challenge["kind"]): Challenge {
    const ch = challengeID ? this.challenges.get(challengeID) : undefined;
    if (!ch || ch.kind !== kind || ch.used) throw new MockError(400, "invalid_input", "challenge unknown or used");
    ch.used = true;
    return ch;
  }

  /** ended are the owner's accesses that ended by themselves and weren't dismissed. */
  ended: S["EndedAccess"][] = [];
  /** endingOfWorkspace are agents of the workspace whose access ends soon. */
  endingOfWorkspace: S["EndingAccess"][] = [];
  /** endingSoon are the owner's devices, agents and apps whose access ends soon. */
  endingSoon(): Pick<S["Me"], "ending_soon"> {
    const held = [...this.signedIn.map((d) => ({ holder: d.id, name: d.name, access: d.access })), ...[...this.appsWorld.consents.values()].map((a) => ({ holder: a.app, name: a.name, access: a.access }))];
    const soon = [...held.flatMap(({ access, ...h }) => (access?.soon ? [{ ...h, access }] : [])), ...this.endingOfWorkspace].sort((a, b) => Date.parse(a.access.ends_at!) - Date.parse(b.access.ends_at!));
    return soon.length ? { ending_soon: soon } : {};
  }
  me(sessionID: string): S["Me"] {
    const s = this.sessions.get(sessionID)!;
    // The session's member (mock/team.ts); the owner unless a test made the session another member's.
    const u = this.team.users.get(s.user);
    return { workspace, principal: s.user, kind: "user", ...(s.user === this.user ? { handle: "owner" } : {}), display_name: u?.display_name ?? "Owner", level: "top", scopes: this.team.scopes(s.user), roles: u?.roles ?? ["owner"], use: "without_agent", session: "wss_" + sessionID.slice(0, 26), session_expires_at: iso(s.created + 12 * 3600e3), session_idle_timeout: 7200, session_idle_expires_at: iso(Date.now() + 7200e3), confirmation_method: this.identity.method(), ...(s.user === this.user ? { ...this.endingSoon(), ...(this.ended.length ? { ended: this.ended } : {}) } : {}), ...(this.team.others(s.user) ? { with_others: true } : {}), ...(this.team.askedAbout(s.user).length ? { asked_about: this.team.askedAbout(s.user) } : {}), ...(this.identity.settings.method_changed_at ? { confirmation_method_changed_at: this.identity.settings.method_changed_at } : {}) };
  }

  async buildStatement(ids: string[], answers?: S["ServiceQuestionAnswers"]): Promise<S["ApprovalStatement"]> {
    const items = ids.map((x) => {
      const a = this.approvals.get(x);
      if (!a) throw new MockError(404, "not_found");
      if (a.status !== "pending") throw new MockError(409, "approval_closed");
      return a;
    });
    if (items.length > 20) throw new MockError(400, "invalid_input", "approvals");
    const alone = items.length > 1 ? items.find((a) => a.single_reason) : undefined;
    if (alone) throw new MockError(409, "not_groupable", `${alone.id}: ${alone.single_reason}`);
    const now = Math.floor(Date.now() / 1000);
    const asked = items.find((a) => a.kind === "service")?.service_question;
    if (!asked !== !answers) throw new MockError(400, "invalid_input", "service_answers");
    const bound = asked && answers ? {
      bind: answers.map((x, i) => [`service_answer.${i + 1}`, x.action === "decline" ? "decline" : x.choice === undefined ? "accept" : `choice ${x.choice + 1}`] as const),
      bh: new Map([
        ["service_question", hexBytes(asked.question_digest)],
        ["service_display", hexBytes(asked.display_digest)],
        ["service_answer", await sha256({ v: 1, mode: "answer", continuation: asked.continuation, question_digest: asked.question_digest, answers })],
      ]),
    } : undefined;
    const st = items.map((a) => ({
      v: 2,
      ten: workspace,
      aid: a.id,
      nonce: rnd(16),
      iat: now,
      exp: now + 600,
      brk: brokerKeys.broker,
      con: a.target,
      op: a.op,
      eff: a.effects,
      root: a.requester.root,
      ch: rnd(32),
      dh: rnd(32),
      bind: new Map([...Object.entries(a.bind ?? {}), ...(bound?.bind ?? [])]),
      ...(bound ? { bh: bound.bh } : {}),
      n: 1,
      dec: bound ? "answer" : "approve",
    }));
    const bytes = cbor.encode((st.length === 1 ? st[0] : { v: 2, items: st }) as cbor.EncodableValue);
    const challenge = b64url.encode(await statement.challenge(bytes));
    const out = { statement: b64url.encode(bytes), fields: { approvals: ids }, public_key: this.requestOptions(challenge), broker: brokerKeys.broker, expires_at: iso((now + 600) * 1000) };
    if (this.identity.method() === "upstream") {
      // The provider confirms the statement and its callback decides; a floor op asks for the passkey half over the
      // statement's own challenge (ADR-0027 §7).
      const ch = this.identity.create("approval", ids.join(","), this.user, { approvals: ids, floor: items.some((a) => a.critical), passkey: challenge });
      return { ...out, challenge_id: ch.id, method: "upstream", ...(ch.floor ? { floor: true } : {}) };
    }
    const challenge_id = id("cch_");
    this.challenges.set(challenge_id, { kind: "approval", challenge, approvals: ids, answers });
    return { ...out, challenge_id, method: "passkey" };
  }
}

const hexBytes = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
const sha256 = async (v: Parameters<typeof canonicalize>[0]) => new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalize(v))));

/** displayDigest is the gateway's digest of a question as it is shown. */
async function displayDigest(q: S["ServiceQuestionView"]): Promise<string> {
  const d = await sha256({
    deadline: q.deadline,
    local_timeout: q.local_timeout,
    questions: q.questions.map((f) => ({
      message: f.message, title: f.title ?? "", description: f.description ?? "", field_title: f.field_title ?? "", field_description: f.field_description ?? "",
      choices: f.choices.map((c) => ({ index: c.index, label: c.label, description: c.description ?? "", lifetime: c.lifetime, memory: c.memory ?? "" })),
    })),
  });
  return [...d].map((x) => x.toString(16).padStart(2, "0")).join("");
}

// ------------------------------------------------------------------------------------------------------------------
// Handlers
// ------------------------------------------------------------------------------------------------------------------

interface Ctx {
  w: World;
  req: Request;
  url: URL;
  params: Record<string, string>;
  body: unknown;
  session: string | null;
}
type Handler = (c: Ctx) => Promise<Response | unknown> | Response | unknown;
interface Opts {
  auth?: boolean;
  stepUp?: boolean;
  /** stepUpExcept: a body that carries its own proof instead (an owner confirmation, 26). */
  stepUpExcept?: (body: unknown, params: Record<string, string>) => boolean;
  status?: number;
}

const json = (v: unknown, status = 200, headers: Record<string, string> = {}) => HttpResponse.json(v as never, { status, headers });
const problem = (status: number, code: string, detail?: string, refusal?: string) =>
  new HttpResponse(JSON.stringify({ type: `https://viakelso.com/errors/${code}`, title: code.replaceAll("_", " "), status, code, ...(detail ? { detail } : {}), ...(refusal ? { refusal } : {}) }), {
    status,
    headers: { "Content-Type": "application/problem+json" },
  });

function cookie(req: Request, name: string): string | null {
  for (const part of (req.headers.get("Cookie") ?? "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}
const sessionCookie = "__Host-kelso_session";

export function handlers(w: World) {
  const out = [];
  const route = (method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE", template: string, opts: Opts, fn: Handler) => {
    const mswPath = "*" + template.replace(/\{([a-z_]+)\}/g, ":$1");
    const make = method === "GET" ? http.get : method === "POST" ? http.post : method === "PUT" ? http.put : method === "PATCH" ? http.patch : http.delete;
    out.push(
      make(mswPath, async ({ request, params }) => {
        const url = new URL(request.url);
        const text = method === "GET" ? "" : await request.clone().text();
        let res: Response;
        try {
          res = await serve(w, method, template, opts, fn, request, url, params as Record<string, string>, text);
        } catch (e) {
          res = e instanceof MockError ? problem(e.status, e.code === "use_dpop_nonce" ? "invalid_dpop" : e.code, e.message, e.refusal) : problem(500, "internal");
          if (e instanceof MockError && e.code === "use_dpop_nonce") res.headers.set("WWW-Authenticate", 'DPoP error="use_dpop_nonce"');
          if (!(e instanceof MockError)) console.error(e);
        }
        res.headers.set("DPoP-Nonce", nonce);
        res.headers.set("Cache-Control", "no-store");
        w.log.push({ method, path: url.pathname + url.search, requestBody: text, status: res.status, responseBody: await res.clone().text(), background: request.headers.get("Kelso-Background") === "1" });
        return res;
      }),
    );
  };

  async function serve(w: World, method: string, template: string, opts: Opts, fn: Handler, request: Request, url: URL, params: Record<string, string>, text: string): Promise<Response> {
    // CSRF (22 Authentication to the API): every non-GET carries the custom header and JSON, from our origin.
    if (method !== "GET") {
      if (request.headers.get("Kelso-Client") !== "web-admin") throw new MockError(403, "unauthenticated", "csrf header");
      if (!(request.headers.get("Content-Type") ?? "").startsWith("application/json")) throw new MockError(415, "invalid_input", "content type");
      if (request.headers.get("Origin") !== w.origin) throw new MockError(403, "unauthenticated", "origin");
    }
    let body: unknown = undefined;
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        throw new MockError(400, "invalid_input", "json");
      }
    }
    let session: string | null = null;
    if (opts.auth !== false) {
      session = cookie(request, sessionCookie);
      const s = session ? w.sessions.get(session) : undefined;
      if (!s) throw new MockError(401, "unauthenticated");
      const jkt = await verifyDPoP(request.headers.get("DPoP"), method, request.url, w.jtis, nonce);
      if (jkt !== s.jkt) throw new MockError(401, "invalid_dpop", "key not bound to this session");
      const scope = missingScope(method, template, w.team.scopes(s.user));
      if (scope) throw new MockError(403, "insufficient_scope", scope);
    }
    // Another member's personal connection (14 Shared and personal connections; admin.othersPersonal): an admin
    // reads its metadata and disables or removes it; every other change, a check and its held mail are the owner's.
    const verb = /^\/v1\/admin\/connections\/\{connection\}\/([a-z_]+)/.exec(template)?.[1];
    if (verb && method !== "GET" && !["disable", "remove", "members"].includes(verb) && session) {
      const ref = params.connection ?? "";
      const x = w.connections.get(ref) ?? [...w.connections.values()].find((y) => y.label === ref);
      if (x?.scope === "personal" && x.owner !== w.sessions.get(session)?.user) throw new MockError(403, "personal_connection");
    }
    if (opts.stepUp && !opts.stepUpExcept?.(body, params)) {
      const h = request.headers.get(stepup.stepUpHeader);
      if (!h) throw new MockError(401, "step_up_required");
      const a = JSON.parse(new TextDecoder().decode(b64url.decode(h))) as stepup.StepUpAssertion & { method?: string };
      const query: Record<string, string> = {};
      url.searchParams.forEach((v, k) => (query[k] = v));
      const target: stepup.StepUpTarget = { workspace, method, route: template, params: { ...templateParams(template, params), ...query }, body: (body ?? null) as never, expected_version: request.headers.get("If-Match") };
      if (a.method === "upstream") {
        w.identity.spendStepUp(a.challenge_id, await stepup.requestHash(target), w.user);
      } else {
        if (w.identity.method() !== "passkey") throw new MockError(409, "confirmation_method_mismatch", "this workspace confirms at its identity provider");
        const ch = w.take(a.challenge_id, "stepup");
        if ((await stepup.requestHash(target)) !== ch.requestHash) throw new MockError(401, "step_up_required", "request hash mismatch");
        await w.assertion(a.credential_id, a.client_data_json, a.authenticator_data, a.signature, ch.challenge);
      }
    }
    // The checks above wait, and the session can end meanwhile (another tab's sign-out, /__mock/end-sessions).
    if (session && !w.sessions.has(session)) throw new MockError(401, "unauthenticated");
    const r = await fn({ w, req: request, url, params, body, session });
    return r instanceof Response ? r : json(r, opts.status ?? 200);
  }

  const B = <T>(c: Ctx) => (c.body ?? {}) as T;

  // A change held for a second owner or admin (the two-person rule's terms): the approval the 202 answers.
  const holdChange = (op: string, summary: string, reasons: string[], bind: Record<string, string>): S["Approval"] => {
    const a: S["Approval"] = {
      id: id("apr_"),
      call: id("call_"),
      op,
      summary,
      requester: { root: w.user, leaf: w.user, chain: [w.user] },
      session: "ws_sessionsessionsessionsess",
      connection: "",
      target: workspace,
      tier: "op",
      action: "call",
      effects: ["internal"],
      categories: ["high_risk"],
      single_reason: "internal",
      critical: true,
      rules: ["two-person"],
      bind,
      preview: { risk_notes: reasons },
      status: "pending",
      can_decide: false,
      created_at: iso(Date.now()),
      expires_at: iso(Date.now() + 86400e3),
    };
    w.approvals.set(a.id, a);
    return a;
  };
  identityRoutes(
    w.identity,
    {
      origin: w.origin,
      user: () => w.user,
      requestOptions: (ch) => w.requestOptions(ch),
      assertion: (...a) => w.assertion(...a),
      passkeys: () => w.passkeys.length,
      caller: async (req) => {
        const jkt = await verifyDPoP(req.headers.get("DPoP"), req.method, req.url, w.jtis, null);
        const sid = cookie(req, sessionCookie);
        return { jkt, session: sid && w.sessions.get(sid)?.jkt === jkt ? sid : null };
      },
      startSession: (jkt) => {
        const sid = b64url.encode(rnd(24));
        w.sessions.set(sid, { user: w.user, jkt, created: Date.now() });
        return `${sessionCookie}=${sid}; Path=/; Secure; HttpOnly; SameSite=Strict`;
      },
      spendEnrolCode: (code) => w.enrolCodes.delete(code),
      hold: holdChange,
      decide: async (ids) => {
        const log = await w.auditLog();
        for (const x of ids) {
          const a = w.approvals.get(x);
          if (!a || a.status !== "pending") throw new MockError(409, "approval_closed");
          await log.append("approval", { approval: x, verdict: "approve", method: "upstream" });
          a.status = "approved";
          a.can_decide = false;
          a.decisions = [{ by: w.user, level: "top", verdict: "approve", at: iso(Date.now()) }];
        }
      },
      floorApprovals: (ids) => ids.some((x) => w.approvals.get(x)?.critical),
      inviteLink: (c) => team.beginInvite(c),
    },
    route,
  );

  // Auth
  route("POST", "/v1/auth/enrol/options", { auth: false }, (c) => {
    const b = B<{ enrol_code: string; handle?: string; display_name?: string }>(c);
    if (!w.enrolCodes.has(b.enrol_code)) throw new MockError(401, "unauthenticated", "enrol code");
    w.enrolCodes.delete(b.enrol_code);
    const o = w.creationOptions({ id: w.user, name: b.handle ?? "owner", displayName: b.display_name ?? "Owner" });
    w.challenges.set(o.challenge_id, { kind: "create", challenge: o.challenge, enrol: b });
    return { challenge_id: o.challenge_id, public_key: o.public_key };
  });
  const startSession = async (c: Ctx, me: (sid: string) => S["Me"]) => {
    const jkt = await verifyDPoP(c.req.headers.get("DPoP"), "POST", c.req.url, w.jtis, null);
    const sid = b64url.encode(rnd(24));
    w.sessions.set(sid, { user: w.user, jkt, created: Date.now() });
    // As the gateway's, the answer to a sign-in doesn't name the accesses that end soon or ended.
    const signedIn = me(sid);
    delete signedIn.ending_soon;
    delete signedIn.ended;
    return json(signedIn, 200, { "Set-Cookie": `${sessionCookie}=${sid}; Path=/; Secure; HttpOnly; SameSite=Strict` });
  };
  route("POST", "/v1/auth/enrol", { auth: false }, async (c) => {
    const b = B<S["WebAuthnAttestation"]>(c);
    const ch = w.take(b.challenge_id, "create");
    if (!ch.enrol) throw new MockError(400, "invalid_input");
    await w.register(b.credential, ch, b.name);
    return startSession(c, (sid) => w.me(sid));
  });
  route("POST", "/v1/auth/sign-in/options", { auth: false }, () => {
    const challenge = b64url.encode(rnd(32));
    const challenge_id = id("cch_");
    w.challenges.set(challenge_id, { kind: "get", challenge });
    return { challenge_id, public_key: { challenge, rpId: w.rpID, timeout: 60000, userVerification: "required" } };
  });
  route("POST", "/v1/auth/sign-in", { auth: false }, async (c) => {
    const b = B<S["WebAuthnAssertion"]>(c);
    const ch = w.take(b.challenge_id, "get");
    const r = b.credential.response as { clientDataJSON: string; authenticatorData: string; signature: string };
    await w.assertion(b.credential.rawId as string, r.clientDataJSON, r.authenticatorData, r.signature, ch.challenge);
    return startSession(c, (sid) => w.me(sid));
  });
  route("POST", "/v1/auth/sign-out", {}, (c) => {
    if (B<{ everywhere?: boolean }>(c).everywhere) w.sessions.clear();
    else w.sessions.delete(c.session!);
    return new HttpResponse(null, { status: 204, headers: { "Set-Cookie": `${sessionCookie}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0` } });
  });
  route("POST", "/v1/auth/step-up/options", {}, async (c) => {
    if (w.identity.method() !== "passkey") throw new MockError(409, "confirmation_method_mismatch", "this workspace confirms at its identity provider: POST /v1/confirm");
    const b = B<{ request?: stepup.StepUpTarget; request_hash: string; summary: string }>(c);
    if (!/^[A-Za-z0-9_-]{43}$/.test(b.request_hash) || typeof b.summary !== "string" || b.summary.length > 500) throw new MockError(400, "invalid_input");
    // As the gateway: the request itself is required, and request_hash must be its hash.
    const r = b.request;
    if (typeof r !== "object" || r === null || typeof r.method !== "string" || typeof r.route !== "string") throw new MockError(400, "invalid_input", "request");
    if (r.workspace !== workspace) throw new MockError(403, "workspace_mismatch");
    const target = { workspace: r.workspace, method: r.method, route: r.route, params: r.params ?? {}, body: r.body ?? null, expected_version: r.expected_version ?? null };
    if ((await stepup.requestHash(target)) !== b.request_hash) throw new MockError(400, "invalid_input", "request_hash does not match the request");
    const challenge = b64url.encode(rnd(32));
    const challenge_id = id("cch_");
    w.challenges.set(challenge_id, { kind: "stepup", challenge, requestHash: b.request_hash, summary: b.summary });
    w.stepUps.push({ summary: b.summary, requestHash: b.request_hash });
    // As the gateway: what a loosening loosens, every line, in the page's language.
    const lang = pickLocale(c.url.searchParams.get("locale"));
    let details: string[] = [];
    if (target.method === "PUT" && target.route === "/v1/admin/permissions") {
      const cons = [...w.connections.values()].map((x) => ({ id: x.id, label: x.label, connector: x.connector, ops: opsOf(x.connector), other: x.scope === "personal" && x.owner !== w.user }));
      details = permissionDetails(w.permissions, cons, target.body, target.expected_version, lang);
    } else if (target.method === "POST" && target.route === "/v1/device-authorizations/{user_code}/decision") {
      const d = w.devices.get(target.params.user_code ?? "");
      const body = target.body as { pairing?: S["AgentPairingChoice"] };
      if (d?.pairing && body.pairing) details = [`Agent: ${JSON.stringify(d.pairing.name)}`, `Machine: ${JSON.stringify(d.pairing.machine)}`, `Agent id: ${d.pairing.id}`, `Key fingerprint: ${d.pairing.jkt}`, "Use: kelso API and MCP, within the granted rights", body.pairing.reach === "personal" ? "Accounts: all of your own accounts, later ones too; no workspace accounts or other people's accounts" : body.pairing.reach === "all" ? "Accounts: every account you can use, including workspace accounts and other people's accounts, later ones too" : "Account: only this account"];
    } else if (target.method === "POST" && target.route === "/v1/admin/policies/{version}/activate") {
      const v = w.policy.versions.find((x) => String(x.version) === target.params.version);
      if (v?.personal_refusal) throw new MockError(403, "personal_connection", v.personal_refusal.reasons.join("; "));
      if (v?.widening_reasons?.length) details = [loosensHeading[lang], ...v.widening_reasons.map((r) => "- " + r)];
    } else if (target.method === "POST" && /\/offer$|\/agent-offers\/\{agent\}\/accept$/.test(target.route)) {
      details = handOverDetails(w.team, w, target);
    } else if (target.method === "POST" && target.route === "/v1/connections/{connection}/policy/follow") {
      details = [loosensHeading[lang], ...keptNotice.kept.map((r) => "- " + r)];
    } else if (target.method === "POST" && (target.route === "/v1/admin/connections" || target.route === "/v1/admin/connections/{connection}/adopt")) {
      // As the gateway (admin.ConnectionScopeLines): who may use the connection.
      const body = (target.body ?? {}) as { scope?: string; owner?: string };
      const scope = body.scope === "personal" ? "personal" : target.route === "/v1/admin/connections" ? (body.scope ? "shared" : w.team.defaultScope()) : (body.scope ?? "");
      if (scope === "personal") details = [body.owner && body.owner !== w.user ? `Personal: only user ${body.owner}, and agents acting for them, may use it.` : "Personal: only you, and agents acting for you, may use it."];
      else if (scope === "shared") details = ["Shared: the workspace's members may use it, as the policy allows."];
    }
    return { challenge_id, public_key: w.requestOptions(challenge), ...(details.length ? { details } : {}) };
  });
  // The browser side of a CLI step-up (05 Step-up, hand-off).
  route("GET", "/v1/auth/step-up/{challenge_id}/hand-off", {}, (c) => {
    const ch = w.challenges.get(c.params.challenge_id!);
    if (!ch?.handOff || ch.handOff.deposited || ch.handOff.denied) throw new MockError(404, "not_found");
    const up = w.identity.challenges.get(c.params.challenge_id!);
    if (up && up.status !== "pending" && up.status !== "upstream_ok") throw new MockError(404, "not_found");
    return {
      challenge_id: c.params.challenge_id,
      summary: ch.summary ?? "",
      request_hash: ch.requestHash,
      request: ch.handOff.request,
      requested_by: ch.handOff.requestedBy ?? { principal: "dev_cccccccccccccccccccccccccc", kind: "device", via: "cli" },
      expires_at: ch.handOff.expiresAt,
      ...(up?.floor ? { floor: true } : {}),
      options: up ? { challenge_id: up.id, method: "upstream", public_key: up.passkey ? w.requestOptions(up.passkey) : {} } : { challenge_id: c.params.challenge_id, method: "passkey", public_key: w.requestOptions(ch.challenge) },
    };
  });
  route("POST", "/v1/auth/step-up/{challenge_id}/hand-off", { status: 204 }, async (c) => {
    const ch = w.challenges.get(c.params.challenge_id!);
    if (!ch?.handOff || ch.handOff.deposited || ch.handOff.denied) throw new MockError(404, "not_found");
    const a = B<stepup.StepUpAssertion>(c);
    if (a.challenge_id !== c.params.challenge_id) throw new MockError(400, "invalid_input", "challenge_id");
    await w.assertion(a.credential_id, a.client_data_json, a.authenticator_data, a.signature, ch.challenge);
    ch.handOff.deposited = a;
    w.stepUps.push({ summary: ch.summary ?? "", requestHash: ch.requestHash ?? "" });
    return new HttpResponse(null, { status: 204 });
  });
  route("POST", "/v1/auth/step-up/{challenge_id}/deny", { status: 204 }, (c) => {
    const ch = w.challenges.get(c.params.challenge_id!);
    if (!ch?.handOff || ch.handOff.deposited || ch.handOff.denied) throw new MockError(404, "not_found");
    ch.handOff.denied = true;
    return new HttpResponse(null, { status: 204 });
  });
  w.policy.others = () => [...w.connections.values()].filter((c) => c.scope === "personal" && c.owner !== w.user);
  // Policies (mock/policy.ts): the Policy page, and what the step-up page shows an activation replaces.
  policyRoutes(
    w.policy,
    w,
    () => [...w.appsWorld.apps.values()].map((a) => ({ id: a.app.id, name: a.app.name })),
    () => w.user,
    route,
    (key) => {
      const c = [...w.connections.values()].find((x) => (x.id === key || x.label === key) && x.status === "active");
      return c ? { id: c.id, label: c.label, ops: opsOf(c.connector) } : undefined;
    },
    () => [...w.connections.values()],
  );
  // What agents may do (mock/permissions.ts): the settings page.
  accessLimitRoutes(w.permissions, w, route, () => bobID, () => w.holdsLimitRaises, (a) => void w.approvals.set(a.id, a));
  permissionRoutes(
    w.permissions,
    w,
    route,
    () => [...w.connections.values()].map((c) => ({ id: c.id, label: c.label, connector: c.connector, ops: opsOf(c.connector), other: c.scope === "personal" && c.owner !== w.user })),
    () => [{ id: "no-raw-http", outcome: "deny", reason: "raw HTTP is off" }],
    (labels) => {
      for (const c of w.connections.values()) if (labels.includes(c.label)) c.keeps_settings_since ??= iso(Date.now());
    },
  );
  route("GET", "/v1/me", {}, (c) => ({ ...w.me(c.session!), install: { compose: false, private_ca: false } }));
  route("GET", "/v1/me/passkeys", {}, () => ({ items: w.passkeys.map((p) => ({ id: p.id, name: p.name, created_at: p.createdAt, ...(w.pinned.has(p.id) ? { pinned_by: [brokerKeys.broker] } : {}) })), complete: true }));
  route("POST", "/v1/me/passkeys/options", {}, () => {
    // With the floor passkey on in the upstream method, a first passkey would confirm floor actions: a second owner
    // or admin lets it in (kelso.passkey.enrol@1, ADR-0027 §7).
    if (w.identity.floorOn() && w.passkeys.length === 0) {
      const held = [...w.approvals.values()].find((a) => a.op === "kelso.passkey.enrol@1" && a.status === "pending");
      return json(held ?? holdChange("kelso.passkey.enrol@1", `Let ${w.user} register a first passkey`, [`a passkey would confirm floor actions as ${w.user}`], { user: w.user }), 202);
    }
    const o = w.creationOptions({ id: w.user, name: "owner", displayName: "Owner" });
    w.challenges.set(o.challenge_id, { kind: "create", challenge: o.challenge });
    return { challenge_id: o.challenge_id, public_key: o.public_key };
  });
  route("POST", "/v1/me/passkeys", { stepUp: true, status: 201 }, async (c) => {
    const b = B<S["WebAuthnAttestation"]>(c);
    const p = await w.register(b.credential, w.take(b.challenge_id, "create"), b.name);
    return { id: p.id, name: p.name, created_at: p.createdAt };
  });
  route("DELETE", "/v1/me/passkeys/{passkey}", { stepUp: true }, (c) => {
    if (w.passkeys.length < 2) throw new MockError(409, "conflict", "last passkey");
    w.passkeys = w.passkeys.filter((p) => p.id !== c.params.passkey);
    return new HttpResponse(null, { status: 204 });
  });

  // The recovery key (ADR-0045): the owner sets its public half once, with a step-up.
  const recoveryStatus = () => (w.recoveryKey ? { set: true, fingerprint: w.recoveryKey.fingerprint, set_at: w.recoveryKey.setAt } : { set: false });
  route("GET", "/v1/admin/recovery-key", {}, () => recoveryStatus());
  route("PUT", "/v1/admin/recovery-key", { stepUp: true }, async (c) => {
    const b = B<S["RecoveryKeySet"]>(c);
    if (!/^[A-Za-z0-9_-]{43}$/.test(b.public_key ?? "")) throw new MockError(400, "invalid_input", "public_key");
    if (w.recoveryKey) throw new MockError(409, "conflict", "a recovery key is set");
    w.recoveryKey = { publicKey: b.public_key, fingerprint: await recovery.fingerprint(b64url.decode(b.public_key) as Uint8Array<ArrayBuffer>), setAt: iso(Date.now()) };
    await w.audit.append("admin", { event: "recovery_key.set", fingerprint: w.recoveryKey.fingerprint, via: "web" });
    return recoveryStatus();
  });

  // Approval notifications (ADR-0054): the destination is write-only; only a hint comes back.
  route("GET", "/v1/me/notifications", {}, () => w.notify);
  route("POST", "/v1/me/notifications/destinations", { status: 201 }, (c) => {
    const b = B<S["NotificationDestination"]>(c);
    const dests = [b.telegram, b.ntfy, b.webhook].filter(Boolean).length;
    if (dests !== 1 || !b[b.kind]) throw new MockError(400, "invalid_input", "exactly one destination, matching kind");
    if (b.telegram && !/^[0-9]{3,20}:[A-Za-z0-9_-]{20,80}$/.test(b.telegram.bot_token)) throw new MockError(400, "invalid_input", "telegram.bot_token");
    let n: Partial<S["NotificationSettings"]> = {};
    let secret: string | undefined;
    if (b.telegram) n = { kind: "telegram", hint: `Telegram chat …${b.telegram.chat_id.slice(-4)}` };
    if (b.ntfy) n = { kind: "ntfy", hint: `ntfy ${(b.ntfy.server ?? "https://ntfy.sh").replace("https://", "")}/…${b.ntfy.topic.length >= 12 ? b.ntfy.topic.slice(-3) : ""}` };
    if (b.webhook) {
      n = { kind: "webhook", hint: `webhook ${new URL(b.webhook.url).host}` };
      if (!b.webhook.secret) secret = "whsec_" + btoa("mock-webhook-secret-0123456789ab");
    }
    const id = "nds_" + crypto.randomUUID().replaceAll("-", "").slice(0, 26);
    const expires = Date.now() + 15 * 60_000;
    w.notifyStaged.clear();
    w.notifyStaged.set(id, { n, expires });
    const out: S["StagedNotificationDestination"] = { id, kind: n.kind!, hint: n.hint!, expires_at: iso(expires) };
    return secret ? { ...out, webhook_secret: secret } : out;
  });
  route("PUT", "/v1/me/notifications", { stepUp: true }, (c) => {
    const b = B<S["NotificationSettingsUpdate"]>(c);
    w.notifyBodies.push(b);
    const staged = b.destination ? w.notifyStaged.get(b.destination) : undefined;
    if (b.destination && (!staged || staged.expires < Date.now())) throw new MockError(400, "invalid_input", "the staged destination is unknown, used or expired; enter it again");
    if (!staged && !w.notify.configured) throw new MockError(400, "invalid_input", "a destination is required");
    if (b.destination) w.notifyStaged.delete(b.destination);
    const n: S["NotificationSettings"] = { ...w.notify, ...staged?.n, configured: true, enabled: b.enabled ?? w.notify.enabled ?? true, detail: b.detail ?? w.notify.detail ?? "minimal", reminder: b.reminder ?? w.notify.reminder ?? "0s", follow_up: b.follow_up ?? w.notify.follow_up ?? false, failures: 0, last_error: "" };
    w.notify = n;
    return n;
  });
  route("DELETE", "/v1/me/notifications", { status: 204 }, () => {
    if (!w.notify.configured) throw new MockError(404, "not_found", "notification settings");
    w.notify = { configured: false };
    return new HttpResponse(null, { status: 204 });
  });
  route("POST", "/v1/me/notifications/test", { status: 204 }, () => {
    if (!w.notify.configured) throw new MockError(404, "not_found", "notification settings");
    w.notifyTests++;
    w.notify = { ...w.notify, last_test_at: iso(Date.now()), last_ok_at: iso(Date.now()), last_error: "" }; // a test isn't an approval notification: last_sent_at stays
    return new HttpResponse(null, { status: 204 });
  });

  // Device confirm
  route("GET", "/v1/device-authorizations/{user_code}", {}, (c) => {
    const d = w.devices.get(c.params.user_code!);
    if (!d) throw new MockError(404, "not_found");
    return d;
  });
  route("POST", "/v1/device-authorizations/{user_code}/decision", {}, async (c) => {
    const d = w.devices.get(c.params.user_code!);
    if (!d) throw new MockError(404, "not_found");
    const b = B<{ verdict: "approve" | "deny"; scopes?: string[]; pairing?: S["AgentPairingChoice"] }>(c);
    if (b.scopes !== undefined) {
      // Narrowing only, as at the gateway: a non-empty subset of what the device asked for, on an approval.
      if (b.verdict !== "approve" || b.scopes.length === 0 || new Set(b.scopes).size !== b.scopes.length || b.scopes.some((x) => !d.scopes.includes(x))) throw new MockError(400, "invalid_input", "scopes");
    }
    if (b.verdict === "approve") {
      if (d.pairing && !b.pairing) throw new MockError(400, "invalid_input", "pairing reach");
      // Approving widens (a new token family): the step-up is checked here, on this route's own template.
      const inner = handlersStepUpCheck(w, c, "/v1/device-authorizations/{user_code}/decision");
      await inner;
    }
    d.status = b.verdict === "approve" ? "approved" : "denied";
    if (b.scopes) d.scopes = b.scopes;
    return d;
  });

  // Consent (the /oauth2/authorize interaction): the request as asked; allow needs a step-up and redirects with a
  // code, deny with access_denied.
  route("POST", "/v1/auth/authorize/describe", {}, (c) => {
    const b = B<S["AuthorizeParams"]>(c);
    const forApp = w.appsWorld.describe(b, [...w.connections.values()]);
    if (forApp) return forApp;
    if (b.client_id !== "kelso-cli") throw new MockError(400, "invalid_input", "invalid_client: unknown client");
    const base = { client_id: b.client_id, client_name: "kelso CLI", redirect_uri: b.redirect_uri };
    // A loopback request is bound to the key of one of the user's signed-in devices; this mock knows "laptop" only.
    if (new URL(b.redirect_uri).hostname === "127.0.0.1" && b.dpop_jkt !== "j".repeat(43)) return { ...base, scopes: [], error: "access_denied" };
    // The copy-the-code redirect also needs the device's ticket ("mock-ticket" here).
    const copyCode = new URL(b.redirect_uri).pathname === "/cli/code";
    if (copyCode && (b.dpop_jkt !== "j".repeat(43) || b.kelso_ticket !== "mock-ticket")) return { ...base, scopes: [], error: "access_denied" };
    const remote = copyCode
      ? { remote: { asked_from: "198.51.100.4", asked_at: new Date(Date.now() - 60_000).toISOString(), device_signed_in_at: new Date(Date.now() - 600_000).toISOString(), check: "K7Q-M2X" } }
      : {};
    // The admin level's session length: 15 min by default, up to the operator's cap (8 h here).
    const top = b.kelso_level === "top";
    if (b.kelso_ttl !== undefined && (!top || b.kelso_ttl < 60 || b.kelso_ttl > 8 * 3600)) return { ...base, scopes: [], error: "invalid_request" };
    const session = top ? { top_session: { default_s: 900, max_s: 8 * 3600, ...(b.kelso_ttl ? { requested_s: b.kelso_ttl } : {}) } } : {};
    return { ...base, ...remote, ...session, ...(b.dpop_jkt ? { device: "laptop" } : {}), resource: b.resource, level: b.kelso_level ?? "standard", scopes: (b.scope ?? "").split(" ").filter(Boolean) };
  });
  route("POST", "/v1/auth/authorize/decision", {}, async (c) => {
    const b = B<S["AuthorizeParams"] & { verdict: "allow" | "deny" }>(c);
    if (b.verdict === "allow") await handlersStepUpCheck(w, c, "/v1/auth/authorize/decision");
    const offered = w.appsWorld.describe(b, [...w.connections.values()])?.connections?.map((x) => x.id) ?? [];
    if (b.verdict === "allow") w.decidedTTL = b.kelso_ttl;
    if (b.verdict === "allow") w.appsWorld.consent(b.client_id, (b.scope ?? "").split(" ").filter(Boolean), (b as { connections?: unknown }).connections, offered, (b as { rules?: string[] }).rules);
    const u = new URL(b.redirect_uri);
    if (b.verdict === "allow") u.searchParams.set("code", u.pathname === "/cli/code" ? "m".repeat(43) : "mock-code");
    else u.searchParams.set("error", "access_denied");
    if (b.state) u.searchParams.set("state", b.state);
    return { redirect_uri: u.href };
  });

  // Approvals. The world keeps raw values (the statement signs them); responses are display-escaped as the gateway's
  // approvals view escapes them (screen.EscapeLine, EscapeForDisplay for preview bodies), with the per-field notes.
  const view = (a: S["Approval"]): S["Approval"] => {
    const notes: string[] = [];
    const esc = (field: string, v: string, body = false) => {
      const e = body ? display.escapeForDisplay(v) : display.escapeLine(v);
      const parts = [...(e.hidden ? [`${e.hidden} hidden`] : []), ...(e.confusables ? [`${e.confusables} confusable`] : [])];
      if (parts.length) notes.push(`${field}: ${parts.join(", ")}`);
      return e.text;
    };
    const out: S["Approval"] = { ...a, summary: esc("summary", a.summary) };
    out.requester = { ...a.requester };
    for (const field of ["leaf_name", "root_name", "app_name"] as const) {
      const name = a.requester[field];
      if (name !== undefined) out.requester[field] = esc(`requester.${field}`, name);
    }
    if (a.status !== "pending" || !a.can_decide) delete out.single_reason;
    const action = a.op.replace(/@\d+$/, "");
    out.group = { key: `grp_${a.connection.slice(4, 16)}_${action}`, connection: a.connection, action, ...(a.connection_label ? { connection_label: a.connection_label } : {}) };
    if (a.bind) {
      out.bind = {};
      for (const [k, v] of Object.entries(a.bind)) {
        const key = esc("bind key", k);
        out.bind[key] = esc("bind." + key, v);
      }
    }
    if (a.preview) {
      const p = a.preview;
      out.preview = {
        ...(p.before !== undefined ? { before: esc("preview.before", p.before, true) } : {}),
        ...(p.after !== undefined ? { after: esc("preview.after", p.after, true) } : {}),
        ...(p.text !== undefined ? { text: esc("preview.text", p.text, true) } : {}),
        ...(p.risk_notes ? { risk_notes: p.risk_notes.map((n, i) => esc(`preview.risk_notes[${i}]`, n)) } : {}),
      };
    }
    if (a.decisions) out.decisions = a.decisions.map((d, i) => (d.comment !== undefined ? { ...d, comment: esc(`decisions[${i}].comment`, d.comment) } : d));
    if (a.result_summary !== undefined) out.result_summary = esc("result.summary", a.result_summary);
    if (notes.length) out.context = { ...a.context, escapes: notes.sort() };
    return out;
  };
  // The list filters as the gateway's ApprovalList query does: op with or without its version, requester anywhere in
  // the chain, created in [since, until). Newest first; the cursor is an offset here.
  route("GET", "/v1/approvals", {}, (c) => {
    const q = c.url.searchParams;
    const st = (q.get("status") ?? "").split(",").filter(Boolean);
    const conn = q.get("connection") ?? "";
    if (conn && !conn.startsWith("con_")) throw new MockError(400, "invalid_input", "connection");
    const op = q.get("op") ?? "";
    const who = q.get("requester") ?? "";
    const since = q.get("since") ? Date.parse(q.get("since")!) : -Infinity;
    const until = q.get("until") ? Date.parse(q.get("until")!) : Infinity;
    const limit = Math.min(Number(q.get("limit") ?? 50) || 50, 200);
    const from = Number(q.get("cursor") ?? 0) || 0;
    const all = [...w.approvals.values()]
      .filter((a) => (!st.length || st.includes(a.status)) && (!conn || a.connection === conn) && (!op || a.op === op || (!op.includes("@") && a.op.split("@")[0] === op)) && (!who || a.requester.chain.includes(who)))
      .filter((a) => Date.parse(a.created_at) >= since && Date.parse(a.created_at) < until)
      .sort((x, y) => Date.parse(y.created_at) - Date.parse(x.created_at));
    // As the gateway: the list says what was answered, and only the approval itself what the service asked.
    const items = all.slice(from, from + limit).map((a) => ({ ...view(a), service_question: undefined }));
    return from + limit < all.length ? { items, complete: false, next: String(from + limit) } : { items, complete: true };
  });
  route("GET", "/v1/approvals/{approval}", {}, (c) => {
    const a = w.approvals.get(c.params.approval!);
    if (!a) throw new MockError(404, "not_found");
    return view(a);
  });
  route("POST", "/v1/approvals/statements", {}, (c) => {
    const b = B<{ approvals: string[]; service_answers?: S["ServiceQuestionAnswers"] }>(c);
    return w.buildStatement(b.approvals, b.service_answers);
  });
  const decide = async (ids: string[], b: S["ApprovalDecisionInput"]) => {
    let answers: S["ServiceQuestionAnswers"] | undefined;
    if (b.verdict !== "deny") {
      if (ids.some((x) => (w.approvals.get(x)?.kind === "service") !== (b.verdict === "answer"))) throw new MockError(400, "invalid_input", "verdict");
      const ch = w.take(b.challenge_id, "approval");
      answers = ch.answers;
      if (JSON.stringify(ch.approvals) !== JSON.stringify(ids)) throw new MockError(400, "invalid_input", "statement for other approvals");
      const r = b.credential!.response as { clientDataJSON: string; authenticatorData: string; signature: string };
      await w.assertion(b.credential!.rawId as string, r.clientDataJSON, r.authenticatorData, r.signature, ch.challenge);
    }
    const log = await w.auditLog();
    for (const x of ids) await log.append("approval", { approval: x, verdict: b.verdict });
    return ids.map((x) => {
      const a = w.approvals.get(x)!;
      if (a.status !== "pending") throw new MockError(409, "approval_closed");
      const asks = w.asksNext.get(x);
      a.status = b.verdict === "deny" ? "denied" : asks ? "executing" : "approved";
      if (asks) {
        a.service_call = true;
        a.service_status = "pending";
        setTimeout(() => (a.next_approval = asks), 1500);
      } else if (a.kind === "service") a.service_status = "executing";
      a.can_decide = false;
      a.decisions = [{ by: w.user, level: "top", verdict: b.verdict, ...(answers ? { service_answers: answers } : {}), at: iso(Date.now()), ...(b.comment ? { comment: b.comment } : {}) }];
      return view(a);
    });
  };
  route("POST", "/v1/approvals/{approval}/decision", {}, async (c) => (await decide([c.params.approval!], B<S["ApprovalDecisionInput"]>(c)))[0]);
  route("POST", "/v1/approvals/decisions", {}, async (c) => {
    const b = B<S["ApprovalDecisionInput"] & { approvals: string[] }>(c);
    return { items: await decide(b.approvals, b), complete: true };
  });
  route("GET", "/v1/approvals/{approval}/wait", {}, async (c) => {
    const a = w.approvals.get(c.params.approval!);
    if (!a) throw new MockError(404, "not_found");
    // As the gateway: a wait answers only when the approval has ended, or its time is over.
    if (a.status === "executing") {
      await new Promise((done) => setTimeout(done, 30e3));
      return { approval: view(a) };
    }
    if (a.kind === "service") a.service_status = "completed";
    if (a.status === "approved") {
      a.status = "executed";
      a.executed_at = iso(Date.now());
      a.result_summary = "Done at the service";
    }
    const result: S["CallResult"] | undefined = a.status === "executed" ? { call: a.call, status: "ok", decision: { outcome: "ask", rules: a.rules ?? [] }, screening: { pipeline: "rules-v1", fields: [{ path: "/body", actions: [{ kind: "email", action: "mask", count: 1 }] }], unscreened: [], escaped_markers: 0 } } : undefined;
    return { approval: view(a), ...(result ? { result } : {}) };
  });
  // The approval page's return_to: only on the origin of the mock app's registered redirect URI.
  route("GET", "/v1/approvals/{approval}/return", {}, (c) => {
    if (!w.approvals.get(c.params.approval!)) throw new MockError(404, "not_found");
    const to = c.url.searchParams.get("to") ?? "";
    let u: URL;
    try {
      u = new URL(to);
    } catch {
      throw new MockError(400, "invalid_input", "to: an absolute https URL");
    }
    if (u.protocol !== "https:" || u.username || u.hash || u.origin !== "https://board.example") throw new MockError(400, "invalid_input", "to: not on a registered origin");
    return { url: u.href, origin: u.origin, app: "app_boardboardboardboardboardb", app_name: "Board" } satisfies S["ApprovalReturn"];
  });
  route("POST", "/v1/approvals/{approval}/cancel", {}, (c) => {
    const a = w.approvals.get(c.params.approval!);
    if (!a) throw new MockError(404, "not_found");
    a.status = "cancelled";
    return view(a);
  });

  // Connections
  // A removed connection reads (its page shows the host command) but refuses every change, as the gateway does.
  const conn = (c: Ctx, removedToo = false) => {
    const x = w.connections.get(c.params.connection!) ?? [...w.connections.values()].find((y) => y.label === c.params.connection);
    if (!x || (x.status === "removed" && !removedToo)) throw new MockError(404, "not_found");
    return x;
  };
  const etag = (x: S["Connection"]) => `"${JSON.stringify(x.stored_ceiling ?? null).length}-${x.stored_ceiling?.ops.length ?? 0}-${x.stored_ceiling?.access ?? ""}"`;
  // 14 Shared and personal connections: a connection as the viewer sees it, marked when only their role shows it, or
  // undefined when they may not know of it.
  const seenBy = (c: Ctx, x: S["Connection"]): S["Connection"] | undefined => {
    const by = w.sessions.get(c.session!)!.user;
    const roles = w.team.users.get(by)?.roles ?? [];
    const members = w.team.members.get(x.id);
    if (x.scope === "personal" ? x.owner === by : !members || members.everyone || members.users.includes(by)) return x;
    return roles.includes("owner") || roles.includes("admin") || (roles.includes("auditor") && x.scope === "shared") ? { ...x, no_access: true } : undefined;
  };
  route("GET", "/v1/connections", {}, (c) => ({ items: [...w.connections.values()].filter((x) => x.status !== "removed").flatMap((x) => seenBy(c, x) ?? []).map((x) => ({ ...x, state: stateOf(w, x) })), complete: true }));
  route("GET", "/v1/connections/{connection}", {}, (c) => {
    const x = seenBy(c, conn(c, true));
    if (!x) throw new MockError(404, "not_found");
    return json({ ...x, state: stateOf(w, x) }, 200, { ETag: etag(x) });
  });
  // Configured hosts (26 Owner-confirmed connections): a well-known host is created with the step-up; any other host
  // with an owner confirmation over the exact connection, which the mock checks as the gateway does.
  const confirmations = new Map<string, { id: string; body: S["ConnectionCreate"]; challenge: string }>();
  // The group's management modes as its connected brokers report them (27 Broker management modes and locks).
  // 14 Roles (admin.mayChange): a member creates only their own personal connections. It returns who creates it.
  const mayCreate = (c: Ctx, b: S["ConnectionCreate"]) => {
    const by = w.sessions.get(c.session!)!.user;
    b.scope ??= w.team.defaultScope();
    if (b.scope !== "personal" && !w.team.scopes(by).includes("admin:connections")) throw new MockError(403, "level_required", "an admin or owner creates the workspace's shared connections");
    return by;
  };
  const groupModes = (group: string) => new Set([...w.brokers.values()].filter((x) => x.group === group && x.status === "active" && x.connected).map((x) => x.management_mode ?? "remote"));
  // 27: a fully locked connection, or a local broker's connection without an account pin, takes its credential on
  // the broker host; a local broker lets the admin re-authorise an account a connection already pins.
  const managedLocally = (x: S["Connection"]) => {
    if (x.lock?.full) throw new MockError(400, "invalid_input", `this connection is locked on its broker's host: put the credential there (kelso-broker credential set --connection ${x.id}), or lift the lock there: kelso-broker lock clear ${x.id}`, "ceiling_locked");
    if (x.management_mode === "local" && !x.account_id) throw new MockError(400, "invalid_input", `this broker's host sets a connection's first credential: kelso-broker credential set --connection ${x.id}`, "mode_local");
  };
  const configured = (b: S["ConnectionCreate"]) => {
    const m = guides[b.connector]?.[0];
    const templates = Object.values(m?.fence ?? {}).flat();
    if (!templates.some((t) => t.includes("{config."))) {
      // Settings no fence template uses (Google's sizes) come along without a confirmation, checked like any config.
      for (const [k, v] of Object.entries(b.config ?? {})) {
        const f = (m?.config ?? []).find((x) => x.name === k);
        if (!f) throw new MockError(400, "invalid_input", m?.config?.length ? `config: the connector asks for ${m.config.map((x) => x.name).join(", ")}` : "config: this connector takes none");
        if (!new RegExp(`^(?:${f.pattern ?? ".+"})$`, "u").test(v)) throw new MockError(400, "invalid_input", `config: the connector asks for ${f.name}`);
      }
      return undefined;
    }
    const cfg = b.config ?? {};
    // The fields the fence fills are required; a setting beside them (max_items) is checked only when given, as
    // the gateway's manifest.CheckConfig does, and has no say in whether the host is well known.
    const used = (m!.config ?? []).filter((f) => templates.some((t) => t.includes(`{config.${f.name}}`)));
    for (const f of m!.config ?? []) {
      if (!used.includes(f) && cfg[f.name] === undefined) continue;
      if (!new RegExp(`^(?:${f.pattern ?? ".+"})$`, "u").test(cfg[f.name] ?? "")) throw new MockError(400, "invalid_input", `config: the connector asks for ${f.name}`);
    }
    for (const k of Object.keys(cfg)) if (!(m!.config ?? []).some((f) => f.name === k)) throw new MockError(400, "invalid_input", `config: the connector asks for ${(m!.config ?? []).map((x) => x.name).join(", ")}`);
    const fence = [...new Set(templates.map((t) => t.replace(/\{config\.([a-z_]+)\}/g, (_, n: string) => cfg[n]!)))].sort();
    const wellKnown = used.every((f) => (f.well_known ?? []).some((p) => (p.startsWith("*.") ? cfg[f.name]!.endsWith(p.slice(1)) && !cfg[f.name]!.slice(0, -p.length + 1).includes(".") : cfg[f.name] === p)));
    return { config: cfg, fence, wellKnown };
  };
  // statementFor builds the statement over the connection b on broker brk, as the gateway does (26).
  const statementFor = async (b: S["ConnectionCreate"], brk: string, cf: ReturnType<typeof configured>) => {
    const cid = id("con_");
    const host = cf?.config.host ?? "api.github.com";
    const rec = cbor.encode({
      v: 1, id: cid, connector: b.connector, major: b.major ?? 1, config: cf?.config ?? {}, fence: { default: [{ scheme: "https", host, path_prefix: cf ? "/rest/api/2/" : "/" }] }, slots: ["default"], scope: b.scope ?? "shared",
      ceiling: { access: "read", ops: ["*"], raw: "deny", mcp: "deny", rate: { rps: 5, burst: 10, concurrency: 4 } }, status: "active",
    } as unknown as cbor.EncodableValue);
    const now = Math.floor(Date.now() / 1000);
    const st = cbor.encode({ v: 1, ten: workspace, brk, rec, label: b.label, iat: now, exp: now + 300 } as cbor.EncodableValue);
    return { cid, st, host, statementB64: b64url.encode(st), challenge: b64url.encode(await connstatement.challenge(st)), now };
  };
  // The browser side of a CLI owner confirmation (28): the page at /confirm-connection/{id} reads the statement and
  // deposits the assertion, which the mock checks against the statement's challenge as the gateway does.
  route("GET", "/v1/auth/connection-confirmations/{challenge_id}", {}, (c) => {
    const h = w.connectionHandOffs.get(c.params.challenge_id!);
    if (!h || h.deposited) throw new MockError(404, "not_found");
    return {
      challenge_id: c.params.challenge_id!, statement: h.statement, public_key: w.requestOptions(h.optionsChallenge ?? h.challenge),
      requested_by: { principal: "dev_cccccccccccccccccccccccccc", kind: "device", via: "cli" }, expires_at: h.expiresAt,
    } satisfies S["ConfirmationHandOff"];
  });
  route("POST", "/v1/auth/connection-confirmations/{challenge_id}", { status: 204 }, async (c) => {
    const h = w.connectionHandOffs.get(c.params.challenge_id!);
    if (!h || h.deposited) throw new MockError(404, "not_found");
    const cred = B<S["ConfirmationHandOffAssertion"]>(c).credential as { rawId: string; response: { clientDataJSON: string; authenticatorData: string; signature: string } };
    await w.assertion(cred.rawId, cred.response.clientDataJSON, cred.response.authenticatorData, cred.response.signature, h.challenge);
    h.deposited = true;
    return new HttpResponse(null, { status: 204 });
  });
  route("POST", "/v1/admin/connections/confirmation", {}, async (c) => {
    const b = B<S["ConnectionCreate"]>(c);
    mayCreate(c, b);
    if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(b.label)) throw new MockError(400, "invalid_input", "label");
    const cf = configured(b);
    const confirmOnly = groupModes(b.broker_group).has("confirmed");
    if ((!cf || cf.wellKnown) && !confirmOnly) throw new MockError(400, "invalid_input", "config: this connection needs no owner confirmation; create it");
    const brk = [...w.brokers.values()].find((x) => x.group === b.broker_group && x.status === "active" && (cf && !cf.wellKnown ? true : x.management_mode === "confirmed"));
    if (!brk) throw new MockError(503, "broker_unavailable");
    const { cid, host, statementB64, challenge, now } = await statementFor(b, brk.id, cf);
    confirmations.set(statementB64, { id: cid, body: b, challenge });
    return { connection_id: cid, broker: brk.id, statement: statementB64, public_key: w.requestOptions(challenge), fence: cf?.fence ?? [`https://${host}/`], expires_at: iso((now + 300) * 1000) } satisfies S["ConnectionConfirmation"];
  });
  route("POST", "/v1/admin/connections", { status: 201, stepUp: true, stepUpExcept: (b) => !!(b as S["ConnectionCreate"] | undefined)?.confirmation }, async (c) => {
    const b = B<S["ConnectionCreate"]>(c);
    const by = mayCreate(c, b);
    if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(b.label)) throw new MockError(400, "invalid_input", "label");
    const cf = configured(b);
    let cid = id("con_");
    const modes = groupModes(b.broker_group);
    if (!modes.has("remote") && modes.has("local") && !modes.has("confirmed")) throw new MockError(400, "invalid_input", "connections of this broker group are created on the broker host: kelso-broker connection add", "mode_local");
    const confirmOnly = !modes.has("remote") && modes.has("confirmed");
    if (confirmOnly && !b.confirmation) throw new MockError(400, "invalid_input", "the broker's host requires an owner's passkey confirmation for every new connection: confirm it in the web admin, or create it on the broker host: kelso-broker connection add", "confirmation_required");
    if ((cf && !cf.wellKnown) || confirmOnly) {
      if (!b.confirmation) throw new MockError(400, "invalid_input", "this host isn't run by the provider: an owner confirms it with a passkey (the web admin), or the broker host creates it: kelso-broker connection add");
      const pending = confirmations.get(b.confirmation.statement);
      const { confirmation, ...rest } = b;
      if (!pending || JSON.stringify(pending.body) !== JSON.stringify(rest)) throw new MockError(400, "invalid_input", "confirmation: the confirmed connection differs from this request");
      confirmations.delete(b.confirmation.statement);
      const cred = confirmation.credential as { rawId: string; response: { clientDataJSON: string; authenticatorData: string; signature: string } };
      await w.assertion(cred.rawId, cred.response.clientDataJSON, cred.response.authenticatorData, cred.response.signature, pending.challenge);
      cid = pending.id;
    } else if (b.confirmation) throw new MockError(400, "invalid_input", "confirmation: only for a host the provider doesn't run, or a broker that asks for one");
    const x: S["Connection"] = { id: cid, label: b.label, connector: b.connector, connector_major: b.major ?? 1, scope: b.scope ?? "shared", ...(b.scope === "personal" ? { owner: by, owner_name: w.team.users.get(by)?.display_name } : {}), broker_group: b.broker_group, broker: [...w.brokers.values()].find((x) => x.group === b.broker_group && x.status === "active")?.id, status: "active", health: "unknown", origin: "tunnel", preset_hint: b.shortcut, requested_ceiling: b.shortcut === "read-only" ? ceiling("read", ["*"]) : { ...ceiling("read_write", ["*"]), files: "allow", raw: "allow", mcp: "allow" }, stored_ceiling: ceiling("read", ["*"]), created_at: iso(Date.now()), setup: setupOf(b.connector), ...(cf ? { config: cf.config, fence: cf.fence } : b.config && Object.keys(b.config).length ? { config: b.config } : {}) };
    Object.assign(x, localCommands(x.id));
    w.connections.set(x.id, x);
    w.appsWorld.connectionAdded(x);
    await (await w.auditLog()).append("admin", { what: "connection created", connection: x.id });
    return x;
  });
  route("POST", "/v1/admin/connections/{connection}/adopt", { stepUp: true }, (c) => {
    const x = conn(c);
    const b = B<S["ConnectionAdopt"]>(c);
    if (x.status !== "pending") throw new MockError(409, "conflict");
    if (!b.record) throw new MockError(400, "invalid_input", "record: the record_digest of the connection shown");
    if (b.record !== x.record_digest) throw new MockError(409, "conflict", "the broker's record of this connection changed since it was shown; review it again");
    Object.assign(x, { status: "active", label: b.label, scope: b.scope, preset_hint: b.shortcut, adopted_at: iso(Date.now()) });
    return x;
  });
  route("POST", "/v1/admin/connections/{connection}/rename", { stepUp: true }, (c) => {
    const x = conn(c);
    const { label } = B<S["ConnectionRename"]>(c);
    if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(label)) throw new MockError(400, "invalid_input", "label");
    if ([...w.connections.values()].some((o) => o.label === label)) throw new MockError(409, "conflict", "a connection with this label exists");
    if (w.retiredLabels.has(label)) throw new MockError(409, "conflict", "the label belonged to a connection before it was renamed and stays reserved; choose another");
    w.retiredLabels.set(x.label, x.id);
    x.label = label;
    return x;
  });
  // Connector updates: a connection keeps the fence of the version it was created under until an owner refreshes it.
  const refreshPlan = (x: S["Connection"]): S["ConnectionRefreshPlan"] => {
    const added = w.stale.get(x.id) ?? [];
    const brk = x.broker ? w.brokers.get(x.broker) : undefined;
    return {
      connection: x.id, label: x.label, connector: x.connector, from_version: added.length ? "1.6.0" : "1.7.0", to_version: "1.7.0",
      fence: [...(x.fence ?? []), ...added].sort(), added, removed: [], slots_added: [], slots_removed: [], up_to_date: added.length === 0,
      plan: `plan-${x.id}-${added.join(",")}`,
      confirmation: brk?.management_mode === "confirmed", sign_in_again: added.length > 0 && x.connector === "google",
      ...(x.connector === "google" ? { scopes: ["https://www.googleapis.com/auth/gmail.readonly", "https://www.googleapis.com/auth/drive.readonly"] } : {}),
    };
  };
  route("GET", "/v1/admin/connections/{connection}/refresh", {}, (c) => {
    const x = conn(c);
    if (!x.broker) throw new MockError(409, "conflict", "no broker holds this connection yet");
    return refreshPlan(x);
  });
  route("POST", "/v1/admin/connections/{connection}/refresh", { stepUp: true }, async (c) => {
    const x = conn(c);
    if (x.status !== "active" && x.status !== "disabled") throw new MockError(409, "conflict");
    const pl = refreshPlan(x);
    if (pl.confirmation) throw new MockError(400, "invalid_input", "the broker asks for an owner confirmation", "confirmation_required");
    // The step-up is bound to the plan the body names; the gateway applies that plan or none.
    if (B<S["ConnectionRefresh"]>(c).plan !== pl.plan) throw new MockError(409, "conflict", "the refresh of this connection changed since it was shown; review it again");
    if (pl.added.length) x.fence = pl.fence;
    w.stale.delete(x.id);
    await (await w.auditLog()).append("admin", { what: "connection refreshed", connection: x.id });
    return x;
  });
  // Check now: the broker probes the stored credential; with no account there is nothing to probe.
  route("POST", "/v1/admin/connections/{connection}/check", {}, (c) => {
    const x = conn(c);
    if (x.status !== "active") throw new MockError(409, "conflict", "the connection is not active");
    x.health_checked_at = iso(Date.now());
    if (x.account_id) {
      x.health = "ok";
      delete x.health_code;
    } else {
      x.health = "failing";
      x.health_code = "change_required";
    }
    return x;
  });
  route("POST", "/v1/admin/connections/{connection}/disable", {}, (c) => {
    const x = conn(c, true);
    if (x.status === "removed" && x.disabled_at_broker !== false) throw new MockError(404, "not_found");
    if (x.status !== "removed") x.status = "disabled";
    x.disabled_at_broker = true;
    return x;
  });
  route("POST", "/v1/admin/connections/{connection}/ceiling", {}, (c) => {
    const x = conn(c);
    const ifm = c.req.headers.get("If-Match");
    if (ifm && ifm !== etag(x)) throw new MockError(412, "conflict");
    const b = B<S["Ceiling"]>(c);
    if (b.ops.some((o) => !x.stored_ceiling!.ops.includes(o)) || (b.access === "read_write" && x.stored_ceiling!.access === "read")) throw new MockError(403, "broker_refused", "widening_requires_local");
    x.stored_ceiling = b;
    return x;
  });
  route("POST", "/v1/admin/connections/{connection}/remove", { stepUp: true }, (c) => {
    const x = conn(c);
    const drafts = endDrafts([x], w.draftsTried);
    x.status = "removed";
    x.disabled_at_broker = !drafts?.left?.some((l) => l.retrying);
    return drafts ? { ...x, drafts } : x;
  });
  // Where a connection goes, as the broker's record says (pkg/brokerlocal Destination).
  const destination = (x: S["Connection"]) =>
    x.connector === "github"
      ? ["connector github 1", "fence default https://api.github.com/", "fence oauth https://github.com/login/oauth/access_token", "files default https://uploads.github.com/"]
      : [...Object.entries(x.config ?? {}).map(([k, v]) => `config ${k}=${v}`), `connector ${x.connector} ${x.connector_major}`, ...(x.fence ?? [`https://${x.connector}.fakes.test/`]).map((u) => `fence default ${u}`)].sort();
  // The broker's open numbers, each for one credential of a connection's slot.
  const numbers = new Map<string, string>();
  route("GET", "/v1/admin/connections/{connection}/seal-target", {}, (c) => {
    const x = conn(c);
    const k = brokerKeys;
    const number = b64url.encode(rnd(16));
    numbers.set(number, `${x.id} ${c.url.searchParams.get("slot") ?? "default"}`);
    return { number, workspace, broker: k.broker, connection: x.id, destination: destination(x), identity_pub: k.identity_pub, sealing_pub: k.sealing_pub, sealing_pub_sig: k.sealing_pub_sig, join_token_id: "join_aaaaaaaaaaaaaaaaaaaaaaaaaa", join_gid: gatewayGID, suite: hpke.suiteName } satisfies S["SealTarget"];
  });
  route("POST", "/v1/admin/connections/{connection}/credentials", { stepUp: true }, async (c) => {
    const x = conn(c);
    managedLocally(x);
    const b = B<{ broker: string; slot: string; op: string; sealed: string; number: string }>(c);
    if (x.credential_slots && !x.credential_slots.includes(b.slot)) throw new MockError(400, "invalid_input", `slot: not a slot of the ${x.connector} connector`);
    const sk = await hpke.importX25519Private(b64url.decode(brokerKeys.sealing_priv));
    let pt: Uint8Array;
    try {
      pt = await hpke.open(sk, b64url.decode(brokerKeys.sealing_pub), hpke.info(b64url.decode(b.number), workspace, b.broker, x.id, b.slot, ...destination(x)), b64url.decode(b.sealed));
    } catch {
      throw new MockError(502, "broker_refused", "The connection's server or its broker's key changed after the credential was typed, so it was not used. Check the server the connection goes to now, then enter the credential again.", "seal_mismatch");
    }
    if (numbers.get(b.number) !== `${x.id} ${b.slot}`) throw new MockError(502, "broker_refused", "It was not used: storing it took too long, or something changed at the connection meanwhile. Check the connection, then enter the credential again.", "entry_ended");
    numbers.delete(b.number);
    if (b.slot === "app") {
      // The OAuth app: the broker takes only an app credential {client_id, secret} and stores it without a probe.
      let app: cbor.CBORValue;
      try {
        app = cbor.decode(pt as Uint8Array<ArrayBuffer>);
      } catch {
        app = null;
      }
      const id = app instanceof Map ? app.get("client_id") : undefined;
      const sec = app instanceof Map ? app.get("secret") : undefined;
      if (!(app instanceof Map) || app.size !== 2 || typeof id !== "string" || !(sec instanceof Uint8Array)) throw new MockError(403, "broker_refused", "invalid_object");
      w.opened.push(await sha(new TextDecoder().decode(sec)));
      pt.fill(0);
      x.app_client_id = id;
      return { slot: "app", client_id: id } satisfies S["CredentialMetadata"];
    }
    w.opened.push(await sha(new TextDecoder().decode(pt)));
    pt.fill(0);
    x.account_id = x.account_id ?? "1";
    x.account_label = x.account_label ?? "octocat";
    // The broker probed the account to store it (06 Identity probe): the connection's health is ok as of now.
    x.health = "ok";
    x.health_checked_at = iso(Date.now());
    delete x.health_code;
    return { slot: b.slot, account_id: x.account_id, account_label: x.account_label, scopes: ["repo"] } satisfies S["CredentialMetadata"];
  });
  route("POST", "/v1/admin/connections/{connection}/oauth", { stepUp: true }, (c) => {
    const x = conn(c);
    managedLocally(x);
    const flow = `oaf_${b64url.encode(rnd(16))}`;
    const expires_at = iso(Date.now() + 600e3);
    w.oauthFlows.set(flow, { flow, connection: x.id, status: "pending", expires_at });
    const { slot, variant } = B<{ slot?: string; variant?: string }>(c);
    if (slot) {
      // A vendor MCP server's own sign-in: the broker registered a client with the server's authorization server.
      if (slot !== x.mcp_sign_in_slot) throw new MockError(400, "invalid_input", "slot");
      return { authorize_url: `https://mcp.example/authorize?client_id=mcp-client-1&resource=https%3A%2F%2Fmcp.example%2Fmcp&state=${brokerKeys.broker}.${x.id}.${slot}~x`, broker: brokerKeys.broker, client_id: "mcp-client-1", flow, expires_at };
    }
    // Without a kind it keeps the one the connection has, as the broker does, and refuses when that isn't known.
    const kinds = (x.setup?.variants ?? []).filter((v) => v.kind === "oauth2").map((v) => v.variant);
    const now = x.credentials?.find((s) => s.slot === "default" && s.kind === "oauth2");
    const runs = variant ?? (now ? now.variant : undefined) ?? (now && kinds.length > 1 ? undefined : kinds[0]);
    if (!runs) throw new MockError(400, "invalid_input", "variant");
    const more = now?.variant === "oauth_app_read" && runs === "oauth_app"; // the read-only kind was granted less
    return { authorize_url: `https://github.example/login/oauth/authorize?client_id=Iv1.mock&scope=repo%20read%3Aorg&state=${brokerKeys.broker}.${x.id}.x`, broker: brokerKeys.broker, client_id: "Iv1.mock", variant: runs, ...(more ? { asks_more: true } : {}), flow, expires_at };
  });
  route("GET", "/v1/admin/connections/{connection}/oauth/{flow}", {}, (c) => {
    const f = w.oauthFlows.get(c.params.flow!);
    if (!f || f.connection !== conn(c).id) throw new MockError(404, "not_found");
    return f;
  });

  route("GET", "/v1/catalog/connectors", {}, () => {
    const by = new Map<string, Set<string>>();
    for (const b of w.brokers.values()) {
      if (b.status !== "active") continue;
      for (const m of b.manifests ?? []) {
        const k = `${b.group}\u0000${m.id}`;
        by.set(k, (by.get(k) ?? new Set()).add(m.version));
      }
    }
    const configOf = (connector: string) => {
      const m = guides[connector]?.[0];
      const fence = Object.values(m?.fence ?? {}).flat();
      return m?.config?.length ? { config: m.config, fence } : {};
    };
    const broker_groups = w.groups.map((g) => {
      const modes = groupModes(g.id);
      return { id: g.id, name: g.name, confirmation_required: !modes.has("remote") && modes.has("confirmed") };
    });
    return { broker_groups, default_scope: w.team.defaultScope(), workspace_permissions: workspacePermissions(w.permissions), items: [...by].map(([k, v]) => ({ broker_group: k.split("\u0000")[0]!, connector: k.split("\u0000")[1]!, versions: [...v].sort(), ops: opsOf(k.split("\u0000")[1]!), ...configOf(k.split("\u0000")[1]!) })) } satisfies S["ConnectorList"];
  });

  // Brokers
  route("GET", "/v1/admin/broker-groups", {}, () => ({ items: w.groups, complete: true }));
  route("POST", "/v1/admin/broker-groups", { status: 201 }, (c) => {
    const g: S["BrokerGroup"] = { id: id("bgr_"), name: B<{ name: string }>(c).name, auto_approve: false, required_assurance: "none" };
    w.groups.push(g);
    return g;
  });
  route("POST", "/v1/admin/broker-groups/{group}/join-tokens", { stepUp: true, status: 201 }, (c) => {
    if (!w.groups.some((g) => g.id === c.params.group)) throw new MockError(404, "not_found");
    const jid = id("join_");
    const token = `kelso_join_${jid.slice(5)}_JOINSECRET${b64url.encode(rnd(18))}`;
    return { id: jid, token, gateway_url: w.origin, gateway_identity: gatewayGID, trust_bundle_hash: b64url.encode(rnd(32)), expires_at: iso(Date.now() + 3600e3), command: `kelso-broker join --gateway ${w.origin} --token ${token}` } satisfies S["JoinToken"];
  });
  route("GET", "/v1/admin/brokers", {}, (c) => {
    const st = c.url.searchParams.get("status");
    return { items: [...w.brokers.values()].filter((b) => !st || b.status === st), complete: true };
  });
  const broker = (c: Ctx) => {
    const b = w.brokers.get(c.params.broker!);
    if (!b) throw new MockError(404, "not_found");
    return b;
  };
  route("GET", "/v1/admin/brokers/{broker}", {}, (c) => broker(c));
  route("POST", "/v1/admin/brokers/{broker}/approve", { stepUp: true }, (c) => {
    const b = broker(c);
    const norm = (s: string) => s.toUpperCase().replace(/[\s-]+/g, "");
    if (norm(B<{ sas: string }>(c).sas) !== norm(b.sas)) throw new MockError(400, "invalid_input", "sas mismatch");
    Object.assign(b, { status: "active", approved_at: iso(Date.now()), settings: { creation_cap: ceiling("read", ["*"]), max_inflight: 32 } });
    return b;
  });
  route("POST", "/v1/admin/brokers/{broker}/revoke", { stepUp: true }, (c) => Object.assign(broker(c), { status: "revoked", connected: false }));
  route("POST", "/v1/admin/brokers/{broker}/settings", {}, (c) => Object.assign(broker(c), { settings: B<S["BrokerSettings"]>(c) }));
  const nameRe = /^[a-z0-9][a-z0-9-]{0,62}$/;
  const rank = { none: 0, "self-reported": 1, "platform-attested": 2 } as const;
  const group = (ref: string) => {
    const g = w.groups.find((x) => x.id === ref || x.name === ref);
    if (!g) throw new MockError(404, "not_found");
    return g;
  };
  route("POST", "/v1/admin/brokers/{broker}/rename", { stepUp: true }, (c) => {
    const b = broker(c);
    const name = B<S["BrokerRename"]>(c).name;
    if (name !== "" && !nameRe.test(name)) throw new MockError(400, "invalid_input");
    if (name !== "" && [...w.brokers.values()].some((x) => x.id !== b.id && x.name === name)) throw new MockError(409, "conflict");
    if (name) b.name = name;
    else delete b.name;
    return b;
  });
  route("POST", "/v1/admin/brokers/{broker}/move", { stepUp: true }, (c) => {
    const b = broker(c);
    const g = group(B<S["BrokerMove"]>(c).group);
    if (b.status === "revoked") throw new MockError(409, "conflict");
    if (rank[b.assurance] < rank[g.required_assurance]) throw new MockError(409, "conflict");
    const from = b.group;
    const moved: string[] = [];
    if (g.id !== from) {
      b.group = g.id;
      for (const x of w.connections.values()) {
        if (x.broker === b.id && x.status !== "removed") {
          x.broker_group = g.id;
          moved.push(x.id);
        }
      }
    }
    return { broker: b, from, connections: moved } satisfies S["BrokerMoved"];
  });
  // The workspace's connection settings: a shared connection holding a person's token is marked refused while
  // shared_person_accounts is off, as the gateway's catalog refuses it.
  // Its limits (23 Limit settings): each with its default and use, the principals near a per-principal one.
  const limitDefaults = { watches_per_principal: 500, watches_per_workspace: 5000, subscriptions_per_principal: 20, subscriptions_per_workspace: 500, pending_approvals_per_principal: 20, joiners_per_approval: 16 } as const;
  const widens = new Set<string>(["pending_approvals_per_principal", "joiners_per_approval"]);
  const limits = (): S["WorkspaceLimit"][] =>
    (Object.keys(limitDefaults) as (keyof typeof limitDefaults)[]).map((setting) => {
      const value = w.limits[setting] ?? limitDefaults[setting];
      const near_at = Math.max(1, value - Math.floor(value / 5));
      const used = w.limitUsed[setting] ?? 0;
      const l: S["WorkspaceLimit"] = { setting, value, default: limitDefaults[setting], set: w.limits[setting] !== undefined, near_at, used };
      if (setting.endsWith("_per_principal")) l.near = used >= near_at ? [{ principal: "usr_owner", client: "app_board", count: used }] : [];
      return l;
    });
  const settings = (): S["WorkspaceSettings"] => ({ shared_person_accounts: w.sharedPersonAccounts, check_timeout_ms: w.checkTimeoutMs, limits: limits() });
  route("GET", "/v1/admin/workspace-settings", {}, () => settings());
  route("POST", "/v1/admin/workspace-settings", { stepUp: true }, (c) => {
    const b = B<S["WorkspaceSettingsUpdate"]>(c);
    for (const [k, v] of Object.entries(b.limits ?? {}) as [keyof typeof limitDefaults, number | undefined][]) {
      if (!w.holdsLimitRaises || v === undefined || !widens.has(k)) continue;
      if ((v === 0 ? limitDefaults[k] : v) > (w.limits[k] ?? limitDefaults[k])) {
        const now = new Date();
        return HttpResponse.json({ id: "apr_limits", call: "", requester: { root: "usr_owner", leaf: "usr_owner", chain: ["usr_owner"] }, connection: "", target: mockWorkspace, op: "kelso.settings.limits@1", tier: "op", effects: [], critical: false,
          summary: "Raise the workspace's approval limits", status: "pending", created_at: now.toISOString(),
          expires_at: new Date(now.getTime() + 86_400_000).toISOString() } satisfies S["Approval"], { status: 202 });
      }
    }
    if (b.shared_person_accounts !== undefined) w.sharedPersonAccounts = b.shared_person_accounts;
    for (const x of w.connections.values()) {
      if (x.scope !== "shared" || x.account_kind !== "person") continue;
      if (w.sharedPersonAccounts) delete x.person_token_shared;
      else x.person_token_shared = true;
    }
    for (const [k, v] of Object.entries(b.limits ?? {}) as [keyof typeof limitDefaults, number | undefined][]) {
      if (v === undefined) continue;
      if (!Number.isInteger(v) || v < 0 || v > 1_000_000) throw new MockError(400, "invalid_input");
      w.limits = Object.fromEntries(Object.entries(w.limits).filter(([name]) => name !== k));
      if (v !== 0) w.limits[k] = v;
    }
    return settings();
  });
  route("POST", "/v1/admin/broker-groups/{group}/settings", { stepUp: true }, (c) => {
    const g = group(c.params.group!);
    const b = B<S["BrokerGroupUpdate"]>(c);
    if (b.name !== undefined && (!nameRe.test(b.name) || w.groups.some((x) => x.id !== g.id && x.name === b.name))) throw new MockError(b.name && nameRe.test(b.name) ? 409 : 400, b.name && nameRe.test(b.name) ? "conflict" : "invalid_input");
    if (b.required_assurance && [...w.brokers.values()].some((x) => x.group === g.id && x.status === "active" && rank[x.assurance] < rank[b.required_assurance!])) throw new MockError(409, "conflict");
    if (b.name !== undefined) g.name = b.name;
    if (b.labels !== undefined) g.labels = b.labels;
    if (b.required_assurance) g.required_assurance = b.required_assurance;
    return g;
  });

  // Signed-in devices and agents, agent logins issued from the web, CLI downloads.
  route("GET", "/v1/me/devices", {}, () => ({ items: w.signedIn }));
  route("POST", "/v1/me/devices/{principal}/revoke", { status: 204 }, (c) => {
    const p = c.params.principal!;
    if (!w.signedIn.some((d) => d.id === p)) throw new MockError(404, "not_found");
    w.signedIn = w.signedIn.filter((d) => d.id !== p && d.parent !== p);
    return new HttpResponse(null, { status: 204 });
  });
  // Keep an access: 30 days from now, or until its person ends it. A chosen end stays.
  const keep = (untilEnded: (now: boolean) => boolean) => (c: Ctx) => {
    const x = w.signedIn.find((d) => d.id === c.params.holder) ?? w.appsWorld.consents.get(c.params.holder!);
    if (!x?.access) throw new MockError(404, "not_found");
    const kept = untilEnded(x.access.until_ended);
    const chosen = !x.access.unless_used && x.access.ends_at !== undefined;
    x.access = chosen ? { ...x.access, until_ended: kept } : kept ? { unless_used: false, soon: false, until_ended: true } : { ends_at: iso(Date.now() + 30 * 86400e3), unless_used: true, soon: false, until_ended: false };
    return x.access;
  };
  // The statement that no AI agent is behind a device; an agent's login can't have it.
  const device = (c: Ctx) => {
    const d = w.signedIn.find((x) => x.id === c.params.principal);
    if (!d) throw new MockError(404, "not_found");
    if (d.kind === "agent") throw new MockError(400, "invalid_input");
    return d;
  };
  route("PUT", "/v1/me/devices/{principal}/without_agent", { stepUp: true, status: 204 }, (c) => {
    device(c).without_agent_at ??= iso(Date.now());
    return new HttpResponse(null, { status: 204 });
  });
  route("DELETE", "/v1/me/devices/{principal}/without_agent", { status: 204 }, (c) => {
    delete device(c).without_agent_at;
    return new HttpResponse(null, { status: 204 });
  });
  route("POST", "/v1/me/accesses/{holder}/keep", {}, keep((now) => now));
  route("POST", "/v1/me/accesses/{holder}/end_seen", { status: 204 }, (c) => {
    w.ended = w.ended.filter((a) => a.holder !== c.params.holder);
    return new HttpResponse(null, { status: 204 });
  });
  route("PUT", "/v1/me/accesses/{holder}/until_ended", { stepUp: true }, keep(() => true));
  route("DELETE", "/v1/me/accesses/{holder}/until_ended", {}, keep(() => false));
  route("DELETE", "/v1/me/accesses/{holder}/chosen_end", { stepUp: true }, (c) => {
    const x = w.signedIn.find((d) => d.id === c.params.holder);
    if (!x?.access?.chosen) throw new MockError(404, "not_found");
    x.access = x.access.until_ended ? { unless_used: false, soon: false, until_ended: true } : { ends_at: iso(Date.now() + 30 * 86400e3), unless_used: true, soon: false, until_ended: false };
    delete x.expires_at;
    return x.access;
  });
  const bundle = (ref: string | undefined) => {
    const b = w.bundles.find((x) => x.id === ref);
    if (!b) throw new MockError(404, "not_found", "access bundle");
    return b;
  };
  const made = (agent: string) => {
    const from = w.bundles.filter((x) => x.agents.some((a) => a.id === agent)).map((x) => ({ id: x.id, name: x.name }));
    return from.length ? { bundles: from } : {};
  };
  // What the logins that follow bundles reach now: written into the list of devices, where the gateway reads it at each use.
  const refollow = () => {
    for (const d of w.signedIn) {
      if (d.reach !== "bundles") continue;
      const follows = w.bundles.filter((x) => x.followers.some((f) => f.id === d.id));
      const ids = new Set([...(w.beside.get(d.id) ?? []), ...follows.flatMap((x) => x.entries.filter((e) => e.state === "usable").map((e) => e.connection))]);
      d.follows = follows.map((x) => ({ id: x.id, name: x.name }));
      d.connections = [...ids];
      d.connection_labels = Object.fromEntries(d.connections.map((x) => [x, w.connections.get(x)?.label ?? x]));
      const beside = w.beside.get(d.id) ?? [];
      const gives = (x: S["AccessBundle"]) => x.entries.filter((e) => e.state === "usable").map((e) => e.connection);
      for (const x of follows) {
        const elsewhere = [...beside, ...follows.filter((y) => y !== x).flatMap(gives)];
        for (const f of x.followers) if (f.id === d.id) Object.assign(f, { only_this: !elsewhere.length, loses: gives(x).filter((y) => !elsewhere.includes(y)) });
      }
    }
  };
  const addsToFollowed = (body: unknown, ref: string | undefined) => {
    const was = w.bundles.find((x) => x.id === ref);
    return !!was?.followers.length && ((body as S["AccessBundleUpdate"]).entries ?? []).some((e) => !was.entries.some((y) => y.connection === e.connection));
  };
  const bundleEntries = (in_: S["AccessBundleItem"][], had: S["AccessBundleEntry"][]) => {
    if (!in_.length) throw new MockError(400, "invalid_input", "choose at least one connection");
    return in_.map((it) => {
      const x = w.connections.get(it.connection);
      const e = had.find((y) => y.connection === it.connection);
      if (!x && !e) throw new MockError(400, "invalid_input", "connections: an entry names no connection you can use");
      return x && x.status !== "removed" ? { connection: x.id, label: x.label, state: "usable" as const } : e!;
    });
  };
  route("GET", "/v1/me/access-bundles", {}, () => ({ items: w.bundles }));
  route("POST", "/v1/me/access-bundles", { status: 201 }, (c) => {
    const b = B<S["AccessBundleCreate"]>(c);
    if (w.bundles.some((x) => x.name === b.name)) throw new MockError(409, "conflict", "you have a bundle with this name");
    const at = iso(Date.now());
    const made: S["AccessBundle"] = { id: id("bdl_"), name: b.name, ...(b.description ? { description: b.description } : {}), version: 1, entries: bundleEntries(b.entries, []), agents: [], followers: [], created_at: at, updated_at: at };
    w.bundles.push(made);
    return made;
  });
  route("PUT", "/v1/me/access-bundles/{bundle}", { stepUp: true, stepUpExcept: (b, p) => !addsToFollowed(b, p.bundle) }, (c) => {
    const was = bundle(c.params.bundle);
    const b = B<S["AccessBundleUpdate"]>(c);
    if (b.version !== was.version) throw new MockError(409, "conflict", "the bundle was changed since you read it");
    const now: S["AccessBundle"] = { ...was, name: b.name, version: was.version + 1, entries: bundleEntries(b.entries, was.entries), updated_at: iso(Date.now()) };
    if (b.description) now.description = b.description;
    else delete now.description;
    w.bundles[w.bundles.indexOf(was)] = now;
    refollow();
    return now;
  });
  route("DELETE", "/v1/me/access-bundles/{bundle}", { status: 204 }, (c) => {
    const was = bundle(c.params.bundle);
    const named = (list: string, of: string) => (c.url.searchParams.get(list) ?? "").split(",").includes(of);
    if (was.followers.some((f) => !named("followers", f.id) || (f.only_this && !named("only_this", f.id)))) throw new MockError(409, "conflict", "who follows the bundle, or what they lose with it, isn't what you were shown: look at it again");
    w.bundles.splice(w.bundles.indexOf(was), 1);
    refollow();
    return new HttpResponse(null, { status: 204 });
  });
  route("POST", "/v1/agents", { status: 201 }, (c) => {
    const b = B<{ name: string; jkt: string; bundles?: string[] }>(c);
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(b.name) || !/^[A-Za-z0-9_-]{43}$/.test(b.jkt)) throw new MockError(400, "invalid_input", "name or jkt");
    const a: S["Agent"] = { id: id("agt_"), name: b.name, parent: w.user, jkt: b.jkt, created_at: iso(Date.now()) };
    for (const x of b.bundles ?? []) bundle(x).agents.push({ id: a.id, name: a.name });
    w.agents.set(a.id, a);
    return a;
  });
  route("POST", "/v1/agents/{agent}/login", { stepUp: true, status: 201 }, (c) => {
    const a = w.agents.get(c.params.agent!);
    if (!a) throw new MockError(404, "not_found");
    const b = B<{ ttl?: string; until_ended?: boolean; connections?: string[]; may?: S["ConnectionRights"]; follow?: S["FollowBundle"][]; scopes?: string[]; resources?: ("api" | "mcp")[] }>(c);
    const m = /^(\d+)(m|h)$/.exec(b.ttl ?? "");
    const ms = m ? Number(m[1]) * (m[2] === "h" ? 3600e3 : 60e3) : 0;
    if (b.ttl !== undefined && (ms < 60e3 || ms > 720 * 3600e3)) throw new MockError(400, "invalid_input", "ttl: 1m to 720h");
    const scopes = b.scopes ?? ["approvals:wait", "catalog:read", "ops:read", "ops:write"];
    if (scopes.some((x) => (x.startsWith("admin:") && x !== "admin:propose") || x === "approvals:decide")) throw new MockError(403, "insufficient_scope", "scopes beyond what you may give an agent");
    const picked = b.connections?.map((ref, i) => {
      const x = w.connections.get(ref) ?? [...w.connections.values()].find((y) => y.label === ref);
      if (!x || x.status === "removed") throw new MockError(400, "invalid_input", `connections: entry ${i + 1} names no connection you can use`);
      return x;
    });
    if (Object.entries(b.may ?? {}).some(([ref, cats]) => !picked?.some((x) => x.id === ref || x.label === ref) || !cats.length)) throw new MockError(400, "invalid_input", "may: refused");
    const followed = b.follow?.map((f) => {
      const x = bundle(f.bundle);
      if (x.version !== f.version) throw new MockError(409, "conflict", "the bundle was changed since you read it");
      return x;
    });
    const word = followed ? "bundles" : picked ? "fixed" : "all";
    const reach: { connections?: string[]; may?: S["ConnectionRights"] } = { ...(picked || followed ? { connections: (picked ?? []).map((x) => x.id) } : {}), ...(b.may ? { may: b.may } : {}) };
    const res = b.resources ?? ["api", "mcp"];
    const refresh_tokens: Record<string, string> = {};
    for (const r of res) refresh_tokens[r === "api" ? "/v1" : "/mcp"] = "kelso_rt_" + b64url.encode(rnd(24));
    const end = ms ? { expires_at: iso(Date.now() + ms) } : {};
    const kept = b.until_ended ?? false;
    const access: S["AccessEnd"] = ms ? { ends_at: iso(Date.now() + ms), unless_used: false, soon: false, until_ended: kept, chosen: true } : kept ? { unless_used: false, soon: false, until_ended: true } : { ends_at: iso(Date.now() + 30 * 86400e3), unless_used: true, soon: false, until_ended: false };
    w.signedIn.push({ id: a.id, kind: "agent", name: a.name, parent: w.user, created_at: a.created_at, last_used_at: a.created_at, level: "standard", scopes, reach: word, ...made(a.id), ...reach, ...(picked ? { connection_labels: Object.fromEntries(picked.map((x) => [x.id, x.label])) } : {}), ...end, access, families: res.length });
    if (followed) {
      w.beside.set(a.id, reach.connections ?? []);
      for (const x of followed) x.followers.push({ id: a.id, name: a.name, only_this: false, loses: [] });
      refollow();
      reach.connections = w.signedIn.at(-1)!.connections!;
    }
    return { agent: a, scopes, reach: word, ...reach, ...(followed ? { follows: followed.map((x) => ({ id: x.id, name: x.name })) } : {}), session: id("wss_"), ...end, until_ended: kept, refresh_tokens };
  });
  route("POST", "/v1/agents/{agent}/reset", { stepUp: true, status: 201 }, (c) => {
    const d = w.signedIn.find((x) => x.id === c.params.agent && x.kind === "agent");
    if (!d) throw new MockError(404, "not_found", "agent");
    if (!d.access) throw new MockError(409, "conflict", "the agent has no login of its own, or it has ended: give it a new one");
    d.awaits_key = true;
    for (const x of w.appsWorld.watches.values()) if (x.owner === d.id) Object.assign(x, { status: "paused", paused_reason: "reset" });
    return { code: "BCDF-GHJK", expires_at: iso(Date.now() + 10 * 60e3) } satisfies S["AgentKeyCode"];
  });
  const limited = (c: Ctx) => {
    const d = w.signedIn.find((x) => x.id === c.params.agent && x.kind === "agent" && x.access);
    if (!d) throw new MockError(409, "conflict", "the agent has no login of its own");
    const view: S["AgentLimitsView"] = { ...(d.reach === "personal" ? { personal_only: true } : {}), ...(d.connections ? { connections: d.connections } : {}), ...(d.may ? { may: d.may } : {}), read_only: !d.scopes.includes("ops:write"), differ: false, following: false };
    const etag = JSON.stringify(b64url.encode(new TextEncoder().encode(JSON.stringify(view))));
    return { d, view, answer: () => new Response(JSON.stringify(view), { headers: { "Content-Type": "application/json", ETag: etag } }), etag };
  };
  route("GET", "/v1/agents/{agent}/limits", {}, (c) => limited(c).answer());
  route("PUT", "/v1/agents/{agent}/limits", {}, async (c) => {
    const { d, view, etag } = limited(c);
    const b = B<S["AgentLimits"]>(c);
    if (c.req.headers.get("If-Match") !== etag) throw new MockError(409, "conflict", "the agent's limits changed in the meantime; look at them again");
    const every = ["read", "write", "outward", "high_risk"];
    const allowed = (l: S["AgentLimits"], x: string): readonly string[] => (l.connections && !l.connections.includes(x) ? [] : (l.may?.[x] ?? every));
    const more = (view.personal_only && !b.personal_only) || (view.read_only && !b.read_only) || (view.connections && !b.connections) || b.connections?.some((x) => allowed(b, x).some((k) => !allowed(view, x).includes(k)));
    if (more && !(await stepUpCheck(w, c, "PUT", "/v1/agents/{agent}/limits"))) throw new MockError(401, "step_up_required");
    d.scopes = [...d.scopes.filter((x) => x !== "ops:write"), ...(b.read_only ? [] : ["ops:write"])];
    d.reach = b.connections ? "fixed" : b.personal_only ? "personal" : "all";
    if (JSON.stringify([view.connections, view.may]) !== JSON.stringify([b.connections, b.may])) delete d.bundles; // no longer what was in them
    delete d.connections;
    delete d.may;
    delete d.connection_labels;
    if (b.connections) {
      d.connections = b.connections;
      d.connection_labels = Object.fromEntries(b.connections.flatMap((x) => (w.connections.get(x) ? [[x, w.connections.get(x)!.label]] : [])));
      if (b.may) d.may = b.may;
    }
    return limited(c).answer();
  });
  route("DELETE", "/v1/agents/{agent}", { status: 204 }, (c) => {
    if (!w.agents.delete(c.params.agent!)) throw new MockError(404, "not_found");
    w.signedIn = w.signedIn.filter((d) => d.id !== c.params.agent);
    return new HttpResponse(null, { status: 204 });
  });
  route("GET", "/v1/downloads/cli", { auth: false }, () => ({
    version: "v0.3.0",
    licenses: ["LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt"],
    items: (
      [
        ["linux", "amd64"],
        ["linux", "arm64"],
        ["darwin", "arm64"],
        ["darwin", "amd64"],
      ] as const
    ).map(([os, arch]) => ({ os, arch, file: "kelso", url: `/downloads/cli/${os}_${arch}/kelso`, sha256: Array.from(new TextEncoder().encode(os + arch).slice(0, 32), (b) => b.toString(16).padStart(2, "0")).join("").padEnd(64, "0"), size: 21_495_808 })),
  }));

  // Discovery and the audit log.
  route("GET", "/.well-known/kelso", { auth: false }, async () => {
    const log = await w.auditLog();
    return { version: "0.0.0-mock", api_versions: ["v1"], mcp_revision: "2025-06-18", audit_origin: log.origin, issuer: mockIssuer, public_keys: await log.publicKeys(), gateway_identity_pub: b64url.encode(new Uint8Array(32)) } satisfies S["Discovery"];
  });
  route("GET", "/v1/audit/checkpoints/latest", {}, async () => (await w.auditLog()).checkpoint());
  route("GET", "/v1/audit/proofs/consistency", {}, async (c) => {
    const from = Number(c.url.searchParams.get("from"));
    const to = Number(c.url.searchParams.get("to"));
    try {
      return await (await w.auditLog()).consistency(from, to);
    } catch {
      throw new MockError(400, "invalid_input", "tree sizes");
    }
  });
  route("GET", "/v1/audit/entries", {}, async (c) => {
    const log = await w.auditLog();
    const q = c.url.searchParams;
    const since = Number(q.get("since_seq") ?? "0");
    const limit = Math.min(1000, Number(q.get("limit") ?? "50")); // the gateway's MaxListLimit
    const from = q.get("since") ? Date.parse(q.get("since")!) : -Infinity;
    const to = q.get("until") ? Date.parse(q.get("until")!) : Infinity;
    if (Number.isNaN(from) || Number.isNaN(to) || from >= to) throw new MockError(400, "invalid_input", "since, until");
    const kind = q.get("kind");
    const connection = q.get("connection");
    const matching = log.entries.filter((e) => e.seq > since && (!kind || e.kind === kind) && (!connection || e.entry?.connection === connection) && Date.parse(e.time) >= from && Date.parse(e.time) < to);
    const items = matching.slice(0, limit);
    const complete = matching.length <= limit;
    return { items, complete, pending: 0, ...(complete ? {} : { next: String(items[items.length - 1]!.seq) }) };
  });

  browserProfileRoutes(w.browserProfiles,()=>w.user,route);
  appRoutes(w.appsWorld, w, () => [...w.connections.values()], route, (agent) => w.signedIn.some((d) => d.id === agent && d.awaits_key === true) || !!w.team.agents.get(agent)?.awaits_key);
  const team = teamRoutes(w.team, w, route);
  changeSetRoutes(
    w.changeSets,
    route,
    () => w.signedIn.filter((d) => d.kind === "agent"),
    () => w.user,
  );
  // The guide's text in the report's language when it has one (api/manifests GuideTrouble.TextIn).
  healthRoutes(w, route, (connector, when, lang) => {
    const t = guides[connector]?.[1].variants.flatMap((v) => v.troubleshooting ?? []).find((x) => x.when === when);
    return t?.texts?.[lang] || t?.text;
  });

  // Test control, mock only.
  out.push(
    http.post("*/__mock/browser-profiles",async({request})=>{
      const b=await request.json() as {items?: S["BrowserProfile"][];workers?: S["BrowserProfileWorker"][];hosts?: S["BrowserHost"][]};
      if(b.items)w.browserProfiles.items=new Map(b.items.map(v=>[v.id,v]));
      if(b.workers)w.browserProfiles.workers=b.workers;
      if(b.hosts)w.browserProfiles.hosts=b.hosts;
      return json({ok:true});
    }),
    http.get("*/__mock/log", () => json({ log: w.log, stepUps: w.stepUps, opened: w.opened, consent: w.appsWorld.lastConsent, decidedTTL: w.decidedTTL ?? null })),
    http.post("*/__mock/audit", async ({ request }) => {
      const log = await w.auditLog();
      const b = (await request.json()) as { mode?: "normal" | "rollback" | "fork"; append?: number; entries?: { kind: S["AuditKind"]; entry: Record<string, unknown> }[] };
      if (b.mode) log.mode = b.mode;
      for (let i = 0; i < (b.append ?? 0); i++) await log.append("system", { what: "test event" });
      for (const e of b.entries ?? []) await log.append(e.kind, e.entry);
      return json({ ok: true });
    }),
    // Replaces a connection's call outcomes for the Health page (mock/health.ts).
    // Sets the use of the workspace's limits (23 Limit settings), for the limit highlights' tests.
    http.post("*/__mock/limits", async ({ request }) => {
      w.limitUsed = (await request.json()) as typeof w.limitUsed;
      return json({ ok: true });
    }),
    // Whether the two-person rule holds a raise of an approval limit (a second owner or admin to ask).
    http.post("*/__mock/two-person", async ({ request }) => {
      w.holdsLimitRaises = ((await request.json()) as { holding: boolean }).holding;
      return json({ ok: true });
    }),
    // Sets a connection's last check (health and its code), as a broker's probe would.
    http.post("*/__mock/connection", async ({ request }) => {
      const b = (await request.json()) as { id: string; health: S["Connection"]["health"]; health_code?: string; account_label?: string } & Partial<Pick<S["Connection"], "status" | "account_id" | "account_kind" | "account_context" | "preset_hint" | "owner_name" | "mcp_sign_in_slot" | "drafts" | "deleted_at_broker" | "connector" | "credentials" | "app_client_id" | "update_first">> & { access?: S["Ceiling"]["access"]; opened?: boolean; owner?: string; drafts_tried?: string };
      const x = w.connections.get(b.id);
      if (!x) return json({ error: "no such connection" }, 404);
      Object.assign(x, { health: b.health, health_checked_at: iso(Date.now()) });
      if (b.health_code) x.health_code = b.health_code;
      else delete x.health_code;
      if (b.account_label) x.account_label = b.account_label;
      // Chat actors and an adopted, widened connection, for the connection page's tests.
      for (const k of ["status", "account_id", "account_kind", "account_context", "preset_hint"] as const) if (b[k]) Object.assign(x, { [k]: b[k] });
      // Another connector, signed in with one of its kinds, as the broker reports it.
      if (b.connector) Object.assign(x, { connector: b.connector, setup: setupOf(b.connector) });
      for (const k of ["credentials", "app_client_id"] as const) if (b[k]) Object.assign(x, { [k]: b[k] });
      // A connector whose MCP server takes its own sign-in.
      // The broker reports the connection's own credential and an empty MCP slot.
      if (b.update_first) x.update_first = b.update_first;
      if (b.mcp_sign_in_slot) Object.assign(x, { mcp_sign_in_slot: b.mcp_sign_in_slot, credential_slots: [...(x.credential_slots ?? ["default"]), b.mcp_sign_in_slot], credentials: [{ slot: "default", kind: "token", stored_at: iso(Date.now()) }] });
      // A shared person account the workspace refuses (chat actors, person_token_shared), as the gateway marks it.
      if (x.scope === "shared" && x.account_kind === "person" && !w.sharedPersonAccounts) x.person_token_shared = true;
      // As `kelso-broker ceiling apply --allow-changes` on its host.
      if (b.opened && x.stored_ceiling) x.stored_ceiling = { ...x.stored_ceiling, access: "read_write", files: "allow", raw: "allow", mcp: "allow" };
      if (b.access) x.stored_ceiling = ceiling(b.access as "read" | "read_write", ["*"]);
      // A person connection's owner: "me" is the signed-in user; owner_name is what the gateway shows other viewers.
      if (b.owner) x.owner = b.owner === "me" ? w.user : b.owner;
      if (b.owner_name) x.owner_name = b.owner_name;
      if (b.drafts) x.drafts = b.drafts;
      if (b.drafts_tried) w.draftsTried = b.drafts_tried;
      // Deleted on the broker's host: the gateway names no command for it.
      if (b.deleted_at_broker) {
        x.deleted_at_broker = true;
        delete x.local_ceiling_command;
        delete x.local_credential_command;
        delete x.local_enable_command;
        delete x.local_delete_command;
      }
      return json({});
    }),
    http.post("*/__mock/agent-pairing", async ({ request }) => {
      const d = (await request.json()) as S["DeviceAuthorization"];
      w.devices.set(d.user_code, d);
      return json({});
    }),
    // More signed-in devices and agents for the Devices page's tests: a CLI without a name, an agent under it.
    http.post("*/__mock/bundles", async ({ request }) => {
      w.bundles = ((await request.json()) as { items: S["AccessBundle"][] }).items;
      return json({});
    }),
    http.post("*/__mock/signed-in", async ({ request }) => {
      const b = (await request.json()) as { items?: S["SignedInDevice"][]; ended?: S["EndedAccess"][]; ending?: S["EndingAccess"][]; watches?: S["Watch"][] };
      for (const x of b.watches ?? []) w.appsWorld.watches.set(x.id, x);
      for (const x of b.items ?? []) if (!x.awaits_key) w.signedIn = w.signedIn.filter((d) => d.id !== x.id);
      w.ended.push(...(b.ended ?? []));
      w.endingOfWorkspace = b.ending ?? w.endingOfWorkspace;
      w.signedIn.push(...(b.items ?? []).map((d) => (d.parent === "me" ? { ...d, parent: w.user } : d)));
      return json({});
    }),
    http.post("*/__mock/health", async ({ request }) => {
      const { connection, ...a } = (await request.json()) as { connection: string } & Parameters<typeof setActivity>[2];
      setActivity(w, connection, a);
      return json({ ok: true });
    }),
    // A CLI opened a step-up for request (as `kelso policy activate` does); returns its challenge id.
    http.post("*/__mock/cli-step-up", async ({ request }) => {
      const b = (await request.json()) as { request: stepup.StepUpTarget; summary: string; tamper?: boolean; requested_by?: S["StepUpRequester"] };
      const challenge_id = id("cch_");
      const requestHash = await stepup.requestHash(b.tamper ? { ...b.request, route: b.request.route + "/x" } : b.request);
      // The gateway keeps and shows the bound form: a write-only value is its digest.
      const bound = await stepup.bindTarget(b.request);
      if (w.identity.method() === "upstream") {
        // The hand-off's challenge is the provider's: the page confirms it there, and the CLI repeats its
        // request with it.
        const up = w.identity.create("step_up", requestHash, w.user, { floor: isFloorStepUp(b.request, w.passkeys.length) });
        w.challenges.set(up.id, { kind: "stepup", challenge: b64url.encode(rnd(32)), requestHash, summary: b.summary, handOff: { request: bound, expiresAt: iso(up.expires) } });
        return json({ challenge_id: up.id });
      }
      w.challenges.set(challenge_id, { kind: "stepup", challenge: b64url.encode(rnd(32)), requestHash, summary: b.summary, handOff: { request: bound, expiresAt: new Date(Date.now() + 300_000).toISOString(), ...(b.requested_by ? { requestedBy: b.requested_by } : {}) } });
      return json({ challenge_id });
    }),
    // A CLI opened an owner confirmation for a connection (as `kelso connections create` does for a self-hosted
    // host, 28); returns its challenge id and the statement, so the test can derive the check code.
    http.post("*/__mock/cli-confirmation", async ({ request }) => {
      const { tamper, ...b } = (await request.json()) as Partial<S["ConnectionCreate"]> & { tamper?: boolean };
      const brk = [...w.brokers.values()].find((x) => x.status === "active" && (!b.broker_group || x.group === b.broker_group));
      const body = { broker_group: brk?.group ?? "", connector: "atlassian", label: "jira-dc", config: { host: "jira.example.com" }, ...b } as S["ConnectionCreate"];
      const { st, statementB64, challenge, now } = await statementFor(body, brk?.id ?? "brk_none", configured(body));
      const challenge_id = id("cch_");
      w.connectionHandOffs.set(challenge_id, { statement: statementB64, challenge, expiresAt: iso((now + 300) * 1000), ...(tamper ? { optionsChallenge: b64url.encode(rnd(32)) } : {}) });
      // check_code is what the CLI prints in the terminal beside the statement.
      return json({ challenge_id, check_code: await connstatement.checkCode(await connstatement.challenge(st)) });
    }),
    http.get("*/__mock/cli-confirmation/:id", ({ params }) => json({ deposited: !!w.connectionHandOffs.get(params.id as string)?.deposited })),
    http.get("*/__mock/cli-step-up/:id", ({ params }) => {
      const h = w.challenges.get(params.id as string)?.handOff;
      const up = w.identity.challenges.get(params.id as string);
      // As the gateway: a passkey hand-off is deposited for the CLI; an upstream one is confirmed at the challenge,
      // which the CLI polls, and nothing is deposited.
      return json({ deposited: !!h?.deposited, denied: !!h?.denied || up?.status === "denied", ...(up ? { confirmed: up.status === "confirmed" } : {}) });
    }),
    // The gateway's OAuth callback (06 OAuth apps and callback routing), played without a broker: a connected result
    // stores the account and its check time the way oauth.complete does, then the browser goes on to /oauth-done.
    http.get("*/oauth/callback", ({ request }) => {
      const q = new URL(request.url).searchParams;
      const x = w.connections.get(q.get("connection") ?? "");
      const f = [...w.oauthFlows.values()].reverse().find((y) => y.connection === x?.id && y.status === "pending");
      const result = q.get("result");
      if (f && (result === "connected" || result === "denied" || result === "refused" || result === "error")) {
        Object.assign(f, { status: "done", result, done_at: iso(Date.now()), ...(q.get("reason") ? { reason: q.get("reason")! } : {}) });
      }
      if (x && q.get("result") === "connected") {
        x.health = "ok";
        x.health_checked_at = iso(Date.now() + 1);
        delete x.health_code;
      }
      return new HttpResponse(null, { status: 303, headers: { Location: `/oauth-done?${q.toString()}` } });
    }),
    // The gateway ended every web session (idle or absolute expiry, an admin's sign-out everywhere).
    // The host command (kelso-gateway admin confirmations set) and the workspace around the identity pages: the
    // settings, how many owners and admins, the provider's discovery hosts, a link of the owner's account.
    http.post("*/__mock/identity", async ({ request }) => {
      const b = (await request.json()) as { settings?: S["ConfirmationSettings"]; changedAt?: string; admins?: number; discoveryHosts?: string[]; link?: string; subject?: string; failNext?: string };
      if (b.settings) w.identity.setSettings(b.settings, b.changedAt ? Date.parse(b.changedAt) : Date.now());
      if (b.admins !== undefined) w.identity.admins = b.admins;
      if (b.discoveryHosts) w.identity.discoveryHosts = b.discoveryHosts;
      if (b.subject) w.identity.subject = b.subject;
      if (b.failNext !== undefined) w.identity.failNext = b.failNext;
      if (b.link && w.identity.idp) w.identity.identities.push({ id: id("uid_"), idp: w.identity.idp.p.id, issuer: w.identity.idp.p.issuer, subject: b.link, email: `${b.link}@idp.example`, created_at: iso(Date.now()) });
      return json({ ok: true });
    }),
    http.get("*/__mock/identity", () => json({ settings: w.identity.settings, spent: w.identity.spent, identities: w.identity.identities, idp: w.identity.idp?.p ?? null, challenges: [...w.identity.challenges.values()].map((c) => ({ id: c.id, purpose: c.purpose, status: c.status, floor: c.floor, spent: !!c.spent })) })),
    http.post("*/__mock/end-sessions", () => {
      w.sessions.clear();
      return json({ ok: true });
    }),
    // An agent asked for an approval while the inbox is open (live updates).
    http.post("*/__mock/approval", async ({ request }) => {
      const b = (await request.json()) as Partial<S["Approval"]> & Pick<S["Approval"], "id" | "op" | "summary"> & { asks_next?: string };
      const now = Date.now();
      const q = b.service_question;
      if (q && !q.display_digest) q.display_digest = await displayDigest(q);
      const { asks_next, ...rest } = b;
      if (asks_next) w.asksNext.set(b.id, asks_next);
      w.approvals.set(b.id, { call: id("call_"), requester: { root: w.user, leaf: "agt_codingagentcodingagentco", chain: [w.user, "agt_codingagentcodingagentco"] }, session: "ws_sessionsessionsessionsess", connection: githubID, target: b.connection === "" ? workspace : (b.connection ?? githubID), connection_label: "work-github", tier: "op", action: "call", effects: ["outward"], critical: false, rules: ["writes-need-approval"], status: "pending", can_decide: true, created_at: iso(now), expires_at: iso(now + 86400e3), ...rest });
      return json({ ok: true });
    }),
    // Someone decided an approval elsewhere (another tab, the CLI).
    http.post("*/__mock/approval/:id/deny", ({ params }) => {
      const a = w.approvals.get(params.id as string);
      if (a) {
        a.status = "denied";
        a.can_decide = false;
        a.decisions = [{ by: w.user, level: "top", verdict: "deny", at: iso(Date.now()) }];
      }
      return json({ ok: !!a });
    }),
    // The broker host's management (27) and approver pins (26): the mode, a lock (full, or at most read-only), the
    // pinned passkeys. Every connection shows its broker's mode.
    http.post("*/__mock/management", async ({ request }) => {
      const b = (await request.json()) as { mode?: S["Broker"]["management_mode"]; lock?: string; full?: boolean; unlock?: string; unpin?: string; pinAll?: boolean };
      const brk = w.brokers.get(brokerKeys.broker)!;
      if (b.mode) {
        brk.management_mode = b.mode;
        for (const x of w.connections.values()) x.management_mode = b.mode;
      }
      if (b.lock) {
        const x = w.connections.get(b.lock)!;
        const max = { ...(x.stored_ceiling ?? { access: "read", ops: ["*"], raw: "deny", mcp: "deny", rate: { rps: 5, burst: 10, concurrency: 4 } }) };
        if (!b.full) Object.assign(max, { access: "read", raw: "deny", mcp: "deny" });
        x.lock = { full: !!b.full, max };
      }
      if (b.unlock) delete w.connections.get(b.unlock)!.lock;
      if (b.unpin) {
        const x = w.connections.get(b.unpin)!;
        delete x.account_id;
        delete x.account_label;
      }
      if (b.pinAll) for (const p of w.passkeys) w.pinned.add(p.id);
      return json({ ok: true });
    }),
    // The installer has joined its broker; the owner has not connected an account or a client yet.
    http.post("*/__mock/first-account", () => {
      w.connections.clear();
      w.approvals.clear();
      w.devices.clear();
      w.signedIn = [];
      w.appsWorld.apps.clear();
      w.permissions.settings = { read: "allow", write: "allow", outward: "ask", high_risk: "ask" };
      w.permissions.version = 0;
      return json({ ok: true });
    }),
    // A fresh install (the design pass's first run): no broker, connection, approval, device, app or watch yet.
    http.post("*/__mock/fresh", () => {
      w.brokers.clear();
      w.connections.clear();
      w.approvals.clear();
      w.devices.clear();
      w.signedIn = [];
      w.appsWorld.apps.clear();
      w.appsWorld.consents.clear();
      w.appsWorld.watches.clear();
      w.appsWorld.subscriptions.clear();
      return json({ ok: true });
    }),
    // Team mode (mock/team.ts): the session's member, a personal connection, team approvals, data rules, an invite.
    http.post("*/__mock/team", async ({ request }) => json(teamControl(w.team, w, (await request.json()) as Parameters<typeof teamControl>[2]))),
    http.post("*/__mock/reset", () => {
      w.reset();
      return json({ ok: true });
    }),
  );
  return out;
}

// handlersStepUpCheck verifies a step-up for a route whose step-up depends on the body (device approve).
/** templateParams keeps the path parameters the OpenAPI template names; MSW also captures the leading "*" as "0". */
function templateParams(template: string, params: Record<string, string>): Record<string, string> {
  return Object.fromEntries([...template.matchAll(/\{([a-z_]+)\}/g)].map((m) => [m[1]!, params[m[1]!] ?? ""]));
}

async function handlersStepUpCheck(w: World, c: Ctx, template: string): Promise<void> {
  const h = c.req.headers.get(stepup.stepUpHeader);
  if (!h) throw new MockError(401, "step_up_required");
  const a = JSON.parse(new TextDecoder().decode(b64url.decode(h))) as stepup.StepUpAssertion;
  const ch = w.take(a.challenge_id, "stepup");
  const target: stepup.StepUpTarget = { workspace, method: "POST", route: template, params: templateParams(template, c.params), body: (c.body ?? null) as never, expected_version: c.req.headers.get("If-Match") };
  if ((await stepup.requestHash(target)) !== ch.requestHash) throw new MockError(401, "step_up_required", "request hash mismatch");
  await w.assertion(a.credential_id, a.client_data_json, a.authenticator_data, a.signature, ch.challenge);
}
