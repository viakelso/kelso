// Typed calls for the /v1 operations the web admin uses.
// Each function names its OpenAPI route template, so the path, the step-up hash and the mock API agree.
// Routes the OpenAPI marks with the Kelso-Step-Up header take a StepUpSigner and always send a step-up.

import type { Client, Response, StepUpSigner } from "./client";
import type { components } from "./gen/kelso.v1";
import type { JSONValue } from "./jcs";
import type { StepUpTarget } from "./stepup";

export type Schemas = components["schemas"];
type Body = JSONValue;
const j = (v: unknown) => v as Body;

/** Routes, by operationId. Tests check every one exists in the OpenAPI document with this method. */
export const routes = {
  enrolOptions: ["POST", "/v1/auth/enrol/options"],
  enrolComplete: ["POST", "/v1/auth/enrol"],
  signInOptions: ["POST", "/v1/auth/sign-in/options"],
  signIn: ["POST", "/v1/auth/sign-in"],
  signOut: ["POST", "/v1/auth/sign-out"],
  stepUpOptions: ["POST", "/v1/auth/step-up/options"],
  getStepUpHandOff: ["GET", "/v1/auth/step-up/{challenge_id}/hand-off"],
  getConnectionConfirmation: ["GET", "/v1/auth/connection-confirmations/{challenge_id}"],
  completeConnectionConfirmation: ["POST", "/v1/auth/connection-confirmations/{challenge_id}"],
  completeStepUpHandOff: ["POST", "/v1/auth/step-up/{challenge_id}/hand-off"],
  denyStepUpHandOff: ["POST", "/v1/auth/step-up/{challenge_id}/deny"],
  getMe: ["GET", "/v1/me"],
  listPasskeys: ["GET", "/v1/me/passkeys"],
  addPasskey: ["POST", "/v1/me/passkeys"],
  addPasskeyOptions: ["POST", "/v1/me/passkeys/options"],
  removePasskey: ["DELETE", "/v1/me/passkeys/{passkey}"],
  getRecoveryKey: ["GET", "/v1/admin/recovery-key"],
  setRecoveryKey: ["PUT", "/v1/admin/recovery-key"],
  listSignedInDevices: ["GET", "/v1/me/devices"],
  getNotificationSettings: ["GET", "/v1/me/notifications"],
  putNotificationSettings: ["PUT", "/v1/me/notifications"],
  deleteNotificationSettings: ["DELETE", "/v1/me/notifications"],
  testNotification: ["POST", "/v1/me/notifications/test"],
  stageNotificationDestination: ["POST", "/v1/me/notifications/destinations"],
  revokeSignedInDevice: ["POST", "/v1/me/devices/{principal}/revoke"],
  stateDeviceWithoutAgent: ["PUT", "/v1/me/devices/{principal}/without_agent"],
  withdrawDeviceWithoutAgent: ["DELETE", "/v1/me/devices/{principal}/without_agent"],
  keepAccess: ["POST", "/v1/me/accesses/{holder}/keep"],
  keepAccessUntilEnded: ["PUT", "/v1/me/accesses/{holder}/until_ended"],
  removeChosenEnd: ["DELETE", "/v1/me/accesses/{holder}/chosen_end"],
  keepAccessWhileUsed: ["DELETE", "/v1/me/accesses/{holder}/until_ended"],
  seeEndedAccess: ["POST", "/v1/me/accesses/{holder}/end_seen"],
  listAccessBundles: ["GET", "/v1/me/access-bundles"],
  createAccessBundle: ["POST", "/v1/me/access-bundles"],
  updateAccessBundle: ["PUT", "/v1/me/access-bundles/{bundle}"],
  deleteAccessBundle: ["DELETE", "/v1/me/access-bundles/{bundle}"],
  createAgent: ["POST", "/v1/agents"],
  createAgentLogin: ["POST", "/v1/agents/{agent}/login"],
  resetAgentKey: ["POST", "/v1/agents/{agent}/reset"],
  getAgentLimits: ["GET", "/v1/agents/{agent}/limits"],
  putAgentLimits: ["PUT", "/v1/agents/{agent}/limits"],
  deleteAgent: ["DELETE", "/v1/agents/{agent}"],
  offerAgent: ["POST", "/v1/agents/{agent}/offer"],
  withdrawAgentOffer: ["DELETE", "/v1/agents/{agent}/offer"],
  listAgentOffers: ["GET", "/v1/admin/agent-offers"],
  acceptAgentOffer: ["POST", "/v1/admin/agent-offers/{agent}/accept"],
  declineAgentOffer: ["POST", "/v1/admin/agent-offers/{agent}/decline"],
  setWorkspaceAgentResponsible: ["PUT", "/v1/admin/agents/{agent}/responsible"],
  listWorkspaceAgents: ["GET", "/v1/admin/agents"],
  createWorkspaceAgent: ["POST", "/v1/admin/agents"],
  previewAgentRules: ["POST", "/v1/admin/agents/rules"],
  setWorkspaceAgentConnections: ["PUT", "/v1/admin/agents/{agent}/connections"],
  resetWorkspaceAgentKey: ["POST", "/v1/admin/agents/{agent}/reset"],
  endWorkspaceAgent: ["DELETE", "/v1/admin/agents/{agent}"],
  listCLIDownloads: ["GET", "/v1/downloads/cli"],
  getDeviceAuthorization: ["GET", "/v1/device-authorizations/{user_code}"],
  decideDeviceAuthorization: ["POST", "/v1/device-authorizations/{user_code}/decision"],
  describeAuthorization: ["POST", "/v1/auth/authorize/describe"],
  decideAuthorization: ["POST", "/v1/auth/authorize/decision"],
  listApprovals: ["GET", "/v1/approvals"],
  getApproval: ["GET", "/v1/approvals/{approval}"],
  buildApprovalStatement: ["POST", "/v1/approvals/statements"],
  decideApproval: ["POST", "/v1/approvals/{approval}/decision"],
  decideApprovalBatch: ["POST", "/v1/approvals/decisions"],
  waitApproval: ["GET", "/v1/approvals/{approval}/wait"],
  cancelApproval: ["POST", "/v1/approvals/{approval}/cancel"],
  checkApprovalReturn: ["GET", "/v1/approvals/{approval}/return"],
  listBrowserHosts: ["GET", "/v1/admin/browser-hosts"],
  pauseBrowserHost: ["POST", "/v1/admin/browser-hosts/{host}/pause"],
  resumeBrowserHost: ["POST", "/v1/admin/browser-hosts/{host}/resume"],
  listBrowserProfiles: ["GET", "/v1/browser-profiles"],
  getBrowserProfileSignIn: ["GET", "/v1/browser-profiles/{profile}/sign-in"],
  beginBrowserProfileSignIn: ["POST", "/v1/browser-profiles/{profile}/sign-in"],
  openBrowserProfileViewer: ["POST", "/v1/browser-profiles/{profile}/sign-in/viewer"],
  endBrowserProfileSignIn: ["POST", "/v1/browser-profiles/{profile}/sign-in/end"],
  createBrowserProfile: ["POST", "/v1/browser-profiles"],
  getBrowserProfile: ["GET", "/v1/browser-profiles/{profile}"],
  updateBrowserProfile: ["POST", "/v1/browser-profiles/{profile}/settings"],
  deleteBrowserProfile: ["DELETE", "/v1/browser-profiles/{profile}"],
  getBrowserProfileUncertain: ["GET", "/v1/browser-profiles/{profile}/uncertain"],
  releaseBrowserProfile: ["POST", "/v1/browser-profiles/{profile}/release"],
  listConnections: ["GET", "/v1/connections"],
  getConnection: ["GET", "/v1/connections/{connection}"],
  getCatalog: ["GET", "/v1/catalog"],
  listConnectors: ["GET", "/v1/catalog/connectors"],
  createConnection: ["POST", "/v1/admin/connections"],
  prepareConnectionConfirmation: ["POST", "/v1/admin/connections/confirmation"],
  adoptConnection: ["POST", "/v1/admin/connections/{connection}/adopt"],
  renameConnection: ["POST", "/v1/admin/connections/{connection}/rename"],
  getConnectionRefresh: ["GET", "/v1/admin/connections/{connection}/refresh"],
  refreshConnection: ["POST", "/v1/admin/connections/{connection}/refresh"],
  prepareConnectionRefreshConfirmation: ["POST", "/v1/admin/connections/{connection}/refresh/confirmation"],
  disableConnection: ["POST", "/v1/admin/connections/{connection}/disable"],
  checkConnection: ["POST", "/v1/admin/connections/{connection}/check"],
  narrowConnectionCeiling: ["POST", "/v1/admin/connections/{connection}/ceiling"],
  removeConnection: ["POST", "/v1/admin/connections/{connection}/remove"],
  getSealTarget: ["GET", "/v1/admin/connections/{connection}/seal-target"],
  // 32 Held mail: an intake connection's held mail, for whoever may change it (each a step-up).
  listHeldMail: ["POST", "/v1/admin/connections/{connection}/held-mail"],
  openHeldMail: ["POST", "/v1/admin/connections/{connection}/held-mail/open"],
  releaseHeldMail: ["POST", "/v1/admin/connections/{connection}/held-mail/release"],
  dropHeldMail: ["POST", "/v1/admin/connections/{connection}/held-mail/drop"],
  // 2r: a connection's vendor MCP tools (31 Custom MCP servers).
  listMCPTools: ["GET", "/v1/connections/{connection}/mcp/tools"],
  putConnectionCredential: ["POST", "/v1/admin/connections/{connection}/credentials"],
  beginConnectionOAuth: ["POST", "/v1/admin/connections/{connection}/oauth"],
  listConnectionHealth: ["GET", "/v1/admin/connection-health"],
  getConnectionHealth: ["GET", "/v1/admin/connections/{connection}/health"],
  getConnectionOAuthFlow: ["GET", "/v1/admin/connections/{connection}/oauth/{flow}"],
  listBrokerGroups: ["GET", "/v1/admin/broker-groups"],
  createBrokerGroup: ["POST", "/v1/admin/broker-groups"],
  createJoinToken: ["POST", "/v1/admin/broker-groups/{group}/join-tokens"],
  listBrokers: ["GET", "/v1/admin/brokers"],
  getBroker: ["GET", "/v1/admin/brokers/{broker}"],
  approveBroker: ["POST", "/v1/admin/brokers/{broker}/approve"],
  revokeBroker: ["POST", "/v1/admin/brokers/{broker}/revoke"],
  narrowBrokerSettings: ["POST", "/v1/admin/brokers/{broker}/settings"],
  renameBroker: ["POST", "/v1/admin/brokers/{broker}/rename"],
  moveBroker: ["POST", "/v1/admin/brokers/{broker}/move"],
  updateBrokerGroup: ["POST", "/v1/admin/broker-groups/{group}/settings"],
  getWorkspaceSettings: ["GET", "/v1/admin/workspace-settings"],
  updateWorkspaceSettings: ["POST", "/v1/admin/workspace-settings"],
  getActivePolicy: ["GET", "/v1/admin/policies/active"],
  getPolicyVersion: ["GET", "/v1/admin/policies/{version}"],
  listPolicyVersions: ["GET", "/v1/admin/policies"],
  createPolicyVersion: ["POST", "/v1/admin/policies"],
  activatePolicyVersion: ["POST", "/v1/admin/policies/{version}/activate"],
  getPermissions: ["GET", "/v1/admin/permissions"],
  putPermissions: ["PUT", "/v1/admin/permissions"],
  previewPermissions: ["POST", "/v1/admin/permissions/preview"],
  checkPolicy: ["POST", "/v1/admin/policies/check"],
  draftPolicyRule: ["POST", "/v1/admin/policies/draft-rule"],
  testPolicy: ["POST", "/v1/policy/test"],
  explainPolicy: ["POST", "/v1/policy/explain"],
  policyCoverage: ["POST", "/v1/admin/policies/coverage"],
  getDiscovery: ["GET", "/.well-known/kelso"],
  listAuditEntries: ["GET", "/v1/audit/entries"],
  getLatestCheckpoint: ["GET", "/v1/audit/checkpoints/latest"],
  getConsistencyProof: ["GET", "/v1/audit/proofs/consistency"],
  // Watches, subscriptions and apps (23 Events and watches, ADR-0031).
  listWatchKinds: ["GET", "/v1/connections/{connection}/watch-kinds"],
  listWatches: ["GET", "/v1/watches"],
  getWatch: ["GET", "/v1/watches/{watch}"],
  deleteWatch: ["DELETE", "/v1/watches/{watch}"],
  pauseWatch: ["POST", "/v1/watches/{watch}/pause"],
  resumeWatch: ["POST", "/v1/watches/{watch}/resume"],
  listSubscriptions: ["GET", "/v1/subscriptions"],
  getSubscription: ["GET", "/v1/subscriptions/{subscription}"],
  deleteSubscription: ["DELETE", "/v1/subscriptions/{subscription}"],
  listDeadLetters: ["GET", "/v1/subscriptions/{subscription}/dead-letters"],
  listApps: ["GET", "/v1/admin/apps"],
  registerApp: ["POST", "/v1/admin/apps"],
  getApp: ["GET", "/v1/admin/apps/{app}"],
  updateApp: ["PATCH", "/v1/admin/apps/{app}"],
  disableApp: ["DELETE", "/v1/admin/apps/{app}"],
  listMyApps: ["GET", "/v1/me/apps"],
  revokeMyApp: ["DELETE", "/v1/me/apps/{app}"],
  addMyAppConnection: ["PUT", "/v1/me/apps/{app}/connections/{connection}"],
  removeMyAppConnection: ["DELETE", "/v1/me/apps/{app}/connections/{connection}"],
  addMyAppRule: ["PUT", "/v1/me/apps/{app}/rules/{connector}"],
  removeMyAppRule: ["DELETE", "/v1/me/apps/{app}/rules/{connector}"],
  checkAppReturn: ["GET", "/v1/me/apps/{app}/return"],
  // Agent-driven setup (30 Agent-driven setup): change sets and setup mode.
  listChangeSets: ["GET", "/v1/admin/change-sets"],
  getChangeSet: ["GET", "/v1/admin/change-sets/{id}"],
  confirmChangeSet: ["POST", "/v1/admin/change-sets/{id}/confirm"],
  denyChangeSet: ["POST", "/v1/admin/change-sets/{id}/deny"],
  narrowChangeSet: ["POST", "/v1/admin/change-sets/{id}/narrow"],
  undoChangeSet: ["POST", "/v1/admin/change-sets/{id}/undo"],
  getSetupMode: ["GET", "/v1/admin/setup-mode"],
  openSetupMode: ["POST", "/v1/admin/setup-mode"],
  extendSetupMode: ["POST", "/v1/admin/setup-mode/extend"],
  endSetupMode: ["POST", "/v1/admin/setup-mode/end"],
  // Confirmations in either method (ADR-0027), the upstream provider (ADR-0026), linked identities.
  createConfirmation: ["POST", "/v1/confirm"],
  getConfirmation: ["GET", "/v1/confirm/{challenge_id}"],
  confirmWithPasskey: ["POST", "/v1/confirm/{challenge_id}/passkey"],
  beginUpstream: ["POST", "/v1/auth/upstream/begin"],
  listIdentities: ["GET", "/v1/me/identities"],
  unlinkIdentity: ["DELETE", "/v1/me/identities/{identity}"],
  getConfirmationSettings: ["GET", "/v1/admin/settings/confirmations"],
  putConfirmationSettings: ["PUT", "/v1/admin/settings/confirmations"],
  listIdentityProviders: ["GET", "/v1/admin/identity-providers"],
  createIdentityProvider: ["POST", "/v1/admin/identity-providers"],
  getIdentityProvider: ["GET", "/v1/admin/identity-providers/{idp}"],
  updateIdentityProvider: ["PUT", "/v1/admin/identity-providers/{idp}"],
  deleteIdentityProvider: ["DELETE", "/v1/admin/identity-providers/{idp}"],
  // Team mode (14 Team mode, 29 Workspaces and teams): users and roles, invites and joining by one,
  // connection members, a personal connection's owner entry, leaving, the two-person rule, content releases.
  listUsers: ["GET", "/v1/admin/users"],
  getUser: ["GET", "/v1/admin/users/{user}"],
  updateUser: ["PATCH", "/v1/admin/users/{user}"],
  removeUser: ["DELETE", "/v1/admin/users/{user}"],
  getUserLeaving: ["GET", "/v1/admin/users/{user}/leaving"],
  grantUserRole: ["PUT", "/v1/admin/users/{user}/roles/{role}"],
  revokeUserRole: ["DELETE", "/v1/admin/users/{user}/roles/{role}"],
  listInvites: ["GET", "/v1/admin/invites"],
  createInvite: ["POST", "/v1/admin/invites"],
  revokeInvite: ["DELETE", "/v1/admin/invites/{invite}"],
  lookupInvite: ["POST", "/v1/invites/lookup"],
  acceptInvite: ["POST", "/v1/invites/accept"],
  inviteRegisterOptions: ["POST", "/v1/invites/register/options"],
  inviteRegister: ["POST", "/v1/invites/register"],
  getConnectionMembers: ["GET", "/v1/admin/connections/{connection}/members"],
  putConnectionMembers: ["PUT", "/v1/admin/connections/{connection}/members"],
  getPersonalPolicy: ["GET", "/v1/connections/{connection}/policy"],
  putPersonalPolicy: ["PUT", "/v1/connections/{connection}/policy"],
  followWorkspacePolicy: ["POST", "/v1/connections/{connection}/policy/follow"],
  leaveWorkspace: ["POST", "/v1/me/memberships/{workspace}/leave"],
  getTeamSettings: ["GET", "/v1/admin/settings/team"],
  putTeamSettings: ["PUT", "/v1/admin/settings/team"],
  getAccessLimits: ["GET", "/v1/admin/settings/access-limits"],
  putAccessLimits: ["PUT", "/v1/admin/settings/access-limits"],
  previewAccessLimits: ["POST", "/v1/admin/settings/access-limits/preview"],
  requestContentRelease: ["POST", "/v1/content/releases"],
} as const satisfies Record<string, readonly ["GET" | "POST" | "PUT" | "PATCH" | "DELETE", string]>;

export type OperationID = keyof typeof routes;

/** Api wraps a Client with one method per operation. */
export class Api {
  private bg: Api | undefined;
  constructor(
    readonly client: Client,
    private readonly isBackground = false,
  ) {}

  /** background is the same API for calls the page makes on its own (polling): they don't count as user activity. */
  get background(): Api {
    if (this.isBackground) return this;
    this.bg ??= new Api(this.client, true);
    return this.bg;
  }

  private async op<T>(id: OperationID, r: Omit<Parameters<Client["call"]>[0], "method" | "route"> = {}): Promise<Response<T>> {
    const [method, route] = routes[id];
    return this.client.call<T>({ method, route, ...r, ...(this.isBackground ? { background: true } : {}) });
  }
  private async data<T>(id: OperationID, r: Omit<Parameters<Client["call"]>[0], "method" | "route"> = {}): Promise<T> {
    return (await this.op<T>(id, r)).data;
  }

  // Auth
  enrolOptions = (b: { enrol_code: string; handle?: string; display_name?: string }) => this.data<Schemas["WebAuthnCreation"]>("enrolOptions", { body: j(b) });
  enrolComplete = (b: Schemas["WebAuthnAttestation"]) => this.data<Schemas["Me"]>("enrolComplete", { body: j(b) });
  signInOptions = () => this.data<Schemas["WebAuthnRequest"]>("signInOptions", {});
  signIn = (b: Schemas["WebAuthnAssertion"]) => this.data<Schemas["Me"]>("signIn", { body: j(b) });
  /** signOut ends the session; a session the provider admitted may answer where the browser signs out there too. */
  signOut = (everywhere = false) => this.data<{ end_session_url: string } | undefined>("signOut", { body: { everywhere } });
  /** stepUpOptions opens a step-up for the request about to be sent; the gateway hashes request itself and checks it
   * against request_hash, and writes the logged summary from the route (the summary sent here is ignored). Its details
   * (what the request loosens, every line) come in locale. */
  stepUpOptions = (request: StepUpTarget, request_hash: string, summary: string, locale?: string) =>
    this.data<Schemas["WebAuthnRequest"]>("stepUpOptions", { body: { request: j(request), request_hash, summary }, query: { locale } });
  /** getStepUpHandOff is what a CLI's step-up asks this user to confirm (the page at /step-up/{challenge_id}). */
  getStepUpHandOff = (challenge_id: string) => this.data<Schemas["StepUpHandOff"]>("getStepUpHandOff", { params: { challenge_id } });
  /** getActivePolicy is the active policy version with its ETag (what an activation's If-Match names). */
  getActivePolicy = () => this.op<Schemas["PolicyVersion"]>("getActivePolicy");
  /** getPolicyVersion is one stored policy version. */
  getPolicyVersion = (version: number) => this.data<Schemas["PolicyVersion"]>("getPolicyVersion", { params: { version: String(version) } });
  /** listPolicyVersions is the stored versions, newest first. */
  listPolicyVersions = (q: { cursor?: string; limit?: number } = {}) => this.data<Schemas["PolicyVersionPage"]>("listPolicyVersions", { query: { cursor: q.cursor, limit: q.limit } });
  /** createPolicyVersion stores a version without activating it; widening on the result says whether activating it needs a step-up. */
  createPolicyVersion = (source: string, idempotencyKey: string) => this.data<Schemas["PolicyVersion"]>("createPolicyVersion", { body: { source }, idempotencyKey });
  /** activatePolicyVersion makes a version active. ifMatch is the active version's ETag; a widening version needs stepUp. */
  activatePolicyVersion = (version: number, ifMatch: string, stepUp?: StepUpSigner) =>
    this.data<Schemas["PolicyVersion"]>("activatePolicyVersion", { params: { version: String(version) }, ifMatch, ...(stepUp ? { stepUp } : {}) });
  /** getPermissions is what agents may do (30 Permission settings), resolved per connection, with the active policy
   * version's ETag; locale picks the language of the action labels and category names. */
  getPermissions = (locale?: string) => this.op<Schemas["PermissionsView"]>("getPermissions", { query: { locale } });
  /** putPermissions replaces the settings as a new active policy version. ifMatch is getPermissions' ETag; a change
   * that loosens anything needs stepUp (the gateway answers step_up_required without it and stores nothing). */
  putPermissions = (settings: Schemas["PermissionSettings"], ifMatch: string, locale?: string, stepUp?: StepUpSigner) =>
    this.op<Schemas["PermissionsView"]>("putPermissions", { body: j(settings), ifMatch, query: { locale }, ...(stepUp ? { stepUp } : {}) });
  /** previewPermissions says what a draft would do: the summary sentence, each service's actions and whether saving
   * it loosens anything. Nothing is stored. */
  previewPermissions = (settings: Schemas["PermissionSettings"], locale?: string, signal?: AbortSignal) =>
    this.data<Schemas["PermissionsPreview"]>("previewPermissions", { body: j(settings), query: { locale }, ...(signal ? { signal } : {}) });
  /** checkPolicy parses a draft and lints it; nothing is stored. */
  checkPolicy = (source: string) => this.data<Schemas["PolicyCheck"]>("checkPolicy", { body: { source } });
  /** draftPolicyRule adds a structured rule to a draft (the active source when b.source is unset); nothing is stored. */
  draftPolicyRule = (b: Schemas["PolicyRuleDraft"]) => this.data<Schemas["PolicyDraft"]>("draftPolicyRule", { body: j(b) });
  /** explainPolicy is the engine's decision for a call with every matched rule, as `kelso policy explain` prints it;
   * principal explains it as a what-if caller, source against a draft. Describing the call may send its declared
   * reads (an audited lookup) through the broker. */
  explainPolicy = (b: Schemas["ExplainRequest"]) => this.data<Schemas["Explanation"]>("explainPolicy", { body: j(b) });
  /** policyCoverage is which rules can match each explicit op of a connection (all: every op), active or a draft. */
  policyCoverage = (b: { connection: string; source?: string; all?: boolean }) => this.data<Schemas["PolicyCoverage"]>("policyCoverage", { body: j(b) });
  /** testPolicy replays recent decisions against a draft and lists those that would change. */
  testPolicy = (b: { source: string; since?: string; fixtures?: string }) => this.data<Schemas["PolicyTestResult"]>("testPolicy", { body: j(b) });
  /** completeStepUpHandOff deposits the assertion for the CLI, which then sends the bound request with it. */
  completeStepUpHandOff = (challenge_id: string, a: Schemas["StepUpAssertion"]) =>
    this.data<undefined>("completeStepUpHandOff", { params: { challenge_id }, body: j(a) });
  /** denyStepUpHandOff ends a CLI's step-up this user didn't ask for; the CLI's poll then answers step_up_denied. */
  denyStepUpHandOff = (challenge_id: string) => this.data<undefined>("denyStepUpHandOff", { params: { challenge_id } });
  /** getConnectionConfirmation is the statement a CLI handed to this owner to confirm (the page at /confirm-connection/{challenge_id}, 28). */
  getConnectionConfirmation = (challenge_id: string) => this.data<Schemas["ConfirmationHandOff"]>("getConnectionConfirmation", { params: { challenge_id } });
  /** completeConnectionConfirmation deposits the owner's assertion for the CLI, which creates the connection with it. */
  completeConnectionConfirmation = (challenge_id: string, a: Schemas["ConfirmationHandOffAssertion"]) =>
    this.data<undefined>("completeConnectionConfirmation", { params: { challenge_id }, body: j(a) });
  getMe = () => this.data<Schemas["Me"]>("getMe");
  listPasskeys = () => this.data<Schemas["PasskeyPage"]>("listPasskeys");
  /** addPasskeyOptions are the options for a further passkey, or the approval that holds a first one for a second owner
   * or admin (202, kelso.passkey.enrol@1, under the floor passkey). */
  addPasskeyOptions = async (): Promise<{ options: Schemas["WebAuthnCreation"] } | { held: Schemas["Approval"] }> => {
    const r = await this.op<Schemas["WebAuthnCreation"] | Schemas["Approval"]>("addPasskeyOptions", {});
    return r.status === 202 ? { held: r.data as Schemas["Approval"] } : { options: r.data as Schemas["WebAuthnCreation"] };
  };
  addPasskey = (b: Schemas["WebAuthnAttestation"], stepUp: StepUpSigner) => this.data<Schemas["Passkey"]>("addPasskey", { body: j(b), stepUp });
  removePasskey = (passkey: string, stepUp: StepUpSigner) => this.data<undefined>("removePasskey", { params: { passkey }, stepUp });
  /** getRecoveryKey says whether the gateway has a recovery key, and its fingerprint (owner only, ADR-0045). */
  getRecoveryKey = () => this.data<Schemas["RecoveryKey"]>("getRecoveryKey");
  /** setRecoveryKey sends the public half of a recovery key made in this browser, once (409 when one is set). */
  setRecoveryKey = (public_key: string, stepUp: StepUpSigner) =>
    this.data<Schemas["RecoveryKey"]>("setRecoveryKey", { body: j({ public_key } satisfies Schemas["RecoveryKeySet"]), stepUp });

  // Device confirm
  getDeviceAuthorization = (user_code: string) => this.data<Schemas["DeviceAuthorization"]>("getDeviceAuthorization", { params: { user_code } });
  /** approveDevice approves a device sign-in; scopes, when given, narrow what it asked for (the step-up covers them). */
  approveDevice = (user_code: string, device_name: string | undefined, stepUp: StepUpSigner, scopes?: string[]) =>
    this.data<Schemas["DeviceAuthorization"]>("decideDeviceAuthorization", { params: { user_code }, stepUp, body: j({ verdict: "approve", ...(device_name ? { device_name } : {}), ...(scopes ? { scopes } : {}) }) });
  approveAgentPairing = (user_code: string, pairing: Schemas["AgentPairingChoice"], stepUp: StepUpSigner, scopes?: string[]) =>
    this.data<Schemas["DeviceAuthorization"]>("decideDeviceAuthorization", { params: { user_code }, body: j({ verdict: "approve", pairing, ...(scopes ? { scopes } : {}) }), stepUp });
  denyDevice = (user_code: string) => this.data<Schemas["DeviceAuthorization"]>("decideDeviceAuthorization", { params: { user_code }, body: { verdict: "deny" } });

  // Signed-in devices and agents
  listSignedInDevices = () => this.data<Schemas["SignedInDeviceList"]>("listSignedInDevices");
  /** getNotificationSettings shows where the caller is told that approvals wait (ADR-0054); never the destination. */
  getNotificationSettings = () => this.data<Schemas["NotificationSettings"]>("getNotificationSettings");
  /**
   * stageNotificationDestination seals a destination, inert until putNotificationSettings names its id: the secret
   * never travels in the stepped-up request. A webhook secret kelso makes comes back here, once.
   */
  stageNotificationDestination = (body: Schemas["NotificationDestination"]) =>
    this.data<Schemas["StagedNotificationDestination"]>("stageNotificationDestination", { body: j(body) });
  /** putNotificationSettings changes them (step-up); destination is a staged destination's id. */
  putNotificationSettings = (body: Schemas["NotificationSettingsUpdate"], stepUp: StepUpSigner) =>
    this.data<Schemas["NotificationSettings"]>("putNotificationSettings", { body: j(body), stepUp });
  /** deleteNotificationSettings turns notifications off and forgets the destination. */
  deleteNotificationSettings = () => this.data<undefined>("deleteNotificationSettings");
  /** testNotification sends a test notification now (at most one per 10 seconds). */
  testNotification = () => this.data<undefined>("testNotification");
  revokeSignedInDevice = (principal: string) => this.data<undefined>("revokeSignedInDevice", { params: { principal } });
  /** stateDeviceWithoutAgent states that no AI agent or model is behind a signed-in device of the caller's (step-up). */
  stateDeviceWithoutAgent = (principal: string, stepUp: StepUpSigner) => this.data<undefined>("stateDeviceWithoutAgent", { params: { principal }, stepUp });
  /** withdrawDeviceWithoutAgent takes that back. */
  withdrawDeviceWithoutAgent = (principal: string) => this.data<undefined>("withdrawDeviceWithoutAgent", { params: { principal } });
  /** keepAccess counts the access of a device, agent or app as used now, so that lack of use ends it later. */
  keepAccess = (holder: string) => this.data<Schemas["AccessEnd"]>("keepAccess", { params: { holder } });
  /** keepAccessUntilEnded keeps it, used or not, until the caller ends it (step-up); a chosen end and a maximum stay. */
  keepAccessUntilEnded = (holder: string, stepUp: StepUpSigner) => this.data<Schemas["AccessEnd"]>("keepAccessUntilEnded", { params: { holder }, stepUp });
  /** removeChosenEnd takes the end off that the caller chose for an agent's login (step-up); the other limits hold. */
  removeChosenEnd = (holder: string, stepUp: StepUpSigner) => this.data<Schemas["AccessEnd"]>("removeChosenEnd", { params: { holder }, stepUp });
  /** seeEndedAccess says that the caller has seen that the access of a holder ended: getMe doesn't name it any more. */
  seeEndedAccess = (holder: string) => this.data<undefined>("seeEndedAccess", { params: { holder } });
  /** keepAccessWhileUsed takes that back: the time without use starts now. */
  keepAccessWhileUsed = (holder: string) => this.data<Schemas["AccessEnd"]>("keepAccessWhileUsed", { params: { holder } });
  /** createAgent registers an agent under the caller with the thumbprint of its DPoP key. bundles are the access bundles its
   * login is made from, a note only: the login names the connections itself. */
  createAgent = (name: string, jkt: string, idempotencyKey: string, bundles?: string[]) =>
    this.data<Schemas["Agent"]>("createAgent", { body: { name, jkt, ...(bundles?.length ? { bundles } : {}) }, idempotencyKey });
  /** listAccessBundles lists the caller's saved selections of connections. */
  listAccessBundles = () => this.data<Schemas["AccessBundleList"]>("listAccessBundles");
  createAccessBundle = (body: Schemas["AccessBundleCreate"], idempotencyKey: string) => this.data<Schemas["AccessBundle"]>("createAccessBundle", { body: j(body), idempotencyKey });
  /** updateAccessBundle replaces a bundle; version is the one that was read (conflict when it changed since). Adding to one that
   * logins follow takes a step-up (step_up_required without one). */
  updateAccessBundle = (bundle: string, body: Schemas["AccessBundleUpdate"], stepUp?: StepUpSigner) =>
    this.data<Schemas["AccessBundle"]>("updateAccessBundle", { params: { bundle }, body: j(body), ...(stepUp ? { stepUp } : {}) });
  /** deleteAccessBundle deletes a bundle for the followers that the person was shown (conflict when it would hit others, or one harder). */
  deleteAccessBundle = (shown: Schemas["AccessBundle"]) => {
    const all = shown.followers.map((f) => f.id);
    const only = shown.followers.filter((f) => f.only_this).map((f) => f.id);
    return this.data<undefined>("deleteAccessBundle", { params: { bundle: shown.id }, query: { followers: all.length ? all : undefined, only_this: only.length ? only : undefined } });
  };
  createAgentLogin = (agent: string, b: { ttl?: string; until_ended?: boolean; connections?: string[]; may?: Schemas["ConnectionRights"]; follow?: Schemas["FollowBundle"][]; ops?: string[]; scopes?: string[]; resources?: ("api" | "mcp")[] }, stepUp: StepUpSigner) =>
    this.data<Schemas["AgentLogin"]>("createAgentLogin", { params: { agent }, body: j(b), stepUp });
  /** resetAgentKey takes an agent's key away and gives the code with which its machine gets a new one (step-up). */
  resetAgentKey = (agent: string, stepUp: StepUpSigner) => this.data<Schemas["AgentKeyCode"]>("resetAgentKey", { params: { agent }, stepUp });
  /** getAgentLimits is what an agent of the user may do with its own login, with the ETag that putAgentLimits needs. */
  getAgentLimits = (agent: string) => this.op<Schemas["AgentLimitsView"]>("getAgentLimits", { params: { agent } });
  /** putAgentLimits replaces it as a whole. Anything more than now needs stepUp: the gateway answers step_up_required without it and
   * stores nothing. */
  putAgentLimits = (agent: string, l: Schemas["AgentLimits"], ifMatch: string, stepUp?: StepUpSigner) =>
    this.op<Schemas["AgentLimitsView"]>("putAgentLimits", { params: { agent }, body: j(l), ifMatch, ...(stepUp ? { stepUp } : {}) });
  deleteAgent = (agent: string) => this.data<undefined>("deleteAgent", { params: { agent } });
  /** offerAgent offers an agent of the user to the workspace, or with `accept` hands it over in one step (step-up): the answer has the
   * offer or the code for its new key. */
  offerAgent = (agent: string, b: Schemas["AgentOfferCreate"], stepUp: StepUpSigner) => this.data<Schemas["AgentOffered"]>("offerAgent", { params: { agent }, body: j(b), stepUp });
  withdrawAgentOffer = (agent: string) => this.data<undefined>("withdrawAgentOffer", { params: { agent } });
  /** listAgentOffers are the open offers, for an owner or admin. Accepting one is a step-up and gives the code for the agent's new key. */
  listAgentOffers = () => this.data<Schemas["AgentOfferList"]>("listAgentOffers");
  acceptAgentOffer = (agent: string, b: Schemas["AgentOfferAnswer"], stepUp: StepUpSigner) => this.data<Schemas["AgentKeyCode"]>("acceptAgentOffer", { params: { agent }, body: j(b), stepUp });
  declineAgentOffer = (agent: string, b: Schemas["AgentOfferAnswer"]) => this.data<undefined>("declineAgentOffer", { params: { agent }, body: j(b) });
  /** setWorkspaceAgentResponsible names whom to ask about an agent of the workspace; it gives them no right. */
  setWorkspaceAgentResponsible = (agent: string, user: string) => this.data<Schemas["WorkspaceAgent"]>("setWorkspaceAgentResponsible", { params: { agent }, body: j({ user }) });
  /** listWorkspaceAgents are the agents that belong to the workspace, for an owner or admin. Each change of one is a step-up. */
  listWorkspaceAgents = () => this.data<Schemas["WorkspaceAgentList"]>("listWorkspaceAgents");
  createWorkspaceAgent = (b: Schemas["WorkspaceAgentCreate"], stepUp: StepUpSigner) => this.data<Schemas["AgentLogin"]>("createWorkspaceAgent", { body: j(b), stepUp });
  /** setWorkspaceAgentConnections needs stepUp for anything more than the agent has: the gateway answers step_up_required without it. */
  setWorkspaceAgentConnections = (agent: string, b: Schemas["WorkspaceAgentChoice"], stepUp?: StepUpSigner) =>
    this.data<Schemas["WorkspaceAgent"]>("setWorkspaceAgentConnections", { params: { agent }, body: j(b), ...(stepUp ? { stepUp } : {}) });
  resetWorkspaceAgentKey = (agent: string, stepUp: StepUpSigner) => this.data<Schemas["AgentKeyCode"]>("resetWorkspaceAgentKey", { params: { agent }, stepUp });
  endWorkspaceAgent = (agent: string) => this.data<undefined>("endWorkspaceAgent", { params: { agent } });
  /** previewAgentRules names the rules about roles that also hold for such agents: for a choice of connections, or for the agents there
   * are, under a draft or the active policy. */
  previewAgentRules = (q: Schemas["AgentRulesQuery"]) => this.data<Schemas["AgentRules"]>("previewAgentRules", { body: j(q) });
  listCLIDownloads = () => this.data<Schemas["CLIDownloadList"]>("listCLIDownloads");

  // Consent (the /oauth2/authorize interaction)
  describeAuthorization = (req: Schemas["AuthorizeParams"]) => this.data<Schemas["AuthorizationConsent"]>("describeAuthorization", { body: j(req) });
  /** allowAuthorization allows the request; for a registered app, connections are the ones the user left ticked and
   * rules the connectors whose connections they add later join too (absent keeps the current rules). */
  allowAuthorization = (req: Schemas["AuthorizeParams"], stepUp: StepUpSigner, connections?: string[], rules?: string[]) =>
    this.data<{ redirect_uri: string }>("decideAuthorization", { body: j({ ...req, verdict: "allow", ...(connections ? { connections } : {}), ...(rules ? { rules } : {}) }), stepUp });
  denyAuthorization = (req: Schemas["AuthorizeParams"]) => this.data<{ redirect_uri: string }>("decideAuthorization", { body: j({ ...req, verdict: "deny" }) });

  // Approvals
  /** listApprovals lists approvals newest first; the history filters narrow it (connection id, op id or op@version,
   * a principal in the requester's chain, the creation time range [since, until)). */
  listApprovals = (q: { status?: Schemas["ApprovalStatus"][]; cursor?: string; limit?: number; connection?: string; op?: string; requester?: string; since?: string; until?: string } = {}) =>
    this.data<Schemas["ApprovalPage"]>("listApprovals", {
      query: { status: q.status, cursor: q.cursor, limit: q.limit, connection: q.connection, op: q.op, requester: q.requester, since: q.since, until: q.until },
    });
  getApproval = (approval: string) => this.data<Schemas["Approval"]>("getApproval", { params: { approval } });
  buildApprovalStatement = (approvals: string[], serviceAnswers?: Schemas["ServiceQuestionAnswers"]) => this.data<Schemas["ApprovalStatement"]>("buildApprovalStatement", { body: { approvals, ...(serviceAnswers ? { service_answers: serviceAnswers } : {}) } });
  decideApproval = (approval: string, b: Schemas["ApprovalDecisionInput"]) => this.data<Schemas["Approval"]>("decideApproval", { params: { approval }, body: j(b) });
  decideApprovalBatch = (b: Schemas["ApprovalDecisionInput"] & { approvals: string[] }) => this.data<Schemas["ApprovalPage"]>("decideApprovalBatch", { body: j(b) });
  waitApproval = (approval: string, timeout: number, signal?: AbortSignal) =>
    this.data<Schemas["ApprovalWait"]>("waitApproval", { params: { approval }, query: { timeout }, ...(signal ? { signal } : {}) });
  cancelApproval = (approval: string) => this.data<Schemas["Approval"]>("cancelApproval", { params: { approval } });
  checkApprovalReturn = (approval: string, to: string) => this.data<Schemas["ApprovalReturn"]>("checkApprovalReturn", { params: { approval }, query: { to } });

  // Connections
  listBrowserHosts = () => this.data<Schemas["BrowserHostPage"]>("listBrowserHosts", { query: { include_removed: true } });
  pauseBrowserHost = (host: string, stepUp: StepUpSigner) => this.data<Schemas["BrowserHostCut"]>("pauseBrowserHost", { params: { host }, stepUp });
  resumeBrowserHost = (host: string, stepUp: StepUpSigner) => this.data<Schemas["BrowserHost"]>("resumeBrowserHost", { params: { host }, stepUp });
  listBrowserProfiles = () => this.data<Schemas["BrowserProfilePage"]>("listBrowserProfiles");
  getBrowserProfile = (profile: string) => this.data<Schemas["BrowserProfile"]>("getBrowserProfile", { params: { profile } });
  getBrowserProfileSignIn = (profile: string) => this.data<Schemas["BrowserPersonSession"]>("getBrowserProfileSignIn", { params: { profile } });
  beginBrowserProfileSignIn = (profile: string, body: { length_s?: number; clean?: boolean }, stepUp: StepUpSigner) => this.data<Schemas["BrowserPersonSession"]>("beginBrowserProfileSignIn", { params: { profile }, body, stepUp });
  openBrowserProfileViewer = (profile: string) => this.data<Schemas["BrowserViewerGrant"]>("openBrowserProfileViewer", { params: { profile } });
  endBrowserProfileSignIn = (profile: string) => this.data<Schemas["BrowserPersonSession"]>("endBrowserProfileSignIn", { params: { profile } });
  createBrowserProfile = (body: Schemas["BrowserProfileCreate"], stepUp: StepUpSigner) => this.data<Schemas["BrowserProfile"]>("createBrowserProfile", { body: j(body), stepUp });
  updateBrowserProfile = (profile: string, body: { label?: string; hosts?: string[]; paused?: boolean }, stepUp?: StepUpSigner) =>
    this.data<Schemas["BrowserProfile"]>("updateBrowserProfile", { params: { profile }, body: j(body), ...(stepUp ? { stepUp } : {}) });
  deleteBrowserProfile = (profile: string, stepUp: StepUpSigner) => this.data<Schemas["BrowserProfile"]>("deleteBrowserProfile", { params: { profile }, stepUp });
  getBrowserProfileUncertain = (profile: string) => this.data<Schemas["BrowserProfileReleaseReview"]>("getBrowserProfileUncertain", { params: { profile } });
  releaseBrowserProfile = (profile: string, run: string, stepUp: StepUpSigner) => this.data<Schemas["BrowserProfileReleaseReview"]>("releaseBrowserProfile", { params: { profile }, body: { run, accept_risk: true }, stepUp });
  listConnections = (q: { status?: Schemas["ConnectionStatus"]; cursor?: string } = {}) =>
    this.data<Schemas["ConnectionPage"]>("listConnections", { query: { status: q.status, cursor: q.cursor } });
  getConnection = (connection: string) => this.op<Schemas["Connection"]>("getConnection", { params: { connection } });
  getCatalog = () => this.data<Schemas["Catalog"]>("getCatalog");
  listConnectors = () => this.data<Schemas["ConnectorList"]>("listConnectors");
  createConnection = (b: Schemas["ConnectionCreate"], idempotencyKey: string, stepUp: StepUpSigner) =>
    this.data<Schemas["Connection"]>("createConnection", { body: j(b), idempotencyKey, stepUp });
  /** prepareConnectionConfirmation builds the statement an owner confirms for a host that isn't well-known (26). */
  prepareConnectionConfirmation = (b: Schemas["ConnectionCreate"]) =>
    this.data<Schemas["ConnectionConfirmation"]>("prepareConnectionConfirmation", { body: j(b) });
  /** createConfirmedConnection creates a connection with an owner confirmation, which is the request's step-up (26). */
  createConfirmedConnection = (b: Schemas["ConnectionCreate"] & { confirmation: Schemas["ConnectionConfirmationProof"] }, idempotencyKey: string) =>
    this.data<Schemas["Connection"]>("createConnection", { body: j(b), idempotencyKey });
  adoptConnection = (connection: string, b: Schemas["ConnectionAdopt"], stepUp: StepUpSigner) =>
    this.data<Schemas["Connection"]>("adoptConnection", { params: { connection }, body: j(b), stepUp });
  renameConnection = (connection: string, label: string, stepUp: StepUpSigner) =>
    this.data<Schemas["Connection"]>("renameConnection", { params: { connection }, body: j({ label } satisfies Schemas["ConnectionRename"]), stepUp });
  /** getConnectionRefresh says what refreshing a connection to its connector's current defaults would change (09). */
  getConnectionRefresh = (connection: string) => this.data<Schemas["ConnectionRefreshPlan"]>("getConnectionRefresh", { params: { connection } });
  /** refreshConnection applies the plan whose digest is plan (ConnectionRefreshPlan.plan): the step-up binds it, and the
   * gateway lists that plan's changes on the passkey screen and refuses the refresh if it now plans another. */
  refreshConnection = (connection: string, plan: string, stepUp: StepUpSigner) =>
    this.data<Schemas["Connection"]>("refreshConnection", { params: { connection }, body: j({ plan } satisfies Schemas["ConnectionRefresh"]), stepUp });
  /** prepareConnectionRefreshConfirmation builds the statement an owner confirms to refresh on a confirmed broker (27). */
  prepareConnectionRefreshConfirmation = (connection: string) =>
    this.data<Schemas["ConnectionConfirmation"]>("prepareConnectionRefreshConfirmation", { params: { connection } });
  /** refreshConfirmedConnection refreshes with an owner confirmation, which is the request's step-up. */
  refreshConfirmedConnection = (connection: string, plan: string, confirmation: Schemas["ConnectionConfirmationProof"]) =>
    this.data<Schemas["Connection"]>("refreshConnection", { params: { connection }, body: j({ plan, confirmation } satisfies Schemas["ConnectionRefresh"]) });
  disableConnection = (connection: string) => this.data<Schemas["Connection"]>("disableConnection", { params: { connection } });
  checkConnection = (connection: string, slot?: string) =>
    this.data<Schemas["Connection"]>("checkConnection", { params: { connection }, body: j((slot ? { slot } : {}) satisfies Schemas["ConnectionCheck"]) });
  narrowConnectionCeiling = (connection: string, ceiling: Schemas["Ceiling"], ifMatch?: string) =>
    this.data<Schemas["Connection"]>("narrowConnectionCeiling", { params: { connection }, body: j(ceiling), ...(ifMatch ? { ifMatch } : {}) });
  removeConnection = (connection: string, stepUp: StepUpSigner) => this.data<Schemas["Connection"]>("removeConnection", { params: { connection }, stepUp });
  /** getSealTarget asks the broker for a new number each time, for one credential in slot. */
  getSealTarget = (connection: string, slot: string) => this.data<Schemas["SealTarget"]>("getSealTarget", { params: { connection }, query: { slot } });
  /** listHeldMail lists an intake connection's newest mail with the forwarder check's verdict (32 Held mail). */
  listHeldMail = (connection: string, b: { folder?: string; limit?: number }, stepUp: StepUpSigner) =>
    this.data<Schemas["HeldMailList"]>("listHeldMail", { params: { connection }, body: j(b), stepUp });
  /** openHeldMail returns one message as text: its source and its first plain-text part. */
  openHeldMail = (connection: string, b: Schemas["HeldMailRef"], stepUp: StepUpSigner) =>
    this.data<Schemas["HeldMailMessage"]>("openHeldMail", { params: { connection }, body: j(b), stepUp });
  /** releaseHeldMail lets messages the forwarder check holds through to reads, searches and new watches. */
  releaseHeldMail = (connection: string, b: Schemas["HeldMailSelection"], stepUp: StepUpSigner) =>
    this.data<Schemas["HeldMailDecided"]>("releaseHeldMail", { params: { connection }, body: j(b), stepUp });
  /** dropHeldMail dismisses messages the forwarder check holds: they stay withheld and leave the list. */
  dropHeldMail = (connection: string, b: Schemas["HeldMailSelection"], stepUp: StepUpSigner) =>
    this.data<Schemas["HeldMailDecided"]>("dropHeldMail", { params: { connection }, body: j(b), stepUp });
  /** listMCPTools lists the tools of a connection's vendor MCP server with their pin state and class (2r). */
  listMCPTools = (connection: string) => this.data<Schemas["MCPToolList"]>("listMCPTools", { params: { connection } });
  putConnectionCredential = (connection: string, b: { broker: string; slot: string; op: "put" | "rotate"; sealed: string; number: string }, stepUp: StepUpSigner) =>
    this.data<Schemas["CredentialMetadata"]>("putConnectionCredential", { params: { connection }, body: j(b), stepUp });
  /** slot signs in to another credential slot than the default: the connector's own MCP server's (Connection.mcp_sign_in_slot). */
  beginConnectionOAuth = (connection: string, stepUp: StepUpSigner, scopes?: string[], variant?: string, slot?: string) =>
    this.data<{ authorize_url: string; broker: string; client_id?: string; variant?: string; asks_more?: boolean; flow?: string; expires_at?: string }>("beginConnectionOAuth", { params: { connection }, stepUp, body: j({ ...(scopes ? { scopes } : {}), ...(variant ? { variant } : {}), ...(slot ? { slot } : {}) }) });
  /** getConnectionOAuthFlow: how a sign-in this principal began ended (beginConnectionOAuth's flow). */
  getConnectionOAuthFlow = (connection: string, flow: string) => this.data<Schemas["OAuthFlowStatus"]>("getConnectionOAuthFlow", { params: { connection, flow } });
  /** The connections' health view: one report per visible connection, each issue with its fix. Reading probes nothing. */
  /** locale picks the language of each issue's summary and fix label (a locale kelso ships; else Accept-Language, else English). */
  listConnectionHealth = (locale?: string) => this.data<Schemas["ConnectionHealthReportList"]>("listConnectionHealth", { query: { locale } });
  getConnectionHealth = (connection: string, locale?: string) => this.data<Schemas["ConnectionHealthReport"]>("getConnectionHealth", { params: { connection }, query: { locale } });

  // Brokers
  listBrokerGroups = () => this.data<Schemas["BrokerGroupPage"]>("listBrokerGroups");
  /** createBrokerGroup with labels needs admin:policy and a step-up (labels are policy inputs); a name alone needs neither. */
  createBrokerGroup = (name: string, idempotencyKey: string, labels?: Record<string, string>, stepUp?: StepUpSigner) =>
    this.data<Schemas["BrokerGroup"]>("createBrokerGroup", { body: labels && Object.keys(labels).length > 0 ? { name, labels } : { name }, idempotencyKey, ...(stepUp ? { stepUp } : {}) });
  createJoinToken = (group: string, ttl: string | undefined, idempotencyKey: string, stepUp: StepUpSigner) =>
    this.data<Schemas["JoinToken"]>("createJoinToken", { params: { group }, body: j(ttl ? { ttl } : {}), idempotencyKey, stepUp });
  getDiscovery = () => this.data<Schemas["Discovery"]>("getDiscovery");
  /** listAuditEntries lists sequenced entries after since_seq, optionally of one kind, about one connection and written in [since, until). */
  listAuditEntries = (q: { since_seq?: number; kind?: Schemas["AuditKind"]; connection?: string; since?: string; until?: string; limit?: number } = {}) =>
    this.data<Schemas["AuditEntryPage"]>("listAuditEntries", { query: { since_seq: q.since_seq, kind: q.kind, connection: q.connection, since: q.since, until: q.until, limit: q.limit } });
  getLatestCheckpoint = () => this.data<Schemas["Checkpoint"]>("getLatestCheckpoint");
  getConsistencyProof = (from: number, to: number) => this.data<Schemas["Proof"]>("getConsistencyProof", { query: { from, to } });
  listBrokers = (status?: Schemas["BrokerStatus"]) => this.data<Schemas["BrokerPage"]>("listBrokers", { query: { status } });
  getBroker = (broker: string) => this.data<Schemas["Broker"]>("getBroker", { params: { broker } });
  approveBroker = (broker: string, sas: string, stepUp: StepUpSigner) => this.data<Schemas["Broker"]>("approveBroker", { params: { broker }, body: { sas }, stepUp });
  revokeBroker = (broker: string, stepUp: StepUpSigner) => this.data<Schemas["Broker"]>("revokeBroker", { params: { broker }, stepUp });
  narrowBrokerSettings = (broker: string, s: Schemas["BrokerSettings"]) => this.data<Schemas["Broker"]>("narrowBrokerSettings", { params: { broker }, body: j(s) });
  renameBroker = (broker: string, name: string, stepUp: StepUpSigner) =>
    this.data<Schemas["Broker"]>("renameBroker", { params: { broker }, body: j({ name } satisfies Schemas["BrokerRename"]), stepUp });
  moveBroker = (broker: string, group: string, stepUp: StepUpSigner) =>
    this.data<Schemas["BrokerMoved"]>("moveBroker", { params: { broker }, body: j({ group } satisfies Schemas["BrokerMove"]), stepUp });
  updateBrokerGroup = (group: string, change: Schemas["BrokerGroupUpdate"], stepUp: StepUpSigner) =>
    this.data<Schemas["BrokerGroup"]>("updateBrokerGroup", { params: { group }, body: j(change), stepUp });

  // The workspace's connection settings (chat actors: whether a shared connection may hold a person's token).
  getWorkspaceSettings = () => this.data<Schemas["WorkspaceSettings"]>("getWorkspaceSettings");
  /** updateWorkspaceSettings changes the settings; a raise of an approval limit the two-person rule holds answers
   * the held approval (202) instead of the settings. */
  updateWorkspaceSettings = (change: Schemas["WorkspaceSettingsUpdate"], stepUp: StepUpSigner) =>
    this.data<Schemas["WorkspaceSettings"] | Schemas["Approval"]>("updateWorkspaceSettings", { body: j(change), stepUp });

  // Watches and subscriptions. The admin shows them; creating them is for apps and the CLI.
  listWatchKinds = (connection: string) => this.data<Schemas["WatchKindList"]>("listWatchKinds", { params: { connection } });
  listWatches = (q: { subscription?: string; cursor?: string; limit?: number } = {}) =>
    this.data<Schemas["WatchPage"]>("listWatches", { query: { subscription: q.subscription, cursor: q.cursor, limit: q.limit } });
  getWatch = (watch: string) => this.data<Schemas["Watch"]>("getWatch", { params: { watch } });
  deleteWatch = (watch: string) => this.data<undefined>("deleteWatch", { params: { watch } });
  pauseWatch = (watch: string) => this.data<Schemas["Watch"]>("pauseWatch", { params: { watch } });
  resumeWatch = (watch: string) => this.data<Schemas["Watch"]>("resumeWatch", { params: { watch } });
  listSubscriptions = (q: { cursor?: string; limit?: number } = {}) => this.data<Schemas["SubscriptionPage"]>("listSubscriptions", { query: { cursor: q.cursor, limit: q.limit } });
  getSubscription = (subscription: string) => this.data<Schemas["Subscription"]>("getSubscription", { params: { subscription } });
  deleteSubscription = (subscription: string) => this.data<undefined>("deleteSubscription", { params: { subscription } });
  listDeadLetters = (subscription: string, q: { cursor?: string; limit?: number } = {}) =>
    this.data<Schemas["DeadLetterPage"]>("listDeadLetters", { params: { subscription }, query: { cursor: q.cursor, limit: q.limit } });

  // Registered apps (ADR-0031): the admin's registrations, and the user's connected apps.
  listApps = (q: { cursor?: string; limit?: number } = {}) => this.data<Schemas["AppPage"]>("listApps", { query: { cursor: q.cursor, limit: q.limit } });
  /** registerApp always needs a step-up bound to the registration. */
  registerApp = (b: Schemas["AppRegistration"], idempotencyKey: string, stepUp: StepUpSigner) => this.data<Schemas["App"]>("registerApp", { body: j(b), idempotencyKey, stepUp });
  /** getApp is one registration with its ETag (what a change's If-Match names). */
  getApp = (app: string) => this.op<Schemas["App"]>("getApp", { params: { app } });
  /** updateApp changes a registration; a widening (see the gateway's list) needs a step-up, a narrowing sends none. */
  updateApp = (app: string, change: Schemas["AppPatch"], ifMatch: string | undefined, stepUp?: StepUpSigner) =>
    this.data<Schemas["App"]>("updateApp", { params: { app }, body: j(change), ...(ifMatch ? { ifMatch } : {}), ...(stepUp ? { stepUp } : {}) });
  disableApp = (app: string) => this.data<undefined>("disableApp", { params: { app } });
  listMyApps = () => this.data<Schemas["ConnectedAppPage"]>("listMyApps");
  revokeMyApp = (app: string) => this.data<undefined>("revokeMyApp", { params: { app } });
  /** addMyAppConnection lets a connected app use one more connection, without a new consent. */
  addMyAppConnection = (app: string, connection: string, stepUp: StepUpSigner) =>
    this.data<Schemas["ConnectedApp"]>("addMyAppConnection", { params: { app, connection }, stepUp });
  removeMyAppConnection = (app: string, connection: string) => this.data<Schemas["ConnectedApp"]>("removeMyAppConnection", { params: { app, connection } });
  /** addMyAppRule lets a connected app use every connection of connector the user adds later. */
  addMyAppRule = (app: string, connector: string, stepUp: StepUpSigner) => this.data<Schemas["ConnectedApp"]>("addMyAppRule", { params: { app, connector }, stepUp });
  /** removeMyAppRule removes a rule; the connections that joined by it stay. */
  removeMyAppRule = (app: string, connector: string) => this.data<Schemas["ConnectedApp"]>("removeMyAppRule", { params: { app, connector } });
  /** checkAppReturn checks an add-account link's return_to: only an https URL on an origin the app registered. */
  checkAppReturn = (app: string, to: string) => this.data<Schemas["AppReturn"]>("checkAppReturn", { params: { app }, query: { to } });

  /** listChangeSets is a page of the change sets the caller may see (an admin: every set), newest first; next, when set, is the cursor of the page after. */
  listChangeSets = (q: { status?: Schemas["ChangeSetStatus"]; cursor?: string; limit?: number } = {}) =>
    this.data<Schemas["ChangeSetList"]>("listChangeSets", { query: { status: q.status, cursor: q.cursor, limit: q.limit } });
  getChangeSet = (id: string) => this.data<Schemas["ChangeSet"]>("getChangeSet", { params: { id } });
  /** confirmChangeSet applies every item of a proposed set with one step-up bound to its digest. */
  confirmChangeSet = (id: string, digest: string, stepUp: StepUpSigner) =>
    this.data<Schemas["ChangeSetApplied"]>("confirmChangeSet", { params: { id }, body: { digest }, stepUp });
  denyChangeSet = (id: string) => this.data<Schemas["ChangeSet"]>("denyChangeSet", { params: { id } });
  /** narrowChangeSet keeps some items of a proposed set as a new set to confirm (the old one is superseded). */
  narrowChangeSet = (id: string, keep: number[]) => this.data<Schemas["ChangeSet"]>("narrowChangeSet", { params: { id }, body: { keep } });
  /** undoChangeSet undoes an applied set, or an ended setup mode's changes (all items, or only items); undoOthers undoes the
   * policy changes that others made during the mode too, without which such an undo is refused. */
  undoChangeSet = (id: string, stepUp: StepUpSigner, { items, undoOthers }: { items?: number[]; undoOthers?: boolean } = {}) =>
    this.data<Schemas["ChangeSet"]>("undoChangeSet", { params: { id }, body: { ...(items ? { items } : {}), ...(undoOthers ? { undo_others: true } : {}) }, stepUp });
  getSetupMode = () => this.data<Schemas["SetupModeState"]>("getSetupMode");
  /** openSetupMode opens setup mode for one of the person's agents (web session only, with a step-up). */
  openSetupMode = (agent: string, minutes: 15 | 30 | 60, stepUp: StepUpSigner) =>
    this.data<Schemas["SetupMode"]>("openSetupMode", { body: { agent, minutes }, stepUp });
  extendSetupMode = (minutes: 15 | 30 | 60, stepUp: StepUpSigner) => this.data<Schemas["SetupMode"]>("extendSetupMode", { body: { minutes }, stepUp });
  endSetupMode = () => this.data<Schemas["SetupMode"]>("endSetupMode");

  // Confirmations (ADR-0027)
  /** createConfirmation creates a challenge in the workspace's method: a step-up names its request (reference is its
   * hash), a link the provider. */
  createConfirmation = (b: Schemas["ConfirmRequest"]) => this.data<Schemas["ConfirmChallenge"]>("createConfirmation", { body: j(b) });
  /** getConfirmation polls a challenge (the popup's starting page and the CLI hand-off). */
  getConfirmation = (challenge_id: string) => this.data<Schemas["ConfirmStatus"]>("getConfirmation", { params: { challenge_id } });
  /** confirmWithPasskey completes a passkey challenge, or a floor action's passkey half. */
  confirmWithPasskey = (challenge_id: string, credential: Record<string, unknown>) =>
    this.data<Schemas["ConfirmStatus"]>("confirmWithPasskey", { params: { challenge_id }, body: j({ challenge_id, credential }) });
  /** beginUpstream starts a round trip to the workspace's provider and answers where to send the browser. */
  beginUpstream = (b: Schemas["UpstreamBeginRequest"]) => this.data<Schemas["UpstreamBeginResponse"]>("beginUpstream", { body: j(b) });
  listIdentities = () => this.data<Schemas["LinkedIdentityPage"]>("listIdentities");
  unlinkIdentity = (identity: string, stepUp: StepUpSigner) => this.data<undefined>("unlinkIdentity", { params: { identity }, stepUp });

  // The confirmation settings and the provider. A change that needs a second owner or admin answers 202
  // with the approval that holds it: the result says which.
  getConfirmationSettings = () => this.data<Schemas["ConfirmationSettings"]>("getConfirmationSettings");
  putConfirmationSettings = async (b: Schemas["ConfirmationSettings"], stepUp: StepUpSigner): Promise<{ settings: Schemas["ConfirmationSettings"] } | { held: Schemas["Approval"] }> => {
    const r = await this.op<Schemas["ConfirmationSettings"] | Schemas["Approval"]>("putConfirmationSettings", { body: j(b), stepUp });
    return r.status === 202 ? { held: r.data as Schemas["Approval"] } : { settings: r.data as Schemas["ConfirmationSettings"] };
  };
  listIdentityProviders = () => this.data<Schemas["IdentityProviderPage"]>("listIdentityProviders");
  getIdentityProvider = (idp: string) => this.op<Schemas["IdentityProvider"]>("getIdentityProvider", { params: { idp } });
  /** createIdentityProvider adds the provider; through the API an addition is held for a second owner or admin (202). */
  createIdentityProvider = async (b: Schemas["IdentityProviderInput"], idempotencyKey: string, stepUp: StepUpSigner): Promise<{ provider: Schemas["IdentityProvider"] } | { held: Schemas["Approval"] }> => {
    const r = await this.op<Schemas["IdentityProvider"] | Schemas["Approval"]>("createIdentityProvider", { body: j(b), idempotencyKey, stepUp });
    return r.status === 202 ? { held: r.data as Schemas["Approval"] } : { provider: r.data as Schemas["IdentityProvider"] };
  };
  /** updateIdentityProvider changes the provider (If-Match is getIdentityProvider's ETag); a weakening is held (202). */
  updateIdentityProvider = async (
    idp: string,
    b: Schemas["IdentityProviderInput"],
    ifMatch: string | undefined,
    stepUp: StepUpSigner,
  ): Promise<{ provider: Schemas["IdentityProvider"] } | { held: Schemas["Approval"] }> => {
    const r = await this.op<Schemas["IdentityProvider"] | Schemas["Approval"]>("updateIdentityProvider", { params: { idp }, body: j(b), ...(ifMatch ? { ifMatch } : {}), stepUp });
    return r.status === 202 ? { held: r.data as Schemas["Approval"] } : { provider: r.data as Schemas["IdentityProvider"] };
  };
  deleteIdentityProvider = (idp: string, stepUp: StepUpSigner) => this.data<undefined>("deleteIdentityProvider", { params: { idp }, stepUp });

  // Team mode. A change the two-person rule holds answers 202 with the held approval instead of its
  // result (kelso.team.member@1, kelso.settings.team@1): those calls return the approval or the result.
  listUsers = (q: { cursor?: string; limit?: number } = {}) => this.data<Schemas["TeamUserPage"]>("listUsers", { query: { cursor: q.cursor, limit: q.limit } });
  getUser = (user: string) => this.data<Schemas["TeamUser"]>("getUser", { params: { user } });
  /** getUserLeaving is what removing or disabling a member stops, and the shared connections that go on with an account that may be theirs. */
  getUserLeaving = (user: string) => this.data<Schemas["MemberLeaving"]>("getUserLeaving", { params: { user } });
  /** updateUser renames, disables or enables a member (step-up). */
  updateUser = (user: string, change: Schemas["TeamUserPatch"], stepUp: StepUpSigner) =>
    this.data<Schemas["TeamUser"] | Schemas["Approval"]>("updateUser", { params: { user }, body: j(change), stepUp });
  /** removeUser runs the leave procedure for a member (step-up): the held approval, or what became of the drafts of their personal connections. */
  removeUser = (user: string, stepUp: StepUpSigner) => this.data<Schemas["Approval"] | Schemas["MembershipEnded"]>("removeUser", { params: { user }, stepUp });
  /** grantUserRole gives a role (step-up); owner given to an admin is an offer, which they take with their own request. */
  grantUserRole = (user: string, role: string, stepUp: StepUpSigner) => this.data<Schemas["Approval"] | undefined>("grantUserRole", { params: { user, role }, stepUp });
  revokeUserRole = (user: string, role: string, stepUp: StepUpSigner) => this.data<Schemas["Approval"] | undefined>("revokeUserRole", { params: { user, role }, stepUp });
  listInvites = () => this.data<Schemas["InvitePage"]>("listInvites");
  /** createInvite answers the invite with its token and link, shown this once (step-up). */
  createInvite = (b: Schemas["InviteCreate"], idempotencyKey: string, stepUp: StepUpSigner) => this.data<Schemas["Invite"]>("createInvite", { body: j(b), idempotencyKey, stepUp });
  revokeInvite = (invite: string) => this.data<undefined>("revokeInvite", { params: { invite } });
  /** lookupInvite says what an invite offers; the token travels in the body only. */
  lookupInvite = (token: string) => this.data<Schemas["InviteOffer"]>("lookupInvite", { body: { token } });
  /** acceptInvite joins with an existing account, its passkey answering a sign-in ceremony; starts a web session. */
  acceptInvite = (b: Schemas["InviteAccept"]) => this.data<Schemas["Me"]>("acceptInvite", { body: j(b) });
  inviteRegisterOptions = (b: Schemas["InviteRegisterStart"]) => this.data<Schemas["WebAuthnCreation"]>("inviteRegisterOptions", { body: j(b) });
  /** inviteRegister creates the account with its first passkey and joins; starts a web session. */
  inviteRegister = (b: Schemas["InviteRegister"]) => this.data<Schemas["Me"]>("inviteRegister", { body: j(b) });
  getConnectionMembers = (connection: string) => this.data<Schemas["ConnectionMembers"]>("getConnectionMembers", { params: { connection } });
  /** putConnectionMembers sets who may use a shared connection; a widening needs a step-up, a narrowing sends none. */
  putConnectionMembers = (connection: string, m: Schemas["ConnectionMembers"], stepUp?: StepUpSigner) =>
    this.data<Schemas["ConnectionMembers"]>("putConnectionMembers", { params: { connection }, body: j(m), ...(stepUp ? { stepUp } : {}) });
  /** getPersonalPolicy is the owner's entry for their personal connection, with its ETag. */
  getPersonalPolicy = (connection: string) => this.op<Schemas["PersonalPolicy"]>("getPersonalPolicy", { params: { connection } });
  /** putPersonalPolicy sets the owner's entry; a widening needs a step-up, a narrowing sends none. */
  putPersonalPolicy = (connection: string, p: Schemas["PersonalPolicy"], ifMatch: string | undefined, stepUp?: StepUpSigner) =>
    this.op<Schemas["PersonalPolicy"]>("putPersonalPolicy", { params: { connection }, body: j(p), ...(ifMatch ? { ifMatch } : {}), ...(stepUp ? { stepUp } : {}) });
  /** followWorkspacePolicy lets a personal connection follow the workspace again and removes its notice; a step-up when it
   * keeps settings. */
  followWorkspacePolicy = (connection: string, stepUp?: StepUpSigner) => this.data<Schemas["PersonalPolicy"]>("followWorkspacePolicy", { params: { connection }, ...(stepUp ? { stepUp } : {}) });
  /** leaveWorkspace runs the leave procedure for the caller's own membership (step-up). */
  leaveWorkspace = (workspace: string, stepUp: StepUpSigner) => this.data<Schemas["MembershipEnded"]>("leaveWorkspace", { params: { workspace }, stepUp });
  getTeamSettings = () => this.data<Schemas["TeamSettings"]>("getTeamSettings");
  /** putTeamSettings changes one team setting: the two-person rule or the invite lifetime. A widening (rule off, a longer lifetime) needs step-up, and while the rule holds answers the held approval. */
  putTeamSettings = (s: Schemas["TeamSettings"], stepUp?: StepUpSigner) => this.data<Schemas["TeamSettings"] | Schemas["Approval"]>("putTeamSettings", { body: j(s), ...(stepUp ? { stepUp } : {}) });
  /** getAccessLimits is how long the workspace lets agents, apps and devices keep their access, with the ETag that putAccessLimits
   * needs. */
  getAccessLimits = () => this.op<Schemas["AccessLimitsView"]>("getAccessLimits");
  /** putAccessLimits replaces both limits. A longer time, or none, needs a step-up, and while the two-person rule holds answers the held
   * approval. */
  putAccessLimits = (l: Schemas["AccessLimits"], ifMatch: string, stepUp?: StepUpSigner) =>
    this.op<Schemas["AccessLimitsView"] | Schemas["Approval"]>("putAccessLimits", { body: j(l), ifMatch, ...(stepUp ? { stepUp } : {}) });
  /** previewAccessLimits says whom limits would reach, without storing them. */
  previewAccessLimits = (l: Schemas["AccessLimits"]) => this.data<Schemas["AccessLimitsPreview"]>("previewAccessLimits", { body: j(l) });
  /** requestContentRelease asks for a withheld value; the answer names the approval a person decides. */
  requestContentRelease = (withheldID: string, idempotencyKey: string) =>
    this.data<Schemas["ApprovalRequired"]>("requestContentRelease", { body: { withheld_id: withheldID }, idempotencyKey });
}
