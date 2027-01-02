// Package accessuse says what counts as use of an access (docs/design/05 Whose use it is): work that kelso carried out and
// that the access was allowed to do. An access that isn't used for long ends, so what a client does on a timer, with
// nothing behind it, must not count, and what an agent or an app does for somebody must.
//
// It is the one table of that. A route, a tool or a background job that isn't in it fails a test, so whoever adds one
// decides. The recording itself is tokens.Service.Used.
package accessuse

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
)

// Kind says when something counts.
type Kind int

const (
	// Never counts.
	Never Kind = iota + 1
	// Answered counts once it was answered without an error.
	Answered
	// Told counts when the code that does it says so: with Count, or where it has no request of its own, to tokens.Service.
	Told
)

// Routes has every operation of the API, by its handler's name.
var Routes = kinds(map[Kind][]string{
	// Reads of kelso's own state, sign-in, dry runs, and what waits for a person. A change that a person has to approve
	// counts when it runs.
	Never: {`
		GetDiscovery GetAuthorizationServerMetadata GetProtectedResourceMetadata OauthDeviceAuthorization OauthToken
		OauthAuthorize OauthRevoke OauthJWKS OauthCallback EnrolOptions EnrolComplete SignInOptions SignIn SignOut
		StepUpOptions GetStepUp GetStepUpHandOff CompleteStepUpHandOff DenyStepUpHandOff GetConnectionConfirmation
		ListCLIDownloads BindAgentKey GetMe ListPasskeys AddPasskeyOptions ListSignedInDevices GetAgentLimits GetNotificationSettings
		GetDeviceAuthorization StartRemoteSignIn DescribeAuthorization ListTokenFamilies ListAgents ListWorkspaceAgents ListAgentOffers PreviewAgentRules GetSession
		GetCatalog ListConnectors ListConnections GetConnection RequestContentRelease CheckApprovalReturn
		ListPolicyVersions CheckPolicy DraftPolicyRule PolicyCoverage GetActivePolicy GetPolicyVersion GetPermissions
		PreviewPermissions ListChangeSets GetChangeSet GetSetupMode ExplainPolicy TestPolicy
		PrepareConnectionConfirmation OpenConnectionConfirmationHandOff GetConnectionConfirmationHandOff
		GetConnectionRefresh PrepareConnectionRefreshConfirmation ListConnectionHealth GetConnectionHealth
		GetSealTarget GetConnectionOAuthFlow GetWorkspaceSettings ListBrokerGroups ListBrokers GetBroker ListBrowserHosts
		GetBrowserProfileSignIn GetBrowserHost ListBrowserProfiles GetBrowserProfile GetBrowserProfileUncertain OpenBrowserSession GetBrowserSession
		ListAuditEntries GetLatestCheckpoint GetInclusionProof GetConsistencyProof GetHealth GetReadiness
		ListWatchKinds ListWatches GetWatch ListSubscriptions GetSubscription ListDeadLetters GetRecoveryKey ListApps
		GetApp ListMyApps CheckAppReturn UpstreamCallback ListIdentities ListIdentityProviders GetIdentityProvider
		GetConfirmationSettings GetTeamSettings GetAccessLimits PreviewAccessLimits CreateConfirmation GetConfirmation ListUsers GetUser GetUserLeaving ListInvites
		LookupInvite AcceptInvite InviteRegisterOptions InviteRegister GetConnectionMembers GetPersonalPolicy
		ListManagedWorkspaces ListManagedConnectors GetManagedWorkspace GetManagedUser GetManagedOutcome
		GetConnectSession ListManagedConnections ListManagingAppKeys BeginUpstream UpstreamEvent
		ListAccessBundles GetAccessBundle`},

	Answered: {
		// They hand out what kelso keeps, or ask a service.
		`GetBrowserSessionAddress GetApproval BuildApprovalStatement BuildClientApprovalStatement ListHeldMail OpenHeldMail
		GetApprovalEvidence ListSubscriptionEvents`,
		// They change something, or are refused when there is nothing to change. A setting that is saved again as it was is
		// not told apart: only a person does that, not a client on a timer.
		`
		CompleteConnectionConfirmation AddPasskey RemovePasskey RevokeSignedInDevice KeepAccess
		KeepAccessUntilEnded KeepAccessWhileUsed RemoveChosenEnd StateDeviceWithoutAgent WithdrawDeviceWithoutAgent
		SeeEndedAccess PutNotificationSettings
		DeleteNotificationSettings StageNotificationDestination TestNotification DecideDeviceAuthorization
		DecideAuthorization CreateAgent CreateAgentLogin PutAgentLimits ResetAgentKey DeleteAgent CreateWorkspaceAgent SetWorkspaceAgentConnections
		ResetWorkspaceAgentKey EndWorkspaceAgent OfferAgent WithdrawAgentOffer AcceptAgentOffer DeclineAgentOffer SetWorkspaceAgentResponsible CreateSession DecideApproval DecideApprovalBatch
		DecideApprovalByClient CancelApproval CreatePolicyVersion ActivatePolicyVersion PutPermissions
		ProposeChangeSet ConfirmChangeSet DenyChangeSet NarrowChangeSet UndoChangeSet OpenSetupMode ExtendSetupMode
		EndSetupMode CreateConnection AdoptConnection RenameConnection RefreshConnection CheckConnection
		DisableConnection NarrowConnectionCeiling RemoveConnection ReleaseHeldMail DropHeldMail
		PutConnectionCredential BeginConnectionOAuth UpdateWorkspaceSettings CreateBrokerGroup UpdateBrokerGroup
		CreateJoinToken ApproveBroker RevokeBroker RenameBroker MoveBroker NarrowBrokerSettings EraseAuditEntry
		CreateBrowserHostToken ApproveBrowserHost PauseBrowserHost ResumeBrowserHost WithdrawBrowserHost GiveUpBrowserHost
		BeginBrowserProfileSignIn OpenBrowserProfileViewer EndBrowserProfileSignIn CreateBrowserProfile UpdateBrowserProfile DeleteBrowserProfile ReleaseBrowserProfile CloseBrowserSession
		CreateWatch DeleteWatch CreateSubscription DeleteSubscription SetRecoveryKey RegisterApp UpdateApp DisableApp
		RevokeMyApp AddMyAppConnection RemoveMyAppConnection AddMyAppRule RemoveMyAppRule CreateStage UnlinkIdentity
		LeaveWorkspace CreateIdentityProvider UpdateIdentityProvider DeleteIdentityProvider PutConfirmationSettings
		PutTeamSettings PutAccessLimits ConfirmWithPasskey CreateUser UpdateUser RemoveUser GrantUserRole RevokeUserRole CreateInvite
		RevokeInvite PutConnectionMembers PutPersonalPolicy FollowWorkspacePolicy CreateAccessBundle UpdateAccessBundle
		DeleteAccessBundle`},

	Told: {
		// A call counts when kelso signs its first order to a broker (WhenSigned), and when the result of an earlier one is
		// handed out.
		`CallOp CallHTTP CallGraphQL ListMCPTools CallMCPTool CallOpAny`,
		// They answer without an error also when they changed nothing.
		`RevokeTokenFamily CloseSession UpdateWatch PauseWatch ResumeWatch UpdateSubscription AckSubscription`,
		// A wait hands out the result of a call or nothing, and a list or a key may have nothing either; a stream counts when it opens and at each check; a file, once its
		// bytes are on their way.
		`WaitApproval GetIdempotencyKey ListApprovals StreamSubscription FetchFile`,
		// The management routes (37): a managing app is no principal, so nobody's access is used.
		`
		CreateManagedWorkspace UpdateManagedWorkspace DeleteManagedWorkspace SuspendManagedWorkspace
		ResumeManagedWorkspace RestoreManagedWorkspace PutManagedUser DeleteManagedUser CreateConnectSession
		CancelConnectSession CompleteConnectSession DeleteManagedConnection RetireManagingAppKey`},
})

// MCPTools has kelso's own tools at /mcp. Any other tool is an operation: a call, as on the API. Of the methods beside
// tools/call only resources/read counts, once it hands out a file. What isn't a call says so to mcpserver.Config.Used.
var MCPTools = kinds(map[Kind][]string{
	Never: {`kelso_ops_search kelso_op_describe kelso_content_release kelso_session_info`},
	Told: {`kelso_op_read kelso_op_write kelso_op_critical kelso_http kelso_graphql kelso_mcp_tools kelso_mcp_call
		kelso_approval_wait`},
})

// Jobs has every background job, by its name.
var Jobs = map[string]Kind{
	"watches": Told, // a round of an active watch

	// kelso's own work. A call that another gateway left was counted when its request left.
	"audit log": Never, "sources": Never, "notifications": Never, "interrupted calls": Never, "approvals": Never,
	"event queues": Never, "idempotency keys": Never, "withheld values": Never, "files": Never, "signed-out devices": Never,
	"kept items": Never, "orders to destroy": Never, "OAuth flows": Never, "connection states": Never, "keys": Never, "audit retention": Never,
	"memberships": Never, "read taints": Never, "work sessions": Never, "watch batches": Never, "delivery markers": Never, "MCP usage": Never, "workspace deletion": Never,
	"unreachable accounts": Never, "managed workspaces": Never, "browser sessions": Never, "connect sessions": Never,
}

func kinds(m map[Kind][]string) map[string]Kind {
	out := map[string]Kind{}
	for k, lists := range m {
		for _, l := range lists {
			for _, name := range strings.Fields(l) {
				if _, twice := out[name]; twice {
					k = 0 // no kind at all: the tests refuse it
				}
				out[name] = k
			}
		}
	}
	return out
}

type key struct{}

type signedKey struct{}

// WhenSigned has f told once, when the first order to a broker is signed under ctx (Signed).
func WhenSigned(ctx context.Context, f func(context.Context)) context.Context {
	var once sync.Once
	return context.WithValue(ctx, signedKey{}, func(ctx context.Context) { once.Do(func() { f(ctx) }) })
}

// Signed says that an order to a broker was signed under ctx.
func Signed(ctx context.Context) {
	if f, ok := ctx.Value(signedKey{}).(func(context.Context)); ok {
		f(ctx)
	}
}

// With gives a request a mark that Count sets, and returns what tells whether it is set.
func With(ctx context.Context) (context.Context, func() bool) {
	m := new(atomic.Bool)
	return context.WithValue(ctx, key{}, m), m.Load
}

// Count says that the request of ctx did something that counts. Outside a request that With marked it does nothing. Call it
// after the commit.
func Count(ctx context.Context) {
	if m, ok := ctx.Value(key{}).(*atomic.Bool); ok {
		m.Store(true)
	}
}
