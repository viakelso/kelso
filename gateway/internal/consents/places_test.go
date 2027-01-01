package consents_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every function of the gateway that opens something it keeps sealed, or shows an approval with its preview, is a place where
// content of a service can be handed out (docs/design/40 Where it is decided). Each either asks whether whoever the content came
// for may still use the connection's credential, by the call named here, or has a reason why nobody has to be asked. A new one
// fails until it has a row.
func TestEveryPlaceThatOpensContentIsDecided(t *testing.T) {
	decided := map[string]string{
		"approvals.Service.Get":          "shown",
		"approvals.Service.look":         "shown",
		"approvals.Service.Decide":       "shown",
		"approvals.Service.clientDecide": "shown",
		"approvals.Service.List":         "withhold",
		"events.Queue.deliverRows":       "Withhold",
	}
	undecided := map[string]string{
		"approvals.Service.Claim": "runs the call, whose requests the broker decides",
		"approvals.Service.open":  "the call's input, which is the caller's own, for Claim",
		"content.Service.open":    "for Execute and Release, which decide, and ViewPreview, which approvals asks only after it has",
		"events.openGapEvent":     "kelso's own event, without content",
		"files.Handles.Open":      "what a link fetches; the broker decides each request of it",

		"files.Stages.Facts":     "the caller's own upload",
		"files.stageReader.next": "the same",

		"opruntime.reader.openValue":  "a value kelso sealed for itself in something it gives back to the operation",
		"opruntime.runCtx.OpenCursor": "the service's cursor, for its next request",

		"audit.FilePins.Load":    "the checkpoint that the log was last seen at",
		"notify.Service.unseal":  "a person's own destination",
		"tunnelhub.trust.openCA": "kelso's own keys",
		"upstream.Service.open":  "the identity provider's secret",
	}
	found := map[string]map[string]bool{}
	fset := token.NewFileSet()
	const root = ".."
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && d.Name() == "fakes" {
			return fs.SkipDir // for tests
		}
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		pkg, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			name := fn.Name.Name
			if fn.Recv != nil {
				name = strings.TrimPrefix(types.ExprString(fn.Recv.List[0].Type), "*") + "." + name
			}
			mentions, opens := map[string]bool{}, false
			ast.Inspect(fn, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.Ident:
					mentions[n.Name] = true
				case *ast.CallExpr:
					opens = opens || opensContent(n)
				}
				return true
			})
			if opens {
				found[filepath.ToSlash(pkg)+"."+name] = mentions
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range slices.Sorted(maps.Keys(found)) {
		by, ok := decided[fn]
		switch {
		case ok && !found[fn][by]:
			t.Errorf("%s doesn't ask: it no longer mentions %s", fn, by)
		case !ok && undecided[fn] == "":
			t.Errorf("%s opens content and has no row", fn)
		}
	}
	for _, rows := range []map[string]string{decided, undecided} {
		for _, fn := range slices.Sorted(maps.Keys(rows)) {
			if found[fn] == nil {
				t.Errorf("%s has a row and opens nothing", fn)
			}
		}
	}
}

// opensContent reports a call that opens something sealed, or makes an approval's view with its preview.
func opensContent(c *ast.CallExpr) bool {
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	switch sel.Sel.Name {
	case "OpenWithKey":
		return types.ExprString(sel.X) == "aead"
	case "view": // record.view(decisions, withPreview)
		return len(c.Args) == 2 && types.ExprString(c.Args[1]) != "false"
	}
	return false
}

// What each operation of the API and each MCP tool can hand out of what the gateway keeps. An operation that isn't here fails.
func TestEveryOperationHasItsPlace(t *testing.T) {
	rows := []struct{ why, operations string }{
		// Decided.
		{"a repeated or waited answer: pipeline.mayHave", "waitApproval kelso_approval_wait"},
		{"a call: the broker decides each request, and the gateway before anybody is asked: pipeline.run.usable",
			"callOp callOpAny callHTTP callGraphQL callMCPTool kelso_op_read kelso_op_write kelso_op_critical kelso_http kelso_graphql kelso_mcp_call"},
		{"an approval's preview: approvals.Service.shown, and List", "listApprovals getApproval decideApproval decideApprovalBatch decideApprovalByClient cancelApproval"},
		{"what is signed: approvals.Service.openForTouch", "buildApprovalStatement buildClientApprovalStatement"},
		{"a withheld value: content.Service.permitted", "requestContentRelease kelso_content_release"},
		{"events: events.Watches.Deliverable", "listSubscriptionEvents streamSubscription"},
		{"the log's content: audit.Withholding", "listAuditEntries getApprovalEvidence"},

		// Asks the service now, so the broker decides.
		{"each fetch is a request to the service", "fetchFile"},
		{"the service's list of tools, never kept", "listMCPTools kelso_mcp_tools"},
		{"held mail stays at the broker, which decides who opens it", "listHeldMail openHeldMail releaseHeldMail dropHeldMail"},

		// The caller's own, or names, states and numbers, without content of a service.
		{"what became of a request, without its answer", "getIdempotencyKey checkApprovalReturn"},
		{"an event's id and time, without its body", "listDeadLetters ackSubscription"},
		{"the caller's own upload", "createStage"},
		{"what its owner asked to watch, and its state", "listWatches createWatch getWatch updateWatch deleteWatch pauseWatch resumeWatch " +
			"listSubscriptions createSubscription getSubscription updateSubscription deleteSubscription"},
		{"hashes and signatures", "getLatestCheckpoint getInclusionProof getConsistencyProof eraseAuditEntry"},
		{"what a service can do, from its manifest", "getCatalog listConnectors listWatchKinds kelso_ops_search kelso_op_describe"},
		{"the caller's session", "createSession getSession closeSession kelso_session_info"},
		{"connections, their state and their sign-in", "listConnections getConnection createConnection prepareConnectionConfirmation " +
			"openConnectionConfirmationHandOff getConnectionConfirmationHandOff adoptConnection renameConnection getConnectionRefresh refreshConnection " +
			"prepareConnectionRefreshConfirmation checkConnection listConnectionHealth getConnectionHealth disableConnection narrowConnectionCeiling " +
			"removeConnection getSealTarget putConnectionCredential beginConnectionOAuth getConnectionOAuthFlow getConnectionMembers putConnectionMembers " +
			"getConnectionConfirmation completeConnectionConfirmation"},
		{"policies, permissions and settings", "getPersonalPolicy putPersonalPolicy followWorkspacePolicy listPolicyVersions createPolicyVersion " +
			"checkPolicy draftPolicyRule policyCoverage getActivePolicy getPolicyVersion activatePolicyVersion getPermissions putPermissions " +
			"previewPermissions listChangeSets proposeChangeSet getChangeSet confirmChangeSet denyChangeSet narrowChangeSet undoChangeSet getSetupMode " +
			"openSetupMode extendSetupMode endSetupMode getWorkspaceSettings updateWorkspaceSettings getConfirmationSettings putConfirmationSettings " +
			"getAccessLimits putAccessLimits previewAccessLimits getTeamSettings putTeamSettings explainPolicy testPolicy"},
		{"brokers and browser hosts", "getBrowserHost listBrowserHosts pauseBrowserHost resumeBrowserHost withdrawBrowserHost giveUpBrowserHost listBrokerGroups createBrokerGroup updateBrokerGroup createJoinToken listBrokers getBroker approveBroker revokeBroker renameBroker " +
			"moveBroker narrowBrokerSettings getRecoveryKey setRecoveryKey"},
		{"apps, people, accesses and sign-in", "listApps registerApp getApp updateApp disableApp listIdentityProviders createIdentityProvider " +
			"getIdentityProvider updateIdentityProvider deleteIdentityProvider listUsers createUser getUser getUserLeaving updateUser removeUser grantUserRole " +
			"revokeUserRole listInvites createInvite revokeInvite lookupInvite acceptInvite inviteRegisterOptions inviteRegister enrolOptions enrolComplete " +
			"signInOptions signIn signOut stepUpOptions getStepUp getStepUpHandOff completeStepUpHandOff denyStepUpHandOff startRemoteSignIn " +
			"describeAuthorization decideAuthorization beginUpstream upstreamCallback upstreamEvent createConfirmation getConfirmation confirmWithPasskey " +
			"getMe listPasskeys addPasskey addPasskeyOptions removePasskey listSignedInDevices revokeSignedInDevice stateDeviceWithoutAgent " +
			"withdrawDeviceWithoutAgent listAccessBundles createAccessBundle getAccessBundle updateAccessBundle deleteAccessBundle keepAccess " +
			"seeEndedAccess keepAccessUntilEnded keepAccessWhileUsed removeChosenEnd getNotificationSettings putNotificationSettings " +
			"deleteNotificationSettings stageNotificationDestination testNotification listMyApps revokeMyApp addMyAppConnection removeMyAppConnection " +
			"addMyAppRule removeMyAppRule checkAppReturn listIdentities unlinkIdentity leaveWorkspace getDeviceAuthorization decideDeviceAuthorization " +
			"listTokenFamilies revokeTokenFamily listAgents createAgent createAgentLogin resetAgentKey bindAgentKey deleteAgent oauthDeviceAuthorization " +
			"oauthToken oauthAuthorize oauthRevoke oauthJWKS oauthCallback"},
		{"managed workspaces, their users and connections", "createManagedWorkspace listManagedWorkspaces listManagedConnectors getManagedWorkspace " +
			"updateManagedWorkspace deleteManagedWorkspace suspendManagedWorkspace resumeManagedWorkspace restoreManagedWorkspace putManagedUser " +
			"getManagedUser deleteManagedUser getManagedOutcome createConnectSession getConnectSession cancelConnectSession completeConnectSession " +
			"listManagedConnections deleteManagedConnection listManagingAppKeys retireManagingAppKey"},
		{"the gateway itself", "getDiscovery getAuthorizationServerMetadata getProtectedResourceMetadata listCLIDownloads getHealth getReadiness"},
	}
	known := map[string]bool{}
	for _, r := range rows {
		for _, op := range strings.Fields(r.operations) {
			if known[op] {
				t.Errorf("%s has two rows", op)
			}
			known[op] = true
		}
	}
	have := map[string]bool{}
	collect := func(path, pattern string) {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(string(b), -1) {
			have[m[1]] = true
		}
	}
	collect("../../../api/openapi/kelso.v1.yaml", `(?m)^      operationId: (\w+)$`)
	files, err := filepath.Glob("../mcpserver/*.go")
	if err != nil {
		t.Fatal(err)
	}
	tools := len(have)
	for _, f := range files {
		if !strings.HasSuffix(f, "_test.go") {
			collect(f, `(?m)^\s+Tool\w+\s+= "(kelso_\w+)"`)
		}
	}
	if tools == 0 || len(have) == tools {
		t.Fatalf("found %d operations of the API and %d tools", tools, len(have)-tools)
	}
	for _, op := range slices.Sorted(maps.Keys(have)) {
		if !known[op] {
			t.Errorf("%s has no row: say what it can hand out of what the gateway keeps, and what decides it", op)
		}
	}
	for _, op := range slices.Sorted(maps.Keys(known)) {
		if !have[op] {
			t.Errorf("%s has a row and doesn't exist", op)
		}
	}
}
