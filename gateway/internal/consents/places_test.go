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

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// Every whole-history operation uses the decided pipeline and ordinary kept-answer checks, rather than a separate way out.
func TestEveryLongReadHasItsPlace(t *testing.T) {
	rows := map[string]string{
		"github.repo.activity.list":   "pipeline.run.usable before approval; pipeline.mayHave for kept answers",
		"slack.channel.activity.list": "pipeline.run.usable before approval; pipeline.mayHave for kept answers",
	}
	for _, mf := range manifests.All() {
		m, err := manifest.Decode(mf.JSON)
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range m.Ops {
			if !op.LongRead {
				continue
			}
			if rows[op.ID] == "" {
				t.Errorf("%s has no decided place", op.ID)
			}
			delete(rows, op.ID)
		}
	}
	for op := range rows {
		t.Errorf("%s has a row and is not a long read", op)
	}
}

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
		"approvals.Service.holdService":           "opens the prior private journal only to preserve its origin; never displays content",
		"approvals.Service.Claim":                 "runs the call, whose requests the broker decides",
		"approvals.Service.declineService":        "the existing eligible session denial binds only protocol decline, never displays the question",
		"approvals.Service.serviceDecisionAudit":  "only the person's action, ordinal and digests leave; service words stay sealed",
		"approvals.Service.openServiceCall":       "for the listed execution, persistence and retained-result callers",
		"approvals.Service.ClaimServiceWork":      "only the dead-executor recovery or ended question executor receives the private journal, and redecide rechecks current rights",
		"approvals.Service.ClaimService":          "runs the interrupted call through existing re-decision and the broker's exact continuation checks",
		"approvals.Service.claimServiceIn":        "private state for that executor, never handed to a requester",
		"approvals.Service.EndServiceCallIn":      "opens only to preserve the origin while sealing the terminal result",
		"approvals.Service.StoredServiceResult":   "only Results.Look loads this requester-only value and applies its current policy and consent checks",
		"approvals.Service.SaveServiceCall":       "opens only to keep the prior origin while committing the next private journal version",
		"approvals.Service.releaseServiceCall":    "reseals the same private journal and origin for recovery; never delivers content",
		"approvals.Service.open":                  "for its callers, which are here",
		"approvals.Service.openService":           "for the listed service-question callers, never a public content reader",
		"approvals.Service.openQuestion":          "for the listed human-view, statement and decision callers",
		"approvals.Service.openServiceQuestion":   "for the listed callers that decide the question or recheck its held call",
		"approvals.Service.serviceView":           "look calls shown before this eligible person's view, then questionVisible checks the content profile",
		"approvals.Service.prepareServiceRecord":  "Statement and ClientStatement check eligibility and openForTouch before binding the selection",
		"approvals.Service.serviceDecisionRecord": "approveOne, approveUpstream and clientStatement bind this nonce before their existing decision checks",
		"content.Service.open":                    "the same",
		"content.Service.release":                 "for Execute and Release, which decide",
		"content.Service.ViewPreview":             "approvals.Service.shown asks for it only after it has decided",
		"events.openGapEvent":                     "kelso's own event, without content",
		"files.Handles.Open":                      "what a link fetches; the broker decides each request of it",

		"files.Stages.Facts":     "the caller's own upload",
		"files.stageReader.next": "the same",

		"opruntime.reader.openValue":  "a value kelso sealed for itself in something it gives back to the operation",
		"opruntime.runCtx.OpenCursor": "the service's cursor, for its next request",

		"audit.FilePins.Load":              "the checkpoint that the log was last seen at",
		"notify.Service.unseal":            "a person's own destination",
		"tunnelhub.trust.openCA":           "kelso's own keys",
		"managed.ConnectSessions.Create":   "management ownership is checked; only the new session's metadata is returned",
		"managed.ConnectSessions.Get":      "management ownership is checked; account metadata appears only after accepted completion",
		"managed.ConnectSessions.Cancel":   "the same workspace ownership check; no service content is returned",
		"managed.ConnectSessions.Complete": "the same, with the session's browser code and accepted person",
		"managed.ConnectSessions.openPart": "private sign-in protocol state; its caller checks the session and no service content is delivered",
		"upstream.Service.open":            "the identity provider's secret",
	}
	found := map[string]map[string]bool{}
	eachFunction(t, func(fn string, mentions map[string]bool, body ast.Node) {
		if opens(fn, body) {
			found[fn] = mentions
		}
	})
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

// Every function of the gateway that seals something to keep it, or holds a call with its preview, says what that came by, by the
// name given here, or has a reason why no service holds it. Without that nobody could ask later whether somebody withdrew. The
// kept results and the withheld values take it as an argument.
func TestEveryPlaceThatKeepsContentSaysWhatItCameBy(t *testing.T) {
	says := map[string]string{
		"approvals.Service.Hold":               "Origin",
		"approvals.Service.holdService":        "Origin",
		"approvals.Service.claimServiceIn":     "Origin",
		"approvals.Service.ClaimServiceWork":   "Origin",
		"approvals.Service.SaveServiceCall":    "Origin",
		"approvals.Service.releaseServiceCall": "Origin",
		"approvals.Service.EndServiceCallIn":   "origin",
		"pipeline.run.holdService":             "origin",
		"browsers.Service.hold":                "Origin",
		"content.Service.Put":                  "origin",
		"content.Service.Request":              "originOf",
		"events.Queue.insertEvent":             "Source",
		"pipeline.run.hold":                    "origin",
		"pipeline.run.mcp1to6":                 "origin",
		"pipeline.run.raw1to6":                 "origin",
		"twoperson.Service.hold":               "Origin",
	}
	nothing := map[string]string{
		"audit.FilePins.Save":                   "the checkpoint that the log was last seen at",
		"files.Handles.Seal":                    "what a link fetches; the broker decides each request of it",
		"files.Stages.Create":                   "the caller's own upload",
		"approvals.Service.insertServiceAnswer": "the person's own selection, bound to the exact question and statement nonce",
		"files.Stages.fill":                     "the same",
		"notify.Service.seal":                   "a person's own destination",
		"opruntime.runCtx.SealCursor":           "the service's cursor, for its next request",
		"opruntime.reader.sealValue":            "a value for the operation itself",
		"tunnelhub.trust.createCA":              "kelso's own keys",
		"upstream.Service.seal":                 "the identity provider's secret",
		"managed.ConnectSessions.Create":        "private return address and product state, not service content",
		"managed.ConnectSessions.change":        "private sign-in protocol state; account data stays private until accepted completion",
		"managed.ConnectSessions.sealPart":      "private sign-in protocol metadata; only accepted completion publishes account identity",
	}
	found := map[string]bool{}
	eachFunction(t, func(fn string, mentions map[string]bool, body ast.Node) {
		keeps := false
		ast.Inspect(body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				switch name := types.ExprString(n.Fun); {
				case name == "aead.SealWithKey", name == "s.sealService", name == "s.seal" && !strings.HasPrefix(fn, "notify.") && !strings.HasPrefix(fn, "upstream."):
					keeps = true
				}
			case *ast.CompositeLit:
				keeps = keeps || n.Type != nil && types.ExprString(n.Type) == "core.HoldRequest"
			}
			return true
		})
		if fn == "approvals.Service.seal" || fn == "approvals.Service.sealService" || fn == "content.Service.seal" {
			keeps = false // their callers are here instead
		}
		if !keeps {
			return
		}
		found[fn] = true
		by, ok := says[fn]
		switch {
		case ok && !mentions[by]:
			t.Errorf("%s doesn't say what it came by: it no longer mentions %s", fn, by)
		case !ok && nothing[fn] == "":
			t.Errorf("%s keeps something and has no row", fn)
		}
	})
	for _, rows := range []map[string]string{says, nothing} {
		for _, fn := range slices.Sorted(maps.Keys(rows)) {
			if !found[fn] {
				t.Errorf("%s has a row and keeps nothing", fn)
			}
		}
	}
}

// Somebody may have withdrawn since the statement was made, so each way to record a yes asks again (docs/design/40 Where it is
// decided). Every function that records a decision has a row: it asks, or this says why it needn't.
func TestEveryYesAsksForTheConsent(t *testing.T) {
	const asks = ""
	rows := map[string]string{
		"approvals.Service.approveOne":      asks,
		"approvals.Service.approveUpstream": asks,
		"approvals.Service.clientDecideTx":  asks,

		"approvals.Service.deny":              "a no always counts",
		"approvals.Service.insertDecision":    "for its callers, which are here",
		"approvals.Service.insertDecisionVia": "the same",
	}
	found := map[string]bool{}
	eachFunction(t, func(fn string, mentions map[string]bool, body ast.Node) {
		records := false
		ast.Inspect(body, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				switch types.ExprString(c.Fun) {
				case "s.insertDecision", "s.insertDecisionVia", "q.ApprovalInsertDecision":
					records = true
				}
			}
			return true
		})
		if !records {
			return
		}
		found[fn] = true
		switch why, ok := rows[fn]; {
		case !ok:
			t.Errorf("%s records a decision and has no row", fn)
		case why == asks && !mentions["approvable"]:
			t.Errorf("%s records a yes and doesn't ask: it doesn't mention approvable", fn)
		}
	})
	for _, fn := range slices.Sorted(maps.Keys(rows)) {
		if !found[fn] {
			t.Errorf("%s has a row and records no decision", fn)
		}
	}
}

// Where a rule of the service's provider (docs/design/09 Provider rules) decides too who gets what the gateway keeps, the consent
// is asked first: without it nothing that the rule asks for helps. Every function that asks for the consent has a row here: either
// the rule comes after it, or this says why it isn't asked. A new one fails until it has a row.
func TestTheConsentIsAskedBeforeTheProvidersRule(t *testing.T) {
	const both = ""
	rows := map[string]string{
		"content.Service.Execute":      both,
		"content.Service.Release":      both,
		"content.Service.Request":      both,
		"events.Watches.Deliverable":   both,
		"pipeline.Pipeline.mayHave":    both,
		"pipeline.Pipeline.runService": "checks the retained prefix before resuming; the runtime and broker enforce current provider rules before every continuation or subsequent request",

		"approvals.Service.List":      "what an approval shows doesn't ask by which way it came (09, Not built yet)",
		"approvals.Service.shown":     "the same",
		"approvals.approvable":        "the same; what is allowed then runs, and each request is decided",
		"approvals.Service.withdrawn": "it only ends a question whose agreement is gone, and hands out nothing; the broker asks the rule when an answer is sent",
		"audit.withholding.view":      "the log shows names and targets, and nothing says by which way they came",
		"events.Watches.permitted":    "for Deliverable, which asks the rule",
		"pipeline.Results.Look":       "a released value: content.Service.Execute asked when it was released, minutes before",
	}
	asks := []string{"consents.Kept", "known.Kept", "p.cfg.Consents.Kept", "s.kept", "s.permitted"}
	found := map[string]bool{}
	eachFunction(t, func(fn string, _ map[string]bool, body ast.Node) {
		var consent, rule token.Pos
		ast.Inspect(body, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			name := types.ExprString(c.Fun)
			if slices.Contains(asks, name) && consent == 0 {
				consent = c.Pos()
			}
			if (strings.HasSuffix(name, ".Forbids") || name == "s.byRule") && rule == 0 {
				rule = c.Pos()
			}
			return true
		})
		if consent == 0 {
			return
		}
		found[fn] = true
		switch why, ok := rows[fn]; {
		case !ok:
			t.Errorf("%s asks for the consent and has no row: does a provider's rule decide there too?", fn)
		case why == both && rule < consent:
			t.Errorf("%s doesn't ask a provider's rule after the consent", fn)
		case why != both && rule != 0:
			t.Errorf("%s asks a provider's rule, and its row says that it doesn't", fn)
		}
	})
	for _, fn := range slices.Sorted(maps.Keys(rows)) {
		if !found[fn] {
			t.Errorf("%s has a row and doesn't ask for the consent", fn)
		}
	}
}

// An opener in a variable of a package, and a caller of an opener that has its row, need a row too.
func TestTheTableSeesEveryOpener(t *testing.T) {
	for src, want := range map[string]string{
		"var peek = func() { aead.OpenWithKey(k, ct, aad) }":                          "content.peek",
		"var all = map[string]any{`a`: func() { aead.OpenWithKey(k, ct, aad) }}":      "content.all",
		"func (s *Service) Peek() { s.open(ctx, q, wsp, w) }":                         "content.Service.Peek",
		"func (s *Service) Close() { s.seal(ctx, q, wsp, w) }\nvar open = `s.open()`": "",
	} {
		file, err := parser.ParseFile(token.NewFileSet(), "x.go", "package content\n"+src, 0)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		functionsOf(file, "content", func(fn string, _ map[string]bool, body ast.Node) {
			if opens(fn, body) {
				got += fn
			}
		})
		if got != want {
			t.Errorf("%s: found %q, want %q", src, got, want)
		}
	}
}

// eachFunction calls f with every function of the gateway's packages, as package.Receiver.name, and the names it mentions. A
// package's variable with its value counts as one.
func eachFunction(t *testing.T, f func(fn string, mentions map[string]bool, body ast.Node)) {
	t.Helper()
	fset := token.NewFileSet()
	const root = ".."
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && d.Name() == "fakes" {
			return fs.SkipDir // for tests
		}
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		pkg, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		functionsOf(file, filepath.ToSlash(pkg), f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func functionsOf(file *ast.File, pkg string, f func(fn string, mentions map[string]bool, body ast.Node)) {
	call := func(name string, body ast.Node) {
		mentions := map[string]bool{}
		ast.Inspect(body, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				mentions[id.Name] = true
			}
			return true
		})
		f(pkg+"."+name, mentions, body)
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			name := d.Name.Name
			if d.Recv != nil {
				name = strings.TrimPrefix(types.ExprString(d.Recv.List[0].Type), "*") + "." + name
			}
			call(name, d)
		case *ast.GenDecl:
			for _, s := range d.Specs {
				if v, ok := s.(*ast.ValueSpec); ok && len(v.Values) > 0 {
					call(v.Names[0].Name, v)
				}
			}
		}
	}
}

// opens reports whether fn opens something sealed, by a helper of its package too, or makes an approval's view with its preview.
func opens(fn string, body ast.Node) (found bool) {
	ast.Inspect(body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := c.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "OpenWithKey":
			found = found || types.ExprString(sel.X) == "aead"
		case "open", "openService", "openQuestion", "openServiceQuestion", "openServiceCall":
			found = found || strings.HasPrefix(fn, "content.") || strings.HasPrefix(fn, "approvals.")
		case "view": // record.view(decisions, withPreview)
			found = found || len(c.Args) == 2 && types.ExprString(c.Args[1]) != "false"
		}
		return true
	})
	return found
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
		{"a withheld value: content.Service.Request and Execute", "requestContentRelease kelso_content_release"},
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
		{"profile metadata and management without service content", "getBrowserProfileSignIn beginBrowserProfileSignIn endBrowserProfileSignIn listBrowserProfiles getBrowserProfile getBrowserProfileUncertain createBrowserProfile updateBrowserProfile deleteBrowserProfile releaseBrowserProfile"},
		{"the person directly opens their exclusive browser viewer; current login, profile management and control are checked at admission, each lease and input; no service content is kept", "openBrowserProfileViewer"},
		{"the agent's own browser session, its state and its address, which the gateway doesn't keep",
			"openBrowserSession getBrowserSession getBrowserSessionAddress closeBrowserSession"},
		{"connections, their state, abilities and their sign-in", "listConnections getConnection createConnection prepareConnectionConfirmation " +
			"openConnectionConfirmationHandOff getConnectionConfirmationHandOff adoptConnection renameConnection getConnectionRefresh refreshConnection " +
			"prepareConnectionRefreshConfirmation checkConnection listConnectionHealth getConnectionHealth disableConnection narrowConnectionCeiling " +
			"removeConnection getSealTarget putConnectionCredential beginConnectionOAuth getConnectionOAuthFlow getConnectionMembers putConnectionMembers " +
			"getConnectionConfirmation completeConnectionConfirmation"},
		{"policies, permissions and settings", "getPersonalPolicy putPersonalPolicy followWorkspacePolicy listPolicyVersions createPolicyVersion " +
			"checkPolicy draftPolicyRule policyCoverage getActivePolicy getPolicyVersion activatePolicyVersion getPermissions putPermissions " +
			"previewPermissions listChangeSets proposeChangeSet getChangeSet confirmChangeSet denyChangeSet narrowChangeSet undoChangeSet getSetupMode " +
			"openSetupMode extendSetupMode endSetupMode getWorkspaceSettings updateWorkspaceSettings getConfirmationSettings putConfirmationSettings " +
			"getAccessLimits putAccessLimits previewAccessLimits getAgentLimits putAgentLimits getTeamSettings putTeamSettings explainPolicy testPolicy"},
		{"brokers and browser hosts", "createBrowserHostToken approveBrowserHost getBrowserHost listBrowserHosts pauseBrowserHost resumeBrowserHost withdrawBrowserHost giveUpBrowserHost listBrokerGroups createBrokerGroup updateBrokerGroup createJoinToken listBrokers getBroker approveBroker revokeBroker renameBroker " +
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
		{"the agents of the workspace, what they may use and the rules for them", "listWorkspaceAgents createWorkspaceAgent setWorkspaceAgentConnections " +
			"resetWorkspaceAgentKey endWorkspaceAgent previewAgentRules"},
		{"an agent's ownership offer, connection choice and responsible person, without service content",
			"offerAgent withdrawAgentOffer listAgentOffers acceptAgentOffer declineAgentOffer setWorkspaceAgentResponsible"},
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
