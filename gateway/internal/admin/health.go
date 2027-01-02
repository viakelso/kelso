package admin

import (
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// The connections' health view (22 Screens: Connections, Health): per connection, what the gateway already knows
// about whether it works (the broker's last identity probe, the broker's tunnel, the connection's activity: the last
// call that worked and the last that failed, a rate limit, how the credential was set; its watches' sources), and
// for each problem one fix the owner can act on. It reads only: nothing is probed and nothing is written.

// Credential sources (connection_activity.credential_source).
const (
	credentialPasted = "pasted"
	credentialOAuth  = "oauth"
)

// recordCredential notes how the default slot's credential was set through the gateway (source: credentialPasted
// or credentialOAuth; "" for a check, which keeps the one recorded) and by whom, the expiry the broker reported and the
// scopes the service granted. run is the broker's run that answered. Other slots (a stream token, the OAuth
// app) aren't the credential the health view describes. A failure is logged, not returned: the credential is stored at
// the broker either way.
func (a *Admin) recordCredential(ctx context.Context, con, slot, source string, by core.PrincipalID, run int64, r *brokerv1.CredentialResult) {
	if slot != brokerlocal.SlotDefault {
		return
	}
	var exp *time.Time
	if e := r.GetExpiresAtUnix(); e > 0 {
		t := time.Unix(e, 0).UTC()
		exp = &t
	}
	ctx, cancel := audit.Outlive(ctx) // the broker has it
	defer cancel()
	if err := a.tx(ctx, func(q *store.Queries) error {
		if err := q.ConnectionSetScopes(ctx, store.ConnectionSetScopesParams{Scopes: brokerlocal.ScopesOf(r.GetScopes(), r.GetNoScopes()),
			Run: run, Revision: r.GetRevision(), Now: a.now(), WorkspaceID: string(a.cfg.Workspace), ID: con}); err != nil {
			return err
		}
		return q.ConnectionActivityCredential(ctx, store.ConnectionActivityCredentialParams{WorkspaceID: string(a.cfg.Workspace), ConnectionID: con,
			Source: source, ExpiresAt: exp, SetBy: string(by)})
	}); err != nil {
		a.cfg.Log.Error("record the connection's credential", "connection", con, "code", string(kelso.CodeOf(err)))
	}
}

// ListConnectionHealth reports every visible connection that isn't removed, by label, its words in the request's
// locale.
func (a *Admin) ListConnectionHealth(ctx context.Context, req gen.ListConnectionHealthRequestObject) (gen.ListConnectionHealthResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	var rows []store.Connection
	var v viewer
	managed := a.managed(ctx, string(a.cfg.Workspace))
	var hs healthSources
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		if v, err = a.viewerOf(ctx, q, p, nil); err != nil {
			return err
		}
		if rows, err = q.ConnectionList(ctx, string(a.cfg.Workspace)); err != nil {
			return internal(err)
		}
		hs, err = a.healthSources(ctx, q, a.cfg.Workspace, managed)
		return err
	}); err != nil {
		return nil, err
	}
	if hs.agents, err = a.agentRules(ctx, rows...); err != nil {
		return nil, err
	}
	now := a.now()
	out := gen.ListConnectionHealth200JSONResponse{Items: []gen.ConnectionHealthReport{}, GeneratedAt: now}
	for _, c := range rows {
		if !v.sees(c) {
			continue
		}
		in := hs.input(a, c, now)
		in.holders = a.heldElsewhere(ctx, p, c)
		if req.Params.Locale != nil {
			in.locale = *req.Params.Locale
		}
		out.Items = append(out.Items, report(in))
	}
	return out, nil
}

// GetConnectionHealth reports one visible connection.
func (a *Admin) GetConnectionHealth(ctx context.Context, req gen.GetConnectionHealthRequestObject) (gen.GetConnectionHealthResponseObject, error) {
	p, c, err := a.visibleConnection(ctx, req.Connection)
	if err != nil {
		return nil, err
	}
	managed := a.managed(ctx, string(a.cfg.Workspace))
	var hs healthSources
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		hs, err = a.healthSources(ctx, q, a.cfg.Workspace, managed, c)
		return err
	}); err != nil {
		return nil, err
	}
	if hs.agents, err = a.agentRules(ctx, c); err != nil {
		return nil, err
	}
	in := hs.input(a, c, a.now())
	in.holders = a.heldElsewhere(ctx, p, c)
	if req.Params.Locale != nil {
		in.locale = *req.Params.Locale
	}
	return gen.GetConnectionHealth200JSONResponse(report(in)), nil
}

// healthSources is what the reports read besides the connection rows: for every connection of the workspace at once,
// or for one.
type healthSources struct {
	activity map[string]store.ConnectionActivity
	watches  map[string]store.ConnectionWatchSummaryRow
	brokers  map[string]store.Broker
	online   map[core.BrokerID]bool
	usage    []store.MCPUsageSinceRow // today's and yesterday's of every connection (health_usage.go)
	// sharedPerson is the workspace's shared_person_accounts setting (14 Shared and personal connections).
	sharedPerson bool
	managed      bool                                    // an app manages the workspace
	agents       map[core.ConnectionID]catalog.AgentRule // agents.go, read apart from the rest
}

// maxHealthBrokers bounds the brokers read; a workspace has a handful.
const maxHealthBrokers = 1000

// healthSources reads the sources of the report of every connection of in, or of those named. managed is what Admin.managed
// says of in, asked before q's transaction: the answer may need one of its own.
func (a *Admin) healthSources(ctx context.Context, q *store.Queries, in core.WorkspaceID, managed bool, of ...store.Connection) (healthSources, error) {
	wsp := string(in)
	hs := healthSources{activity: map[string]store.ConnectionActivity{}, watches: map[string]store.ConnectionWatchSummaryRow{},
		brokers: map[string]store.Broker{}, online: map[core.BrokerID]bool{}, managed: managed}
	var cons, brokers []string
	for _, c := range of {
		cons = append(cons, c.ID)
		if c.BrokerID != nil && !slices.Contains(brokers, *c.BrokerID) {
			brokers = append(brokers, *c.BrokerID)
		}
	}
	acts, err := q.ConnectionActivityList(ctx, wsp, cons)
	if err != nil {
		return hs, internal(err)
	}
	for _, x := range acts {
		hs.activity[x.ConnectionID] = x
	}
	ws, err := q.ConnectionWatchSummary(ctx, wsp, cons)
	if err != nil {
		return hs, internal(err)
	}
	for _, x := range ws {
		hs.watches[x.ConnectionID] = x
	}
	var bs []store.Broker
	if len(of) == 0 {
		if bs, err = q.BrokerList(ctx, wsp, "", nil, maxHealthBrokers); err != nil {
			return hs, internal(err)
		}
	}
	for _, id := range brokers {
		b, err := q.BrokerGet(ctx, wsp, id)
		if err != nil {
			return hs, internal(err)
		}
		bs = append(bs, b...)
	}
	for _, b := range bs {
		hs.brokers[b.ID] = b
	}
	for _, id := range a.cfg.Hub.Connected(in) {
		hs.online[id] = true
	}
	// A limit's day may still be yesterday's here.
	if hs.usage, err = q.MCPUsageSince(ctx, wsp, a.now().AddDate(0, 0, -1).Format(time.DateOnly)); err != nil {
		return hs, internal(err)
	}
	if hs.sharedPerson, err = a.sharedPersonAllowed(ctx, q, in); err != nil {
		return hs, err
	}
	return hs, nil
}

// healthInput is everything one report is computed from; report is a pure function of it.
type healthInput struct {
	conn     store.Connection
	activity *store.ConnectionActivity
	watches  *store.ConnectionWatchSummaryRow
	broker   *store.Broker
	online   bool
	refused  string // why the gateway refuses the broker, which isn't online
	// personShared: the catalog refuses the connection as a shared one holding a person's token
	// (catalog.PersonShared).
	personShared bool
	// kindUnknown: the account's kind isn't known (not probed yet), which personShared counts as a person.
	kindUnknown bool
	oauth       bool   // the connector has an oauth2 variant: a sign-in can replace the credential
	token       bool   // the connector has a token variant: a pasted token can
	holders     string // after a check refused with account_pinned_elsewhere: who holds the account, as the caller may know it
	managed     bool   // an app manages the workspace: the OAuth app is its broker pool's host's
	// mcpSlot is the slot of a sign-in for the service's MCP servers that isn't the connection's own, "" without one, and mcpStored
	// when its credential was stored, zero while that isn't known.
	mcpSlot   string
	mcpStored time.Time
	mcpOwnApp bool // it is made with an OAuth app of its own
	mcpOnly   bool // the broker holds a credential for the MCP server only, none for the service itself
	// help is the connector's setup guide troubleshooting entry by cause (its OAuth variants' entries, the first
	// for a cause): what a refused renewal means at this service and how to fix it there, in English and other
	// locales.
	help  map[string]manifests.GuideTrouble
	usage []gen.ConnectionHealthUsage // of the servers with a daily limit
	// agents is what a rule of the service's provider about AI agents means here, nil without one.
	agents *catalog.AgentRule
	now    time.Time
	// locale is the language of the summaries and fix labels (a language tag; "" is English).
	locale string
}

// hostsApp reports whether a refusal is about the OAuth app of the pool's host, which nobody in the workspace can enter. An MCP
// server's sign-in has a client of its own, and a pasted credential has none.
func (in healthInput) hostsApp(refusal string) bool {
	if !in.managed || in.mcpOnly {
		return false
	}
	return refusal == grant.RefusalOAuthClientRejected ||
		refusal == grant.RefusalCredentialMoved && in.activity != nil && in.activity.CredentialSource == credentialOAuth
}

// tellHost has a connection's page say the same of the host's OAuth app as the report does.
func (in healthInput) tellHost(v *gen.Connection) {
	if v.HealthCode != nil && in.hostsApp(*v.HealthCode) {
		v.HealthCode = ptr(httpapi.ReasonHostApp)
	}
}

// HostsApp reports whether a connection's own sign-in was made with an OAuth app of its broker pool's host. It only chooses a
// text, so an error counts as no.
func (a *Admin) HostsApp(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) bool {
	if !a.managed(ctx, string(wsp)) {
		return false
	}
	var acts []store.ConnectionActivity
	err := a.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
		acts, err = q.ConnectionActivityList(ctx, string(wsp), []string{string(con)})
		return err
	})
	return err == nil && len(acts) == 1 && acts[0].CredentialSource == credentialOAuth
}

func (hs healthSources) input(a *Admin, c store.Connection, now time.Time) healthInput {
	in := healthInput{conn: c, now: now, personShared: a.personShared(c, hs.sharedPerson), managed: hs.managed}
	if _, kind := a.kindOf(c); kind == "" {
		in.kindUnknown = true
	}
	if x, ok := hs.activity[c.ID]; ok {
		in.activity = &x
	}
	if x, ok := hs.agents[core.ConnectionID(c.ID)]; ok {
		in.agents = &x
	}
	if x, ok := hs.watches[c.ID]; ok {
		in.watches = &x
	}
	if c.BrokerID != nil {
		if b, ok := hs.brokers[*c.BrokerID]; ok {
			in.broker = &b
		}
		if in.online = hs.online[core.BrokerID(*c.BrokerID)]; !in.online {
			in.refused = a.cfg.Hub.Refused(core.WorkspaceID(c.WorkspaceID), core.BrokerID(*c.BrokerID))
		}
		if mcp := a.ownMCPSlot(c); mcp != "" {
			mgmt, _ := a.cfg.Hub.Management(core.WorkspaceID(c.WorkspaceID), core.BrokerID(*c.BrokerID))
			holds := func(slot string) bool {
				return slices.ContainsFunc(mgmt.Credentials[c.ID], func(s tunnelhub.CredentialSlot) bool { return s.Slot == slot })
			}
			in.mcpOnly = holds(mcp) && !holds(brokerlocal.SlotDefault)
			in.mcpSlot, in.mcpOwnApp = mcp, a.ownMCPApp(c)
			for _, s := range mgmt.Credentials[c.ID] {
				if s.Slot == mcp {
					in.mcpStored = s.StoredAt
				}
			}
		}
	}
	if m, ok := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor)); ok {
		for _, v := range m.Auth.Variants {
			if v.Kind == manifest.AuthOAuth2 {
				in.oauth = true
			} else {
				in.token = true
			}
		}
		in.usage = usageOf(m.MCP, c, hs.usage, now)
	}
	if in.oauth {
		in.help = guideHelp(c.Connector)
	}
	return in
}

// renewalRefusals are the broker's refusals of a call or a check whose OAuth credential the service wouldn't renew
// (a refused refresh: grant.RefusalOAuthRefreshRejected, or the app's client: RefusalOAuthClientRejected).
var renewalRefusals = []string{grant.RefusalOAuthRefreshRejected, grant.RefusalOAuthClientRejected}

// guideHelp returns the connector's setup guide troubleshooting entries for renewalRefusals, by cause (the report
// takes each one's text in its locale).
func guideHelp(connector string) map[string]manifests.GuideTrouble {
	g, err := manifests.Setup(connector)
	if err != nil {
		return nil
	}
	out := map[string]manifests.GuideTrouble{}
	for _, gv := range g.Variants {
		for _, tr := range gv.Troubleshooting {
			if _, seen := out[tr.When]; !seen && slices.Contains(renewalRefusals, tr.When) {
				out[tr.When] = tr
			}
		}
	}
	return out
}

// benignErrors are failures that say nothing about the connection: the caller's input, an item that doesn't exist,
// a filter that withheld content. The view shows them as the last error but raises no issue.
var benignErrors = []gen.ErrorCode{
	gen.ErrorCode(problem.InvalidInput), gen.ErrorCode(problem.NotFound), gen.ErrorCode(problem.Conflict),
	gen.ErrorCode(problem.CursorInvalid), gen.ErrorCode(problem.TargetUnresolved), gen.ErrorCode(problem.WithheldByFilter),
	gen.ErrorCode(problem.FileTooLarge), gen.ErrorCode(problem.FileTypeRefused), gen.ErrorCode(problem.FileExternal),
	gen.ErrorCode(problem.FileNotInTarget), gen.ErrorCode(problem.FileChanged),
	gen.ErrorCode(problem.UseNotPermitted), gen.ErrorCode(problem.ProviderRule), // others may still use it
}

// report computes one connection's health report.
func report(in healthInput) gen.ConnectionHealthReport {
	c := in.conn
	t := healthText(in.locale)
	r := gen.ConnectionHealthReport{Connection: c.ID, Label: c.Label, Connector: c.Connector,
		Status: gen.ConnectionStatus(c.Status), Issues: []gen.ConnectionHealthIssue{},
		Probe:      gen.ConnectionHealthProbe{Health: gen.ConnectionHealthProbeHealth(c.Health)},
		Credential: gen.ConnectionHealthCredential{Source: gen.ConnectionHealthCredentialSourceUnknown, State: gen.ConnectionHealthCredentialStateUnknown, AccountLabel: displayLine(c.AccountLabel)},
		Broker:     gen.ConnectionHealthBroker{Online: in.online, Refused: nonEmpty(in.refused)},
	}
	if c.HealthCheckedAt != nil {
		r.Probe.CheckedAt = ptr(c.HealthCheckedAt.UTC())
	}
	if c.HealthCode != "" && c.Health != "ok" {
		r.Probe.Code = ptr(c.HealthCode)
	}
	if b := in.broker; b != nil {
		r.Broker.Id, r.Broker.Name = ptr(b.ID), ptr(b.Name)
		if b.LastSeen != nil {
			r.Broker.LastSeen = ptr(b.LastSeen.UTC())
		}
	} else if c.BrokerID != nil {
		r.Broker.Id = ptr(*c.BrokerID)
	}
	act := in.activity
	if act != nil {
		switch act.CredentialSource {
		case credentialPasted:
			r.Credential.Source = gen.ConnectionHealthCredentialSourcePasted
		case credentialOAuth:
			r.Credential.Source = gen.ConnectionHealthCredentialSourceOauth
		}
		if act.CredentialExpiresAt != nil {
			r.Credential.ExpiresAt = ptr(act.CredentialExpiresAt.UTC())
		}
		if act.LastOkAt != nil {
			r.Calls.LastOkAt = ptr(act.LastOkAt.UTC())
		}
		if act.LastErrorAt != nil && act.LastErrorCode != "" {
			r.Calls.LastError = &gen.ConnectionCallError{At: act.LastErrorAt.UTC(), Code: gen.ErrorCode(act.LastErrorCode),
				Detail: nonEmpty(act.LastErrorDetail), Refusal: nonEmpty(act.LastErrorRefusal), Op: nonEmpty(act.LastErrorOp),
				Call: nonEmpty(act.LastErrorCall)}
		}
		if act.RateLimitedUntil != nil && act.RateLimitedUntil.After(in.now) {
			r.Calls.RateLimitedUntil = ptr(act.RateLimitedUntil.UTC())
		}
	}
	r.Watches = watchesOf(in.watches)

	if c.Status == "pending" || c.Status == "disabled" {
		r.State = gen.ConnectionHealthReportStateInactive
		if c.Status == "pending" {
			r.State = gen.ConnectionHealthReportStateAttention
			r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodePending, gen.Warning,
				t.pending,
				gen.ConnectionHealthFixActionAdopt, t.adopt, ""))
		} else {
			r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeDisabled, gen.Info,
				t.disabled,
				gen.ConnectionHealthFixActionEnable, t.enable, "kelso-broker connection enable "+c.ID))
		}
		return r
	}

	// The broker.
	switch {
	case c.BrokerID == nil:
		r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeBrokerUnassigned, gen.Error,
			t.unassigned,
			gen.ConnectionHealthFixActionBrokerOnline, t.startBroker, "kelso-broker status"))
	case in.refused != "":
		r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeBrokerOffline, gen.Error,
			t.refused(in.refused),
			gen.ConnectionHealthFixActionBrokerOnline, t.endRefusal, "kelso-broker status"))
	case !in.online:
		r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeBrokerOffline, gen.Error,
			t.offline,
			gen.ConnectionHealthFixActionBrokerOnline, t.checkBroker, "kelso-broker status"))
	}

	// A person's token on a shared connection: every call and watch delivery is refused until an admin acts.
	// An account of unknown kind counts as a person until a probe says it is a bot: Check now probes it.
	switch {
	case in.personShared && in.kindUnknown:
		r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodePersonTokenShared, gen.Error,
			t.kindUnknownShared, gen.ConnectionHealthFixActionCheckNow, t.checkNow, "kelso connections check "+in.conn.Label))
	case in.personShared:
		r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodePersonTokenShared, gen.Error,
			t.personShared, gen.ConnectionHealthFixActionWorkspaceSetting, t.ownOrAllow, ""))
	}

	// The credential: the probe's verdict, then the calls' when they are newer.
	credFix, credLabel := credentialFix(in, r.Credential.Source, t)
	credCmd := ""
	if credFix == gen.ConnectionHealthFixActionRepaste {
		credCmd = "kelso connections credential " + c.Label + " --rotate"
	}
	// The newest evidence wins. A call that worked after the probe overrides the probe's failure; a probe that
	// passed after a failed call (a new sign-in, Check now) overrides the call's. goodAt is the latest sign that the
	// credential works: a successful call, or a passing probe.
	lastOK := timeOr(act, func(x *store.ConnectionActivity) *time.Time { return x.LastOkAt })
	probeAt := c.HealthCheckedAt
	goodAt := lastOK
	if c.Health == "ok" && probeAt != nil && (goodAt == nil || probeAt.After(*goodAt)) {
		goodAt = probeAt
	}
	probeFailed := c.Health == "failing" && (lastOK == nil || (probeAt != nil && probeAt.After(*lastOK)))
	lastErr := r.Calls.LastError
	errAfterOK := lastErr != nil && (lastOK == nil || lastErr.At.After(*lastOK))
	errAfterGood := lastErr != nil && (goodAt == nil || lastErr.At.After(*goodAt))
	// The last call failed for the sign-in of the MCP servers: an issue of its own, which the checks of the connection's own sign-in
	// say nothing about.
	tools := toolSignInIssue(in, lastErr, errAfterOK, t)
	if tools != nil {
		r.Issues = append(r.Issues, *tools)
		errAfterOK, errAfterGood = false, false
	}
	authRejected := errAfterGood && lastErr.Code == gen.ErrorCode(problem.UpstreamError) && lastErr.Detail != nil &&
		*lastErr.Detail == "auth_invalid"
	// A renewal the service refused, by the check's refusal or the newest call's.
	renewal := ""
	switch {
	case probeFailed && slices.Contains(renewalRefusals, c.HealthCode):
		renewal = c.HealthCode
	case errAfterGood && lastErr.Refusal != nil && slices.Contains(renewalRefusals, *lastErr.Refusal):
		renewal = *lastErr.Refusal
	}
	// A pasted credential whose connection went to another server since. A sign-in is never one: there it is the app's
	// secret that its renewal needs.
	moved := probeFailed && c.HealthCode == grant.RefusalCredentialMoved ||
		errAfterGood && lastErr.Refusal != nil && *lastErr.Refusal == grant.RefusalCredentialMoved
	switch {
	case probeFailed && in.hostsApp(c.HealthCode),
		errAfterGood && lastErr.Detail != nil && strings.HasSuffix(*lastErr.Detail, core.HostAppText): // the runtime knows what the call used
		r.Credential.State = gen.ConnectionHealthCredentialStateRejected
		r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeCredentialRejected, gen.Error,
			t.hostApp, gen.ConnectionHealthFixActionNone, t.askHost(c.Connector), ""))
	case moved:
		r.Credential.State = gen.ConnectionHealthCredentialStateRejected
		label, cmd := t.enterAgain, "kelso connections credential "+c.Label+" --rotate"
		if r.Credential.Source == gen.ConnectionHealthCredentialSourceOauth {
			label, cmd = t.giveSecret, "kelso oauth-app setup "+c.Connector+" --connection "+c.ID
		}
		r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeCredentialRejected, gen.Error,
			t.moved, gen.ConnectionHealthFixActionRepaste, label, cmd))
	case renewal == grant.RefusalOAuthRefreshRejected:
		r.Credential.State = gen.ConnectionHealthCredentialStateRejected
		is := issue(gen.ConnectionHealthIssueCodeSignInExpired, gen.Error,
			t.signInExpired,
			gen.ConnectionHealthFixActionReauth, t.signInAgain, "kelso connections oauth "+c.Label)
		is.Help = nonEmpty(in.help[renewal].TextIn(policy.Locale(in.locale)))
		r.Issues = append(r.Issues, is)
	case renewal == grant.RefusalOAuthClientRejected:
		r.Credential.State = gen.ConnectionHealthCredentialStateRejected
		is := issue(gen.ConnectionHealthIssueCodeCredentialRejected, gen.Error,
			t.clientRejected,
			gen.ConnectionHealthFixActionRepaste, t.giveSecret, "kelso oauth-app setup "+c.Connector+" --connection "+c.ID)
		is.Help = nonEmpty(in.help[renewal].TextIn(policy.Locale(in.locale)))
		r.Issues = append(r.Issues, is)
	case probeFailed && c.HealthCode == grant.RefusalChangeRequired,
		c.AccountID == nil && c.Health == "unknown" && lastOK == nil:
		r.Credential.State = gen.ConnectionHealthCredentialStateMissing
		fix, cmd := gen.ConnectionHealthFixActionAddCredential, "kelso connections credential "+c.Label
		if !in.token && in.oauth {
			fix, cmd = gen.ConnectionHealthFixActionReauth, ""
		}
		severity, text := gen.Error, t.missing
		if in.mcpOnly { // the MCP server's tools work without it
			severity, text = gen.Warning, t.mcpOnly
		}
		r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeCredentialMissing, severity,
			text, fix, t.addCredential, cmd))
	case probeFailed && c.HealthCode == grant.RefusalAccountMismatch:
		r.Credential.State = gen.ConnectionHealthCredentialStateRejected
		r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeAccountMismatch, gen.Error,
			t.mismatch,
			credFix, t.forPinned(credLabel), credCmd))
	case probeFailed && c.HealthCode == grant.RefusalAccountPinnedElsewhere:
		is := issue(gen.ConnectionHealthIssueCodeAccountMismatch, gen.Error, t.heldElsewhere,
			gen.ConnectionHealthFixActionNone, t.freeAccount, "")
		is.Help = nonEmpty(in.holders)
		r.Issues = append(r.Issues, is)
	case probeFailed && c.HealthCode == grant.RefusalAccountRenamed:
		r.Credential.State = gen.ConnectionHealthCredentialStateRejected
		r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeAccountMismatch, gen.Error, t.renamed,
			credFix, credLabel, credCmd))
	case probeFailed && c.HealthCode == grant.RefusalAccountProbeFailed, authRejected:
		r.Credential.State = gen.ConnectionHealthCredentialStateRejected
		r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeCredentialRejected, gen.Error,
			t.rejected, credFix, credLabel, credCmd))
	case goodAt != nil || c.Health == "ok":
		r.Credential.State = gen.ConnectionHealthCredentialStateOk
	case c.AccountID != nil && c.Health == "unknown":
		r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeUnchecked, gen.Info,
			t.unchecked,
			gen.ConnectionHealthFixActionCheckNow, t.checkNow, "kelso connections check "+c.Label))
	}

	// The last failed call, when no later call worked and the credential issue above doesn't already explain it. A
	// failure that says the connection doesn't work (calls_failing) also clears once a later probe passed: that is
	// what its Check now fix does. A refusal (policy, floor, ceiling) clears only with a call that worked.
	if errAfterOK && !authRejected && !moved && renewal == "" {
		if is, ok := callIssue(c, *lastErr, r.Calls.RateLimitedUntil != nil, t); ok &&
			(is.Code != gen.ConnectionHealthIssueCodeCallsFailing || errAfterGood) {
			r.Issues = append(r.Issues, is)
		}
	}

	// Watches.
	w := r.Watches
	if w.SourcesFailing > 0 {
		r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeWatchFailing, gen.Warning,
			t.watchFailing(w.SourcesFailing),
			gen.ConnectionHealthFixActionCheckNow, t.checkCredential, "kelso connections check "+c.Label))
	} else {
		// A source the shared app budget slows stays slow until the owner asks for less: it doesn't recover on its own.
		shared := 0
		if in.watches != nil {
			shared = int(in.watches.SourcesBudgetShared)
		}
		if shared > 0 {
			others := 0
			if w.BudgetSharedConnections != nil && *w.BudgetSharedConnections > 1 {
				others = *w.BudgetSharedConnections - 1
			}
			r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeWatchBudgetShared, gen.Warning,
				t.budgetShared(shared, others),
				gen.ConnectionHealthFixActionLoosenWatches, t.loosen,
				"kelso watches list"))
		}
		if n := w.SourcesDegraded - shared; n > 0 {
			r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeWatchDegraded, gen.Info,
				t.watchDegraded(n),
				gen.ConnectionHealthFixActionWait, t.nothingToDo, ""))
		}
	}
	if w.PausedByPolicy > 0 {
		r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeWatchesPausedByPolicy, gen.Warning,
			t.pausedByPolicy(w.PausedByPolicy),
			gen.ConnectionHealthFixActionPolicyRule, t.allowReadOp, "kelso policy show"))
	}

	if in.agents != nil && lacksAgentSignIn(*in.agents) && !in.managed {
		// Once the rule holds, the calls that it stops say so themselves, and who has no agents shouldn't be warned for good.
		severity := gen.Warning
		if in.agents.InForce {
			severity = gen.Info
		}
		is := issue(gen.ConnectionHealthIssueCodeAgentSignInMissing, severity,
			t.agentSignIn(in.agents.Rule.Provider, in.agents.Rule.Since(), in.agents.InForce),
			gen.ConnectionHealthFixActionAddCredential, t.signInForAgents, "kelso connections show "+c.Label)
		is.Help = ptr(agentNextStep(*in.agents, core.ToolSignIn{Label: c.Label}, configOf(c), false))
		r.Issues = append(r.Issues, is)
	}

	if len(in.usage) > 0 {
		r.Usage = &in.usage
		if u := fullest(in.usage); nearLimit(u) {
			r.Issues = append(r.Issues, issue(gen.ConnectionHealthIssueCodeDailyLimitNear, gen.Warning,
				t.dailyLimit(u.Server, usedByAll(u), u.Limit), gen.ConnectionHealthFixActionWait, t.untilDayEnds(u.ResetsAt), ""))
		}
	}

	slices.SortStableFunc(r.Issues, func(x, y gen.ConnectionHealthIssue) int { return rank(x.Severity) - rank(y.Severity) })
	switch {
	case slices.ContainsFunc(r.Issues, func(i gen.ConnectionHealthIssue) bool { return i.Severity == gen.Error }):
		r.State = gen.ConnectionHealthReportStateFailing
	case slices.ContainsFunc(r.Issues, func(i gen.ConnectionHealthIssue) bool { return i.Severity == gen.Warning }):
		r.State = gen.ConnectionHealthReportStateAttention
	case r.Credential.State == gen.ConnectionHealthCredentialStateOk:
		r.State = gen.ConnectionHealthReportStateOk
	default:
		r.State = gen.ConnectionHealthReportStateUnknown
	}
	return r
}

// changesHelp reports whether opening connection c for changes can let op through: the command leaves the ceiling's list of
// actions as it is.
func changesHelp(c store.Connection, op string) bool {
	stored := apiCeiling(c.StoredCeiling)
	if stored == nil || op == "" || slices.Contains([]string{manifest.OpHTTPRaw, manifest.OpGraphQLRaw, manifest.ToolOp}, op) {
		return true
	}
	return brokerlocal.OpsAllow(stored.Ops, op)
}

// callIssue is the issue a failed call raises, if any (false for benignErrors).
func callIssue(c store.Connection, e gen.ConnectionCallError, limited bool, t *healthWords) (gen.ConnectionHealthIssue, bool) {
	op := ""
	if e.Op != nil {
		op, _, _ = strings.Cut(*e.Op, "@")
	}
	refusal := ""
	if e.Refusal != nil {
		refusal = *e.Refusal
	}
	switch {
	case e.Code == gen.ErrorCode(problem.PolicyDenied):
		cmd := ""
		if op != "" {
			cmd = "kelso policy explain --connection " + c.Label + " --op " + op
		}
		return issue(gen.ConnectionHealthIssueCodePolicyDenied, gen.Warning,
			t.policyDenied(op),
			gen.ConnectionHealthFixActionPolicyRule, t.addRule, cmd), true
	case e.Code == gen.ErrorCode(problem.FloorDenied):
		return issue(gen.ConnectionHealthIssueCodeFloorDenied, gen.Warning,
			t.floorDenied(op),
			gen.ConnectionHealthFixActionNone, t.nothingOnConnection, ""), true
	case e.Code == gen.ErrorCode(problem.TaintDenied):
		return issue(gen.ConnectionHealthIssueCodeTaintDenied, gen.Warning,
			t.taintDenied(op),
			gen.ConnectionHealthFixActionNone, t.newSession, ""), true
	case refusal == grant.RefusalCeilingDenied:
		cmd := allowChangesCommand(c.ID)
		if !changesHelp(c, op) {
			cmd = ceilingFileCommand(c.ID)
		}
		return issue(gen.ConnectionHealthIssueCodeCeilingDenied, gen.Warning,
			t.ceilingDenied(op),
			gen.ConnectionHealthFixActionWidenCeiling, t.widenCeiling, cmd), true
	case e.Code == gen.ErrorCode(problem.RateLimited) && e.Detail != nil && *e.Detail == tunnelhub.InflightLimitDetail:
		if !limited {
			return gen.ConnectionHealthIssue{}, false
		}
		return issue(gen.ConnectionHealthIssueCodeRateLimited, gen.Warning,
			t.inflight,
			gen.ConnectionHealthFixActionWait, t.waitInflight, ""), true
	case e.Code == gen.ErrorCode(problem.RateLimited) && e.Detail != nil && *e.Detail == tunnelhub.ResponseMemoryDetail:
		return gen.ConnectionHealthIssue{}, false // the gateway's, not the connection's
	case e.Code == gen.ErrorCode(problem.RateLimited) || refusal == grant.RefusalRateLimited:
		if !limited {
			return gen.ConnectionHealthIssue{}, false // the limit has passed
		}
		return issue(gen.ConnectionHealthIssueCodeRateLimited, gen.Warning,
			t.rateLimited,
			gen.ConnectionHealthFixActionWait, t.waitRetry, ""), true
	case e.Code == gen.ErrorCode(problem.BrokerUnavailable):
		return issue(gen.ConnectionHealthIssueCodeCallsFailing, gen.Warning,
			t.brokerUnreachable(op),
			gen.ConnectionHealthFixActionBrokerOnline, t.checkBroker, "kelso-broker status"), true
	case slices.Contains(benignErrors, e.Code):
		return gen.ConnectionHealthIssue{}, false
	}
	return issue(gen.ConnectionHealthIssueCodeCallsFailing, gen.Warning,
		t.callFailed(op, string(e.Code), refusal),
		gen.ConnectionHealthFixActionCheckNow, t.checkCredential, "kelso connections check "+c.Label), true
}

// toolSignInIssue is the issue of a last call that failed because the sign-in for the service's MCP servers doesn't work, nil for any
// other. One that can't be renewed stays so until another is stored, whatever the API answers; a refused one may work again once
// the app is set right at the service. afterOK: no call worked since.
func toolSignInIssue(in healthInput, last *gen.ConnectionCallError, afterOK bool, t *healthWords) *gen.ConnectionHealthIssue {
	if last == nil || last.Refusal == nil || last.Detail == nil {
		return nil
	}
	slot := brokerlocal.SlotDefault
	if in.mcpSlot != "" && strings.Contains(*last.Detail, core.InSlot(in.mcpSlot)) {
		slot = in.mcpSlot
	} else if !strings.Contains(*last.Detail, core.InSlot(slot)) {
		return nil
	}
	sign := core.ToolSignIn{Label: in.conn.Label, Slot: slot, OwnApp: slot == manifest.MCPSignIn && in.mcpOwnApp, Hosted: in.managed}
	if in.agents != nil {
		sign.Rule = in.agents.Rule
	}
	said := sign.Broken(*last.Refusal)
	renewed := slot != brokerlocal.SlotDefault && in.mcpStored.After(last.At)
	if said == "" || renewed || !afterOK && (*last.Refusal == grant.RefusalUpstreamError || in.mcpStored.IsZero()) {
		return nil
	}
	var is gen.ConnectionHealthIssue
	switch *last.Refusal {
	case grant.RefusalOAuthRefreshRejected:
		is = issue(gen.ConnectionHealthIssueCodeSignInExpired, gen.Error, t.toolSignInExpired, gen.ConnectionHealthFixActionReauth, t.signInAgain, sign.SignInCommand())
	case grant.RefusalOAuthClientRejected:
		cmd := sign.AppCommand()
		if !sign.OwnApp {
			cmd = sign.SignInCommand()
		}
		is = issue(gen.ConnectionHealthIssueCodeCredentialRejected, gen.Error, t.toolClientRejected, gen.ConnectionHealthFixActionRepaste, t.giveSecret, cmd)
	default:
		if sign.Hosted {
			is = issue(gen.ConnectionHealthIssueCodeCredentialRejected, gen.Error, t.toolSignInRefused, gen.ConnectionHealthFixActionNone, t.askHost(in.conn.Connector), "")
			break
		}
		is = issue(gen.ConnectionHealthIssueCodeCredentialRejected, gen.Error, t.toolSignInRefused, gen.ConnectionHealthFixActionReauth, t.signInAgain, sign.SignInCommand())
	}
	is.Help = ptr(strings.ToUpper(said[:1]) + said[1:] + ".")
	return &is
}

// credentialFix is how to replace a refused credential: the way it was set when known, else what the connector
// offers (a sign-in first: it needs no secret pasted).
func credentialFix(in healthInput, source gen.ConnectionHealthCredentialSource, t *healthWords) (gen.ConnectionHealthFixAction, string) {
	switch {
	case source == gen.ConnectionHealthCredentialSourceOauth || (source != gen.ConnectionHealthCredentialSourcePasted && in.oauth):
		return gen.ConnectionHealthFixActionReauth, t.signInAgain
	default:
		return gen.ConnectionHealthFixActionRepaste, t.pasteNew
	}
}

func watchesOf(s *store.ConnectionWatchSummaryRow) gen.ConnectionHealthWatches {
	if s == nil {
		return gen.ConnectionHealthWatches{}
	}
	w := gen.ConnectionHealthWatches{Active: int(s.WatchesActive), Paused: int(s.WatchesPaused),
		PausedByPolicy: int(s.WatchesPausedPolicy), SourcesActive: int(s.SourcesActive),
		SourcesDegraded: int(s.SourcesDegraded), SourcesFailing: int(s.SourcesFailing), Reason: nonEmpty(s.StateReason)}
	if n := int(s.BudgetSharedConnections); n > 1 {
		w.BudgetSharedConnections = &n
	}
	if t := unixTime(s.LastEventUnix); t != nil {
		w.LastEventAt = t
	}
	if t := unixTime(s.FailingSinceUnix); t != nil {
		w.FailingSince = t
	}
	return w
}

func unixTime(s float64) *time.Time {
	if s <= 0 || math.IsNaN(s) || math.IsInf(s, 0) {
		return nil
	}
	sec, frac := math.Modf(s)
	t := time.Unix(int64(sec), int64(frac*1e9)).UTC()
	return &t
}

func issue(code gen.ConnectionHealthIssueCode, sev gen.ConnectionHealthIssueSeverity, summary string,
	action gen.ConnectionHealthFixAction, label, command string) gen.ConnectionHealthIssue {
	return gen.ConnectionHealthIssue{Code: code, Severity: sev, Summary: summary,
		Fix: gen.ConnectionHealthFix{Action: action, Label: label, Command: nonEmpty(command)}}
}

func rank(s gen.ConnectionHealthIssueSeverity) int {
	switch s {
	case gen.Error:
		return 0
	case gen.Warning:
		return 1
	}
	return 2
}

func timeOr[T any](x *T, f func(*T) *time.Time) *time.Time {
	if x == nil {
		return nil
	}
	return f(x)
}

func onOp(op string) string {
	if op == "" {
		return ""
	}
	return " (" + op + ")"
}

func suffix(refusal string) string {
	if refusal == "" {
		return ""
	}
	return ": " + refusal
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
