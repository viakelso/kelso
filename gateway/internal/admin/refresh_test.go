package admin_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// earlierVersion is one no major of a connector here ever has as its current version.
const earlierVersion = "0.9.0"

// aged makes connection id look created under an older connector version whose fence lacked the Confluence
// roots: at the broker and at the gateway.
func (w *confirmWorld) aged(id string) {
	w.t.Helper()
	w.broker.mu.Lock()
	rec := w.broker.records[id]
	fence := map[string][]brokerlocal.FenceEntry{}
	for k, es := range rec.Fence {
		fence[k] = slices.DeleteFunc(slices.Clone(es), func(e brokerlocal.FenceEntry) bool {
			return strings.HasPrefix(e.PathPrefix, "/wiki/")
		})
	}
	rec.Fence = fence
	w.broker.records[id] = rec
	w.broker.mu.Unlock()
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		w.t.Fatal(err)
	}
	w.q(func(q *store.Queries) error {
		if err := routing.Reported(w.ctx, q, w.wsp, w.broker.brk, rec, obj, time.Now()); err != nil {
			return err
		}
		return q.ConnectionSetConnectorVersion(w.ctx, earlierVersion, time.Now(), string(w.wsp), id)
	})
}

func (w *confirmWorld) refreshPlan(id string) gen.ConnectionRefreshPlan {
	w.t.Helper()
	res, err := w.admin.GetConnectionRefresh(w.as(), gen.GetConnectionRefreshRequestObject{Connection: id})
	if err != nil {
		w.t.Fatal(err)
	}
	return gen.ConnectionRefreshPlan(res.(gen.GetConnectionRefresh200JSONResponse))
}

// refresh refreshes id as planned now: with a step-up, the current plan's digest; with a confirmation, none.
func (w *confirmWorld) refresh(id string, cf *gen.ConnectionConfirmationProof) (gen.Connection, error) {
	if cf != nil {
		return w.refreshAs(id, &gen.ConnectionRefresh{Confirmation: cf})
	}
	res, err := w.admin.GetConnectionRefresh(w.as(), gen.GetConnectionRefreshRequestObject{Connection: id})
	if err != nil {
		return gen.Connection{}, err
	}
	plan := res.(gen.GetConnectionRefresh200JSONResponse).Plan
	return w.refreshAs(id, &gen.ConnectionRefresh{Plan: &plan})
}

// refreshAs refreshes id with body as sent.
func (w *confirmWorld) refreshAs(id string, body *gen.ConnectionRefresh) (gen.Connection, error) {
	res, err := w.admin.RefreshConnection(w.as(), gen.RefreshConnectionRequestObject{Connection: id, Body: body})
	if err != nil {
		return gen.Connection{}, err
	}
	return gen.Connection(res.(gen.RefreshConnection200JSONResponse)), nil
}

// A connection created before its connector's fence grew gets the current fence in place: same id and label.
func TestRefreshConnection(t *testing.T) {
	w := newConfirmWorld(t)
	c, err := w.createJira(jiraBody("jira", cloudHost))
	if err != nil {
		t.Fatal(err)
	}
	w.aged(c.Id)
	wiki := "https://" + cloudHost + "/wiki/rest/api/"

	pl := w.refreshPlan(c.Id)
	if pl.UpToDate || !slices.Contains(pl.Added, wiki) || len(pl.Removed) != 0 || pl.Confirmation ||
		pl.FromVersion == nil || *pl.FromVersion != earlierVersion || pl.Label != "jira" || !slices.Contains(pl.Fence, wiki) {
		t.Fatalf("plan %+v", pl)
	}
	if g := w.get(c.Id); g.Fence != nil && slices.Contains(*g.Fence, wiki) {
		t.Fatal("the plan changed the connection")
	}

	// Only an owner refreshes.
	adminCtx := core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: w.owner, Kind: ids.KindUser, Roles: []string{"admin"}, Scopes: roleScopes("admin"),
		Chain: core.Chain{IDs: []core.PrincipalID{w.owner}}})
	if _, err := w.admin.RefreshConnection(adminCtx, gen.RefreshConnectionRequestObject{Connection: c.Id}); kelso.CodeOf(err) != problem.LevelRequired {
		t.Fatalf("refresh as an admin: %v", err)
	}
	// A remote-mode broker takes no confirmation.
	if _, err := w.refresh(c.Id, &gen.ConnectionConfirmationProof{Statement: "AA"}); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("a confirmation for a remote broker: %v", err)
	}

	got, err := w.refresh(c.Id, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Id != c.Id || got.Label != "jira" || got.Fence == nil || !slices.Contains(*got.Fence, wiki) {
		t.Fatalf("refreshed %+v", got)
	}
	if rec := w.broker.records[c.Id]; !hasPrefix(rec, "/wiki/rest/api/") {
		t.Fatal("the broker's record wasn't refreshed")
	}
	if n := len(w.broker.refreshes); n != 1 || w.broker.refreshes[0].GetConnectionId() != c.Id {
		t.Fatalf("%d refreshes reached the broker", n)
	}
	entries := w.audit.Entries()
	last := entries[len(entries)-1]
	if last.Event != "connection.refreshed" || last.Fields["from_version"] != earlierVersion || last.Fields["connection"] != c.Id {
		t.Fatalf("audit %+v", last)
	}
	if pl := w.refreshPlan(c.Id); !pl.UpToDate || pl.FromVersion == nil || *pl.FromVersion != pl.ToVersion || pl.SignInAgain {
		t.Fatalf("plan after the refresh %+v", pl)
	}
	// An up-to-date connection is refreshed without a change at the broker.
	if _, err := w.refresh(c.Id, nil); err != nil || len(w.broker.refreshes) != 1 {
		t.Fatalf("again: %v, %d proposals", err, len(w.broker.refreshes))
	}
}

// A connection whose record has the current defaults but whose connector version kelso didn't record (one older than
// the version column) is up to date: no earlier version, no new sign-in, and nothing for the broker. One recorded under
// an earlier version is not, even with the same record: its scopes may differ.
func TestRefreshPlanUnrecordedVersion(t *testing.T) {
	w := newConfirmWorld(t)
	c, err := w.createJira(jiraBody("jira", cloudHost))
	if err != nil {
		t.Fatal(err)
	}
	setVersion := func(v string) {
		w.q(func(q *store.Queries) error {
			return q.ConnectionSetConnectorVersion(w.ctx, v, time.Now(), string(w.wsp), c.Id)
		})
	}
	setVersion("")
	if pl := w.refreshPlan(c.Id); !pl.UpToDate || pl.FromVersion != nil || pl.SignInAgain {
		t.Fatalf("plan %+v", pl)
	}
	if _, err := w.refresh(c.Id, nil); err != nil || len(w.broker.refreshes) != 0 {
		t.Fatalf("refresh: %v, %d proposals", err, len(w.broker.refreshes))
	}
	if pl := w.refreshPlan(c.Id); !pl.UpToDate || pl.FromVersion == nil || *pl.FromVersion != pl.ToVersion {
		t.Fatalf("plan after the refresh notes the version %+v", pl)
	}
	setVersion(earlierVersion)
	if pl := w.refreshPlan(c.Id); pl.UpToDate || len(pl.Added) != 0 || len(pl.Removed) != 0 || len(pl.SlotsAdded) != 0 ||
		len(pl.SlotsRemoved) != 0 {
		t.Fatalf("plan from an earlier version %+v", pl)
	}
}

// A broker in confirmed mode refreshes with the owner's confirmation of the exact record; local mode not at all.
func TestRefreshConnectionModes(t *testing.T) {
	w := newConfirmWorld(t)
	c, err := w.createJira(jiraBody("jira", cloudHost))
	if err != nil {
		t.Fatal(err)
	}
	w.aged(c.Id)

	w.broker.mgmt = tunnelhub.Management{Mode: brokerlocal.ModeLocal}
	if _, err := w.refresh(c.Id, nil); refusal(err) != brokerlocal.CodeModeLocal || !strings.Contains(err.Error(), "connection upgrade") {
		t.Fatalf("local mode: %v", err)
	}

	w.broker.mgmt = tunnelhub.Management{Mode: brokerlocal.ModeConfirmed}
	if !w.refreshPlan(c.Id).Confirmation {
		t.Fatal("the plan doesn't ask for a confirmation")
	}
	if _, err := w.refresh(c.Id, nil); refusal(err) != brokerlocal.CodeConfirmationRequired {
		t.Fatalf("confirmed mode without a confirmation: %v", err)
	}
	res, err := w.admin.PrepareConnectionRefreshConfirmation(w.as(), gen.PrepareConnectionRefreshConfirmationRequestObject{Connection: c.Id})
	if err != nil {
		t.Fatal(err)
	}
	cc := gen.ConnectionConfirmation(res.(gen.PrepareConnectionRefreshConfirmation200JSONResponse))
	st, _ := base64.RawURLEncoding.DecodeString(cc.Statement)
	stmt, err := brokerlocal.DecodeStatement(st)
	if err != nil || stmt.Label != "jira" || stmt.Brk != string(w.broker.brk) || cc.ConnectionId != c.Id {
		t.Fatalf("statement %+v, %v", stmt, err)
	}
	// A confirmation of another record (a new connection) is refused before the broker.
	cw, cst := w.prepare(jiraBody("jira-2", serverHost))
	wrong := &gen.ConnectionConfirmationProof{Statement: cw.Statement, Credential: credential(w.key.Assert(brokerlocal.ConfirmationChallenge(cst)))}
	if _, err := w.refresh(c.Id, wrong); refusal(err) != brokerlocal.CodeConfirmationInvalid || len(w.broker.refreshes) != 0 {
		t.Fatalf("another record's confirmation: %v", err)
	}
	proof := &gen.ConnectionConfirmationProof{Statement: cc.Statement, Credential: credential(w.key.Assert(brokerlocal.ConfirmationChallenge(st)))}
	got, err := w.refresh(c.Id, proof)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(*got.Fence, "https://"+cloudHost+"/wiki/rest/api/") {
		t.Fatalf("refreshed %+v", got.Fence)
	}
	p := w.broker.refreshes[len(w.broker.refreshes)-1]
	if len(p.GetStatement()) == 0 || len(p.GetEvidence()) == 0 {
		t.Fatal("the proposal carries no confirmation")
	}
	last := w.audit.Entries()[len(w.audit.Entries())-1]
	if last.Event != "connection.refreshed" || last.Fields["confirmed_with"] != brokerlocal.Fingerprint(w.key.COSEKey()) {
		t.Fatalf("audit %+v", last)
	}
}

func hasPrefix(rec brokerlocal.ConnectionRecord, prefix string) bool {
	for _, es := range rec.Fence {
		if slices.ContainsFunc(es, func(e brokerlocal.FenceEntry) bool { return e.PathPrefix == prefix }) {
			return true
		}
	}
	return false
}

// dropSlot makes connection id look created under a connector version without credential slot slot (and its fence),
// at the broker and at the gateway.
func (w *confirmWorld) dropSlot(id, slot string) {
	w.t.Helper()
	w.broker.mu.Lock()
	rec := w.broker.records[id]
	w.broker.mu.Unlock()
	rec.Fence = maps.Clone(rec.Fence)
	delete(rec.Fence, slot)
	rec.Slots = slices.DeleteFunc(slices.Clone(rec.Slots), func(s string) bool { return s == slot })
	w.setRecord(id, rec)
}

// setRecord makes rec connection id's record at the broker and at the gateway.
func (w *confirmWorld) setRecord(id string, rec brokerlocal.ConnectionRecord) {
	w.t.Helper()
	w.broker.mu.Lock()
	w.broker.records[id] = rec
	w.broker.mu.Unlock()
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		w.t.Fatal(err)
	}
	w.q(func(q *store.Queries) error {
		return routing.Reported(w.ctx, q, w.wsp, w.broker.brk, rec, obj, time.Now())
	})
}

// refreshDetails is what the step-up screen of a refresh of id shows, beyond its summary, for body.
func (w *confirmWorld) refreshDetails(id, body string) ([]string, error) {
	ctx := w.as()
	p, _ := core.PrincipalFrom(ctx)
	return w.admin.RefreshStepUpDetails(ctx, p, core.StepUpRequest{Workspace: string(w.wsp), Method: "POST",
		Route: "/v1/admin/connections/{connection}/refresh", Params: map[string]string{"connection": id}, Body: json.RawMessage(body)})
}

func planBody(plan string) string {
	b, _ := json.Marshal(map[string]string{"plan": plan})
	return string(b)
}

// mentions reports whether some line names every one of words.
func mentions(lines []string, words ...string) bool {
	return slices.ContainsFunc(lines, func(l string) bool {
		for _, x := range words {
			if !strings.Contains(l, x) {
				return false
			}
		}
		return true
	})
}

// What a passkey signs for a refresh names every widening of the plan it is bound to, from the same diff the CLI shows:
// each URL a credential slot is newly sent to (with the slot), each new slot, the version moved to and the scopes a new
// sign-in asks for; a slot dropped and a URL no longer reached are listed too.
func TestRefreshStepUpStatement(t *testing.T) {
	w := newConfirmWorld(t)
	c, err := w.createJira(jiraBody("jira", cloudHost))
	if err != nil {
		t.Fatal(err)
	}
	rec := w.broker.records[c.Id]
	if len(rec.Slots) < 2 {
		t.Fatalf("the test wants a connector with two credential slots: %v", rec.Slots)
	}
	gone := rec.Slots[len(rec.Slots)-1]
	var goneURLs []string
	for _, e := range rec.Fence[gone] {
		goneURLs = append(goneURLs, "https://"+e.Host+e.PathPrefix)
	}
	w.aged(c.Id)
	w.dropSlot(c.Id, gone)

	pl := w.refreshPlan(c.Id)
	if pl.UpToDate || len(pl.Added) == 0 || !slices.Contains(pl.SlotsAdded, gone) || pl.Plan == "" {
		t.Fatalf("plan %+v", pl)
	}
	lines, err := w.refreshDetails(c.Id, planBody(pl.Plan))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s", strings.Join(lines, "\n"))
	if !mentions(lines, "atlassian", earlierVersion, pl.ToVersion) {
		t.Fatalf("no version line: %q", lines)
	}
	for _, u := range pl.Added {
		if !mentions(lines, "+", u) {
			t.Fatalf("the widening to %s isn't shown: %q", u, lines)
		}
	}
	for _, u := range goneURLs {
		if !mentions(lines, "+", strconv.Quote(gone), u) {
			t.Fatalf("the new slot %s's %s isn't shown with its slot: %q", gone, u, lines)
		}
	}
	if mentions(lines, "must be entered again") { // new paths and an empty slot only, no new server
		t.Fatalf("asks for a credential again: %q", lines)
	}
	if !mentions(lines, "new credential slot", strconv.Quote(gone)) {
		t.Fatalf("the new slot isn't shown: %q", lines)
	}
	if pl.SignInAgain && pl.Scopes != nil {
		for _, sc := range *pl.Scopes {
			if !mentions(lines, strconv.Quote(sc)) {
				t.Fatalf("scope %s isn't shown: %q", sc, lines)
			}
		}
	}

	// A server the default slot didn't have ends the use of a pasted token there: the screen says so and names it.
	old := w.broker.records[c.Id]
	old.Fence = maps.Clone(old.Fence)
	old.Fence["default"] = slices.DeleteFunc(slices.Clone(old.Fence["default"]), func(e brokerlocal.FenceEntry) bool { return e.Host == "mcp.atlassian.com" })
	w.setRecord(c.Id, old)
	pl = w.refreshPlan(c.Id)
	if lines, err = w.refreshDetails(c.Id, planBody(pl.Plan)); err != nil ||
		!mentions(lines, strconv.Quote("default"), "must be entered again", "https://mcp.atlassian.com") {
		t.Fatalf("a new server: %q, %v", lines, err)
	}

	// Bound to the plan: another digest, or none, gets no screen at all.
	if _, err := w.refreshDetails(c.Id, planBody("AAAA")); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("a stale plan: %v", err)
	}
	if _, err := w.refreshDetails(c.Id, `{}`); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("no plan: %v", err)
	}
	// Any other route gets none from here.
	ctx := w.as()
	p, _ := core.PrincipalFrom(ctx)
	if got, err := w.admin.RefreshStepUpDetails(ctx, p, core.StepUpRequest{Method: "POST",
		Route: "/v1/admin/connections/{connection}/remove", Params: map[string]string{"connection": c.Id}}); got != nil || err != nil {
		t.Fatalf("another route: %q, %v", got, err)
	}

	// Up to date: the screen says the refresh records the version only.
	if _, err := w.refresh(c.Id, nil); err != nil {
		t.Fatal(err)
	}
	pl = w.refreshPlan(c.Id)
	lines, err = w.refreshDetails(c.Id, planBody(pl.Plan))
	if err != nil || !mentions(lines, "changes nothing") {
		t.Fatalf("up to date: %q, %v", lines, err)
	}
}

// A refresh with a step-up applies only the plan it names, so what the passkey confirmed is what the broker gets: a
// plan that changed since (another record now, a newer connector) or none is refused before the broker.
func TestRefreshBindsPlan(t *testing.T) {
	w := newConfirmWorld(t)
	c, err := w.createJira(jiraBody("jira", cloudHost))
	if err != nil {
		t.Fatal(err)
	}
	w.aged(c.Id)
	before := w.refreshPlan(c.Id)
	w.dropSlot(c.Id, w.broker.records[c.Id].Slots[0])
	after := w.refreshPlan(c.Id)
	if before.Plan == after.Plan {
		t.Fatal("two plans share a digest")
	}
	if again := w.refreshPlan(c.Id); again.Plan != after.Plan {
		t.Fatal("the digest of one plan changes")
	}
	if _, err := w.refreshAs(c.Id, &gen.ConnectionRefresh{Plan: &before.Plan}); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("a stale plan: %v", err)
	}
	if _, err := w.refreshAs(c.Id, nil); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("no plan: %v", err)
	}
	if n := len(w.broker.refreshes); n != 0 {
		t.Fatalf("%d refreshes reached the broker", n)
	}
	if _, err := w.refreshAs(c.Id, &gen.ConnectionRefresh{Plan: &after.Plan}); err != nil {
		t.Fatal(err)
	}
	if n := len(w.broker.refreshes); n != 1 {
		t.Fatalf("%d refreshes reached the broker", n)
	}
}

// A change the broker made is recorded also when the admin's browser went away as the broker answered, and one whose
// answer never came is audited with an unknown outcome: the broker may have made it.
func TestBrokerChangesAreAuditedWhateverTheCallerSees(t *testing.T) {
	ceiling := gen.Ceiling{Access: gen.CeilingAccessRead, Ops: []string{"*"}, Raw: gen.CeilingRawDeny, Mcp: gen.CeilingMcpDeny}
	for _, c := range []struct {
		event string
		run   func(w *confirmWorld, ctx context.Context, con gen.Connection)
	}{
		{"connection.refreshed", func(w *confirmWorld, ctx context.Context, con gen.Connection) {
			plan := w.refreshPlan(con.Id).Plan
			_, _ = w.admin.RefreshConnection(ctx, gen.RefreshConnectionRequestObject{Connection: con.Id, Body: &gen.ConnectionRefresh{Plan: &plan}})
		}},
		{"connection.created", func(w *confirmWorld, ctx context.Context, _ gen.Connection) {
			_, _ = w.admin.CreateConnection(ctx, gen.CreateConnectionRequestObject{Body: jiraBody("second", "other.atlassian.net")})
		}},
		{"connection.ceiling_narrowed", func(w *confirmWorld, ctx context.Context, con gen.Connection) {
			next := *con.StoredCeiling
			next.Ops = []string{"jira.issue.get"}
			_, _ = w.admin.NarrowConnectionCeiling(ctx, gen.NarrowConnectionCeilingRequestObject{Connection: con.Id, Body: &next})
		}},
		{"broker.settings_narrowed", func(w *confirmWorld, ctx context.Context, _ gen.Connection) {
			_, _ = w.admin.NarrowBrokerSettings(ctx, gen.NarrowBrokerSettingsRequestObject{Broker: string(w.broker.brk),
				Body: &gen.BrokerSettings{CreationCap: ceiling, MaxInflight: 4}})
		}},
	} {
		for _, lost := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s lost=%v", c.event, lost), func(t *testing.T) {
				w := newConfirmWorld(t)
				con, err := w.createJira(jiraBody("jira", cloudHost))
				if err != nil {
					t.Fatal(err)
				}
				w.aged(con.Id)
				before := len(w.audit.Entries())
				ctx, leave := context.WithCancel(w.as())
				defer leave()
				w.broker.answered, w.broker.lost = leave, lost
				c.run(w, ctx, con)
				w.broker.answered, w.broker.lost = nil, false
				got := w.audit.Entries()[before:]
				if ctx.Err() == nil || len(got) != 1 || got[0].Event != c.event || (got[0].Fields["outcome"] == "unknown") != lost {
					t.Fatalf("logged %+v", got)
				}
				if c.event == "connection.refreshed" && w.refreshPlan(con.Id).UpToDate == lost {
					t.Fatal("what the gateway holds of the connection doesn't match")
				}
			})
		}
	}
}
