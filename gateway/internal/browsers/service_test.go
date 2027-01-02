package browsers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/pkg/clock"
)

var start = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

func testWorld(t *testing.T) *world {
	t.Parallel()
	return newWorld(t, clock.NewFake(start))
}

func (w *world) count(table string) int {
	w.Helper()
	return storetest.Rows(w.T, w.db, table)
}

// Opening a profile asks a person, also where high-risk actions are allowed in general. Until they approve, nothing is
// queued and nothing wanted.
func TestOpeningAsks(t *testing.T) {
	w := testWorld(t)
	key := w.enrol()
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	r := request("shop")
	r.StartURL = "https://shop.example/" + canary.New("path")
	o, err := w.s().Request(w.ctx, p, r)
	if err != nil {
		t.Fatal(err)
	}
	if o.Approval == nil {
		t.Fatal("it doesn't ask")
	}
	w.isOver(o.Session, stateAsked, "")
	if got := w.wanted(con); got.Number != 1 || got.Want != nil || got.SessionID != nil {
		t.Errorf("before anybody approved: %+v", got)
	}
	if a := o.Approval; !a.Approvers.HumanOnly || a.Approvers.Reviewers || a.Approvers.AllowSelf {
		t.Errorf("who may approve: %+v", a.Approvers)
	}
	seen, err := w.apr.View(w.ctx, w.owner, o.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(seen.Approval.Preview.RiskNotes, openRisk) || !strings.Contains(seen.Approval.Preview.Text, r.StartURL) || !strings.Contains(seen.Approval.Preview.Text, r.Purpose) {
		t.Errorf("the approver sees %+v", seen.Approval.Preview)
	}

	again, err := w.s().Request(w.ctx, p, r)
	if err != nil || again.Session != o.Session || again.Approval.ID != o.Approval.ID || w.count("browser_sessions") != 1 {
		t.Errorf("asked twice: %+v, %v, %d sessions", again, err, w.count("browser_sessions"))
	}

	if err := w.approve(key, o.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if b := w.row(o.Session); b.State != stateWaiting || deref(b.ApprovalID) != string(o.Approval.ID) {
		t.Errorf("approved: %+v", b)
	}
	if got := w.wanted(con); got.Number != 2 || deref(got.SessionID) != o.Session {
		t.Errorf("approved: %+v", got)
	}
	if got, err := w.taint.Current(w.ctx, w.wsp, p.Session); err != nil || got != core.TaintBase {
		t.Errorf("the work session's taint is %q, %v", got, err)
	}
	w.noCanary()
}

// With full access nobody is asked, unless somebody chose that for the profile.
func TestFullAccessOpens(t *testing.T) {
	w := testWorld(t)
	w.profile("bank")
	w.rules(`{version: 1, connections: {bank: {}}, permissions: {shortcut: full-access, services: {bank: {ops: {kelso.browser.open: {permission: ask, categories: [high_risk]}}}}}}`)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	o, err := w.s().Request(w.ctx, p, request("shop"))
	if err != nil || o.Approval != nil {
		t.Fatalf("%+v, %v", o, err)
	}
	if got := w.wanted(con); deref(got.SessionID) != o.Session {
		t.Errorf("wanted: %+v", got)
	}
	if got, err := w.taint.Current(w.ctx, w.wsp, p.Session); err != nil || got != core.TaintBase {
		t.Errorf("the work session's taint is %q, %v", got, err)
	}
	if o, err := w.s().Request(w.ctx, w.agent(w.owner.ID), request("bank")); err != nil || o.Approval == nil {
		t.Errorf("the profile that asks: %+v, %v", o, err)
	}
}

// noCanary checks that nothing of an address got into the logs or the audit log.
func (w *world) noCanary() {
	w.Helper()
	entries, err := json.Marshal(w.audit.Entries())
	if err != nil {
		w.Fatal(err)
	}
	if canary.Contains(entries) || canary.Contains([]byte(w.logs.String())) {
		w.Error("a start address is in the logs")
	}
}

// What was approved is what opens: a session that has changed since doesn't.
func TestAnotherSessionThanTheApproved(t *testing.T) {
	w := testWorld(t)
	key := w.enrol()
	con := w.profile("shop")
	o, err := w.s().Request(w.ctx, w.agent(w.owner.ID), request("shop"))
	if err != nil {
		t.Fatal(err)
	}
	w.exec("UPDATE browser_sessions SET length_s = 14400")
	w.refused(w.approve(key, o.Approval.ID), problem.Conflict)
	w.isOver(o.Session, stateAsked, "")
	if got := w.wanted(con); got.Want != nil {
		t.Errorf("wanted: %s", got.Want)
	}
}

func TestOpeningRefused(t *testing.T) {
	w := testWorld(t)
	w.profile("shop")
	w.rules(allowed, "shop")
	other := w.member("bob")
	mine, err := w.s().CreateProfile(w.ctx, w.owner, Profile{Label: "mine", Host: w.host, Personal: true, Hosts: []string{"a.example"}})
	if err != nil {
		t.Fatal(err)
	}
	agent := w.agent(w.owner.ID)
	secret := canary.New("password")
	for name, c := range map[string]struct {
		with func(*core.Principal, *OpenRequest)
		want problem.Code
	}{
		"no token":          {func(p *core.Principal, _ *OpenRequest) { p.Family = "" }, problem.PolicyDenied},
		"no scope":          {func(p *core.Principal, _ *OpenRequest) { p.Scopes = []string{core.ScopeOpsRead} }, problem.InsufficientScope},
		"another workspace": {func(p *core.Principal, _ *OpenRequest) { p.Workspace = core.WorkspaceID(ids.New(ids.PrefixWorkspace)) }, problem.PolicyDenied},
		"no purpose":        {func(_ *core.Principal, r *OpenRequest) { r.Purpose = " " }, problem.InvalidInput},
		"too short":         {func(_ *core.Principal, r *OpenRequest) { r.Length = time.Second }, problem.InvalidInput},
		"too long":          {func(_ *core.Principal, r *OpenRequest) { r.Length = MaxLength + time.Second }, problem.InvalidInput},
		"a password":        {func(_ *core.Principal, r *OpenRequest) { r.StartURL = "https://me:" + secret + "@shop.example/" }, problem.InvalidInput},
		"a broken address":  {func(_ *core.Principal, r *OpenRequest) { r.StartURL = "https://shop.example/%" + secret }, problem.InvalidInput},
		"a token of kelso's": {func(_ *core.Principal, r *OpenRequest) {
			r.StartURL = "https://shop.example/?t=" + pipeline.KelsoSecretPrefixes[1] + secret
		}, problem.InvalidInput},
		"one in the purpose": {func(_ *core.Principal, r *OpenRequest) { r.Purpose = "use " + pipeline.KelsoSecretPrefixes[0] + secret }, problem.InvalidInput},
		"a file":             {func(_ *core.Principal, r *OpenRequest) { r.StartURL = "file:///etc/passwd" }, problem.InvalidInput},
		"no such profile":    {func(_ *core.Principal, r *OpenRequest) { r.Profile = "none" }, problem.NotFound},
		"somebody else's":    {func(p *core.Principal, r *OpenRequest) { *p, r.Profile = w.agent(other), string(mine) }, problem.NotFound},
		"another's session":  {func(p *core.Principal, _ *OpenRequest) { p.Session = core.SessionID(ids.New(ids.PrefixSession)) }, problem.Unauthenticated},
		"a revoked family":   {func(p *core.Principal, _ *OpenRequest) { *p = w.agent(w.owner.ID); w.revoke(*p) }, problem.NotFound},
		"a narrowed profile": {func(p *core.Principal, _ *OpenRequest) { *p = w.agent(w.owner.ID); w.narrow(p.Family) }, problem.NotFound},
	} {
		p, r := agent, request("shop")
		c.with(&p, &r)
		_, err := w.s().Request(w.ctx, p, r)
		w.refused(err, c.want)
		if err != nil && canary.Contains([]byte(fmt.Sprintf("%v %+v", err, errors.Unwrap(err)))) {
			t.Errorf("%s: the error has the address", name)
		}
		if t.Failed() {
			t.Fatalf("%s", name)
		}
	}
	if n := w.count("browser_sessions") + w.count("approvals"); n != 0 {
		t.Errorf("%d sessions and approvals of refused requests", n)
	}
	w.noCanary()
}

func TestPolicyDeniesOpening(t *testing.T) {
	w := testWorld(t)
	w.profile("shop")
	w.rules(`{version: 1, connections: {shop: {}}, permissions: {shortcut: approve-writes, services: {shop: {ops: {kelso.browser.open: deny}}}}}`)
	_, err := w.s().Request(w.ctx, w.agent(w.owner.ID), request("shop"))
	w.refused(err, problem.PolicyDenied)
	if n := w.count("browser_sessions") + w.count("approvals"); n != 0 {
		t.Errorf("%d sessions and approvals of a refused request", n)
	}
}

// Making a profile doesn't loosen what somebody has denied, whichever of the two comes first.
func TestAProfileLoosensNoDenial(t *testing.T) {
	w := testWorld(t)
	const denied = `{version: 1, connections: {%s}, permissions: {shortcut: read-only}}`
	w.rules(denied, "")
	w.profile("shop")
	agent := w.agent(w.owner.ID)
	_, err := w.s().Request(w.ctx, agent, request("shop"))
	w.refused(err, problem.PolicyDenied)

	made := "shop: {}"
	for i := range 6 {
		label := fmt.Sprintf("shop-%d", i)
		w.rules(`{version: 1, connections: {%s}, permissions: {shortcut: full-access}}`, made)
		v, err := w.policy.Create(w.ctx, w.wsp, w.owner.ID, fmt.Sprintf(denied, made))
		if err != nil {
			t.Fatal(err)
		}
		var both sync.WaitGroup
		both.Go(func() {
			time.Sleep(time.Duration(i) * 2 * time.Millisecond)
			if _, err := w.policy.Activate(w.ctx, w.wsp, v.Version, w.owner.ID, "", true); err != nil {
				t.Error(err)
			}
		})
		both.Go(func() {
			if _, err := w.s().CreateProfile(w.ctx, w.owner, Profile{Label: label, Host: w.host, Hosts: []string{"a.example"}}); err != nil {
				t.Error(err)
			}
		})
		both.Wait()
		_, err = w.s().Request(w.ctx, agent, request(label))
		w.refused(err, problem.PolicyDenied)
		made += ", " + label + ": {}"
	}
}

// Without a work session, nothing would say that the agent has read pages kelso never sees.
func TestOpeningNeedsAWorkSession(t *testing.T) {
	w := testWorld(t)
	w.profile("asks")
	w.profile("allows")
	w.rules(`{version: 1, connections: {asks: {}, allows: {}}, permissions: {shortcut: approve-writes, services: {
	  allows: {ops: {kelso.browser.open: {permission: allow, categories: [high_risk]}}},
	  asks: {ops: {kelso.browser.open: {permission: ask, categories: [high_risk]}}}}}}`)
	p := w.agent(w.owner.ID)
	w.exec("UPDATE token_families SET wsid = NULL")
	p.Session = ""
	if who, err := w.tokens.CheckLineage(w.ctx, w.wsp, p.Family, core.Descriptor{}); err != nil || who.Session != "" {
		t.Fatalf("%+v, %v", who, err) // a token without one is good otherwise
	}
	for _, profile := range []string{"asks", "allows"} {
		_, err := w.s().Request(w.ctx, p, request(profile))
		w.refused(err, problem.PolicyDenied)
	}
	if n := w.count("browser_sessions") + w.count("approvals"); n != 0 {
		t.Errorf("%d sessions and approvals", n)
	}
}

func (w *world) revoke(p core.Principal) {
	w.Helper()
	if err := w.tokens.RevokeFamily(w.ctx, w.wsp, p.Family, "test"); err != nil {
		w.Fatal(err)
	}
}

// narrow leaves a family one connection, which is no profile.
func (w *world) narrow(f core.FamilyID) {
	w.Helper()
	other := storetest.AddConnection(w.T, w.db, string(w.wsp), "other", "")
	if err := w.tokens.NarrowFamily(w.ctx, w.wsp, f, tokens.ConstraintRequest{Connections: []string{other}}, nil); err != nil {
		w.Fatal(err)
	}
}

func (w *world) parent(p core.Principal) core.FamilyID {
	w.Helper()
	return core.FamilyID(storetest.ParentFamily(w.T, w.db, string(p.Family)))
}

// Without asking only for one agent on one profile: for every other one, and on every other profile, it still asks.
func TestAllowedForOneAgent(t *testing.T) {
	w := testWorld(t)
	w.profile("shop")
	w.profile("bank")
	one, other := w.agent(w.owner.ID), w.agent(w.owner.ID)
	w.rules(`{version: 1, connections: {shop: {}, bank: {}},
	  rules: [{id: only-one, match: {connection: [shop], op: {id: [kelso.browser.open]}}, when: 'principal.id != "%s"', outcome: ask}],
	  permissions: {shortcut: full-access, services: {
	    shop: {ops: {kelso.browser.open: {permission: allow, categories: [high_risk]}}},
	    bank: {ops: {kelso.browser.open: {permission: ask, categories: [high_risk]}}}}}}`, one.ID)
	for _, c := range []struct {
		p       core.Principal
		profile string
		asks    bool
	}{{one, "shop", false}, {other, "shop", true}, {one, "bank", true}} {
		o, err := w.s().Request(w.ctx, c.p, request(c.profile))
		if err != nil || (o.Approval != nil) != c.asks {
			t.Errorf("%s on %s: %+v, %v", c.p.ID, c.profile, o, err)
		}
	}
}

func TestCreateProfileRefused(t *testing.T) {
	w := testWorld(t)
	w.profile("shop")
	bob := w.owner
	bob.ID = w.member("bob")
	bob.Roles, bob.Chain = []string{"member"}, core.Chain{IDs: []core.PrincipalID{bob.ID}}
	good := Profile{Label: "new", Host: w.host, Hosts: []string{"a.example"}}
	for name, c := range map[string]struct {
		p    core.Principal
		with func(*Profile)
		want problem.Code
	}{
		"an agent":                {w.agent(w.owner.ID), func(*Profile) {}, problem.PolicyDenied},
		"a member's shared one":   {bob, func(*Profile) {}, problem.PolicyDenied},
		"a taken label":           {w.owner, func(p *Profile) { p.Label = "shop" }, problem.Conflict},
		"no hosts":                {w.owner, func(p *Profile) { p.Hosts = nil }, problem.InvalidInput},
		"every host on a port":    {w.owner, func(p *Profile) { p.Hosts = []string{"*:8443"} }, problem.InvalidInput},
		"an address for a host":   {w.owner, func(p *Profile) { p.Hosts = []string{"https://a.example/"} }, problem.InvalidInput},
		"no such browser host":    {w.owner, func(p *Profile) { p.Host = ids.New(ids.PrefixBrowserHost) }, problem.NotFound},
		"another workspace":       {core.Principal{Workspace: core.WorkspaceID(ids.New(ids.PrefixWorkspace)), ID: w.owner.ID, Roles: w.owner.Roles, Chain: w.owner.Chain}, func(*Profile) {}, problem.PolicyDenied},
		"a label that is an id":   {w.owner, func(p *Profile) { p.Label = ids.New(ids.PrefixConnection) }, problem.InvalidInput},
		"a negative size of file": {w.owner, func(p *Profile) { p.MaxFileBytes = -1 }, problem.InvalidInput},
	} {
		in := good
		c.with(&in)
		if _, err := w.s().CreateProfile(w.ctx, c.p, in); err == nil {
			t.Errorf("%s: made", name)
		} else {
			w.refused(err, c.want)
		}
	}
	if n := w.count("browser_profiles"); n != 1 {
		t.Errorf("%d profiles", n)
	}
	in := good
	in.Personal = true
	if _, err := w.s().CreateProfile(w.ctx, bob, in); err != nil {
		t.Errorf("a member's own: %v", err)
	}
}

// "*" is every public site. The host hears it as it was given, with what is listed beside it.
func TestEverySite(t *testing.T) {
	w := testWorld(t)
	hosts := []string{"*", "10.0.0.7:8443"}
	con, err := w.s().CreateProfile(w.ctx, w.owner, Profile{Label: "shop", Host: w.host, Hosts: hosts})
	if err != nil {
		t.Fatal(err)
	}
	w.approved(w.agent(w.owner.ID), string(con))
	run, err := runningOf(w.wanted(string(con)))
	if err != nil || !slices.Equal(run.GetHosts(), hosts) {
		t.Errorf("%v, %v", run, err)
	}
}

// ran opens a session and has the host say that its browser runs.
func (w *world) ran(p core.Principal, con string) string {
	w.Helper()
	id := w.approved(p, con)
	w.reach(con, 0)
	w.isOver(id, stateReady, "")
	return id
}

// from is the host on its newest connection, without one.
func (w *world) from() from { return from{host: w.host} }

func (w *world) reach(con string, f v1.Failure) {
	w.Helper()
	if err := w.s().reached(w.ctx, w.from(), &v1.Reached{ProfileId: con, Number: uint64(w.wanted(con).Number), Failure: f}); err != nil {
		w.Fatal(err)
	}
}

func (w *world) renew(con string, idle time.Duration) bool {
	w.Helper()
	ok, err := w.s().renew(w.ctx, w.from(), w.question(con, idle))
	if err != nil {
		w.Fatal(err)
	}
	return ok
}

func (w *world) question(con string, idle time.Duration) *v1.Renew {
	return &v1.Renew{RequestId: 1, Idle: durationpb.New(idle),
		Subject: &v1.Renew_Profile{Profile: &v1.Held{ProfileId: con, Number: uint64(w.wanted(con).Number)}}}
}

// Every way access ends reaches a running session at its next renewal. A policy that asks isn't one of them.
func TestRenewalChecksAccess(t *testing.T) {
	const doc = `{version: 1, connections: {shop: {}}, permissions: {shortcut: approve-writes, services: {shop: {ops: {kelso.browser.open: %s}}}}}`
	for name, c := range map[string]struct {
		end    func(w *world, p core.Principal, con string)
		reason string // empty: it goes on
	}{
		"nothing":           {func(*world, core.Principal, string) {}, ""},
		"the policy asks":   {func(w *world, _ core.Principal, _ string) { w.rules(doc, "{permission: ask, categories: [high_risk]}") }, ""},
		"the policy denies": {func(w *world, _ core.Principal, _ string) { w.rules(doc, "deny") }, "policy"},
		"family revoked":    {func(w *world, p core.Principal, _ string) { w.revoke(p) }, "access_ended"},
		"parent revoked": {func(w *world, p core.Principal, _ string) {
			if err := w.tokens.RevokeFamily(w.ctx, w.wsp, w.parent(p), "test"); err != nil {
				w.Fatal(err)
			}
		}, "access_ended"},
		"parent narrowed": {func(w *world, p core.Principal, _ string) { w.narrow(w.parent(p)) }, "access_ended"},
		"family expired": {func(w *world, p core.Principal, _ string) {
			storetest.EndFamilyAt(w, w.db, string(p.Family), -time.Second)
		}, "access_ended"},
		"access at its chosen end": {func(w *world, p core.Principal, _ string) {
			storetest.EndFamilyAt(w, w.db, string(w.parent(p)), -time.Second)
		}, "access_ended"},
		"access unused": {func(w *world, p core.Principal, _ string) {
			storetest.SetLastUse(w, w.db, string(w.parent(p)), 31*24*time.Hour, 3600)
		}, "access_ended"},
		"access used in time": {func(w *world, p core.Principal, _ string) {
			storetest.SetLastUse(w, w.db, string(w.parent(p)), 29*24*time.Hour, 3600)
		}, ""},
		"work session closed": {func(w *world, p core.Principal, _ string) {
			w.exec("UPDATE work_sessions SET closed_at = now() WHERE id = '%s'", p.Session)
		}, "access_ended"},
		"in another work session": {func(w *world, p core.Principal, _ string) {
			storetest.SetFamilySession(w, w.db, string(p.Family), string(w.agent(p.Root()).Session))
		}, "access_ended"},
		"member gone": {func(w *world, p core.Principal, _ string) {
			w.exec("UPDATE users SET status = 'disabled' WHERE id = '%s'", p.Root())
		}, "access_ended"},
		"role taken": {func(w *world, p core.Principal, _ string) {
			w.exec("DELETE FROM role_bindings WHERE user_id = '%s'", p.Root())
		}, "access_ended"},
		"not in the list": {func(w *world, _ core.Principal, con string) {
			w.exec("INSERT INTO connection_members (workspace_id, id, connection_id, principal_id, access) VALUES ('%s', '%s', '%s', '%s', 'read_write')",
				w.wsp, "cmb_1", con, w.owner.ID)
		}, "policy"},
		"profile off": {func(w *world, _ core.Principal, con string) {
			w.exec("UPDATE connections SET status = 'disabled' WHERE id = '%s'", con)
		}, "profile_off"},
		"host off": {func(w *world, _ core.Principal, _ string) { w.exec("UPDATE browser_hosts SET status = 'paused'") }, "host_off"},
	} {
		t.Run(name, func(t *testing.T) {
			w := testWorld(t)
			con := w.profile("shop")
			p := w.agent(w.member("bob"))
			id := w.ran(p, con)
			before := w.wanted(con)
			c.end(w, p, con)
			w.clock.Advance(time.Minute)
			ok := w.renew(con, 0)
			after := w.wanted(con)
			if c.reason == "" {
				if !ok || !after.LeaseEnd.Equal(start.Add(time.Minute+Lease)) || after.Number != before.Number {
					t.Errorf("renewed %v: %+v", ok, after)
				}
				return
			}
			if ok || !after.LeaseEnd.Equal(*before.LeaseEnd) || after.Number != before.Number+1 || after.Want != nil {
				t.Errorf("renewed %v: %+v", ok, after)
			}
			w.isOver(id, stateEnding, c.reason)
		})
	}
}

// A renewal that waits for the profile while the access is revoked sees the revocation.
func TestRevokedDuringARenewal(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	id := w.ran(p, con)
	q := w.question(con, 0)
	answer := make(chan bool, 1)
	w.tx(func(tx *store.Queries) error {
		if _, err := tx.BrowserProfileLock(w.ctx, string(w.wsp), con); err != nil {
			return err
		}
		go func() {
			ok, err := w.s().renew(w.ctx, w.from(), q)
			answer <- ok || err != nil
		}()
		w.waits()
		done := make(chan error, 1)
		go func() { done <- w.tokens.RevokeFamily(w.ctx, w.wsp, p.Family, "test") }()
		return <-done
	})
	if <-answer {
		t.Error("renewed after the revocation")
	}
	w.isOver(id, stateEnding, "access_ended")
}

// waits returns once something waits for a lock in this test's database.
func (w *world) waits() {
	w.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if storetest.WaitsForLock(w.T, w.db) {
			return
		}
	}
	w.Fatal("nothing waits for the lock")
}

type brokenPolicy struct{ core.PolicyEngine }

func (brokenPolicy) Explain(context.Context, core.Descriptor, core.DecisionContext) (core.Explanation, error) {
	return core.Explanation{}, errors.New("the database is away")
}

// If nobody can tell whether a session may go on, it isn't ended and gets no answer: the lease it has goes on.
func TestRenewalWithoutAnAnswer(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	id := w.ran(w.agent(w.owner.ID), con)
	before := w.wanted(con)
	w.cfg.Policy = brokenPolicy{w.cfg.Policy}
	w.restart()
	if ok, err := w.s().renew(w.ctx, w.from(), w.question(con, 0)); ok || err == nil {
		t.Errorf("%v, %v", ok, err)
	}
	w.isOver(id, stateReady, "")
	if after := w.wanted(con); after.Number != before.Number || !after.LeaseEnd.Equal(*before.LeaseEnd) {
		t.Errorf("before %+v, after %+v", before, after)
	}
}

func TestOneSessionAtATime(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	w.rules(allowed, "shop")
	agents := []core.Principal{w.agent(w.owner.ID), w.agent(w.owner.ID), w.agent(w.owner.ID), w.agent(w.owner.ID)}
	got := make([]string, len(agents))
	var all sync.WaitGroup
	for i, p := range agents {
		all.Go(func() {
			if o, err := w.s().Request(w.ctx, p, request("shop")); err != nil {
				t.Error(err)
			} else {
				got[i] = o.Session
			}
		})
	}
	all.Wait()
	if t.Failed() {
		return
	}
	if p := w.wanted(con); p.Number != 2 || !slices.Contains(got, deref(p.SessionID)) {
		t.Fatalf("%+v", p)
	}
	// Every end gives the profile to exactly one other, until none waits.
	for left := len(agents); left > 0; left-- {
		cur := deref(w.wanted(con).SessionID)
		w.reach(con, 0)
		w.isOver(cur, stateReady, "")
		i := slices.Index(got, cur)
		if i < 0 {
			t.Fatalf("%q has its turn", cur)
		}
		if err := w.s().Close(w.ctx, agents[i], cur); err != nil {
			t.Fatal(err)
		}
		got[i] = ""
		w.reach(con, 0)
		w.isOver(cur, stateEnded, "closed")
	}
	if p := w.wanted(con); p.SessionID != nil || p.Want != nil || p.LeaseEnd != nil {
		t.Errorf("at the end: %+v", p)
	}
}

// Access that ended while a session waited is noticed when its turn comes, before it gets a browser.
func TestTurnChecksAccess(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	first, second, third := w.agent(w.owner.ID), w.agent(w.owner.ID), w.agent(w.owner.ID)
	a, b, c := w.ran(first, con), w.approved(second, con), w.approved(third, con)
	if err := w.tokens.RevokeFamily(w.ctx, w.wsp, second.Family, "test"); err != nil {
		t.Fatal(err)
	}
	if err := w.s().Close(w.ctx, first, a); err != nil {
		t.Fatal(err)
	}
	w.reach(con, 0)
	w.isOver(b, stateEnded, "access_ended")
	if p := w.wanted(con); deref(p.SessionID) != c || strings.Contains(string(p.Want), b) {
		t.Errorf("%s has its turn, wanted %s", deref(p.SessionID), p.Want)
	}
}

// Closing a session that waits for its approval takes the approval back too. Otherwise the same request would join it: a
// person would approve what can't open any more.
func TestAskAgainAfterClosing(t *testing.T) {
	w := testWorld(t)
	key := w.enrol()
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	ask := func() Opened {
		t.Helper()
		o, err := w.s().Request(w.ctx, p, request("shop"))
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	closed := ask()
	if err := w.s().Close(w.ctx, p, closed.Session); err != nil {
		t.Fatal(err)
	}
	if a, err := w.apr.Get(w.ctx, w.wsp, closed.Approval.ID); err != nil || a.Status != core.ApprovalCancelled {
		t.Errorf("the approval of the closed one is %s, %v", a.Status, err)
	}
	w.isOver(closed.Session, stateEnded, "closed")
	again := ask()
	if again.Session == closed.Session || again.Approval.ID == closed.Approval.ID {
		t.Fatalf("the closed one again: %+v", again)
	}
	if err := w.approve(key, again.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if got := w.wanted(con); deref(got.SessionID) != again.Session {
		t.Errorf("wanted %+v", got)
	}
	if err := w.s().Close(w.ctx, p, closed.Session); err != nil {
		t.Errorf("closed twice: %v", err)
	}
	r := request("shop")
	r.Purpose = "order ink"
	denied, err := w.s().Request(w.ctx, p, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.apr.Decide(w.ctx, w.owner, core.DecisionInput{IDs: []core.ApprovalID{denied.Approval.ID}, Verdict: approvals.VerdictDeny}); err != nil {
		t.Fatal(err)
	}
	if err := w.s().Close(w.ctx, p, denied.Session); err != nil {
		t.Errorf("one that was denied before: %v", err)
	}
}

// An approval opens a session once, and none that its agent has closed since.
func TestOpenedOnce(t *testing.T) {
	w := testWorld(t)
	key := w.enrol()
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	opened := func() (n int) {
		for _, e := range w.audit.Entries() {
			if e.Event == EventSessionOpened {
				n++
			}
		}
		return n
	}
	closed, err := w.s().Request(w.ctx, p, request("shop"))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.s().Close(w.ctx, p, closed.Session); err != nil {
		t.Fatal(err)
	}
	_, err = w.apr.Statement(w.ctx, w.owner, []core.ApprovalID{closed.Approval.ID})
	w.refused(err, problem.ApprovalClosed) // nobody can approve it any more
	a, err := w.apr.Get(w.ctx, w.wsp, closed.Approval.ID)
	if err != nil {
		t.Fatal(err)
	}
	execute := func() error { // as an approval does that was decided in the same moment
		return w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error { _, err := w.s().Execute(w.ctx, q, a); return err })
	}
	w.refused(execute(), problem.Conflict)
	w.isOver(closed.Session, stateEnded, "closed")
	if got := w.wanted(con); got.SessionID != nil || got.Want != nil || opened() != 0 {
		t.Errorf("opened %d, wanted %+v", opened(), got)
	}

	r := request("shop")
	r.Purpose = "order ink"
	o, err := w.s().Request(w.ctx, p, r)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.approve(key, o.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if a, err = w.apr.Get(w.ctx, w.wsp, o.Approval.ID); err != nil {
		t.Fatal(err)
	}
	before := w.wanted(con)
	w.refused(execute(), problem.Conflict)
	if got := w.wanted(con); got.Number != before.Number || opened() != 1 {
		t.Errorf("opened %d times, number %d after %d", opened(), got.Number, before.Number)
	}
}

// Opening taints the work session. A rule against tainted ones keeps out whoever was tainted before, and not the session
// that this very opening tainted: not at its turn, not at a renewal. A higher taint still counts.
func TestRuleAboutTaint(t *testing.T) {
	w := testWorld(t)
	key := w.enrol()
	con := w.profile("shop")
	w.rules(`{version: 1, connections: {shop: {}}, permissions: {shortcut: approve-writes},
	  rules: [{id: clean, match: {connection: [shop], op: {id: [kelso.browser.open]}}, when: 'session.taint != "none"', outcome: deny}]}`)
	p := w.agent(w.owner.ID)
	o, err := w.s().Request(w.ctx, p, request("shop"))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.approve(key, o.Approval.ID); err != nil {
		t.Fatal(err)
	}
	w.reach(con, 0)
	w.isOver(o.Session, stateReady, "")
	if !w.renew(con, 0) {
		t.Error("not renewed")
	}
	another := request("shop") // the same request would find the session that there is
	another.Purpose = "order ink"
	_, err = w.s().Request(w.ctx, p, another)
	w.refused(err, problem.PolicyDenied)
	w.tx(func(q *store.Queries) error { return w.taint.RaiseIn(w.ctx, q, w.wsp, p.Session, core.TaintHigh) })
	if w.renew(con, 0) {
		t.Error("renewed with a high taint")
	}
	w.isOver(o.Session, stateEnding, "policy")
}

// A session that nobody can approve any more says so. Its agent would wait for up to a day otherwise.
func TestApprovalThatOpensNothing(t *testing.T) {
	w := testWorld(t)
	key := w.enrol()
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	ask := func(purpose string) Opened {
		r := request("shop")
		r.Purpose = purpose
		o, err := w.s().Request(w.ctx, p, r)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	state := func(o Opened, state, reason string) {
		t.Helper()
		if got, err := w.s().Get(w.ctx, p, o.Session); err != nil || got.State != state || got.EndReason != reason {
			t.Errorf("%+v, %v, want %s (%s)", got, err, state, reason)
		}
	}
	waits, denied, failed, cancelled, unknown := ask("waits"), ask("denied"), ask("failed"), ask("cancelled"), ask("unknown")
	if _, err := w.apr.Withdraw(w.ctx, w.wsp, cancelled.Approval.ID, "system", "test"); err != nil {
		t.Fatal(err)
	}
	w.exec("UPDATE approvals SET status = 'unknown' WHERE id = '%s'", unknown.Approval.ID)
	if _, err := w.apr.Decide(w.ctx, w.owner, core.DecisionInput{IDs: []core.ApprovalID{denied.Approval.ID}, Verdict: approvals.VerdictDeny}); err != nil {
		t.Fatal(err)
	}
	for range MaxQueueEach + 1 {
		w.approved(w.agent(w.owner.ID), con)
	}
	if err := w.approve(key, failed.Approval.ID); err == nil {
		t.Error("a full queue takes one more")
	}
	state(waits, stateAsked, "")
	state(denied, stateEnded, "approval_denied")
	w.isOver(failed.Session, stateAsked, "") // whoever asks about one session changes no other
	state(failed, stateEnded, "approval_failed")
	state(cancelled, stateEnded, "approval_cancelled")
	state(unknown, stateEnded, "approval_unknown")
	if again := ask("denied"); again.Session == denied.Session {
		t.Error("asking again gives the session that has ended")
	}
	// Without anybody who looks, too.
	expired := ask("expires")
	w.clock.Advance(24*time.Hour + time.Minute)
	if _, err := w.apr.Sweep(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if err := w.s().Sweep(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.isOver(expired.Session, stateEnded, "approval_expired")
}

func TestQueueIsBounded(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	w.rules(allowed, "shop")
	w.approved(w.agent(w.owner.ID), con) // has the profile
	for i := range MaxQueue / MaxQueueEach {
		p := w.agent(w.member(fmt.Sprintf("member-%d", i)))
		for range MaxQueueEach {
			w.approved(p, con)
		}
	}
	_, err := w.s().Request(w.ctx, w.agent(w.owner.ID), request("shop"))
	w.refused(err, problem.Conflict)
	if n := w.count("browser_sessions"); n != MaxQueue+1 {
		t.Errorf("%d sessions", n)
	}
}

// One person's agents can't take every place in a queue that others wait in too.
func TestQueueIsShared(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	w.rules(allowed, "shop")
	for range MaxQueueEach + 1 { // one has the profile
		w.approved(w.agent(w.owner.ID), con)
	}
	_, err := w.s().Request(w.ctx, w.agent(w.owner.ID), request("shop"))
	w.refused(err, problem.Conflict)
	if o, err := w.s().Request(w.ctx, w.agent(w.member("bob")), request("shop")); err != nil || w.row(o.Session).State != stateWaiting {
		t.Errorf("another person's: %+v, %v", o, err)
	}
}

// To anybody but the token family that opened it, in its work session, there is no such session.
func TestOnlyTheOpener(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	id := w.ran(p, con)
	moved, person := p, w.owner
	moved.Session = w.agent(w.owner.ID).Session
	for name, other := range map[string]core.Principal{"another agent": w.agent(w.owner.ID), "another work session": moved, "a person": person} {
		_, err := w.s().Get(w.ctx, other, id)
		w.refused(err, problem.NotFound)
		_, err = w.s().Token(w.ctx, other, id)
		w.refused(err, problem.NotFound)
		w.refused(w.s().Close(w.ctx, other, id), problem.NotFound)
		if t.Failed() {
			t.Fatal(name)
		}
	}
	if got, err := w.s().Get(w.ctx, p, id); err != nil || got.State != stateReady {
		t.Errorf("%+v, %v", got, err)
	}
}

// No token is made once access is gone, also before the next renewal, and the one there is opens nothing.
func TestNoTokenWithoutAccess(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	id := w.ran(p, con)
	w.revoke(p)
	_, err := w.s().Token(w.ctx, p, id)
	w.refused(err, problem.PolicyDenied)
	w.isOver(id, stateEnding, "access_ended")

	p = w.agent(w.owner.ID)
	con = w.profile("other")
	id = w.ran(p, con)
	tok, err := w.s().Token(w.ctx, p, id)
	if err != nil {
		t.Fatal(err)
	}
	w.revoke(p)
	_, err = w.s().byToken(w.ctx, id, tok, nil)
	w.refused(err, problem.Unauthenticated)
	w.isOver(id, stateEnding, "access_ended")
}

// Whoever can read the database can't connect with what is there, and every wrong token is refused alike.
func TestAgentsToken(t *testing.T) {
	w := testWorld(t)
	con, other := w.profile("shop"), w.profile("other")
	p, q := w.agent(w.owner.ID), w.agent(w.owner.ID)
	id, second := w.ran(p, con), w.ran(q, other)
	token := func(p core.Principal, id string) string {
		t.Helper()
		tok, err := w.s().Token(w.ctx, p, id)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	tok := token(p, id)
	if a, err := w.s().byToken(w.ctx, id, tok, nil); err != nil || a != (access{w.host, con, w.wanted(con).Number}) {
		t.Errorf("%+v, %v", a, err)
	}
	if sum := sha256.Sum256([]byte(tok)); !bytes.Equal(w.row(id).AgentToken, sum[:]) || !strings.HasPrefix(tok, TokenPrefix) {
		t.Error("stored is something else than the hash of a token with kelso's prefix")
	}
	want := problem.Unauthenticated
	for name, c := range map[string][2]string{
		"none": {id, ""}, "a guess": {id, TokenPrefix + "x"}, "another session's": {id, token(q, second)}, "of no session": {ids.New(ids.PrefixBrowserSession), tok},
		"the stored hash": {id, string(w.row(id).AgentToken)}, "no session": {"", tok},
	} {
		if _, err := w.s().byToken(w.ctx, c[0], c[1], nil); kelso.CodeOf(err) != want {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, viewer := range []string{"viewer", ""} { // a person takes over and hands back
		if err := w.s().control(w.ctx, p, id, viewer); err != nil {
			t.Fatal(err)
		}
		w.reach(con, 0)
		_, err := w.s().byToken(w.ctx, id, tok, nil)
		w.refused(err, want)
	}
	tok = token(p, id)
	if err := w.s().Close(w.ctx, p, id); err != nil {
		t.Fatal(err)
	}
	_, err := w.s().byToken(w.ctx, id, tok, nil)
	w.refused(err, want)
}

// The limits of time. A step is a renewal after that long.
func TestLimits(t *testing.T) {
	type step struct {
		after  time.Duration
		idle   time.Duration
		person string // takes over with "take", hands back with "back"
		ok     bool
	}
	const s = time.Second
	for name, c := range map[string]struct {
		connects bool
		length   int
		steps    []step
		reason   string
	}{
		"never used": {steps: []step{{after: MaxUnused - s, ok: true}, {after: s}}, reason: "not_used"},
		"idle":       {connects: true, steps: []step{{after: time.Minute, idle: MaxUnused - s, ok: true}, {after: s, idle: MaxUnused}}, reason: "idle"},
		"time is up": {connects: true, length: 600, steps: []step{{after: 599 * s, ok: true}, {after: s}}, reason: "time_up"},
		"a person's time doesn't count": {connects: true, length: 600, steps: []step{
			{after: 300 * s, person: "take", ok: true}, {after: time.Hour, person: "back", ok: true}, {after: 299 * s, ok: true}, {after: s}}, reason: "time_up"},
		"the longest session counts it": {connects: true, length: 600, steps: []step{
			{after: 300 * s, person: "take", ok: true}, {after: MaxLength - 301*s, ok: true}, {after: s}}, reason: "longest_session"},
	} {
		t.Run(name, func(t *testing.T) {
			w := testWorld(t)
			con := w.profile("shop")
			p := w.agent(w.owner.ID)
			id := w.ran(p, con)
			if c.length > 0 {
				w.exec("UPDATE browser_sessions SET length_s = %d", c.length)
			}
			if c.connects {
				w.event(1, con, id, &v1.Event{Event: &v1.Event_AgentConnected{AgentConnected: &v1.AgentConnected{}}})
				w.isOver(id, stateActive, "")
			}
			for i, st := range c.steps {
				// The lease in between is another matter.
				w.exec("UPDATE browser_profiles SET lease_end = lease_end + interval '1 day'")
				w.clock.Advance(st.after)
				if ok := w.renew(con, st.idle); ok != st.ok {
					t.Fatalf("step %d: %v", i, ok)
				}
				if st.person != "" {
					viewer := map[string]string{"take": "viewer", "back": ""}[st.person]
					if err := w.s().control(w.ctx, p, id, viewer); err != nil {
						t.Fatal(err)
					}
					w.reach(con, 0)
				}
			}
			w.isOver(id, stateEnding, c.reason)
		})
	}
}

func (w *world) event(n uint64, con, session string, e *v1.Event) uint64 {
	w.Helper()
	e.Sequence, e.ProfileId, e.SessionId = n, con, session
	last, err := w.s().events(w.ctx, w.from(), []*v1.Event{e})
	if err != nil {
		w.Fatal(err)
	}
	return last
}

// A session waits for an hour at most, in the queue and for a host that never answers.
func TestWaitingTooLong(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	first, second := w.approved(p, con), w.approved(p, con)
	w.clock.Advance(MaxWait - time.Second)
	sweep := func() {
		t.Helper()
		if err := w.s().Sweep(w.ctx); err != nil {
			t.Fatal(err)
		}
	}
	sweep()
	w.isOver(first, stateWaiting, "")
	w.clock.Advance(time.Second)
	sweep()
	w.isOver(second, stateEnded, "waited_too_long")
	w.isOver(first, stateEnding, "waited_too_long") // the host may be starting it
	w.clock.Advance(Lease)
	sweep()
	w.isOver(first, stateEnding, "waited_too_long")
	w.reach(con, 0)
	w.isOver(first, stateEnded, "waited_too_long")
	if got := w.wanted(con); got.Want != nil || got.SessionID != nil {
		t.Errorf("%+v", got)
	}
}

func TestAskedForIsForgotten(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	session(w, p, con)
	w.clock.Advance(askedFor)
	kept := session(w, p, con)
	w.clock.Advance(time.Second)
	if err := w.s().Sweep(w.ctx); err != nil {
		t.Fatal(err)
	}
	if n := w.count("browser_sessions"); n != 1 {
		t.Errorf("%d left", n)
	}
	w.isOver(kept.ID, stateAsked, "")
}

// A question that comes after the lease has run out renews nothing. It is no word that the browser is gone.
func TestLateQuestion(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	id := w.ran(w.agent(w.owner.ID), con)
	w.clock.Advance(Lease)
	if w.renew(con, 0) {
		t.Error("renewed")
	}
	w.isOver(id, stateEnding, "lease_ended")
	w.reach(con, 0)
	w.isOver(id, stateEnded, "lease_ended")
}

// A question from before control changed renews nothing, although the session runs on: a yes would tell the host that the
// state it still has is right.
func TestQuestionFromBeforeAHandOver(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	id := w.ran(p, con)
	old := w.question(con, 0)
	if err := w.s().control(w.ctx, p, id, "viewer"); err != nil {
		t.Fatal(err)
	}
	before := w.wanted(con)
	w.clock.Advance(Lease / 2)
	if ok, err := w.s().renew(w.ctx, w.from(), old); ok || err != nil {
		t.Errorf("the old number: %t, %v", ok, err)
	}
	if after := w.wanted(con); !after.LeaseEnd.Equal(*before.LeaseEnd) || after.Number != before.Number {
		t.Errorf("before %+v, after %+v", before, after)
	}
	if !w.renew(con, 0) {
		t.Error("the new number isn't renewed")
	}
}

// A frame that was read from a connection before a newer one replaced it changes nothing.
func TestFrameOfAReplacedConnection(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	id := w.ran(w.agent(w.owner.ID), con)
	l := w.s().line(w.host)
	old, c := &conn{from: w.from(), end: func() {}}, &conn{from: w.from(), out: make(chan *v1.GatewayFrame, maxOutgoing), end: func() {}}
	l.replace(old)
	l.replace(c)
	gone := &v1.HostFrame{Frame: &v1.HostFrame_Reached{Reached: &v1.Reached{ProfileId: con, Number: uint64(w.wanted(con).Number), Failure: v1.Failure_FAILURE_GONE}}}
	if w.s().handle(w.ctx, l, old, gone) {
		t.Error("the old connection goes on")
	}
	w.isOver(id, stateReady, "")
	if !w.s().handle(w.ctx, l, c, gone) {
		t.Error("the new connection ends")
	}
	w.isOver(id, stateEnded, "browser_gone")
}

// What a host says about a profile of another one changes nothing.
func TestAnotherHostsProfile(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	id := w.ran(w.agent(w.owner.ID), con)
	before := w.wanted(con)
	other := ids.New(ids.PrefixBrowserHost)
	w.exec("INSERT INTO browser_hosts (workspace_id, id, name) VALUES ('%s', '%s', 'other')", w.wsp, other)
	s, n := w.s(), uint64(before.Number)
	if err := s.hello(w.ctx, from{host: other}, &v1.Hello{Profiles: []*v1.ProfileState{{ProfileId: con, Number: n + 10}}}); err != nil {
		t.Error(err)
	}
	if err := s.reached(w.ctx, from{host: other}, &v1.Reached{ProfileId: con, Number: n, Failure: v1.Failure_FAILURE_GONE}); err != nil {
		t.Error(err)
	}
	if ok, err := s.renew(w.ctx, from{host: other}, w.question(con, 0)); ok || err != nil {
		t.Errorf("renewed: %v, %v", ok, err)
	}
	if last, err := s.events(w.ctx, from{host: other}, []*v1.Event{{Sequence: 1, ProfileId: con, SessionId: id, Event: &v1.Event_AgentConnected{AgentConnected: &v1.AgentConnected{}}}}); last != 0 || err != nil {
		t.Errorf("events: %d, %v", last, err)
	}
	w.isOver(id, stateReady, "")
	if after := w.wanted(con); after.Number != before.Number || !after.LeaseEnd.Equal(*before.LeaseEnd) {
		t.Errorf("before %+v, after %+v", before, after)
	}
}

// A gateway restored from a backup has no row for what came after it. Refusing an event about that would keep every later
// one of the host out for good. It is stored with a note and changes no session. The same goes for a kind of event that
// only a newer host knows.
func TestEventsOfWhatIsNotKnown(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	id := w.ran(w.agent(w.owner.ID), con)
	gone, never := ids.New(ids.PrefixBrowserSession), ids.New(ids.PrefixConnection)
	connected := func() *v1.Event {
		return &v1.Event{Event: &v1.Event_AgentConnected{AgentConnected: &v1.AgentConnected{}}}
	}
	if got := w.event(1, con, gone, connected()); got != 1 {
		t.Errorf("of a session nobody knows: confirmed %d", got)
	}
	if got := w.event(2, never, gone, connected()); got != 2 {
		t.Errorf("of a profile nobody knows: confirmed %d", got)
	}
	newer := func() *v1.Event {
		e := &v1.Event{}
		e.ProtoReflect().SetUnknown(protowire.AppendString(protowire.AppendTag(nil, 99, protowire.BytesType), canary.New("kind")))
		return e
	}
	if got := w.event(3, con, id, newer()); got != 3 {
		t.Errorf("of a kind nobody knows: confirmed %d", got)
	}
	w.isOver(id, stateReady, "")
	if got := w.event(4, con, id, connected()); got != 4 {
		t.Errorf("the next: confirmed %d", got)
	}
	w.isOver(id, stateActive, "")
	if got := w.event(5, never, gone, newer()); got != 5 {
		t.Errorf("of a kind and a profile nobody knows: confirmed %d", got)
	}
	var got []string
	for _, e := range w.audit.Entries() {
		if n, ok := e.Fields["sequence"]; ok {
			got = append(got, fmt.Sprint(n, " ", e.Event, " ", e.Fields["connection"], " ", e.Fields["session"], " ", e.Fields["unknown"], " ", e.Fields["unknown_fields"]))
		}
	}
	want := []string{"1 browser.agent_connected " + con + " " + gone + " [session] <nil>", "2 browser.agent_connected " + never + " " + gone + " [profile] <nil>",
		"3 browser.unknown_event " + con + " " + id + " [event] [99]", "4 browser.agent_connected " + con + " " + id + " <nil> <nil>",
		"5 browser.unknown_event " + never + " " + gone + " [profile event] [99]"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	w.noCanary()
}

// Nobody knows whose a lost profile was. Its entries are shown to everybody who may read the log, so they have nothing that
// another member's personal profile would hide.
func TestEventOfALostProfile(t *testing.T) {
	w := testWorld(t)
	never, id := ids.New(ids.PrefixConnection), ids.New(ids.PrefixBrowserSession)
	if got := w.event(1, never, id, &v1.Event{Time: timestamppb.New(start), Event: &v1.Event_FileMoved{FileMoved: &v1.FileMoved{
		Direction: v1.FileMoved_DIRECTION_UPLOAD, Size: 3, Sha256: make([]byte, 32), Origin: "https://shop.example"}}}); got != 1 {
		t.Fatalf("confirmed %d", got)
	}
	want := map[string]any{"host": w.host, "connection": never, "session": id, "sequence": uint64(1), "at": "2030-01-01T00:00:00Z",
		"unknown": []string{"profile"}}
	for _, e := range w.audit.Entries() {
		if e.Event == EventFileMoved && !reflect.DeepEqual(e.Fields, want) {
			t.Errorf("got  %v\nwant %v", e.Fields, want)
		}
	}
}

// A late word about the session before doesn't start the time of the one that has the profile now.
func TestEventOfTheSessionBefore(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	before := w.ran(p, con)
	if err := w.s().Close(w.ctx, p, before); err != nil {
		t.Fatal(err)
	}
	w.reach(con, 0)
	now := w.ran(p, con)
	if got := w.event(1, con, before, &v1.Event{Event: &v1.Event_AgentConnected{AgentConnected: &v1.AgentConnected{}}}); got != 1 {
		t.Errorf("confirmed %d", got)
	}
	w.isOver(now, stateReady, "")
}

// An event that would credit something to another profile's session is refused, and so is one with an id that isn't
// kelso's: it could carry anything into the log.
func TestEventsRefused(t *testing.T) {
	w := testWorld(t)
	con, other := w.profile("shop"), w.profile("bank")
	id, others := w.ran(w.agent(w.owner.ID), con), w.ran(w.agent(w.owner.ID), other)
	far, theirs := ids.New(ids.PrefixBrowserHost), w.profile("far")
	w.exec("INSERT INTO browser_hosts (workspace_id, id, name) VALUES ('%s', '%s', 'other')", w.wsp, far)
	w.exec("UPDATE connections SET browser_host_id = '%s' WHERE id = '%s'", far, theirs)
	mail := ids.New(ids.PrefixConnection)
	w.exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ('%[1]s', 'bgr_mail', 'mail');
	  INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, origin)
	  VALUES ('%[1]s', '%[2]s', 'mail', 'imap', 1, 'bgr_mail', 'tunnel')`, w.wsp, mail)
	secret := canary.New("id")
	for name, of := range map[string][2]string{
		"another profile's session": {con, others},
		"another host's profile":    {theirs, ""},
		"a broker's connection":     {mail, ""},
		"a label":                   {"shop", id},
		"no profile":                {"", id},
		"a profile of any form":     {secret, id},
		"a session of any form":     {con, secret},
	} {
		if got := w.event(1, of[0], of[1], &v1.Event{Event: &v1.Event_FileMoved{FileMoved: &v1.FileMoved{Size: 3}}}); got != 0 {
			t.Errorf("%s: confirmed %d", name, got)
		}
	}
	for _, e := range w.audit.Entries() {
		if e.Event == EventFileMoved {
			t.Errorf("stored %v", e.Fields)
		}
	}
	w.noCanary()
}

// An event is confirmed only with everything before it, and of a page's address only its origin is kept.
func TestEvents(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	id := w.ran(w.agent(w.owner.ID), con)
	moved := func(origin string) *v1.Event {
		return &v1.Event{Event: &v1.Event_FileMoved{FileMoved: &v1.FileMoved{Direction: v1.FileMoved_DIRECTION_UPLOAD, Size: 3, Origin: origin}}}
	}
	secret := canary.New("page")
	if got := w.event(1, con, id, moved("https://me:"+secret+"@shop.example:8443/"+secret)); got != 1 {
		t.Errorf("confirmed %d", got)
	}
	if got := w.event(1, con, id, moved("https://shop.example")); got != 1 {
		t.Errorf("again: confirmed %d", got)
	}
	if got := w.event(2, "shop", id, moved("")); got != 1 {
		t.Errorf("a refused one: confirmed %d", got)
	}
	if got := w.event(5, con, id, moved("data:"+secret)); got != 5 {
		t.Errorf("after a gap: confirmed %d", got)
	}
	var stored []map[string]any
	for _, e := range w.audit.Entries() {
		if e.Event == EventFileMoved {
			stored = append(stored, e.Fields)
		}
	}
	if len(stored) != 2 || stored[0]["origin"] != "https://shop.example:8443" || stored[0]["session"] != id || stored[1]["missed"] != int64(3) || stored[1]["origin"] != nil {
		t.Errorf("stored %v", stored)
	}
	w.noCanary()
}

// The database refuses what no code may do: another wanted state under the same number, and an ended session's return.
func TestDatabaseRefuses(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	id := w.ran(p, con)
	if err := w.s().Close(w.ctx, p, id); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		"UPDATE browser_profiles SET want = '{}'",
		"UPDATE browser_profiles SET number = number - 1",
		"UPDATE browser_sessions SET state = 'ready'",
		"UPDATE connections SET broker_id = 'brk_x' WHERE connector = 'browser'",
		"UPDATE connections SET browser_host_id = NULL WHERE connector = 'browser'",
		"UPDATE connections SET connector = 'github' WHERE connector = 'browser'",
	} {
		if err := w.try(sql); err == nil {
			t.Errorf("done: %s", sql)
		}
	}
}

func (w *world) hello(con string, st *v1.ProfileState) {
	w.Helper()
	st.ProfileId = con
	if err := w.s().hello(w.ctx, w.from(), &v1.Hello{Profiles: []*v1.ProfileState{st}}); err != nil {
		w.Fatal(err)
	}
}

func (w *world) sweep() {
	w.Helper()
	if err := w.s().Sweep(w.ctx); err != nil {
		w.Fatal(err)
	}
}

// Only a host that says "none" frees the profile of a session that it no longer names. Access ends either way.
func TestHostNamesNoSession(t *testing.T) {
	for name, c := range map[string]struct {
		said v1.Presence
		free bool
	}{
		"none":            {v1.Presence_PRESENCE_NONE, true},
		"unsure":          {v1.Presence_PRESENCE_UNSURE, false},
		"it doesn't say":  {v1.Presence_PRESENCE_UNSPECIFIED, false},
		"another's":       {v1.Presence_PRESENCE_RUNNING, false},
		"a newer meaning": {99, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := testWorld(t)
			con := w.profile("shop")
			p := w.agent(w.owner.ID)
			first, second := w.ran(p, con), w.approved(p, con)
			w.hello(con, &v1.ProfileState{Number: uint64(w.wanted(con).Number), Presence: c.said})
			if c.free {
				w.isOver(first, stateEnded, "browser_gone")
				if got := deref(w.wanted(con).SessionID); got != second {
					t.Errorf("%q has the profile", got)
				}
				return
			}
			w.isOver(first, stateEnding, "browser_gone")
			w.isOver(second, stateWaiting, "")
			w.uncertain(p, second)
			// Much later the host has cleaned up. It hasn't heard yet what is wanted.
			w.clock.Advance(MaxWait / 2)
			w.sweep()
			w.hello(con, &v1.ProfileState{Number: 1, Presence: v1.Presence_PRESENCE_NONE})
			w.isOver(first, stateEnded, "browser_gone")
			if got := w.wanted(con); deref(got.SessionID) != second || got.UncertainSince != nil {
				t.Errorf("%+v", got)
			}
		})
	}
}

// uncertain fails unless who waits hears why, and isn't told that somebody could release the profile.
func (w *world) uncertain(p core.Principal, id string) {
	w.Helper()
	got, err := w.s().Get(w.ctx, p, id)
	if err != nil || !strings.Contains(got.Uncertain, "until its worker is back") || strings.Contains(got.Uncertain, "release") {
		w.Errorf("%+v, %v", got, err)
	}
	if n := len(w.said(EventUncertain)); n != 1 {
		w.Errorf("%d audit entries", n)
	}
}

// A session that never started waits for its host, which has nothing running and hasn't heard of it.
func TestHostHasNotHeard(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	id := w.approved(w.agent(w.owner.ID), con)
	w.hello(con, &v1.ProfileState{Number: 1, Presence: v1.Presence_PRESENCE_NONE})
	w.isOver(id, stateWaiting, "")
	if got := deref(w.wanted(con).SessionID); got != id {
		t.Errorf("%q has the profile", got)
	}
}

// A session was closed before its host said that its browser runs. The host comes back without one, and that ends it.
func TestNoneEndsAnEndingSession(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	id := w.approved(p, con)
	if err := w.s().Close(w.ctx, p, id); err != nil {
		t.Fatal(err)
	}
	w.isOver(id, stateEnding, "closed")
	w.hello(con, &v1.ProfileState{Number: 1, Presence: v1.Presence_PRESENCE_NONE})
	w.isOver(id, stateEnded, "closed")
}

// The job that ends leases sleeps while there is none. It hears of the first one; it has the later ones in view.
func TestFirstLeaseIsAnnounced(t *testing.T) {
	w := testWorld(t)
	var leased atomic.Int32
	w.cfg.Leased = func() { leased.Add(1) }
	w.restart()
	con := w.profile("shop")
	w.ran(w.agent(w.owner.ID), con)
	if n := leased.Load(); n != 1 {
		t.Errorf("told %d times of the first lease", n)
	}
	w.clock.Advance(Lease / 2)
	if !w.renew(con, 0) || leased.Load() != 1 {
		t.Errorf("told %d times after a renewal", leased.Load())
	}
}

// A host that was given up never gives its word, and its key never opens anything again. So its sessions end and its profiles are
// uncertain no more. One that was only withdrawn can come back.
func TestHostGivenUp(t *testing.T) {
	status := func(w *world, s string) {
		w.exec("UPDATE browser_hosts SET status = '%s' WHERE id = '%s'", s, w.host)
		w.sweep()
	}
	free := func(w *world, con string) {
		w.Helper()
		if got := w.wanted(con); got.SessionID != nil || got.UncertainSince != nil || got.LeaseEnd != nil || got.Want != nil {
			w.Errorf("%+v", got)
		}
	}
	t.Run("its browser runs", func(t *testing.T) {
		w := testWorld(t)
		con := w.profile("shop")
		id := w.ran(w.agent(w.owner.ID), con)
		status(w, "gone")
		w.isOver(id, stateEnded, "host_gone")
		free(w, con)
	})
	t.Run("it is away", func(t *testing.T) {
		w := testWorld(t)
		con := w.profile("shop")
		p := w.agent(w.owner.ID)
		first, second := w.ran(p, con), w.approved(p, con)
		w.clock.Advance(Lease)
		w.sweep()
		status(w, "removed")
		w.isOver(first, stateEnding, "lease_ended")
		if w.wanted(con).UncertainSince == nil {
			t.Error("a withdrawn host frees its profile")
		}
		status(w, "gone")
		w.isOver(first, stateEnded, "lease_ended")
		w.isOver(second, stateEnded, "host_off")
		free(w, con)
	})
	t.Run("the gateway knows of no session", func(t *testing.T) {
		w := testWorld(t)
		con := w.profile("shop")
		w.hello(con, &v1.ProfileState{Number: 9, Presence: v1.Presence_PRESENCE_RUNNING})
		status(w, "gone")
		free(w, con)
		n := 0
		for _, e := range w.audit.Entries() {
			if e.Event == EventProfileFreed && e.Fields["connection"] == con && e.Fields["host"] == w.host {
				n++
			}
		}
		if n != 1 {
			t.Errorf("the audit log tells %d times that the profile is free", n)
		}
	})
}

// lock holds the profile's row until the test ends.
func (w *world) lock(con string) {
	w.Helper()
	held, release, over := make(chan error, 1), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(over)
		_ = w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			_, err := q.BrowserProfileLock(w.ctx, string(w.wsp), con)
			held <- err
			<-release
			return err
		})
	}()
	w.Cleanup(func() { close(release); <-over })
	if err := <-held; err != nil {
		w.Fatal(err)
	}
}

// One profile that can't be changed, or whose row somebody holds, keeps the access of no other one going. What failed is told.
func TestOneProfileHoldsUpNoOther(t *testing.T) {
	for name, block := range map[string]func(w *world, con string){
		"it fails": func(w *world, con string) {
			w.exec(`CREATE FUNCTION stays() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'it stays'; END $$`)
			w.exec(`CREATE TRIGGER stays BEFORE UPDATE ON browser_profiles FOR EACH ROW WHEN (OLD.connection_id = '%s') EXECUTE FUNCTION stays()`, con)
		},
		"it is locked": (*world).lock,
	} {
		t.Run(name, func(t *testing.T) {
			w := testWorld(t)
			cons := []string{w.profile("shop"), w.profile("bank")}
			slices.Sort(cons) // the order of a round
			var ids []string
			for _, con := range cons {
				ids = append(ids, w.ran(w.agent(w.owner.ID), con))
			}
			w.clock.Advance(Lease)
			block(w, cons[0])
			ctx, cancel := context.WithTimeout(w.ctx, 20*time.Second)
			defer cancel()
			if err := w.s().Sweep(ctx); err == nil || !strings.Contains(err.Error(), cons[0]) || strings.Contains(err.Error(), cons[1]) {
				t.Errorf("what failed is told as %v", err)
			}
			w.isOver(ids[0], stateReady, "")
			w.isOver(ids[1], stateEnding, "lease_ended")
		})
	}
}

// A round may be used up before it has come to every profile. The next one goes on behind the last it tried, or the first few slow
// ones would use up each.
func TestTheNextRoundGoesOnBehind(t *testing.T) {
	w := testWorld(t)
	cons := []string{w.profile("shop"), w.profile("bank")}
	slices.Sort(cons)
	w.ran(w.agent(w.owner.ID), cons[0])
	id := w.ran(w.agent(w.owner.ID), cons[1])
	w.clock.Advance(Lease)
	w.lock(cons[0])
	for range 2 {
		ctx, cancel := context.WithTimeout(w.ctx, 2*time.Second) // less than one profile may take
		if err := w.s().Sweep(ctx); err == nil {
			t.Error("a round that was used up says nothing")
		}
		cancel()
	}
	w.isOver(id, stateEnding, "lease_ended")
}

// No time frees a profile whose host is away, whoever asks for it.
func TestNoTimeFreesAProfile(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	first := w.ran(w.agent(w.owner.ID), con)
	w.clock.Advance(Lease)
	w.sweep()
	w.isOver(first, stateEnding, "lease_ended")
	for range 3 {
		w.clock.Advance(24 * time.Hour)
		w.sweep()
	}
	w.isOver(first, stateEnding, "lease_ended")
	p := w.agent(w.owner.ID) // the first one's access has ended by now
	second := w.approved(p, con)
	w.isOver(second, stateWaiting, "")
	w.uncertain(p, second)
	list, err := w.s().Uncertain(w.ctx, w.owner, con)
	if err != nil || len(list) != 1 || list[0].Run != "" || list[0].Until != nil {
		t.Errorf("%+v, %v", list, err)
	}
	w.reach(con, 0)
	w.isOver(first, stateEnded, "lease_ended")
	if got := deref(w.wanted(con).SessionID); got != second {
		t.Errorf("%q has the profile", got)
	}
}

// A restored gateway knows of no session, and its host is further than it. What the host runs isn't known, so nobody gets the
// profile before the host has confirmed the new number.
func TestRestoredWithoutASession(t *testing.T) {
	w := testWorld(t)
	con := w.profile("shop")
	p := w.agent(w.owner.ID)
	w.hello(con, &v1.ProfileState{Number: 9, SessionId: ids.New(ids.PrefixBrowserSession), Presence: v1.Presence_PRESENCE_RUNNING})
	since := w.wanted(con).UncertainSince
	w.clock.Advance(time.Minute)
	w.hello(con, &v1.ProfileState{Number: 19, Presence: v1.Presence_PRESENCE_RUNNING}) // still the same uncertainty
	if got := w.wanted(con).UncertainSince; since == nil || got == nil || !got.Equal(*since) {
		t.Errorf("uncertain since %v, then since %v", since, got)
	}
	id := w.approved(p, con)
	w.uncertain(p, id)
	if got := w.wanted(con); got.Number != 20 || got.Want != nil || got.SessionID != nil {
		t.Errorf("%+v", got)
	}
	w.reach(con, v1.Failure_FAILURE_NUMBER) // says nothing about the browser
	if got := w.wanted(con); got.UncertainSince == nil {
		t.Errorf("%+v", got)
	}
	w.reach(con, 0)
	if got := w.wanted(con); deref(got.SessionID) != id || got.UncertainSince != nil {
		t.Errorf("%+v", got)
	}
}

// A workspace that is being deleted waits for the browsers of its own workers too, unless a worker is gone for good.
func TestSealWaitsForTheHost(t *testing.T) {
	for name, settle := range map[string]func(w *world, con string){
		"the host's word": func(w *world, con string) { w.reach(con, 0) },
		"a host that is gone": func(w *world, _ string) {
			w.exec(`UPDATE browser_hosts SET status = 'gone'`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := testWorld(t)
			con := w.profile("shop")
			w.ran(w.agent(w.owner.ID), con)
			w.closes()
			refused := func() {
				t.Helper()
				if err := w.st.SealWorkspace(w.ctx, w.wsp, 1); err == nil || !strings.Contains(err.Error(), "the browser profile "+con) {
					t.Errorf("sealed, or for another reason not: %v", err)
				}
			}
			refused()
			w.clock.Advance(Lease)
			w.sweep()
			refused()
			settle(w, con)
			w.seals()
		})
	}
	t.Run("restored, without a session", func(t *testing.T) {
		w := testWorld(t)
		con := w.profile("shop")
		w.hello(con, &v1.ProfileState{Number: 9, Presence: v1.Presence_PRESENCE_RUNNING})
		w.closes()
		if err := w.st.SealWorkspace(w.ctx, w.wsp, 1); err == nil {
			t.Error("sealed")
		}
		w.reach(con, 0)
		w.seals()
	})
}

// Resuming the profile doesn't help when its worker is paused, so each says what is off, to an agent and to the person.
func TestOpeningSaysWhetherTheProfileOrItsWorkerIsOff(t *testing.T) {
	for _, c := range []struct{ sql, want, worker string }{
		{"UPDATE browser_hosts SET status = 'paused'", "the browser profile's worker is paused", "paused"},
		{"UPDATE browser_hosts SET status = 'removed'", "the browser profile's worker was withdrawn", "removed"},
		{"UPDATE browser_hosts SET status = 'gone'", "the browser profile's worker was withdrawn", "gone"},
		{"UPDATE browser_hosts SET status = 'pending'", "the browser profile's worker waits for approval", "pending"},
		{"UPDATE connections SET status = 'disabled' WHERE connector = 'browser'", "the browser profile is off", "active"},
		{"UPDATE connections SET status = 'disabled' WHERE connector = 'browser'; UPDATE browser_hosts SET status = 'paused'", "the browser profile is off", "paused"},
	} {
		t.Run(c.want, func(t *testing.T) {
			w, _, con := personWorld(t)
			w.exec("%s", c.sql)
			_, err := w.s().Request(w.ctx, w.agent(w.owner.ID), request("personal"))
			if kelso.CodeOf(err) != problem.Conflict || !strings.Contains(err.Error(), c.want) {
				t.Errorf("an agent: %v", err)
			}
			_, err = w.s().BeginSignIn(core.WithStepUp(w.ctx), w.owner, con, time.Minute, new(false))
			if kelso.CodeOf(err) != problem.Conflict || !strings.Contains(err.Error(), c.want) {
				t.Errorf("a person: %v", err)
			}
			if v, err := w.s().GetProfile(w.ctx, w.owner, con); err != nil || v.WorkerStatus != c.worker {
				t.Errorf("the profile's view says %q of its worker: %v", v.WorkerStatus, err)
			}
		})
	}
}
