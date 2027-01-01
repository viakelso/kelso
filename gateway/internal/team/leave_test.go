package team_test

import (
	"context"
	"crypto/sha256"
	"slices"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// fakeHub is a broker that applies every proposal and records it.
type fakeHub struct {
	silent    string // a broker that is connected and never answers
	deleted   bool   // the host has deleted every connection
	mu        sync.Mutex
	proposals []*brokerv1.ChangeProposal
}

func (h *fakeHub) Propose(ctx context.Context, _ core.WorkspaceID, brk core.BrokerID, p *brokerv1.ChangeProposal) (core.ChangeOutcome, error) {
	if h.silent != "" && string(brk) == h.silent {
		<-ctx.Done()
		return core.ChangeOutcome{}, ctx.Err()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.proposals = append(h.proposals, p)
	if h.deleted {
		return core.ChangeOutcome{ChangeOutcome: &brokerv1.ChangeOutcome{ChangeId: p.GetChangeId(), Kind: p.GetKind(), Id: p.GetConnectionId(),
			Status: brokerlocal.OutcomeRefused, Code: brokerlocal.CodeConnectionUnknown, RecordRevision: 1}, Run: 1}, nil
	}
	return core.ChangeOutcome{ChangeOutcome: &brokerv1.ChangeOutcome{ChangeId: p.GetChangeId(), Status: brokerlocal.OutcomeApplied, RecordRevision: 1}, Run: 1}, nil
}

func (h *fakeHub) narrowed() map[string]brokerlocal.ConnectionRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]brokerlocal.ConnectionRecord{}
	for _, p := range h.proposals {
		if p.GetKind() != brokerv1.ChangeProposal_NARROW {
			continue
		}
		if rec, err := brokerlocal.DecodeRecord(p.GetObject()); err == nil {
			out[p.GetConnectionId()] = rec
		}
	}
	return out
}

// broker creates a broker group with one active broker and returns their ids.
func (e *env) broker() (group, brk string) {
	e.t.Helper()
	group, brk = ids.New(ids.PrefixBrokerGroup), ids.New(ids.PrefixBroker)
	e.exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, $3)`, string(e.wsp), group, group)
	e.exec(`INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, status, sas, join_token_id)
		VALUES ($1, $2, $3, '\x01', '\x02', '\x03', 'active', 'sas', $4)`, string(e.wsp), brk, group, "join_"+brk)
	return group, brk
}

// connection creates an active connection held by brk, with the broker's record of it; owner is "" for shared.
func (e *env) connection(group, brk, scope string, owner core.UserID) core.ConnectionID {
	e.t.Helper()
	id := ids.New(ids.PrefixConnection)
	rec := brokerlocal.ConnectionRecord{V: 1, ID: id, Connector: "github", Major: 1, Config: map[string]string{},
		Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "api.github.com", PathPrefix: "/"}}}, Slots: []string{"default"}, Scope: scope, Owner: string(owner),
		Ceiling: brokerlocal.Ceiling{Access: "read_write", Ops: []string{"*"}, Raw: brokerlocal.TierDeny, MCP: brokerlocal.TierDeny}, Status: brokerlocal.StatusActive}
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		e.t.Fatal(err)
	}
	d := sha256.Sum256(obj)
	var own any
	if owner != "" {
		own = string(owner)
	}
	e.exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, broker_id, status, origin,
		scope, owner_user_id, record, record_digest)
		VALUES ($1, $2, $3, 'github', 1, $4, $5, 'active', 'tunnel', $6, $7, $8, $9)`,
		string(e.wsp), id, "c-"+id[len(id)-6:], group, brk, scope, own, obj, d[:])
	return core.ConnectionID(id)
}

func (e *env) connStatus(id core.ConnectionID) string {
	return e.scalar(`SELECT status FROM connections WHERE workspace_id = $1 AND id = $2`, string(e.wsp), string(id)).(string)
}

// After a removal the member's tokens, sessions and devices are revoked, their personal connections are disabled
// at the gateway and at the broker (a narrowing proposal), the users row is left, the index row has ended, and the
// account still exists.
func TestRemoveRunsTheLeaveProcedure(t *testing.T) {
	e := newEnv(t)
	ctx := stepped()
	admin, _ := e.member("ada", "admin")
	bob, bobAcc := e.member("bob", "member")
	group, brk := e.broker()
	personal := e.connection(group, brk, "personal", bob)
	shared := e.connection(group, brk, "shared", "")
	w, b := string(e.wsp), string(bob)
	fam, agent, dev, pat := ids.New(ids.PrefixFamily), ids.New(ids.PrefixAgent), ids.New(ids.PrefixDevice), ids.New(ids.PrefixPAT)
	e.exec(`INSERT INTO agents (workspace_id, id, parent_id, owner_user_id, name, jkt) VALUES ($1, $2, $3, $3, 'bot', 'jkt')`, w, agent, b)
	e.offer(agent, bob)
	e.exec(`INSERT INTO devices (workspace_id, id, user_id, name) VALUES ($1, $2, $3, 'laptop')`, w, dev, b)
	e.exec(`INSERT INTO token_families (workspace_id, id, principal_id, root_principal_id, level)
		VALUES ($1, $2, $3, $4, 'standard')`, w, fam, agent, b)
	e.exec(`INSERT INTO pats (workspace_id, id, principal_id, secret_hash, expires_at) VALUES ($1, $2, $3, '\x00', now() + interval '1 day')`, w, pat, agent)
	e.exec(`INSERT INTO connection_members (workspace_id, id, connection_id, principal_id, access) VALUES ($1, $2, $3, $4, 'read')`,
		w, ids.New(ids.PrefixMember), string(shared), b)

	for user, bundle := range map[string]string{b: ids.New(ids.PrefixBundle), string(admin): ids.New(ids.PrefixBundle)} {
		e.exec(`INSERT INTO access_bundles (workspace_id, id, owner_user_id, name) VALUES ($1, $2, $3, 'work')`, w, bundle, user)
		e.exec(`INSERT INTO access_bundle_entries (workspace_id, bundle_id, connection_id) VALUES ($1, $2, $3)`, w, bundle, string(shared))
	}

	left, err := e.svc.RemoveUser(ctx, e.as(admin), bob)
	if err != nil {
		t.Fatal(err)
	}
	if e.status(bob) != core.UserLeft {
		t.Fatalf("status = %s", e.status(bob))
	}
	if !slices.Equal(left.Connections, []core.ConnectionID{personal}) || !slices.Equal(left.Told, left.Connections) ||
		!slices.Equal(left.RevokeAt, []string{"github"}) || left.Families != 1 {
		t.Fatalf("left = %+v", left)
	}
	if e.connStatus(personal) != "disabled" || e.connStatus(shared) != "active" {
		t.Fatalf("connections = %s, %s", e.connStatus(personal), e.connStatus(shared))
	}
	got := e.hub.narrowed()
	if rec, ok := got[string(personal)]; !ok || rec.Status != brokerlocal.StatusDisabled || len(got) != 1 {
		t.Fatalf("narrowed at the broker: %+v", got)
	}
	if !e.scalar(`SELECT stops = 1 AND confirmed_stop = stops AND confirmed_run = 1 AND confirmed_revision = 1 FROM connections WHERE id = $1`, string(personal)).(bool) {
		t.Error("the stop is confirmed without the broker's place")
	}
	checks := map[string]string{
		"family": `SELECT count(*) FROM token_families WHERE id = '` + fam + `' AND revoked_at IS NULL`,
		"offer":  `SELECT count(*) FROM agent_offers`,
		"agent":  `SELECT count(*) FROM agents WHERE id = '` + agent + `' AND status = 'active'`,
		"device": `SELECT count(*) FROM devices WHERE id = '` + dev + `' AND status = 'active'`,
		"bundle": `SELECT count(*) - 1 FROM access_bundles WHERE owner_user_id IN ('` + b + `', '` + string(admin) + `')`, // the admin's stays
		"pat":    `SELECT count(*) FROM pats WHERE id = '` + pat + `' AND revoked_at IS NULL`,
		"index":  `SELECT count(*) FROM ` + e.db.IdentitySchema + `.memberships WHERE user_id = '` + b + `' AND status = 'active'`,
	}
	for what, q := range checks {
		if n := e.scalar(q).(int64); n != 0 {
			t.Errorf("%s still live after the removal", what)
		}
	}
	// The shared connection keeps bob's row: a left user's row admits nobody, and the list stays a list.
	if n := e.scalar(`SELECT count(*) FROM connection_members WHERE principal_id = $1`, b).(int64); n != 1 {
		t.Fatalf("connection_members rows of the removed user = %d", n)
	}
	if n := e.scalar(`SELECT count(*) FROM `+e.db.IdentitySchema+`.accounts WHERE id = $1`, string(bobAcc)).(int64); n != 1 {
		t.Fatal("the account went with the membership")
	}
	if _, err := store.CheckMembership(ctx, e.st, e.idn, string(bobAcc), e.wsp); err == nil {
		t.Fatal("the left membership still admits")
	}
	if ev := e.events("user.left"); len(ev) != 1 || ev[0].Fields["removed"] != true {
		t.Fatalf("user.left = %+v", ev)
	}
	if _, err := e.svc.RemoveUser(ctx, e.as(admin), bob); code(err) != problem.NotFound {
		t.Fatalf("remove twice: %v", err)
	}
}

// A personal connection of the member is being added while they are removed. The removal waits for it, and disables it too.
func TestARemovalWaitsForANewConnection(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(stepped(), time.Minute)
	defer cancel()
	admin, _ := e.member("ada", "admin")
	bob, _ := e.member("bob", "member")
	group, brk := e.broker()
	owner, added := string(bob), ids.New(ids.PrefixConnection)
	locks, removed := storetest.Open(t, e.db.AppDSN), make(chan error, 1)
	if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
		if _, err := q.ConnectionInsert(ctx, store.ConnectionInsertParams{WorkspaceID: string(e.wsp), ID: added, Label: "added",
			Connector: "github", ConnectorMajor: 1, Scope: "personal", OwnerUserID: &owner, BrokerGroupID: &group, BrokerID: &brk,
			Config: []byte(`{}`), Status: "active", Health: "unknown", Origin: "tunnel", Now: time.Now()}); err != nil {
			return err
		}
		go func() {
			_, err := e.svc.RemoveUser(ctx, e.as(admin), bob)
			removed <- err
		}()
		select {
		case err := <-removed:
			t.Error("the removal didn't wait")
			removed <- err
		case ok := <-waited(ctx, locks):
			if !ok {
				t.Error("the removal neither ended nor waited")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-removed; err != nil {
		t.Fatal(err)
	}
	if st := e.connStatus(core.ConnectionID(added)); st != "disabled" {
		t.Errorf("the connection added meanwhile is %s", st)
	}
}

func waited(ctx context.Context, locks *storetest.DB) <-chan bool {
	c := make(chan bool, 1)
	go func() { c <- locks.WaitBlocked(ctx) }()
	return c
}

func TestRemoveRules(t *testing.T) {
	e := newEnv(t)
	ctx := stepped()
	admin, _ := e.member("ada", "admin")
	if _, err := e.svc.RemoveUser(ctx, e.as(admin), e.owner); code(err) != problem.LevelRequired {
		t.Fatalf("an admin removes an owner: %v", err)
	}
	if _, err := e.svc.RemoveUser(ctx, e.as(admin), admin); code(err) != problem.InvalidInput {
		t.Fatalf("remove yourself: %v", err)
	}
	if _, err := e.svc.LeaveSelf(ctx, e.as(e.owner)); code(err) != problem.LastOwner {
		t.Fatalf("the last owner leaves: %v", err)
	}
	if _, err := e.svc.LeaveSelf(ctx, e.as(admin)); err != nil {
		t.Fatal(err)
	}
	if e.status(admin) != core.UserLeft {
		t.Fatal("not left")
	}
}

// Two owners leaving at once leave one owner.
func TestConcurrentLeavesKeepAnOwner(t *testing.T) {
	for range 5 {
		e := newEnv(t)
		ctx := stepped()
		second, _ := e.member("ada", "owner")
		var wg sync.WaitGroup
		errs := make([]error, 2)
		wg.Go(func() { _, errs[0] = e.svc.LeaveSelf(ctx, e.as(e.owner)) })
		wg.Go(func() { _, errs[1] = e.svc.LeaveSelf(ctx, e.as(second)) })
		wg.Wait()
		if (errs[0] == nil) == (errs[1] == nil) {
			t.Fatalf("errs = %v, want exactly one last_owner", errs)
		}
		active := 0
		for _, u := range []core.UserID{e.owner, second} {
			if e.status(u) == core.UserActive {
				active++
			}
		}
		if active != 1 {
			t.Fatalf("active owners = %d", active)
		}
	}
}

// The broker made a change whose outcome was lost, then the member leaves: their connection is disabled here, and the broker
// can't be told. Its record, asked for later, leaves the connection disabled and says what the broker is to be sent.
func TestALateRecordKeepsALeaversConnectionDisabled(t *testing.T) {
	e := newEnv(t)
	bob, _ := e.member("bob", "member")
	group, brk := e.broker()
	personal := e.connection(group, brk, "personal", bob)
	w, con := string(e.wsp), string(personal)
	rec, err := brokerlocal.DecodeRecord(e.scalar(`SELECT record FROM connections WHERE workspace_id = $1 AND id = $2`, w, con).([]byte))
	if err != nil {
		t.Fatal(err)
	}
	rec.Ceiling.Access = "read"
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256(obj)
	e.exec(`UPDATE connections SET record_digest = $3 WHERE workspace_id = $1 AND id = $2`, w, con, d[:])
	if _, err := e.svc.LeaveSelf(stepped(), e.as(bob)); err != nil {
		t.Fatal(err)
	}
	if n := len(e.hub.narrowed()); n != 0 {
		t.Fatalf("%d proposals made from an old record", n)
	}
	todo, err := routing.NewState(e.st.WithWorkspace, nil).BrokerRecord(context.Background(), e.wsp, core.BrokerID(brk), con, obj, core.RecordPlace{})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.connStatus(personal); got != "disabled" || len(todo.Disable) != 1 {
		t.Errorf("status %s, to disable %v", got, todo.Disable)
	}
}

// A rejoin is a new membership with a new usr_, and the old personal connections stay disabled and out of reach.
func TestRejoinIsANewMembership(t *testing.T) {
	e := newEnv(t)
	ctx := stepped()
	bob, acc := e.member("bob", "member")
	group, brk := e.broker()
	personal := e.connection(group, brk, "personal", bob)
	if _, err := e.svc.LeaveSelf(ctx, e.as(bob)); err != nil {
		t.Fatal(err)
	}
	inv, err := e.svc.Invite(ctx, e.as(e.owner), "member", 0)
	if err != nil {
		t.Fatal(err)
	}
	u, err := e.svc.JoinWithAccount(ctx, e.wsp, inv.Token, acc)
	if err != nil {
		t.Fatal(err)
	}
	if u.ID == bob {
		t.Fatal("a rejoin revived the old usr_")
	}
	if e.connStatus(personal) != "disabled" {
		t.Fatal("the old personal connection came back")
	}
	m := team.NewMembership(e.st)
	if ok, err := m.Visible(ctx, e.as(u.ID), personal); err != nil || ok {
		t.Fatalf("the new membership sees the old personal connection: %v %v", ok, err)
	}
	if got, err := store.CheckMembership(ctx, e.st, e.idn, string(acc), e.wsp); err != nil || got != u.ID {
		t.Fatalf("CheckMembership = %s, %v", got, err)
	}
}

// fakeReassigner, fakeWatches and fakeSubs record the leave procedure's calls to their blocks.
type fakeReassigner struct {
	users     []core.UserID
	withdrawn []string
}

func (f *fakeReassigner) WithdrawAll(_ context.Context, _ core.WorkspaceID, ids []string, _, _ string) error {
	f.withdrawn = append(f.withdrawn, ids...)
	return nil
}

func (f *fakeReassigner) ReassignFor(_ context.Context, _ core.WorkspaceID, u core.UserID) error {
	f.users = append(f.users, u)
	return nil
}

type fakeWatches struct{ n int }

func (f *fakeWatches) Enforce(context.Context, core.WorkspaceID) (int, error) { f.n++; return 0, nil }

type fakeSubs struct{ roots []core.PrincipalID }

func (f *fakeSubs) DeleteForChain(_ context.Context, _ core.WorkspaceID, root core.PrincipalID, client string) (int, error) {
	if client == "" {
		f.roots = append(f.roots, root)
	}
	return 0, nil
}

func TestLeaveReachesApprovalsWatchesAndSubscriptions(t *testing.T) {
	r, w, s := &fakeReassigner{}, &fakeWatches{}, &fakeSubs{}
	e := newEnv(t, func(c *team.Config) { c.Reassigner, c.Watches, c.Subscriptions = r, w, s })
	bob, _ := e.member("bob", "member", "approver")
	// Of the requests only those of the member that wait are withdrawn.
	e.request("apr_waits", bob, "pending", time.Hour)
	e.request("apr_denied", bob, "denied", time.Hour)
	e.request("apr_late", bob, "pending", -time.Hour)
	e.request("apr_others", e.owner, "pending", time.Hour)
	if _, err := e.svc.LeaveSelf(stepped(), e.as(bob)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.withdrawn, []string{"apr_waits"}) {
		t.Fatalf("withdrawn %v", r.withdrawn)
	}
	if !slices.Equal(r.users, []core.UserID{bob}) || w.n != 1 || !slices.Equal(s.roots, []core.PrincipalID{core.PrincipalID(bob)}) {
		t.Fatalf("reassigned %v, watches enforced %d, subscriptions of %v", r.users, w.n, s.roots)
	}
}

// stepped is the context of a request that carries a verified step-up, as the API's member routes pass it (any change
// to an owner's role asks for one).
func stepped() context.Context { return core.WithStepUp(context.Background()) }

// The member's connection was deleted on the broker's host before they leave: its broker has nothing to disable, which
// counts as told and is audited as what it is.
func TestLeavingWithAConnectionDeletedOnTheHost(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.member("ada", "admin")
	bob, _ := e.member("bob", "member")
	group, brk := e.broker()
	personal := e.connection(group, brk, "personal", bob)
	e.hub.deleted = true
	left, err := e.svc.RemoveUser(stepped(), e.as(admin), bob)
	if err != nil || !slices.Equal(left.Told, []core.ConnectionID{personal}) {
		t.Fatalf("told %v, %v", left.Told, err)
	}
	if !e.scalar(`SELECT kelso_deleted_at_broker(absent_run, absent_revision, record_run, record_revision) AND stops > stops_confirmed FROM connections WHERE id = $1`, string(personal)).(bool) {
		t.Error("the deletion isn't noted, or it confirmed the stop")
	}
	if ev := e.events(routing.EventDeletedAtBroker); len(ev) != 1 || ev[0].Fields["connection"] != string(personal) {
		t.Errorf("entries %+v", ev)
	}
}
