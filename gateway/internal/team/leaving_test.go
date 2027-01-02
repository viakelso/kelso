package team_test

import (
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/team"
)

func connIDs(cs []team.LeavingConnection) []core.ConnectionID {
	out := []core.ConnectionID{}
	for _, c := range cs {
		out = append(out, core.ConnectionID(c.ID))
	}
	return out
}

// request adds a request of by that ends in so long.
func (e *env) request(id string, by core.UserID, status string, in time.Duration) {
	e.exec(`INSERT INTO approvals (workspace_id, id, call_id, requester_leaf, requester_root, chain, chain_hash, family_id, op, tier, dh, summary,
		policy_version, approvers, expires_at, status) VALUES ($1, $2, $2, $3, $3, ARRAY[$3], '\x00', 'fam_a', 'kelso.settings.team@1', 'op', '\x00', 's',
		'\x00', '{}', now() + make_interval(secs => $5), $4)`, string(e.wsp), id, string(by), status, in.Seconds())
}

// Which shared connections go on with a member's account: the one they signed in, and the one with the account of their personal
// connection, whoever signed it in. Nobody's known is apart, and somebody else's, a bot's and a disabled one are left out. An equal
// account id at another server is another account.
func TestLeavingNamesSharedAccounts(t *testing.T) {
	e := newEnv(t, func(c *team.Config) {
		c.Account = func(c store.Connection) (string, string) {
			kind := ""
			if c.AccountKind != nil {
				kind = *c.AccountKind
			}
			return string(c.Config), kind
		}
	})
	bob, _ := e.member("bob", "member")
	cy, _ := e.member("cy", "member")
	group, brk := e.broker()
	w := string(e.wsp)
	conn := func(scope string, owner core.UserID, account, host string, setBy core.UserID) core.ConnectionID {
		id := e.connection(group, brk, scope, owner)
		e.exec(`UPDATE connections SET account_id = NULLIF($3, ''), account_label = $3, config = jsonb_build_object('host', $4::text) WHERE workspace_id = $1 AND id = $2`,
			w, string(id), account, host)
		e.exec(`INSERT INTO connection_activity (workspace_id, connection_id, credential_set_by) VALUES ($1, $2, NULLIF($3, ''))`, w, string(id), string(setBy))
		return id
	}
	personal := conn("personal", bob, "7", "a", bob)
	signed := conn("shared", "", "8", "a", bob)
	same := conn("shared", "", "7", "a", cy)
	unknown := conn("shared", "", "9", "a", "")
	conn("shared", "", "7", "b", cy)
	conn("shared", "", "10", "a", cy)
	conn("shared", "", "", "a", "")
	bot := conn("shared", "", "11", "a", bob)
	e.exec(`UPDATE connections SET account_kind = 'bot' WHERE workspace_id = $1 AND id = $2`, w, string(bot))
	off := conn("shared", "", "12", "a", bob)
	e.exec(`UPDATE connections SET status = 'disabled' WHERE workspace_id = $1 AND id = $2`, w, string(off))

	l, err := e.svc.Leaving(t.Context(), e.as(e.owner), bob)
	if err != nil {
		t.Fatal(err)
	}
	want := []core.ConnectionID{signed, same}
	slices.Sort(want)
	got := connIDs(l.Theirs)
	slices.Sort(got)
	for _, c := range l.Theirs {
		if why := map[string]string{string(signed): team.ReasonSignedIn, string(same): team.ReasonSameAccount}[c.ID]; c.Reason != why {
			t.Errorf("%s is listed as %q, want %q", c.ID, c.Reason, why)
		}
	}
	if !slices.Equal(got, want) || !slices.Equal(connIDs(l.Unknown), []core.ConnectionID{unknown}) || !slices.Equal(connIDs(l.Personal), []core.ConnectionID{personal}) {
		t.Fatalf("theirs %v, unknown %v, personal %v", got, l.Unknown, l.Personal)
	}
	if e.connStatus(signed) != "active" || e.status(bob) != core.UserActive {
		t.Fatal("the preview changed something")
	}
}

// What ends: only agents and apps that can still work are named, an agent with its last use, and only what waits is counted.
func TestLeavingNamesWhatEnds(t *testing.T) {
	e := newEnv(t)
	bob, _ := e.member("bob", "member")
	w, b := string(e.wsp), string(bob)
	used := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	agent := func(name string, lastUsed time.Time, revoked bool) string {
		id := ids.New(ids.PrefixAgent)
		e.exec(`INSERT INTO agents (workspace_id, id, parent_id, owner_user_id, name, jkt) VALUES ($1, $2, $3, $3, $4, $4)`, w, id, b, name)
		fam := ids.New(ids.PrefixFamily)
		e.exec(`INSERT INTO token_families (workspace_id, id, principal_id, root_principal_id, level, revoked_at)
			VALUES ($1, $2, $3, $4, 'standard', CASE WHEN $5 THEN now() END)`, w, fam, id, b, revoked)
		// The database sets the last use of a new access itself.
		e.exec(`UPDATE token_families SET last_used_at = $3 WHERE workspace_id = $1 AND id = $2`, w, fam, lastUsed)
		return id
	}
	deploy := agent("deploy", used, false)
	agent("old", used, true)
	e.offer(deploy, bob)
	nightly := ids.New(ids.PrefixAgent) // the workspace's own: it goes on, and somebody else has to be asked
	e.exec(`INSERT INTO agents (workspace_id, id, parent_id, name, jkt, responsible) VALUES ($1, $2, $1, 'nightly', 'nightly', $3)`, w, nightly, b)
	e.exec(`INSERT INTO agents (workspace_id, id, parent_id, name, jkt, responsible, status) VALUES ($1, $2, $1, 'former', 'former', $3, 'revoked')`, w, ids.New(ids.PrefixAgent), b)
	app := ids.New(ids.PrefixApp)
	e.exec(`INSERT INTO apps (workspace_id, id, name, client_id, client_auth_method) VALUES ($1, $2, 'Board', 'board', 'none')`, w, app)
	e.exec(`INSERT INTO token_families (workspace_id, id, principal_id, root_principal_id, level, app_id)
		VALUES ($1, $2, $3, $3, 'standard', $4)`, w, ids.New(ids.PrefixFamily), b, app)
	e.request("apr_a", bob, "pending", time.Hour)
	e.request("apr_b", bob, "denied", time.Hour)
	role := e.scalar(`SELECT id FROM roles WHERE workspace_id = $1 AND name = 'member'`, w).(string)
	for i, ended := range []bool{false, true} {
		e.exec(`INSERT INTO invites (workspace_id, id, secret_hash, role_id, created_by, expires_at, revoked_at) VALUES ($1, $2, $3, $4, $5,
			now() + interval '1 day', CASE WHEN $6 THEN now() END)`, w, ids.New(ids.PrefixInvite), []byte{byte(i)}, role, b, ended)
	}
	storetest.WatchSources(t, e.db, w, b)
	for _, paused := range []bool{false, true} {
		storetest.AddWatch(t, e.db, w, b, "", "src_a", paused)
	}
	l, err := e.svc.Leaving(t.Context(), e.as(e.owner), bob)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE agent_offers SET expires_at = now() - interval '1 minute'`)
	if over, err := e.svc.Leaving(t.Context(), e.as(e.owner), bob); err != nil || over.Agents[0].Offered {
		t.Errorf("an offer that ran out counts: %+v, %v", over.Agents, err)
	}
	if !slices.Equal(l.AskedAbout, []team.LeavingAgent{{ID: nightly, Name: "nightly"}}) {
		t.Errorf("asked about %+v", l.AskedAbout)
	}
	if len(l.Agents) != 1 || l.Agents[0].ID != deploy || !l.Agents[0].Offered || !l.Agents[0].LastUsed.Equal(used) || !slices.Equal(l.Apps, []team.LeavingApp{{ID: app, Name: "Board"}}) ||
		l.Requests != 1 || l.Invites != 1 || l.Watches != 2 || l.WatchesActive != 1 || l.Drafts != 0 {
		t.Fatalf("%+v", l)
	}
}

// Whoever can't remove the member doesn't read it: a member, and an admin of an owner.
func TestLeavingIsForWhoeverMayRemove(t *testing.T) {
	e := newEnv(t)
	bob, _ := e.member("bob", "member")
	ada, _ := e.member("ada", "admin")
	for _, c := range []struct {
		by, of core.UserID
		want   problem.Code
	}{{bob, ada, problem.LevelRequired}, {ada, e.owner, problem.LevelRequired}, {ada, core.UserID(ids.New(ids.PrefixUser)), problem.NotFound}} {
		if _, err := e.svc.Leaving(t.Context(), e.as(c.by), c.of); kelso.CodeOf(err) != c.want {
			t.Errorf("%s of %s: %v, want %s", c.by, c.of, err, c.want)
		}
	}
	if _, err := e.svc.Leaving(t.Context(), e.as(ada), bob); err != nil {
		t.Fatal(err)
	}
}

// offer leaves an open offer of the person's agent to the workspace.
func (e *env) offer(agent string, by core.UserID) {
	e.exec(`INSERT INTO agent_offers (workspace_id, agent_id, id, offered_by, every_shared, connections, expires_at) VALUES ($1, $2, 'aof_' || $2, $3, true, '{}', now() + interval '1 day')`,
		string(e.wsp), agent, string(by))
}
