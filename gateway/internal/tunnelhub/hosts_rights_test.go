package tunnelhub_test

import (
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
)

// person adds a member with role, and returns their id.
func (w *world) person(handle, role string) core.PrincipalID {
	w.t.Helper()
	id := core.PrincipalID(w.member(handle))
	w.grant(id, role)
	return id
}

func (w *world) grant(user core.PrincipalID, role string) {
	w.t.Helper()
	w.q(func(q *store.Queries) error {
		r, err := q.GetRoleByName(w.ctx, string(w.wsp), role)
		if err != nil {
			return err
		}
		_, err = q.TeamGrantRole(w.ctx, string(w.wsp), ids.New(ids.PrefixRoleBinding), string(user), r.ID)
		return err
	})
}

func (w *world) revoke(user core.PrincipalID, role string) {
	w.t.Helper()
	w.q(func(q *store.Queries) error {
		r, err := q.GetRoleByName(w.ctx, string(w.wsp), role)
		if err != nil {
			return err
		}
		_, err = q.TeamRevokeRole(w.ctx, string(w.wsp), string(user), r.ID)
		return err
	})
}

// tokenBy is a host's join token made by by.
func (w *world) tokenBy(by core.PrincipalID, t tunnelhub.HostToken) (string, error) {
	w.t.Helper()
	jt, err := w.hub.NewHostToken(w.ctx, w.wsp, by, t, time.Hour)
	return jt.Token, err
}

func (w *world) mustTokenBy(by core.PrincipalID, t tunnelhub.HostToken) string {
	w.t.Helper()
	tok, err := w.tokenBy(by, t)
	if err != nil {
		w.t.Fatal(err)
	}
	return tok
}

func refused(t *testing.T, what string, r *brokerv1.RegisterResult, err error) {
	t.Helper()
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("%s: %s %s, %v", what, r.GetStatus(), r.GetBrowserHostId(), err)
	}
}

// A host is found by its key, not by the name a token asks for: a token whose maker may not manage the host of the key
// takes nothing over, pasted or local, of a shared host or another person's. Whoever runs the setup again on their own
// worker goes on, under another name too.
func TestATokenTakesOnlyAHostItsMakerManages(t *testing.T) {
	w := newHostWorld(t)
	ann, bob := w.person("ann", store.RoleMember), w.person("bob", store.RoleMember)
	shared := newBroker(t)
	den := w.enrolHost(shared, "den")
	bobs := newBroker(t)
	r, err := w.registerHost(bobs, w.mustTokenBy(bob, tunnelhub.HostToken{Name: "bobs", Owner: core.UserID(bob), Local: "laptop", Key: bobs.id}))
	if err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE {
		t.Fatalf("bob's host: %v, %v", r, err)
	}
	for _, c := range []struct {
		name string
		key  *fakeBroker
		host string
	}{{"shared", shared, den}, {"bob's", bobs, r.GetBrowserHostId()}} {
		was := w.host(c.host)
		r, err := w.registerHost(c.key, w.mustTokenBy(ann, tunnelhub.HostToken{Name: "mine-" + was.Name, Owner: core.UserID(ann)}))
		refused(t, "ann's pasted token with the key of the "+c.name+" host", r, err)
		if _, err := w.tokenBy(ann, tunnelhub.HostToken{Name: "mine", Owner: core.UserID(ann), Local: "here", Key: c.key.id}); kelso.CodeOf(err) != problem.Conflict {
			t.Errorf("ann's local token for the key of the %s host: %v", c.name, err)
		}
		if now := w.host(c.host); now.Name != was.Name || now.Scope != was.Scope || now.OwnerUserID != nil && *now.OwnerUserID != *was.OwnerUserID ||
			now.Status != tunnelhub.HostActive {
			t.Errorf("the %s host is now %s, %s, %v, %s", c.name, now.Name, now.Scope, now.OwnerUserID, now.Status)
		}
	}

	// A local token made while the key was nobody's: the host of the key is checked at the registration.
	late := newBroker(t)
	early := w.mustTokenBy(ann, tunnelhub.HostToken{Name: "early", Owner: core.UserID(ann), Local: "here", Key: late.id})
	attic := w.enrolHost(late, "attic")
	r, err = w.registerHost(late, early)
	refused(t, "ann's local token, once the key is the shared host's", r, err)
	if h := w.host(attic); h.Name != "attic" || h.Scope != "shared" {
		t.Errorf("the shared host is now %s, %s", h.Name, h.Scope)
	}

	// ann runs the setup again on her own worker, under another name: one touch, as the first time.
	hers := newBroker(t)
	first, err := w.registerHost(hers, w.mustTokenBy(ann, tunnelhub.HostToken{Name: "study", Owner: core.UserID(ann), Local: "laptop", Key: hers.id}))
	if err != nil {
		t.Fatal(err)
	}
	again, err := w.registerHost(hers, w.mustTokenBy(ann, tunnelhub.HostToken{Name: "study-2", Owner: core.UserID(ann), Local: "laptop", Key: hers.id}))
	if err != nil || again.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE || again.GetBrowserHostId() != first.GetBrowserHostId() ||
		w.host(first.GetBrowserHostId()).Name != "study-2" {
		t.Errorf("ann's setup again: %v, %v", again, err)
	}
}

// What the maker or approver may do is read when the token is made, the host approved and the key let in: a right taken
// away since counts no more.
func TestARightThatIsGoneDoesntCount(t *testing.T) {
	w := newHostWorld(t)

	t.Run("a demoted admin's token for a shared host", func(t *testing.T) {
		adm := w.person("adm", store.RoleAdmin)
		for _, local := range []bool{true, false} {
			b := newBroker(t)
			ht := tunnelhub.HostToken{Name: "hall"}
			if local {
				ht.Local, ht.Key = "here", b.id
			}
			tok := w.mustTokenBy(adm, ht)
			w.revoke(adm, store.RoleAdmin)
			r, err := w.registerHost(b, tok)
			refused(t, "local "+map[bool]string{true: "yes", false: "no"}[local], r, err)
			w.grant(adm, store.RoleAdmin)
		}
	})
	for _, c := range []struct {
		name  string
		leave func(q *store.Queries, user string) error
	}{
		{"a removed member", func(q *store.Queries, user string) error {
			_, err := q.MemberLeave(w.ctx, time.Now(), string(w.wsp), user)
			return err
		}},
		{"a disabled member", func(q *store.Queries, user string) error {
			_, err := q.TeamSetUserStatus(w.ctx, "disabled", time.Now(), string(w.wsp), user)
			return err
		}},
	} {
		t.Run(c.name+"'s token for their own host", func(t *testing.T) {
			who := w.person(ids.New(ids.PrefixUser)[4:14], store.RoleMember)
			b := newBroker(t)
			tok := w.mustTokenBy(who, tunnelhub.HostToken{Name: "own-" + string(who)[4:12], Owner: core.UserID(who), Local: "laptop", Key: b.id})
			w.q(func(q *store.Queries) error { return c.leave(q, string(who)) })
			r, err := w.registerHost(b, tok)
			refused(t, c.name, r, err)
		})
	}
	t.Run("a role taken away before the token is made", func(t *testing.T) {
		adm := w.person("adm2", store.RoleAdmin)
		w.revoke(adm, store.RoleAdmin)
		if _, err := w.tokenBy(adm, tunnelhub.HostToken{Name: "cellar"}); kelso.CodeOf(err) != problem.LevelRequired {
			t.Errorf("made: %v", err)
		}
	})
	t.Run("a role taken away before the approval", func(t *testing.T) {
		adm := w.person("adm3", store.RoleAdmin)
		b := newBroker(t)
		r, err := w.registerHost(b, w.hostToken(tunnelhub.HostToken{Name: "garage"}))
		if err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING {
			t.Fatalf("%v, %v", r, err)
		}
		w.revoke(adm, store.RoleAdmin)
		if _, err := w.hub.ApproveHost(w.ctx, w.wsp, r.GetBrowserHostId(), r.GetSas(), adm); kelso.CodeOf(err) != problem.LevelRequired {
			t.Errorf("approved: %v", err)
		}
		if h := w.host(r.GetBrowserHostId()); h.Status != tunnelhub.HostPending {
			t.Errorf("the host is %s", h.Status)
		}
	})
}
