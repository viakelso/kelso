package tunnelhub_test

import (
	"testing"
	"time"

	"connectrpc.com/connect"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// holding runs fn in a transaction of its own and keeps it open, with its locks, until release is called. release
// returns once it has committed.
func (w *world) holding(fn func(q *store.Queries) error) (release func()) {
	w.t.Helper()
	held, goOn, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			if err := fn(q); err != nil {
				return err
			}
			close(held)
			<-goOn
			return nil
		})
	}()
	select {
	case <-held:
	case err := <-done:
		w.t.Fatalf("the transaction that holds: %v", err)
	}
	return func() {
		w.t.Helper()
		close(goOn)
		if err := <-done; err != nil {
			w.t.Fatalf("the transaction that holds: %v", err)
		}
	}
}

// whileHeld runs do while the transaction of hold waits, gives do a moment to get as far as it can, and then lets the
// transaction commit. It returns do's error.
func (w *world) whileHeld(hold func(q *store.Queries) error, do func() error) error {
	w.t.Helper()
	release := w.holding(hold)
	out := make(chan error, 1)
	go func() { out <- do() }()
	time.Sleep(300 * time.Millisecond) // too short only lets do go first, which the fix makes no difference for
	release()
	return <-out
}

// A registration takes the host of its key with its lock before it checks who may manage it: a change of the host's
// owner that commits meanwhile is what it checks, not what it read before. Here ann's token for her own personal host
// comes while the host is being made shared; she may not manage a shared host, so it is refused and the host stays
// shared.
func TestAHostIsCheckedUnderItsLock(t *testing.T) {
	w := newHostWorld(t)
	ann := w.person("ann", store.RoleMember)
	key := newBroker(t)
	first, err := w.registerHost(key, w.mustTokenBy(ann, tunnelhub.HostToken{Name: "den", Owner: core.UserID(ann), Local: "laptop", Key: key.id}))
	if err != nil || first.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE {
		t.Fatalf("ann's host: %v, %v", first, err)
	}
	id := first.GetBrowserHostId()
	again := w.mustTokenBy(ann, tunnelhub.HostToken{Name: "den", Owner: core.UserID(ann), Local: "laptop", Key: key.id})
	shared := func(q *store.Queries) error {
		rows, err := q.BrowserHostLock(w.ctx, string(w.wsp), id)
		if err != nil || len(rows) != 1 {
			t.Fatalf("lock: %v, %d", err, len(rows))
		}
		h := rows[0]
		_, err = q.BrowserHostRetoken(w.ctx, store.BrowserHostRetokenParams{WorkspaceID: string(w.wsp), ID: id, Name: h.Name,
			Status: h.Status, Scope: "shared", JoinTokenID: h.JoinTokenID, Sas: h.Sas, Version: h.Version,
			RegisteredFrom: h.RegisteredFrom, ApprovedBy: h.ApprovedBy, ApprovedAt: h.ApprovedAt})
		return err
	}
	var r *brokerv1.RegisterResult
	err = w.whileHeld(shared, func() (err error) { r, err = w.registerHost(key, again); return err })
	refused(t, "ann's token while her host becomes shared", r, err)
	if h := w.host(id); h.Scope != "shared" || h.OwnerUserID != nil {
		t.Errorf("the host is %s of %v", h.Scope, h.OwnerUserID)
	}
}

// What a person may do is read under the lock of their row that a change of their roles or status takes
// (TeamLockUser). A demotion that holds it first is waited for and counts; a reading that holds it first makes the
// demotion wait until the token or the host is written, so the demotion is never missed in between.
func TestARightIsReadUnderTheMembersLock(t *testing.T) {
	w := newHostWorld(t)
	demote := func(who core.PrincipalID) func(q *store.Queries) error {
		return func(q *store.Queries) error {
			if _, err := q.TeamLockUser(w.ctx, string(w.wsp), string(who)); err != nil {
				return err
			}
			r, err := q.GetRoleByName(w.ctx, string(w.wsp), store.RoleAdmin)
			if err != nil {
				return err
			}
			_, err = q.TeamRevokeRole(w.ctx, string(w.wsp), string(who), r.ID)
			return err
		}
	}

	t.Run("a demotion first, then a token", func(t *testing.T) {
		adm := w.person("adm1", store.RoleAdmin)
		err := w.whileHeld(demote(adm), func() error {
			_, err := w.tokenBy(adm, tunnelhub.HostToken{Name: "hall"})
			return err
		})
		if kelso.CodeOf(err) != problem.LevelRequired {
			t.Errorf("a token by an admin demoted meanwhile: %v", err)
		}
	})
	t.Run("a demotion first, then the registration", func(t *testing.T) {
		adm := w.person("adm2", store.RoleAdmin)
		b := newBroker(t)
		tok := w.mustTokenBy(adm, tunnelhub.HostToken{Name: "porch", Local: "here", Key: b.id})
		var r *brokerv1.RegisterResult
		err := w.whileHeld(demote(adm), func() (err error) { r, err = w.registerHost(b, tok); return err })
		refused(t, "a registration with the token of an admin demoted meanwhile", r, err)
	})
	t.Run("a reading first, then a demotion", func(t *testing.T) {
		adm := w.person("adm3", store.RoleAdmin)
		read := func(q *store.Queries) error {
			ok, err := store.HoldsNow(w.ctx, q, string(w.wsp), string(adm), store.PermBrokersManage)
			if err == nil && !ok {
				t.Error("an admin doesn't hold brokers.manage")
			}
			return err
		}
		release := w.holding(read)
		demoted := make(chan error, 1)
		go func() { demoted <- w.st.WithWorkspace(w.ctx, w.wsp, demote(adm)) }()
		select {
		case err := <-demoted:
			release()
			t.Fatalf("the demotion didn't wait for the reading: %v", err)
		case <-time.After(300 * time.Millisecond):
		}
		release()
		if err := <-demoted; err != nil {
			t.Fatal(err)
		}
	})
}

// A host's old token and its new one used at the same moment both answer: the registration with the new one takes the
// old one too, so both lock the host before any token. Here the new one comes first and waits for the host's row, then the
// old one; in the order token, host, old token they would wait for each other until the database ended one.
func TestAHostsOldAndNewTokenAtOnce(t *testing.T) {
	w := newHostWorld(t)
	b := newBroker(t)
	old := w.hostToken(tunnelhub.HostToken{Name: "den"})
	r, err := w.registerHost(b, old)
	if err != nil || r.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING {
		t.Fatalf("the first registration: %v, %v", r, err)
	}
	id := r.GetBrowserHostId()
	next := w.hostToken(tunnelhub.HostToken{Name: "den", Local: "den", Key: b.id})
	oldReq, nextReq := b.hostRequest(t, old), b.hostRequest(t, next)
	release := w.hold("browser_hosts", id)
	answers := make(chan error, 2)
	register := func(req *brokerv1.RegisterRequest) {
		_, err := w.client(nil).Register(w.ctx, connect.NewRequest(req))
		answers <- err
	}
	go register(nextReq)
	w.waitFor("browser_hosts")
	go register(oldReq)
	w.waitFor("browser_hosts", 2)
	release()
	for range 2 {
		if err := <-answers; err != nil && connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("a registration: %v", err)
		}
	}
	if h := w.host(id); h.Status != tunnelhub.HostActive || h.JoinTokenID == nil || *h.JoinTokenID != tokenID(t, next) {
		t.Errorf("the host is %s with token %v", h.Status, h.JoinTokenID)
	}
}
