package tunnelhub_test

import (
	"encoding/json"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// A group that lets brokers in by themselves does so only on the word of a maker who may still manage brokers: a token
// of an admin who was demoted since makes its broker wait for an approval, and is not refused. The owner's token lets its
// broker in as before.
func TestAGroupThatLetsBrokersInAsksTheMakerOfNow(t *testing.T) {
	w := newWorld(t)
	ann := w.person("ann", store.RoleAdmin)
	w.q(func(q *store.Queries) error {
		_, err := q.BrokerGroupInsert(w.ctx, store.BrokerGroupInsertParams{WorkspaceID: string(w.wsp), ID: ids.New(ids.PrefixBrokerGroup),
			Name: "open", Labels: json.RawMessage(`{}`), AutoApprove: true, RequiredAssurance: "none", Now: time.Now()})
		return err
	})
	byAnn, err := w.hub.NewJoinToken(w.ctx, w.wsp, "open", ann, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	byOwner, err := w.hub.NewJoinToken(w.ctx, w.wsp, "open", w.owner, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	w.revoke(ann, store.RoleAdmin)
	c := w.client(nil)
	b := newBroker(t)
	r, err := c.Register(w.ctx, connect.NewRequest(b.registerRequest(t, byAnn.Token)))
	if err != nil || r.Msg.GetStatus() != brokerv1.RegisterResult_STATUS_PENDING || len(r.Msg.GetCertificate()) != 0 {
		t.Fatalf("a demoted admin's token: %s %v", r.Msg.GetStatus(), err)
	}
	other := newBroker(t)
	r, err = c.Register(w.ctx, connect.NewRequest(other.registerRequest(t, byOwner.Token)))
	if err != nil || r.Msg.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE || len(r.Msg.GetCertificate()) == 0 {
		t.Fatalf("the owner's token: %s %v", r.Msg.GetStatus(), err)
	}
}

// A demotion that is under way when a broker registers in such a group is waited for and counts: the broker waits for an
// approval.
func TestAGroupThatLetsBrokersInWaitsForADemotion(t *testing.T) {
	w := newWorld(t)
	adm := w.person("adm", store.RoleAdmin)
	w.q(func(q *store.Queries) error {
		_, err := q.BrokerGroupInsert(w.ctx, store.BrokerGroupInsertParams{WorkspaceID: string(w.wsp), ID: ids.New(ids.PrefixBrokerGroup),
			Name: "open", Labels: json.RawMessage(`{}`), AutoApprove: true, RequiredAssurance: "none", Now: time.Now()})
		return err
	})
	tok, err := w.hub.NewJoinToken(w.ctx, w.wsp, "open", adm, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	demote := func(q *store.Queries) error {
		if _, err := q.TeamLockUser(w.ctx, string(w.wsp), string(adm)); err != nil {
			return err
		}
		r, err := q.GetRoleByName(w.ctx, string(w.wsp), store.RoleAdmin)
		if err != nil {
			return err
		}
		_, err = q.TeamRevokeRole(w.ctx, string(w.wsp), string(adm), r.ID)
		return err
	}
	b := newBroker(t)
	var r *connect.Response[brokerv1.RegisterResult]
	err = w.whileHeld(demote, func() (err error) {
		r, err = w.client(nil).Register(w.ctx, connect.NewRequest(b.registerRequest(t, tok.Token)))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if s := r.Msg.GetStatus(); s != brokerv1.RegisterResult_STATUS_PENDING {
		t.Fatalf("a registration while its maker is demoted: %s", s)
	}
}
