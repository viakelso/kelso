package tunnelhub_test

import (
	"bytes"
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/passkey"
	"viakelso.com/kelso/pkg/passkey/passkeytest"
)

// RegisterResult carries the owners' passkeys for the joining broker to pin, Welcome offers them again, and the
// credential ids a broker reports pinned are what the admin asks a passkey from (26 Pinned approvers). A passkey
// added during the session is offered on the broker's ApproversRequest.
func TestApproversAtJoinWelcomeAndState(t *testing.T) {
	w := newWorld(t)
	key := passkeytest.New(t, passkey.AlgES256, "gw.test", "https://gw.test")
	set := brokerlocal.ApproverSet{V: 1, RPID: "gw.test", Origin: "https://gw.test", Approvers: []brokerlocal.Approver{
		{User: string(w.owner), Cred: key.CredentialID(), Key: key.COSEKey(), Name: "laptop"}}}
	var cur atomic.Pointer[brokerlocal.ApproverSet]
	cur.Store(&set)
	w.hub.SetApprovers(func(context.Context, core.WorkspaceID) (brokerlocal.ApproverSet, error) { return *cur.Load(), nil })
	want, err := brokerlocal.MarshalApproverSet(set)
	if err != nil {
		t.Fatal(err)
	}

	b := newBroker(t)
	jt, err := w.hub.NewJoinToken(w.ctx, w.wsp, "default", w.owner, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c := w.client(nil)
	if _, err := c.Register(w.ctx, connect.NewRequest(b.registerRequest(t, jt.Token))); err != nil {
		t.Fatal(err)
	}
	w.q(func(q *store.Queries) error {
		return q.BrokerApprove(w.ctx, "usr_test", time.Now(), string(w.wsp), string(b.id))
	})
	r, err := c.Register(w.ctx, connect.NewRequest(b.registerRequest(t, jt.Token)))
	if err != nil || r.Msg.GetStatus() != brokerv1.RegisterResult_STATUS_ACTIVE || !bytes.Equal(r.Msg.GetApprovers(), want) {
		t.Fatalf("register: %v %v", r, err)
	}
	b.cert = r.Msg.GetCertificate()

	s := w.client(b.tlsCert()).Connect(w.ctx)
	t.Cleanup(func() { _ = s.CloseRequest(); _ = s.CloseResponse() })
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_Hello{Hello: &brokerv1.Hello{
		BrokerId: string(b.id), Version: "1.0.0", ProtocolVersions: []uint32{1}, Run: "start", MaxInflight: 8}}}); err != nil {
		t.Fatal(err)
	}
	f, err := s.Receive()
	if err != nil || !bytes.Equal(f.GetWelcome().GetApprovers(), want) {
		t.Fatalf("welcome %v %v", f, err)
	}
	if _, ok := w.hub.ApproverCreds(w.wsp, b.id); ok {
		t.Fatal("pins known before the broker reported them")
	}
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1,
		StateDigest: make([]byte, 32), ApproverCreds: [][]byte{key.CredentialID(), {}, make([]byte, 2000)}}}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		creds, ok := w.hub.ApproverCreds(w.wsp, b.id)
		if ok {
			// Malformed ids are dropped.
			if len(creds) != 1 || !bytes.Equal(creds[0], key.CredentialID()) {
				t.Fatalf("creds %x", creds)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the reported pins never arrived")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, ok := w.hub.ApproverCreds("wsp_other", b.id); ok {
		t.Fatal("another workspace's view")
	}
	if by := w.hub.PinnedBy(w.wsp, key.CredentialID()); len(by) != 1 || by[0] != b.id {
		t.Fatalf("pinned by %v", by)
	}
	if by := w.hub.PinnedBy(w.wsp, []byte("other")); len(by) != 0 {
		t.Fatalf("pinned by %v", by)
	}
	// 27: the management the broker reports; a broker that reported none is remote, malformed ids are dropped and a
	// maximum that doesn't decode is a full lock.
	if m, ok := w.hub.Management(w.wsp, b.id); !ok || m.Mode != brokerlocal.ModeRemote || len(m.Locks) != 0 {
		t.Fatalf("management before a report %+v %v", m, ok)
	}
	readOnly, err := brokerlocal.Marshal(brokerlocal.DefaultCreationCap())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_State{State: &brokerv1.StateReport{RecordRevision: 1,
		StateDigest: make([]byte, 32), ApproverCreds: [][]byte{key.CredentialID()}, ManagementMode: brokerlocal.ModeLocal,
		Locks: []*brokerv1.ConnectionLock{{ConnectionId: "con_b", Max: readOnly, Full: true}, {ConnectionId: "con_a", Max: readOnly},
			{ConnectionId: "usr_x", Max: readOnly}, {ConnectionId: "con_c", Max: []byte{0x01}}}}}}); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		m, _ := w.hub.Management(w.wsp, b.id)
		if m.Mode == brokerlocal.ModeLocal {
			a, aok := m.Lock("con_a")
			bl, bok := m.Lock("con_b")
			c, cok := m.Lock("con_c")
			if len(m.Locks) != 3 || !aok || a.Full || a.Max == nil || a.Max.Access != brokerlocal.AccessRead ||
				!bok || !bl.Full || !cok || !c.Full || c.Max != nil {
				t.Fatalf("locks %+v", m.Locks)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the reported management never arrived")
		}
	}
	if _, ok := w.hub.Management("wsp_other", b.id); ok {
		t.Fatal("another workspace's view of management")
	}

	// An owner adds a passkey during the session: the broker's request gets the new set, its id echoed.
	second := passkeytest.New(t, passkey.AlgES256, "gw.test", "https://gw.test")
	next := set
	next.Approvers = append(slices.Clone(set.Approvers), brokerlocal.Approver{User: string(w.owner), Cred: second.CredentialID(),
		Key: second.COSEKey(), Name: "phone"})
	cur.Store(&next)
	wantNext, err := brokerlocal.MarshalApproverSet(next)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_ApproversRequest{ApproversRequest: &brokerv1.ApproversRequest{
		RequestId: "req-1"}}}); err != nil {
		t.Fatal(err)
	}
	for {
		f, err := s.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if o := f.GetApproverOffer(); o != nil {
			if o.GetRequestId() != "req-1" || !bytes.Equal(o.GetApprovers(), wantNext) {
				t.Fatalf("offer %v", o)
			}
			break
		}
	}
	// No passkey left: the answer is empty, not the old set.
	cur.Store(&brokerlocal.ApproverSet{V: 1, RPID: "gw.test", Origin: "https://gw.test"})
	if err := s.Send(&brokerv1.BrokerFrame{Frame: &brokerv1.BrokerFrame_ApproversRequest{ApproversRequest: &brokerv1.ApproversRequest{
		RequestId: "req-2"}}}); err != nil {
		t.Fatal(err)
	}
	for {
		f, err := s.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if o := f.GetApproverOffer(); o != nil {
			if o.GetRequestId() != "req-2" || len(o.GetApprovers()) != 0 {
				t.Fatalf("offer %v", o)
			}
			break
		}
	}
}
