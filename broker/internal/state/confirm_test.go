package state_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/passkey"
	"viakelso.com/kelso/pkg/passkey/passkeytest"
)

const (
	adminRP     = "kelso.example"
	adminOrigin = "https://kelso.example"
)

// ghesRecord is a CREATE proposal for a connection of the config test manifest (ghes, 26 Owner-confirmed
// connections) on host, with the derived fence and slots.
func (e *env) ghesRecord(id, host string) brokerlocal.ConnectionRecord {
	e.t.Helper()
	m, ok := e.ms.Get("ghes", 1)
	if !ok {
		e.t.Fatal("no ghes manifest")
	}
	cfg := map[string]string{"host": host}
	fence, err := manifest.ResolveFence(m.Manifest, cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return brokerlocal.ConnectionRecord{V: 1, ID: id, Connector: "ghes", Major: 1, Config: cfg, Fence: fence,
		Slots: manifest.Slots(m.Manifest), Scope: brokerlocal.ScopeShared, Ceiling: wide(), Status: brokerlocal.StatusActive}
}

// owner pins one owner passkey at the broker and returns it.
func (e *env) owner() *passkeytest.Authenticator {
	e.t.Helper()
	a := passkeytest.New(e.t, passkey.AlgES256, adminRP, adminOrigin)
	if _, err := e.st.PinApprovers(brokerlocal.ApproverSet{RPID: adminRP, Origin: adminOrigin, Approvers: []brokerlocal.Approver{
		{User: "usr_owner", Cred: a.CredentialID(), Key: a.COSEKey(), Name: "laptop"}}}); err != nil {
		e.t.Fatal(err)
	}
	return a
}

// confirmed is a CREATE proposal for rec with an owner's confirmation: edit changes the statement before signing.
func (e *env) confirmed(rec brokerlocal.ConnectionRecord, signer *passkeytest.Authenticator, edit func(*brokerlocal.ConnectionStatement)) *brokerv1.ChangeProposal {
	e.t.Helper()
	obj := marshal(e.t, rec)
	now := e.clock.Now()
	s := brokerlocal.ConnectionStatement{V: 1, Wsp: workspace, Brk: broker, Rec: obj, Label: "work-ghes",
		Iat: uint64(now.Unix()), Exp: uint64(now.Add(5 * time.Minute).Unix())}
	if edit != nil {
		edit(&s)
	}
	st, err := brokerlocal.MarshalStatement(s)
	if err != nil {
		e.t.Fatal(err)
	}
	a := signer.Assert(brokerlocal.ConfirmationChallenge(st))
	ev, err := brokerlocal.MarshalEvidence(brokerlocal.ConnectionEvidence{Cred: a.Cred, AD: a.AD, CDJ: a.CDJ, Sig: a.Sig})
	if err != nil {
		e.t.Fatal(err)
	}
	return &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindCreate, ConnectionId: rec.ID, Object: obj,
		Statement: st, Evidence: ev}
}

func TestCreateWellKnownHost(t *testing.T) {
	e := newEnv(t)
	expectOutcome(t, e.create(e.ghesRecord(conA, "acme.ghe.com")), brokerlocal.OutcomeClipped, "")
	rec, ok, err := e.st.Record(conA)
	if err != nil || !ok || rec.Fence["default"][0].Host != "acme.ghe.com" || rec.Ceiling.Access != brokerlocal.AccessRead {
		t.Fatalf("stored %+v, %v, %v", rec, ok, err)
	}
	for _, host := range []string{"ghe.com", "a.b.ghe.com", "acme.ghe.com.evil.example", "git.example.org"} {
		expectOutcome(t, e.create(e.ghesRecord(conB, host)), brokerlocal.OutcomeRefused, brokerlocal.CodeFenceRequiresLocal)
	}
	// A confirmation where none is needed is refused, not ignored.
	o := e.st.Apply(context.Background(), e.confirmed(e.ghesRecord(conC, "other.ghe.com"), e.owner(), nil))
	expectOutcome(t, o, brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)
	gh := e.st.Apply(context.Background(), e.confirmed(e.githubRecord(conC, wide()), e.owner(), nil))
	expectOutcome(t, gh, brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)
}

func TestCreateConfirmed(t *testing.T) {
	e := newEnv(t)
	rec := e.ghesRecord(conA, "git.example.org")
	unpinned := passkeytest.New(t, passkey.AlgES256, adminRP, adminOrigin)
	expectOutcome(t, e.st.Apply(context.Background(), e.confirmed(rec, unpinned, nil)), brokerlocal.OutcomeRefused,
		brokerlocal.CodeApproversUnpinned)

	owner := e.owner()
	p := e.confirmed(rec, owner, nil)
	expectOutcome(t, e.st.Apply(context.Background(), p), brokerlocal.OutcomeClipped, "")
	got, ok, err := e.st.Record(conA)
	if err != nil || !ok || got.Fence["default"][0].Host != "git.example.org" {
		t.Fatalf("stored %+v, %v, %v", got, ok, err)
	}
	// The ceiling is still clipped to the creation cap: a confirmation doesn't widen anything else.
	if got.Ceiling.Access != brokerlocal.AccessRead || got.Ceiling.Raw != brokerlocal.TierDeny {
		t.Errorf("ceiling %+v", got.Ceiling)
	}
	// Replaying the same confirmation creates nothing: the id is used.
	p.ChangeId = changeID()
	expectOutcome(t, e.st.Apply(context.Background(), p), brokerlocal.OutcomeRefused, brokerlocal.CodeConnectionExists)
}

func TestCreateConfirmationRefusals(t *testing.T) {
	e := newEnv(t)
	owner := e.owner()
	stranger := passkeytest.New(t, passkey.AlgEdDSA, adminRP, adminOrigin)
	elsewhere := passkeytest.New(t, passkey.AlgES256, "evil.example", "https://evil.example")
	rec := e.ghesRecord(conB, "git.example.org")
	evil := e.ghesRecord(conB, "evil.example")
	cases := map[string]*brokerv1.ChangeProposal{
		"not pinned":          e.confirmed(rec, stranger, nil),
		"other relying party": e.confirmed(rec, elsewhere, nil),
		"other broker":        e.confirmed(rec, owner, func(s *brokerlocal.ConnectionStatement) { s.Brk = "brk_other" }),
		"other workspace":     e.confirmed(rec, owner, func(s *brokerlocal.ConnectionStatement) { s.Wsp = "wsp_other" }),
		"expired": e.confirmed(rec, owner, func(s *brokerlocal.ConnectionStatement) {
			s.Iat, s.Exp = s.Iat-600, s.Iat-1
		}),
		"from the future": e.confirmed(rec, owner, func(s *brokerlocal.ConnectionStatement) { s.Iat, s.Exp = s.Iat+120, s.Iat+300 }),
		// The gateway shows one host and proposes another: the statement covers the confirmed record only.
		"statement for another host": func() *brokerv1.ChangeProposal {
			p := e.confirmed(rec, owner, nil)
			p.Object = marshal(t, evil)
			return p
		}(),
		"evidence from another statement": func() *brokerv1.ChangeProposal {
			p := e.confirmed(evil, owner, nil)
			p.Evidence = e.confirmed(rec, owner, nil).GetEvidence()
			return p
		}(),
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			expectOutcome(t, e.st.Apply(context.Background(), p), brokerlocal.OutcomeRefused, brokerlocal.CodeConfirmationInvalid)
		})
	}
	for name, p := range map[string]*brokerv1.ChangeProposal{
		"statement without evidence": func() *brokerv1.ChangeProposal { p := e.confirmed(rec, owner, nil); p.Evidence = nil; return p }(),
		"garbage evidence": func() *brokerv1.ChangeProposal {
			p := e.confirmed(rec, owner, nil)
			p.Evidence = []byte{0xa0}
			return p
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			expectOutcome(t, e.st.Apply(context.Background(), p), brokerlocal.OutcomeRefused, brokerlocal.CodeConfirmationInvalid)
		})
	}
	if _, ok, _ := e.st.Record(conB); ok {
		t.Fatal("a refused confirmation created the connection")
	}
	// A confirmation never rides on another kind of proposal.
	n := e.confirmed(rec, owner, nil)
	n.Kind = state.KindNarrow
	expectOutcome(t, e.st.Apply(context.Background(), n), brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)
}

func TestPinApprovers(t *testing.T) {
	e := newEnv(t)
	if a, err := e.st.Approvers(); err != nil || len(a.Approvers) != 0 {
		t.Fatalf("fresh broker pins %+v, %v", a, err)
	}
	before, _ := e.st.ChangeLog(0)
	owner := e.owner()
	again, err := e.st.PinApprovers(func() brokerlocal.ApproverSet { a, _ := e.st.Approvers(); return a }())
	if err != nil || again {
		t.Fatalf("re-pinning the same set changed it: %v, %v", again, err)
	}
	log, _ := e.st.ChangeLog(0)
	if len(log) != len(before)+1 {
		t.Fatalf("change log grew by %d", len(log)-len(before))
	}
	last := log[len(log)-1]
	if last.Kind != brokerlocal.KindSettings || last.ID != brokerlocal.ApproversID || last.Source != state.SourceLocal {
		t.Errorf("logged %+v", last)
	}
	rep, err := e.st.Report()
	if err != nil || len(rep.GetApproverCreds()) != 1 || !bytes.Equal(rep.GetApproverCreds()[0], owner.CredentialID()) {
		t.Fatalf("report %v, %v", rep.GetApproverCreds(), err)
	}

	// An offer from the gateway is kept, never pinned by itself.
	other := passkeytest.New(t, passkey.AlgEdDSA, adminRP, adminOrigin)
	offer := marshal(t, brokerlocal.ApproverSet{V: 1, RPID: adminRP, Origin: adminOrigin, Approvers: []brokerlocal.Approver{
		{User: "usr_intruder", Cred: other.CredentialID(), Key: other.COSEKey()}}})
	e.st.SetApproverOffer(offer)
	if o, ok := e.st.ApproverOffer(); !ok || o.Approvers[0].User != "usr_intruder" {
		t.Fatalf("offer %+v, %v", o, ok)
	}
	p := e.confirmed(e.ghesRecord(conA, "git.example.org"), other, nil)
	expectOutcome(t, e.st.Apply(context.Background(), p), brokerlocal.OutcomeRefused, brokerlocal.CodeConfirmationInvalid)
	e.st.SetApproverOffer([]byte{0xff})
	if _, ok := e.st.ApproverOffer(); ok {
		t.Error("a garbage offer was kept")
	}
	// An answer to ApproversRequest: an empty one is an offer of none, a garbage one drops the offer.
	if err := e.st.SetApproverAnswer(offer); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetApproverAnswer(nil); err != nil {
		t.Fatal(err)
	}
	if o, ok := e.st.ApproverOffer(); !ok || len(o.Approvers) != 0 {
		t.Fatalf("an empty answer: %+v, %v", o, ok)
	}
	if err := e.st.SetApproverAnswer([]byte{0xff}); err == nil {
		t.Error("a garbage answer was accepted")
	}
	if _, ok := e.st.ApproverOffer(); ok {
		t.Error("a garbage answer was kept")
	}

	// Invalid sets are refused; clearing turns confirmations off.
	if _, err := e.st.PinApprovers(brokerlocal.ApproverSet{RPID: adminRP, Origin: "http://kelso.example",
		Approvers: []brokerlocal.Approver{{User: "usr_owner", Cred: owner.CredentialID(), Key: owner.COSEKey()}}}); err == nil {
		t.Error("an http origin was pinned")
	}
	if changed, err := e.st.PinApprovers(brokerlocal.ApproverSet{}); err != nil || !changed {
		t.Fatalf("clear: %v, %v", changed, err)
	}
	p = e.confirmed(e.ghesRecord(conA, "git.example.org"), owner, nil)
	expectOutcome(t, e.st.Apply(context.Background(), p), brokerlocal.OutcomeRefused, brokerlocal.CodeApproversUnpinned)
}
