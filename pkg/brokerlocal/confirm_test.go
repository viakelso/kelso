package brokerlocal_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/passkey"
	"viakelso.com/kelso/pkg/passkey/passkeytest"
)

const (
	rpID   = "kelso.example"
	origin = "https://kelso.example"
)

type confirmFixture struct {
	owner *passkeytest.Authenticator
	pins  brokerlocal.ApproverSet
	rec   []byte
	now   time.Time
}

func newConfirmFixture(t *testing.T) confirmFixture {
	owner := passkeytest.New(t, passkey.AlgES256, rpID, origin)
	pins := brokerlocal.ApproverSet{V: 1, RPID: rpID, Origin: origin, Approvers: []brokerlocal.Approver{
		{User: "usr_owner", Cred: owner.CredentialID(), Key: owner.COSEKey(), Name: "laptop"}}}
	if err := brokerlocal.ValidateApproverSet(pins); err != nil {
		t.Fatal(err)
	}
	return confirmFixture{owner: owner, pins: pins, rec: []byte{0xa1, 0x61, 0x76, 0x01}, now: time.Unix(1_800_000_000, 0)}
}

func (f confirmFixture) statement(t *testing.T, edit func(*brokerlocal.ConnectionStatement)) []byte {
	s := brokerlocal.ConnectionStatement{V: 1, Wsp: "wsp_a", Brk: "brk_a", Rec: f.rec, Label: "work-jira",
		Iat: uint64(f.now.Unix()), Exp: uint64(f.now.Add(5 * time.Minute).Unix())}
	if edit != nil {
		edit(&s)
	}
	b, err := brokerlocal.MarshalStatement(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func evidence(t *testing.T, a passkey.Assertion) []byte {
	b, err := brokerlocal.MarshalEvidence(brokerlocal.ConnectionEvidence{Cred: a.Cred, AD: a.AD, CDJ: a.CDJ, Sig: a.Sig})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyConfirmation(t *testing.T) {
	f := newConfirmFixture(t)
	st := f.statement(t, nil)
	ev := evidence(t, f.owner.Assert(brokerlocal.ConfirmationChallenge(st)))
	want := brokerlocal.Expect{Workspace: "wsp_a", Broker: "brk_a", Object: f.rec, Now: f.now}
	s, ap, err := brokerlocal.VerifyConfirmation(st, ev, want, f.pins)
	if err != nil {
		t.Fatal(err)
	}
	if ap.User != "usr_owner" || s.Label != "work-jira" {
		t.Errorf("approver %+v, statement %+v", ap, s)
	}

	stranger := passkeytest.New(t, passkey.AlgEdDSA, rpID, origin)
	phished := passkeytest.New(t, passkey.AlgES256, "evil.example", "https://evil.example")
	other := f.statement(t, func(s *brokerlocal.ConnectionStatement) { s.Rec = []byte{0xa0} })
	for name, c := range map[string]struct {
		st, ev []byte
		want   brokerlocal.Expect
		pins   brokerlocal.ApproverSet
	}{
		"other workspace":          {st, ev, brokerlocal.Expect{Workspace: "wsp_b", Broker: "brk_a", Object: f.rec, Now: f.now}, f.pins},
		"other broker":             {st, ev, brokerlocal.Expect{Workspace: "wsp_a", Broker: "brk_b", Object: f.rec, Now: f.now}, f.pins},
		"other record":             {st, ev, brokerlocal.Expect{Workspace: "wsp_a", Broker: "brk_a", Object: []byte{0xa0}, Now: f.now}, f.pins},
		"expired":                  {st, ev, brokerlocal.Expect{Workspace: "wsp_a", Broker: "brk_a", Object: f.rec, Now: f.now.Add(6 * time.Minute)}, f.pins},
		"from the future":          {st, ev, brokerlocal.Expect{Workspace: "wsp_a", Broker: "brk_a", Object: f.rec, Now: f.now.Add(-time.Minute)}, f.pins},
		"nothing pinned":           {st, ev, want, brokerlocal.ApproverSet{V: 1}},
		"stranger's passkey":       {st, evidence(t, stranger.Assert(brokerlocal.ConfirmationChallenge(st))), want, f.pins},
		"other rp":                 {st, evidence(t, phished.Assert(brokerlocal.ConfirmationChallenge(st))), want, f.pins},
		"signed another statement": {st, evidence(t, f.owner.Assert(brokerlocal.ConfirmationChallenge(other))), want, f.pins},
		"statement swapped":        {other, ev, brokerlocal.Expect{Workspace: "wsp_a", Broker: "brk_a", Object: []byte{0xa0}, Now: f.now}, f.pins},
		"garbage statement":        {[]byte{0xff}, ev, want, f.pins},
		"garbage evidence":         {st, []byte{0xa0}, want, f.pins},
	} {
		if _, _, err := brokerlocal.VerifyConfirmation(c.st, c.ev, c.want, c.pins); !errors.Is(err, brokerlocal.ErrConfirmation) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStatementShape(t *testing.T) {
	f := newConfirmFixture(t)
	for name, edit := range map[string]func(*brokerlocal.ConnectionStatement){
		"version":        func(s *brokerlocal.ConnectionStatement) { s.V = 2 },
		"no record":      func(s *brokerlocal.ConnectionStatement) { s.Rec = nil },
		"bad label":      func(s *brokerlocal.ConnectionStatement) { s.Label = "Not A Label" },
		"exp before iat": func(s *brokerlocal.ConnectionStatement) { s.Exp = s.Iat },
		"too long":       func(s *brokerlocal.ConnectionStatement) { s.Exp = s.Iat + 601 },
		"no broker":      func(s *brokerlocal.ConnectionStatement) { s.Brk = "" },
	} {
		s := brokerlocal.ConnectionStatement{V: 1, Wsp: "wsp_a", Brk: "brk_a", Rec: f.rec, Label: "l", Iat: 10, Exp: 20}
		edit(&s)
		if _, err := brokerlocal.MarshalStatement(s); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	st := f.statement(t, nil)
	if _, err := brokerlocal.DecodeStatement(append(st, 0)); err == nil {
		t.Error("trailing byte accepted")
	}
}

func TestApproverSet(t *testing.T) {
	f := newConfirmFixture(t)
	b, err := brokerlocal.MarshalApproverSet(f.pins)
	if err != nil {
		t.Fatal(err)
	}
	got, err := brokerlocal.DecodeApproverSet(b)
	if err != nil || len(got.Approvers) != 1 || got.Approvers[0].Name != "laptop" {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	if err := brokerlocal.ValidateApproverSet(brokerlocal.ApproverSet{V: 1}); err != nil {
		t.Errorf("empty set: %v", err)
	}
	dup := f.pins
	dup.Approvers = append(append([]brokerlocal.Approver(nil), f.pins.Approvers...), f.pins.Approvers[0])
	for name, a := range map[string]brokerlocal.ApproverSet{
		"http origin":         {V: 1, RPID: rpID, Origin: "http://kelso.example", Approvers: f.pins.Approvers},
		"origin with path":    {V: 1, RPID: rpID, Origin: "https://kelso.example/admin", Approvers: f.pins.Approvers},
		"rp not the origin's": {V: 1, RPID: "other.example", Origin: origin, Approvers: f.pins.Approvers},
		"duplicate cred":      dup,
		"bad key":             {V: 1, RPID: rpID, Origin: origin, Approvers: []brokerlocal.Approver{{User: "usr_a", Cred: []byte{1}, Key: []byte{0xa0}}}},
		"bad user":            {V: 1, RPID: rpID, Origin: origin, Approvers: []brokerlocal.Approver{{User: "x", Cred: []byte{1}, Key: f.pins.Approvers[0].Key}}},
	} {
		if err := brokerlocal.ValidateApproverSet(a); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	sub := brokerlocal.ApproverSet{V: 1, RPID: rpID, Origin: "https://admin.kelso.example", Approvers: f.pins.Approvers}
	if err := brokerlocal.ValidateApproverSet(sub); err != nil {
		t.Errorf("origin under the RP ID: %v", err)
	}
	d, err := brokerlocal.ApproverSetDigest(f.pins)
	if err != nil || len(d) != 39 {
		t.Fatalf("set digest %q: %v", d, err)
	}
	renamed := f.pins
	renamed.Approvers = slices.Clone(f.pins.Approvers)
	renamed.Approvers[0].Name += " (renamed)"
	if d2, _ := brokerlocal.ApproverSetDigest(renamed); d2 == d {
		t.Fatal("the set digest ignores a passkey's name")
	}
	if fp := brokerlocal.Fingerprint(f.pins.Approvers[0].Key); len(fp) != 19 {
		t.Errorf("fingerprint %q", fp)
	}
}
