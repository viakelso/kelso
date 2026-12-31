package audit_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/cmd/audit/audittest"
	"viakelso.com/kelso/pkg/evidence"
)

// Floor-ness comes from the signed statement (ADR-0027 §7): a gateway that logs floor=false for a floor action
// can't skip the offline check that a floor decision under floor_passkey carries both evidences.
func TestVerifyApprovalExportFloorFromStatement(t *testing.T) {
	floorFixture := func(t *testing.T) *upstreamFixture {
		f := newUpstreamFixture(t, fixtureOpts{floorPasskey: true})
		f.st = audittest.FloorStatement(t, f.l.Workspace, upApr, f.created.Add(-time.Second))
		return f
	}
	t.Run("entry says not floor, statement says floor, upstream alone", func(t *testing.T) {
		f := floorFixture(t)
		f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{Floor: false})
		wantReason(t, f, evidence.ReasonFloorEvidence)
	})
	t.Run("floor statement with both evidences", func(t *testing.T) {
		f := floorFixture(t)
		u := audittest.UpstreamEvidence(f.st, alice, upCID, aSub, f.token(audittest.Claims{}))
		w := f.pk.AssertEvidence(t, f.st, alice)
		f.decide(audittest.EncodeSet(t, evidence.DecisionEvidence{{Upstream: &u}, {WebAuthn: &w}}),
			audittest.UpstreamDecision{Floor: true, Cred: f.pk.CredID()})
		res, err := f.verify(t, audit.ExportOptions{})
		if err != nil || !res.OK || !res.Decisions[0].Floor || res.Decisions[0].Method != audit.MethodBoth {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("entry says floor, statement doesn't", func(t *testing.T) {
		f := newUpstreamFixture(t, fixtureOpts{})
		f.decide(f.upstreamOnly(t, f.token(audittest.Claims{})), audittest.UpstreamDecision{Floor: true})
		wantReason(t, f, evidence.ReasonDecisionMismatch)
	})
}

// replayFixture decides approval a with one confirmation, then lets the test add a second decision.
func decideOther(t *testing.T, f *upstreamFixture, approval, cid string, iat, created, auth time.Time) {
	t.Helper()
	st := audittest.UpstreamStatement(t, f.l.Workspace, approval, iat)
	u := audittest.UpstreamEvidence(st, alice, cid, aSub, f.p.Token(st, cid, aSub, auth, audittest.Claims{}))
	audittest.DecideUpstream(f.l, approval, alice, st, audittest.EncodeSet(t, evidence.DecisionEvidence{{Upstream: &u}}),
		audittest.UpstreamDecision{Challenge: cid, Created: created})
}

func verifyApproval(t *testing.T, f *upstreamFixture, approval string) error {
	t.Helper()
	f.l.AppendN(1)
	f.l.Checkpoint()
	var buf bytes.Buffer
	f.l.Export(&buf, 1)
	_, err := audit.VerifyApprovalExport(context.Background(), &buf, pinned(t, f.l), nil, approval, audit.ExportOptions{})
	return err
}

// One provider authentication confirms at most one challenge (ADR-0027 §2.4, §3). Log order isn't the order the
// gateway accepted tokens in, so offline a second decision on a link is refused when it reuses an earlier one's
// auth_time with another token, and accepted with an older auth_time.
func TestVerifyApprovalExportAuthTime(t *testing.T) {
	const first, second = "apr_01first00000000000000000", "apr_01second0000000000000000"
	t.Run("equal auth_time, another token", func(t *testing.T) {
		f := newUpstreamFixture(t, fixtureOpts{})
		now := f.created
		decideOther(t, f, first, "cch_01first0000000000000000", now, now.Add(time.Second), now.Add(10*time.Second))
		decideOther(t, f, second, "cch_01second000000000000000", now, now.Add(time.Second), now.Add(10*time.Second))
		if err := verifyApproval(t, f, first); err != nil {
			t.Fatalf("the earlier decision: %v", err)
		}
		if err := verifyApproval(t, f, second); evidence.UpstreamReasonOf(err) != evidence.ReasonAuthTimeReplay {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("older auth_time logged later", func(t *testing.T) {
		f := newUpstreamFixture(t, fixtureOpts{})
		now := f.created
		decideOther(t, f, first, "cch_01first0000000000000000", now, now.Add(time.Second), now.Add(10*time.Second))
		decideOther(t, f, second, "cch_01second000000000000000", now, now.Add(time.Second), now.Add(5*time.Second))
		for _, apr := range []string{first, second} {
			if err := verifyApproval(t, f, apr); err != nil {
				t.Fatalf("%s: %v", apr, err)
			}
		}
	})
	t.Run("another link", func(t *testing.T) {
		h := newUpstreamFixture(t, fixtureOpts{})
		now := h.created
		audittest.Link(h.l, "usr_bob", "bob-subject")
		st := audittest.UpstreamStatement(t, h.l.Workspace, "apr_01bob000000000000000000", now)
		u := audittest.UpstreamEvidence(st, "usr_bob", "cch_01bob00000000000000000", "bob-subject",
			h.p.Token(st, "cch_01bob00000000000000000", "bob-subject", now.Add(5*time.Second), audittest.Claims{}))
		audittest.DecideUpstream(h.l, "apr_01bob000000000000000000", "usr_bob", st,
			audittest.EncodeSet(t, evidence.DecisionEvidence{{Upstream: &u}}),
			audittest.UpstreamDecision{Challenge: "cch_01bob00000000000000000", Created: now.Add(time.Second)})
		decideOther(t, h, second, "cch_01second000000000000000", now, now.Add(time.Second), now.Add(5*time.Second))
		if err := verifyApproval(t, h, second); err != nil {
			t.Fatalf("another link: %v", err)
		}
	})
}

// ADR-0027 §7: a floor decision's upstream half is accepted at the callback and the decision is logged at the
// passkey touch, up to five minutes later. Floor approvals A and B, confirmed upstream in that order and then touched
// B then A, are logged B then A with A's auth_time the older: both verify.
func TestVerifyApprovalExportFloorTouchedOutOfOrder(t *testing.T) {
	f := newUpstreamFixture(t, fixtureOpts{floorPasskey: true})
	now := f.created
	type floorApproval struct {
		apr, cid string
		auth     time.Time
	}
	a := floorApproval{"apr_01floora00000000000000000", "cch_01floora000000000000000", now.Add(5 * time.Second)}
	b := floorApproval{"apr_01floorb00000000000000000", "cch_01floorb000000000000000", now.Add(10 * time.Second)}
	for _, x := range []floorApproval{b, a} {
		st := audittest.FloorStatement(t, f.l.Workspace, x.apr, now)
		u := audittest.UpstreamEvidence(st, alice, x.cid, aSub, f.p.Token(st, x.cid, aSub, x.auth, audittest.Claims{}))
		w := f.pk.AssertEvidence(t, st, alice)
		audittest.DecideUpstream(f.l, x.apr, alice, st, audittest.EncodeSet(t, evidence.DecisionEvidence{{Upstream: &u}, {WebAuthn: &w}}),
			audittest.UpstreamDecision{Challenge: x.cid, Created: now.Add(time.Second), Floor: true, Cred: f.pk.CredID()})
	}
	for _, apr := range []string{a.apr, b.apr} {
		if err := verifyApproval(t, f, apr); err != nil {
			t.Fatalf("%s: %v", apr, err)
		}
	}
}

// A statement item is confirmed once, whatever the method: a passkey decision carries no challenge, so the same
// statement and assertion logged twice for one approval is refused by the item's approval and nonce.
func TestVerifyApprovalExportPasskeyReplay(t *testing.T) {
	l := audittest.New(t)
	pk := audittest.NewPasskey(t)
	pk.Register(l, alice)
	st := audittest.Statement(t, l.Workspace, apr)
	ev := pk.Assert(t, st, alice)
	pk.Decide(l, apr, alice, st, ev)
	pk.Decide(l, apr, alice, st, ev)
	l.Checkpoint()
	var buf bytes.Buffer
	l.Export(&buf, 1)
	_, err := audit.VerifyApprovalExport(context.Background(), &buf, pinned(t, l), nil, apr, audit.ExportOptions{})
	if evidence.UpstreamReasonOf(err) != evidence.ReasonStatementReused {
		t.Fatalf("got %v", err)
	}
}

// The gateway refuses a decision at or after the statement's exp, so a decision logged past exp plus the skew is
// refused offline, and one inside the skew verifies.
func TestVerifyApprovalExportStatementExpiry(t *testing.T) {
	for _, tc := range []struct {
		name string
		age  time.Duration // the statement's iat before the decision; it lives 300 s
		want evidence.UpstreamReason
	}{
		{"inside the skew", 400 * time.Second, ""},
		{"past the skew", 600 * time.Second, evidence.ReasonStatementExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := audittest.New(t)
			pk := audittest.NewPasskey(t)
			pk.Register(l, alice)
			st := audittest.UpstreamStatement(t, l.Workspace, apr, l.Clock().Add(-tc.age))
			pk.Decide(l, apr, alice, st, pk.Assert(t, st, alice))
			l.Checkpoint()
			var buf bytes.Buffer
			l.Export(&buf, 1)
			_, err := audit.VerifyApprovalExport(context.Background(), &buf, pinned(t, l), nil, apr, audit.ExportOptions{})
			if got := evidence.UpstreamReasonOf(err); got != tc.want || (tc.want == "" && err != nil) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// A challenge is spent once (ADR-0027 §3): a second decision under a challenge already spent for another statement
// is refused, whatever its own evidence says.
func TestVerifyApprovalExportChallengeReused(t *testing.T) {
	f := newUpstreamFixture(t, fixtureOpts{})
	now := f.created
	cid := "cch_01shared000000000000000"
	decideOther(t, f, "apr_01first00000000000000000", cid, now, now.Add(time.Second), now.Add(5*time.Second))
	decideOther(t, f, "apr_01second0000000000000000", cid, now, now.Add(time.Second), now.Add(10*time.Second))
	if err := verifyApproval(t, f, "apr_01first00000000000000000"); err != nil {
		t.Fatalf("the first spend: %v", err)
	}
	if err := verifyApproval(t, f, "apr_01second0000000000000000"); evidence.UpstreamReasonOf(err) != evidence.ReasonChallengeReused {
		t.Fatalf("got %v", err)
	}
}

// A batch is one confirmation of one challenge, logged as one decision entry per approval: its entries share the
// challenge and the token, name the statement only inside the evidence, and each verifies.
func TestVerifyApprovalExportBatchSiblings(t *testing.T) {
	f := newUpstreamFixture(t, fixtureOpts{})
	now := f.created
	a, b := "apr_01batcha00000000000000000", "apr_01batchb00000000000000000"
	st := audittest.BatchStatement(t, f.l.Workspace, now, a, b)
	cid := "cch_01batch0000000000000000"
	idt := f.p.Token(st, cid, aSub, now.Add(5*time.Second), audittest.Claims{})
	for i, apr := range []string{a, b} {
		u := audittest.UpstreamEvidence(st, alice, cid, aSub, idt)
		idx := uint(i) // #nosec G115 -- 0 or 1
		u.I = &idx
		audittest.DecideUpstream(f.l, apr, alice, nil, audittest.EncodeSet(t, evidence.DecisionEvidence{{Upstream: &u}}),
			audittest.UpstreamDecision{Challenge: cid, Created: now.Add(time.Second)})
	}
	for _, apr := range []string{a, b} {
		if err := verifyApproval(t, f, apr); err != nil {
			t.Fatalf("%s: %v", apr, err)
		}
	}
}
