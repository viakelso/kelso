package approvals_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/tlog"
)

// The statement names the broker picked now, lives at most 10 minutes, carries the approval's binding, and its
// challenge is SHA-256("kelso-approval-v2" || st).
func TestStatementShape(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	held := w.holdRequest(w.comment("Ship it"))
	a, err := w.svc.Hold(w.ctx, held)
	if err != nil {
		t.Fatal(err)
	}
	sts, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	st, err := evidence.DecodeStatement(sts.Statement)
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(w.clock.Now().Unix())
	switch {
	case st.Wsp != string(w.wsp) || st.Aid != string(a.ID) || st.Brk != string(broker) || sts.Broker != broker:
		t.Fatalf("ids %+v", st)
	case st.Iat != now || st.Exp != now+600 || !sts.ExpiresAt.Equal(time.Unix(int64(st.Exp), 0)):
		t.Fatalf("times %d %d", st.Iat, st.Exp)
	case st.Con != string(w.con) || st.Op != "github.issue.comment.create@1" || st.Root != string(w.owner.ID) || st.N != 1:
		t.Fatalf("fields %+v", st)
	case !bytes.Equal(st.DH, held.DH[:]) || !bytes.Equal(st.RH, held.RH) || len(st.Nonce) != 16:
		t.Fatal("hashes")
	case st.Bind["owner"] != "acme" || st.Bind["number"] != "412" || len(st.BH) != 0:
		t.Fatalf("binding %v %v", st.Bind, st.BH)
	}
	if !bytes.Equal(sts.Challenge[:], evidence.Challenge(sts.Statement)) {
		t.Fatal("challenge")
	}
	// Every statement gets a fresh nonce.
	again, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	st2, _ := evidence.DecodeStatement(again.Statement)
	if bytes.Equal(st2.Nonce, st.Nonce) || again.ChallengeID == sts.ChallengeID {
		t.Fatal("nonce or challenge reused")
	}
	// A statement never outlives the approval.
	c := w.comment("short")
	c.expires = approvals.MinExpiry
	b := w.hold(c)
	short, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{b.ID})
	if err != nil || !short.ExpiresAt.Equal(w.clock.Now().Add(approvals.MinExpiry)) {
		t.Fatalf("short statement: %v %v", short.ExpiresAt, err)
	}
	// Its challenge lives exactly as long as the statement, not StatementLifetime from creation.
	var ch store.ConfirmChallenge
	if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		var err error
		ch, err = q.ConfirmGet(w.ctx, string(w.wsp), short.ChallengeID)
		return err
	}); err != nil || !ch.ExpiresAt.Equal(short.ExpiresAt) {
		t.Fatalf("short statement's challenge expires %v, statement %v: %v", ch.ExpiresAt, short.ExpiresAt, err)
	}
	// No broker connected: no statement.
	w.broker.Broker = ""
	_, err = w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID})
	wantCode(t, err, problem.BrokerUnavailable)
}

// Replaying a consumed statement fails, even on another approval or as another decision.
func TestReplayedStatementFails(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := w.comment("quorum")
	c.spec = core.ApproverSpec{Roles: []string{"owner", "approver"}, Min: 2}
	a := w.hold(c)
	in, _, err := w.sign(w.owner, w.ownerKey, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := w.svc.Decide(w.ctx, w.owner, in); err != nil || got.Status != core.ApprovalPending {
		t.Fatalf("first of two: %+v %v", got, err)
	}
	_, err = w.svc.Decide(w.ctx, w.owner, in)
	wantCode(t, err, problem.ApprovalClosed) // the challenge is spent
	// A fresh challenge doesn't revive the consumed (aid, nonce).
	sts2, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	replay := in
	replay.ChallengeID = sts2.ChallengeID
	_, err = w.svc.Decide(w.ctx, w.owner, replay)
	wantCode(t, err, problem.Unauthenticated) // the challenge is bound to another statement
	// The same user again counts once; a second user completes the quorum.
	if got, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil || got.Status != core.ApprovalPending {
		t.Fatalf("same user twice: %+v %v", got, err)
	}
	if got, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil || got.Status != core.ApprovalApproved || len(got.Decisions) != 3 {
		t.Fatalf("quorum: %+v %v", got, err)
	}
	// Evidence for one approval doesn't decide another.
	b := w.hold(w.comment("other"))
	in2, _, err := w.sign(w.owner, w.ownerKey, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	in2.IDs = []core.ApprovalID{a.ID}
	_, err = w.svc.Decide(w.ctx, w.owner, in2)
	wantCode(t, err, problem.Conflict)
}

// A statement past exp needs a new touch; so does an approval decided more than 10 minutes before execution.
func TestStatementPastExpNeedsNewTouch(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("slow"))
	in, _, err := w.sign(w.owner, w.ownerKey, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(approvals.StatementLifetime + time.Second)
	_, err = w.svc.Decide(w.ctx, w.owner, in)
	wantCode(t, err, problem.ApprovalClosed) // its challenge expired with it
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		t.Fatal(err)
	}
	// Approved, but not executed within 10 minutes.
	w.clock.Advance(approvals.StatementLifetime + time.Second)
	_, err = w.svc.Claim(w.ctx, w.wsp, a.ID)
	wantCode(t, err, problem.ApprovalExpired)
	if r := w.row(a.ID); r.Status != string(core.ApprovalApproved) || r.InputEnc == nil {
		t.Fatalf("a stale statement must leave the approval approved and its input sealed: %+v", r.Status)
	}
	// One more touch, then it runs.
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatal(err)
	}
}

// The WebAuthn checks: wrong origin, wrong RP ID, missing UV, missing UP, a tampered statement, a removed
// passkey, evidence that names another decider, and a challenge used by another principal are refused.
func TestEvidenceChecks(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("x"))
	bad := func(name string, mutate func(in *core.DecisionInput, sts core.StatementToSign) core.Principal) {
		t.Helper()
		sts, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID})
		if err != nil {
			t.Fatal(err)
		}
		in := w.evidence(w.owner, w.ownerKey, sts, []core.ApprovalID{a.ID}, webauthntest.Options{})
		p := mutate(&in, sts)
		_, err = w.svc.Decide(w.ctx, p, in)
		if code(err) == "" {
			t.Fatalf("%s: accepted", name)
		}
	}
	withOpts := func(o webauthntest.Options) func(in *core.DecisionInput, sts core.StatementToSign) core.Principal {
		return func(in *core.DecisionInput, sts core.StatementToSign) core.Principal {
			*in = w.evidence(w.owner, w.ownerKey, sts, in.IDs, o)
			return w.owner
		}
	}
	bad("wrong origin", withOpts(webauthntest.Options{Origin: "https://evil.example"}))
	bad("wrong rp id", withOpts(webauthntest.Options{RPID: "evil.example"}))
	bad("no uv", withOpts(webauthntest.Options{NoUV: true}))
	bad("no up", withOpts(webauthntest.Options{NoUP: true}))
	bad("cross origin", withOpts(webauthntest.Options{CrossOrigin: true}))
	bad("wrong type", withOpts(webauthntest.Options{Type: "webauthn.create"}))
	bad("other challenge", withOpts(webauthntest.Options{Challenge: bytes.Repeat([]byte{1}, 32)}))
	bad("other decider named", func(in *core.DecisionInput, _ core.StatementToSign) core.Principal {
		ev, _ := evidence.DecodeEvidence(in.Evidence)
		ev.Who = string(w.aliceID)
		in.Evidence, _ = ev.Encode()
		return w.owner
	})
	bad("tampered signature", func(in *core.DecisionInput, _ core.StatementToSign) core.Principal {
		ev, _ := evidence.DecodeEvidence(in.Evidence)
		ev.WA.Sig[len(ev.WA.Sig)-1] ^= 1
		in.Evidence, _ = ev.Encode()
		return w.owner
	})
	bad("garbage", func(in *core.DecisionInput, _ core.StatementToSign) core.Principal {
		in.Evidence = []byte{0xa1, 0x61}
		return w.owner
	})
	bad("no challenge id", func(in *core.DecisionInput, _ core.StatementToSign) core.Principal {
		in.ChallengeID = ""
		return w.owner
	})
	bad("challenge of another principal", func(*core.DecisionInput, core.StatementToSign) core.Principal {
		return w.dev // same user, but the statement was built for the web session
	})
	if r := w.row(a.ID); r.Status != string(core.ApprovalPending) || r.DecisionCnt != 0 {
		t.Fatalf("a refused approve changed the approval: %+v", r)
	}
	// The device builds its own statement and the owner approves from it with a passkey.
	in, _, err := w.sign(w.dev, w.ownerKey, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Decide(w.ctx, w.dev, in); err != nil {
		t.Fatal(err)
	}
}

// The approval.decided entry keeps the statement, the evidence and the credential id; with the passkey.registered
// entry alone, anyone with the log re-verifies the decision offline.
func TestDecisionVerifiesOfflineFromTheLog(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("audited"))
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		t.Fatal(err)
	}
	var decided, registered *core.AuditEntry
	for _, e := range w.audit.Entries() {
		switch {
		case e.Event == approvals.EventDecided && e.Fields["approval"] == string(a.ID):
			decided = &e
		case e.Event == authn.EventPasskeyRegistered && e.Fields["user"] == string(w.ownerID):
			registered = &e
		}
	}
	if decided == nil || registered == nil {
		t.Fatal("entries missing")
	}
	if decided.Kind != core.AuditApproval || decided.Fields["decider"] != string(w.ownerID) || decided.Fields["decision"] != "approve" {
		t.Fatalf("decided %+v", decided.Fields)
	}
	if decided.Fields["credential_id"] != registered.Fields["credential_id"] {
		t.Fatal("credential ids differ")
	}
	// Round-trip through JSON as the log stores it.
	var log struct {
		Evidence   []byte `json:"evidence"`
		Credential string `json:"credential_id"`
	}
	var reg struct {
		Key    []byte `json:"public_key"` // the COSE key in standard base64, as audit.PasskeyRegistered writes it
		Alg    int    `json:"alg"`
		RPID   string `json:"rp_id"`
		Origin string `json:"origin"`
	}
	b, _ := json.Marshal(decided.Fields)
	_ = json.Unmarshal(b, &log)
	b, _ = json.Marshal(registered.Fields)
	_ = json.Unmarshal(b, &reg)
	ev, err := evidence.DecodeEvidence(log.Evidence)
	if err != nil {
		t.Fatalf("evidence: %v", err)
	}
	// The encodings are pinned: the exact evidence bytes, the statement inside, in standard base64 (encoding/json), the
	// credential id in base64url without padding, as audit.ApprovalDecided and passkey.registered write them.
	raw, _ := json.Marshal(decided.Fields)
	for _, want := range []string{
		`"evidence":"` + base64.StdEncoding.EncodeToString(log.Evidence) + `"`,
		`"credential_id":"` + base64.RawURLEncoding.EncodeToString(ev.Cred) + `"`,
		`"decider":"` + string(w.ownerID) + `"`,
		`"decision":"approve"`,
	} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Fatalf("approval.decided lacks %s: %s", want, raw)
		}
	}
	golden := audit.ApprovalDecided(w.wsp, a.ID, core.PrincipalID(w.ownerID), "approve", ev.ST, log.Evidence,
		ev.Cred, decided.Time, map[string]any{"call": decided.Fields["call"], "chain": decided.Fields["chain"],
			"connection": decided.Fields["connection"], "op": decided.Fields["op"], "method": "passkey",
			"access": agentAccess, "consumer": grant.ConsumerPrograms})
	if g, _ := json.Marshal(golden.Fields); !bytes.Equal(g, raw) || golden.Event != decided.Event || golden.Kind != decided.Kind {
		t.Fatalf("approval.decided differs from audit.ApprovalDecided:\n got %s\nwant %s", raw, g)
	}
	cred, _ := base64.RawURLEncoding.DecodeString(log.Credential)
	v, err := evidence.VerifyAssertion(ev, evidence.Key{CredentialID: cred, COSEKey: reg.Key, Alg: reg.Alg, RPID: reg.RPID, Origin: reg.Origin})
	if err != nil || v.Statement.Aid != string(a.ID) || v.Who != string(w.ownerID) {
		t.Fatalf("offline verification: %+v %v", v, err)
	}
}

// One touch approves a batch of the decider's groupable requests, from any group, session or time; each item is
// consumed separately and carries its index; a request with a single_reason is refused as not_groupable.
func TestBatch(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("one"))
	w.clock.Advance(30 * time.Second)
	b := w.hold(w.comment("two"))
	sts, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID, b.ID})
	if err != nil {
		t.Fatal(err)
	}
	batch, err := evidence.DecodeBatch(sts.Statement)
	if err != nil || len(batch.Items) != 2 || batch.Items[0].Aid != string(a.ID) {
		t.Fatalf("batch %v", err)
	}
	in := w.evidence(w.owner, w.ownerKey, sts, []core.ApprovalID{a.ID, b.ID}, webauthntest.Options{})
	if _, err := w.svc.Decide(w.ctx, w.owner, in); err != nil {
		t.Fatal(err)
	}
	for i, id := range []core.ApprovalID{a.ID, b.ID} {
		if r := w.row(id); r.Status != string(core.ApprovalApproved) {
			t.Fatalf("%s: %s", id, r.Status)
		}
		decs := w.decisions(id)
		if len(decs) != 1 {
			t.Fatalf("%d decisions", len(decs))
		}
		ev := decs[0].Evidence
		e, err := evidence.DecodeEvidence(ev)
		if err != nil || e.I == nil || int(*e.I) != i {
			t.Fatalf("item %d evidence index", i)
		}
	}
	// Tainted session: not_groupable, naming the request.
	c := w.comment("tainted 1")
	c.taint = core.TaintBase
	t1 := w.hold(c)
	c.body = "tainted 2"
	t2 := w.hold(c)
	_, err = w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{t1.ID, t2.ID})
	wantCode(t, err, problem.NotGroupable)
	if !strings.Contains(err.Error(), string(t1.ID)) || !strings.Contains(err.Error(), core.SingleTaint) {
		t.Fatalf("reason: %v", err)
	}
	// Another op, another session, and far apart in time: one touch still covers them ("approve all").
	c = w.comment("other op")
	c.op = "github.issue.comment.update"
	c.session = "ses_other"
	o := w.hold(c)
	w.clock.Advance(30 * time.Minute)
	x := w.hold(w.comment("three"))
	if _, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{x.ID, o.ID}); err != nil {
		t.Fatalf("approve all across groups: %v", err)
	}
}

// Canary: a secret in the held input never appears in the audit log, in clear columns of the database, or in
// errors, and the sealed bytes don't contain it.
func TestCanaryInputStaysSealed(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	secret := canary.GitHubPAT("held-input")
	req := w.holdRequest(w.comment("innocent"))
	var in map[string]any
	_ = json.Unmarshal(req.Input, &in)
	in["body"] = secret
	req.Input, _ = json.Marshal(in)
	req.Descriptor.Args["body"] = secret
	dh := sha256.Sum256(nil) // a dh that doesn't match the input is refused, without echoing the input
	bad := req
	bad.DH = dh
	_, err := w.svc.Hold(w.ctx, bad)
	wantCode(t, err, problem.InvalidInput)
	canary.AssertAbsent(t, "hold error", []byte(err.Error()))
	req = rehash(t, w, req)
	a, err := w.svc.Hold(w.ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		t.Fatal(err)
	}
	cl, err := w.svc.Claim(w.ctx, w.wsp, a.ID)
	if err != nil || !bytes.Contains(cl.Input, []byte(secret)) {
		t.Fatalf("claim: %v", err)
	}
	for _, e := range w.audit.Entries() {
		b, _ := json.Marshal(e)
		canary.AssertAbsent(t, "audit entry "+e.Event, b)
	}
	// Everything stored about the approval in the clear (the sealed ciphertext aside).
	var dump []byte
	err = w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		rows, err := q.ApprovalGet(w.ctx, string(w.wsp), string(a.ID))
		if err != nil {
			return err
		}
		decs, err := q.ApprovalDecisions(w.ctx, string(w.wsp), string(a.ID))
		if err != nil {
			return err
		}
		sts, err := q.ApprovalLiveStatement(w.ctx, string(w.wsp), string(a.ID))
		if err != nil {
			return err
		}
		dump, err = json.Marshal([]any{rows, decs, sts})
		for _, r := range rows {
			dump = append(append(dump, r.InputEnc...), r.Summary...)
		}
		for _, s := range sts {
			dump = append(dump, s.Statement...)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	canary.AssertAbsent(t, "approval tables", []byte(dump))
}

// rehash recomputes the descriptor hash of a hold request after its input changed.
func rehash(t *testing.T, w *world, req core.HoldRequest) core.HoldRequest {
	t.Helper()
	dh, err := grant.DescriptorHash(string(w.wsp), string(w.con), "github.issue.comment.create@1", req.Input)
	if err != nil {
		t.Fatal(err)
	}
	req.DH = [32]byte(dh)
	return req
}

// A batch statement may be submitted for a subset of its items: those are approved, the others stay pending, and
// the touch can't be reused for them (its challenge is spent); an id outside the batch is refused before anything
// is consumed.
func TestBatchDecidedWithASubset(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("one"))
	b := w.hold(w.comment("two"))
	outside := w.hold(w.comment("three"))
	sts, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID, b.ID})
	if err != nil {
		t.Fatal(err)
	}
	in := w.evidence(w.owner, w.ownerKey, sts, []core.ApprovalID{a.ID, outside.ID}, webauthntest.Options{})
	_, err = w.svc.Decide(w.ctx, w.owner, in)
	wantCode(t, err, problem.Conflict)

	in.IDs = []core.ApprovalID{a.ID}
	if _, err := w.svc.Decide(w.ctx, w.owner, in); err != nil {
		t.Fatal(err)
	}
	if r := w.row(a.ID); r.Status != string(core.ApprovalApproved) {
		t.Fatalf("a: %s", r.Status)
	}
	if r := w.row(b.ID); r.Status != string(core.ApprovalPending) || r.DecisionCnt != 0 {
		t.Fatalf("b: %+v", r)
	}
	in.IDs = []core.ApprovalID{b.ID}
	_, err = w.svc.Decide(w.ctx, w.owner, in)
	wantCode(t, err, problem.ApprovalClosed)
	if _, err := w.approve(w.owner, w.ownerKey, b.ID); err != nil {
		t.Fatalf("b with a new touch: %v", err)
	}
}

// 08 rule 3 with a quorum: an approval of min 2 whose statement expired before execution is renewed by one more
// touch of any eligible user, not by the whole quorum again; the re-decision still needs both approvals.
func TestRetouchAfterQuorum(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	spec := core.ApproverSpec{Roles: []string{"owner", "approver"}, Min: 2}
	c := w.comment("two people")
	c.spec = spec
	a := w.hold(c)
	if got, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil || got.Status != core.ApprovalPending {
		t.Fatalf("first approval: %+v %v", got.Status, err)
	}
	if got, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil || got.Status != core.ApprovalApproved {
		t.Fatalf("second approval: %+v %v", got.Status, err)
	}
	w.policy.Func = asks(spec, false)
	w.clock.Advance(approvals.StatementLifetime + time.Second)
	_, err := w.svc.Claim(w.ctx, w.wsp, a.ID)
	wantCode(t, err, problem.ApprovalExpired)
	if _, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil {
		t.Fatalf("one more touch: %v", err)
	}
	if r := w.row(a.ID); r.DecisionCnt != 3 {
		t.Fatalf("%d decisions", r.DecisionCnt)
	}
	if _, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatalf("claim after the touch: %v", err)
	}
}

// single_reason (30 Approving in bulk): the list says which approvals must be approved alone and why, and the
// statement build refuses them in a batch with not_groupable; one approved alone still works. Groups are keyed by
// connection, service and action, so two versions of an op share one.
func TestSingleReasons(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	ok1, ok2 := w.hold(w.comment("plain 1")), w.hold(w.comment("plain 2"))
	risky := w.comment("risky")
	risky.spec.HumanOnly, risky.spec.OneTouch = true, true
	r := w.hold(risky)
	groupRisky := w.comment("risky, high_risk_touch group")
	groupRisky.spec.HumanOnly = true
	gr := w.hold(groupRisky)
	tainted := w.comment("tainted")
	tainted.taint = core.TaintBase
	ta := w.hold(tainted)

	list, _, err := w.svc.List(w.ctx, w.owner, core.ApprovalFilter{Status: []core.ApprovalStatus{core.ApprovalPending}})
	if err != nil {
		t.Fatal(err)
	}
	why := map[core.ApprovalID]string{}
	groups := map[core.ApprovalID]core.ApprovalGroup{}
	for _, v := range list {
		if !v.CanDecide {
			t.Fatalf("%s: the owner may decide it", v.Approval.ID)
		}
		why[v.Approval.ID], groups[v.Approval.ID] = v.SingleReason, v.Approval.Group
	}
	want := map[core.ApprovalID]string{ok1.ID: "", ok2.ID: "", r.ID: core.SingleHighRisk, gr.ID: "", ta.ID: core.SingleTaint}
	for id, reason := range want {
		if why[id] != reason {
			t.Fatalf("%s: single_reason %q, want %q", id, why[id], reason)
		}
	}
	g := groups[ok1.ID]
	if g.Key == "" || g != groups[ok2.ID] || g.Action != "github.issue.comment.create" || g.Connection != w.con {
		t.Fatalf("group %+v %+v", g, groups[ok2.ID])
	}
	for _, bad := range []core.ApprovalID{r.ID, ta.ID} {
		_, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{ok1.ID, bad})
		wantCode(t, err, problem.NotGroupable)
		if !strings.Contains(err.Error(), string(bad)) {
			t.Fatalf("not_groupable names %v", err)
		}
		if _, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{bad}); err != nil {
			t.Fatalf("%s alone: %v", bad, err)
		}
	}
	if _, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{ok1.ID, ok2.ID, gr.ID}); err != nil {
		t.Fatal(err)
	}
	// The requester's chain sees its approvals but decides none, so it gets no reason.
	mine, _, _ := w.svc.List(w.ctx, w.agent, core.ApprovalFilter{})
	for _, v := range mine {
		if v.CanDecide || v.SingleReason != "" {
			t.Fatalf("requester view %+v", v)
		}
	}
}

// Another member's request is never in a group (not_own), even for an approver the policy names.
func TestNotOwnIsSingle(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := w.comment("one")
	c.spec.Roles = []string{"approver"}
	a := w.hold(c)
	c.body = "two"
	b := w.hold(c)
	list, _, err := w.svc.List(w.ctx, w.alice, core.ApprovalFilter{})
	if err != nil || len(list) != 2 {
		t.Fatalf("%+v %v", list, err)
	}
	for _, v := range list {
		if !v.CanDecide || v.SingleReason != core.SingleNotOwn {
			t.Fatalf("alice's view %+v", v)
		}
	}
	_, err = w.svc.Statement(w.ctx, w.alice, []core.ApprovalID{a.ID, b.ID})
	wantCode(t, err, problem.NotGroupable)
	if _, err := w.svc.Statement(w.ctx, w.alice, []core.ApprovalID{a.ID}); err != nil {
		t.Fatalf("one at a time: %v", err)
	}
}

// At most MaxBatch requests per touch. (One agent holds at most pending_approvals_per_principal; the setting is
// raised here so one requester fills a statement.)
func TestBatchLimit(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(fmt.Sprintf(`UPDATE workspaces SET pending_approvals_per_principal = %d WHERE workspace_id = '%s'`, 2*approvals.MaxBatch, w.wsp))
	list := make([]core.ApprovalID, approvals.MaxBatch+1)
	for i := range list {
		list[i] = w.hold(w.comment(fmt.Sprintf("comment %d", i))).ID
	}
	_, err := w.svc.Statement(w.ctx, w.owner, list)
	wantCode(t, err, problem.InvalidInput)
	sts, err := w.svc.Statement(w.ctx, w.owner, list[:approvals.MaxBatch])
	if err != nil {
		t.Fatal(err)
	}
	if b, err := evidence.DecodeBatch(sts.Statement); err != nil || len(b.Items) != approvals.MaxBatch {
		t.Fatalf("batch of %d: %v", len(b.Items), err)
	}
}

// refusingLog refuses decisions as the real log does one that is too large.
type refusingLog struct{ core.AuditLog }

func (l refusingLog) Append(ctx context.Context, q *store.Queries, e core.AuditEntry) error {
	if e.Event == audit.EventApprovalDecided {
		return fmt.Errorf("%w: %w", audit.ErrBadEntry, tlog.ErrEntryTooLarge)
	}
	return l.AuditLog.Append(ctx, q, e)
}

// Requests whose evidence the log couldn't hold are refused before the person signs, and a decision the log refuses isn't
// taken: the approval stays pending, and the person is told why.
func TestEvidenceTheLogCannotHoldDecidesNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	large := func(body string, size int) core.ApprovalID {
		req := w.holdRequest(w.comment(body))
		req.Bind = map[string]string{"owner": strings.Repeat("a", size)}
		a, err := w.svc.Hold(w.ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	one, two := large("one", 10<<10), large("two", 10<<10)
	_, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{one, two})
	wantCode(t, err, problem.InvalidInput)
	if !strings.Contains(err.Error(), "choose fewer") {
		t.Fatalf("the refusal doesn't say what to do: %v", err)
	}
	if _, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{one}); err != nil {
		t.Fatalf("alone: %v", err)
	}

	w.svc = w.service(approvals.Config{Audit: refusingLog{w.audit}})
	three, four := w.hold(w.comment("three")).ID, w.hold(w.comment("four")).ID
	for _, list := range [][]core.ApprovalID{{two}, {three, four}} {
		_, err = w.approve(w.owner, w.ownerKey, list...)
		wantCode(t, err, problem.InvalidInput)
		if strings.Contains(err.Error(), "choose fewer") != (len(list) > 1) {
			t.Errorf("%d requests: %v", len(list), err)
		}
		for _, id := range list {
			if st := w.row(id).Status; st != string(core.ApprovalPending) || len(w.decisions(id)) != 0 {
				t.Fatalf("%s with %d decisions", st, len(w.decisions(id)))
			}
		}
	}
}

// The history filters: connection, op (any version or op@version), a principal in the requester's chain and the
// creation time range; a malformed connection id is invalid_input.
func TestListFilters(t *testing.T) {
	w := newWorld(t)
	start := w.clock.Now()
	a := w.hold(w.comment("one"))
	w.clock.Advance(time.Minute)
	c := w.comment("other op")
	c.op = "github.issue.comment.update"
	b := w.hold(c)
	w.clock.Advance(time.Minute)
	o := w.hold(w.comment("three"))
	ids := func(f core.ApprovalFilter) []core.ApprovalID {
		t.Helper()
		list, _, err := w.svc.List(w.ctx, w.owner, f)
		if err != nil {
			t.Fatal(err)
		}
		var out []core.ApprovalID
		for _, v := range list {
			out = append(out, v.Approval.ID)
		}
		return out
	}
	for name, tc := range map[string]struct {
		f    core.ApprovalFilter
		want []core.ApprovalID
	}{
		"op id":         {core.ApprovalFilter{Op: "github.issue.comment.update"}, []core.ApprovalID{b.ID}},
		"op@version":    {core.ApprovalFilter{Op: "github.issue.comment.create@1"}, []core.ApprovalID{o.ID, a.ID}},
		"other version": {core.ApprovalFilter{Op: "github.issue.comment.create@2"}, nil},
		"requester":     {core.ApprovalFilter{Requester: w.agent.ID}, []core.ApprovalID{o.ID, b.ID, a.ID}},
		"root":          {core.ApprovalFilter{Requester: w.agent.Chain.Root()}, []core.ApprovalID{o.ID, b.ID, a.ID}},
		"not in chain":  {core.ApprovalFilter{Requester: "agt_zzzzzzzzzzzzzzzzzzzzzzzzzz"}, nil},
		"connection":    {core.ApprovalFilter{Connection: w.con}, []core.ApprovalID{o.ID, b.ID, a.ID}},
		"other conn":    {core.ApprovalFilter{Connection: "con_zzzzzzzzzzzzzzzzzzzzzzzzzz"}, nil},
		"since":         {core.ApprovalFilter{Since: start.Add(time.Minute)}, []core.ApprovalID{o.ID, b.ID}},
		"until":         {core.ApprovalFilter{Until: start.Add(time.Minute)}, []core.ApprovalID{a.ID}},
		"range":         {core.ApprovalFilter{Since: start.Add(30 * time.Second), Until: start.Add(90 * time.Second)}, []core.ApprovalID{b.ID}},
	} {
		if got := ids(tc.f); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	_, _, err := w.svc.List(w.ctx, w.owner, core.ApprovalFilter{Connection: "github"})
	wantCode(t, err, problem.InvalidInput)
}
