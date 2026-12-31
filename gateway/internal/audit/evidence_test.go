package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/tlog"
)

func TestApprovalEvidence(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	cred := []byte{0xfb, 0xff, 1, 2, 3}
	other := []byte{9, 9}
	apr := ids.ApprovalID(ids.New(ids.PrefixApproval))
	st := []byte("statement-dcbor")
	ev := passkeyEvidence(t, st, cred)
	e.append(t,
		audit.PasskeyRegistered(e.wsp, "usr_alice", cred, []byte("cose-key"), -8, "kelso.test", "https://kelso.test", e.clock.Now()),
		audit.PasskeyRegistered(e.wsp, "usr_bob", other, []byte("cose-key-2"), -7, "kelso.test", "https://kelso.test", e.clock.Now()),
		core.AuditEntry{Workspace: e.wsp, Kind: core.AuditApproval, Event: "approval.created", Fields: map[string]any{"approval": string(apr)}},
		audit.ApprovalDecided(e.wsp, apr, "usr_alice", "approve", st, ev, cred, e.clock.Now(), map[string]any{"op": "github.issue.comment.create@1"}),
	)
	e.settle(t)
	got, err := e.log.ApprovalEvidence(ctx, e.wsp, apr)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Decisions) != 1 || len(got.Passkeys) != 1 || got.Checkpoint == nil {
		t.Fatalf("%+v", got)
	}
	d := got.Decisions[0]
	if d.Seq != 4 || !bytes.Equal(d.Statement, st) || !bytes.Equal(d.Evidence, ev) || !bytes.Equal(d.CredentialID, cred) {
		t.Fatalf("%+v", d)
	}
	pk := got.Passkeys[0]
	if pk.Seq != 1 || tlog.EntryField(pk.Content, "user") != "usr_alice" || tlog.EntryField(pk.Content, "rp_id") != "kelso.test" {
		t.Fatalf("passkey entry %s", pk.Entry)
	}
	// The bundle checks on its own: the decision's entry (body and salt) is the leaf its proof proves, with the
	// transparency-dev verifier and with pkg/tlog, against the checkpoint opened under the pinned keys; the
	// passkey entry carries its own proof.
	if d.Inclusion == nil || d.Entry.Inclusion == nil || pk.Inclusion == nil {
		t.Fatal("no inclusion proof")
	}
	if err := proof.VerifyInclusion(rfc6962.DefaultHasher, d.Inclusion.LeafIndex, d.Inclusion.TreeSize,
		d.Entry.Leaf, d.Inclusion.Hashes, got.Checkpoint.RootHash[:]); err != nil {
		t.Fatal(err)
	}
	ks, _ := e.log.LogKeys(ctx, e.wsp)
	o, err := tlog.OpenPinned(got.Checkpoint.SignedNote, ks)
	if err != nil {
		t.Fatal(err)
	}
	b := audit.ApprovalBundle(e.wsp, got)
	for _, ir := range append(b.Decisions, b.Passkeys...) {
		if err := tlog.VerifyIncluded(ir.Record, ir.Proof, o.Checkpoint); err != nil {
			t.Fatalf("entry %d: %v", ir.Record.Seq, err)
		}
	}
	// The statement the decision names is the one in the proven body, where only the evidence holds it.
	var body struct{ Statement, Evidence []byte }
	if err := json.Unmarshal(d.Entry.Content, &body); err != nil || body.Statement != nil || !bytes.Equal(body.Evidence, ev) {
		t.Fatalf("the evidence isn't in the proven entry, or the statement is there twice: %v", err)
	}
	// A statement paired with another entry's proof doesn't check.
	b.Decisions[0].Record = b.Passkeys[0].Record
	if err := tlog.VerifyIncluded(b.Decisions[0].Record, b.Decisions[0].Proof, o.Checkpoint); err == nil {
		t.Fatal("proof of another entry accepted")
	}
	// Unknown approval and malformed ids.
	if _, err := e.log.ApprovalEvidence(ctx, e.wsp, ids.ApprovalID(ids.New(ids.PrefixApproval))); kelso.CodeOf(err) != problem.NotFound {
		t.Fatal(err)
	}
	if _, err := e.log.ApprovalEvidence(ctx, e.wsp, "apr_'; DROP TABLE x"); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatal(err)
	}
}

// passkeyEvidence is an encoded passkey evidence over st; its signature is none.
func passkeyEvidence(t *testing.T, st, cred []byte) []byte {
	t.Helper()
	b, err := evidence.Evidence{ST: st, Who: "usr_alice", Cred: cred,
		WA: evidence.Assertion{AD: []byte{1}, CDJ: []byte("{}"), Sig: []byte{2}}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A decision is logged with its evidence whole or not at all: up to the size of a content nothing in it is cut, and over
// it Append fails, so that the decision's transaction does. Any other entry is cut far below that size.
func TestDecisionEvidenceIsNeverCut(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	decide := func(st []byte) (core.ApprovalID, []byte, error) {
		apr, ev := ids.ApprovalID(ids.New(ids.PrefixApproval)), passkeyEvidence(t, st, []byte{1})
		return apr, ev, e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
			return e.log.Append(ctx, q, audit.ApprovalDecided(e.wsp, apr, "usr_alice", "approve", st, ev, []byte{1}, e.clock.Now(), nil))
		})
	}
	apr, ev, err := decide(bytes.Repeat([]byte{7}, 95<<10))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decide(bytes.Repeat([]byte{7}, 97<<10)); !errors.Is(err, tlog.ErrEntryTooLarge) {
		t.Fatalf("an entry over the limit: %v", err)
	}
	e.append(t, core.AuditEntry{Workspace: e.wsp, Kind: core.AuditCall, Event: "call.completed",
		Fields: map[string]any{"evidence": strings.Repeat("x", 17<<10)}})
	e.settle(t)
	got, err := e.log.ApprovalEvidence(ctx, e.wsp, apr)
	if err != nil || len(got.Decisions) != 1 || !bytes.Equal(got.Decisions[0].Evidence, ev) {
		t.Fatalf("the evidence isn't whole: %v", err)
	}
	pg, err := e.log.List(ctx, e.wsp, core.AuditQuery{Limit: 10})
	if err != nil || len(pg.Items) != 2 || !strings.Contains(string(pg.Items[0].Content)+string(pg.Items[1].Content), "‹truncated:") {
		t.Fatalf("%d entries, or the call's wasn't cut: %v", len(pg.Items), err)
	}
}

// A client decision's bundle carries the app.keys_seen entries of its app (35 Audit), each with its proof, and no
// other app's.
func TestApprovalEvidenceClientDecision(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	apr := ids.ApprovalID(ids.New(ids.PrefixApproval))
	keys := func(app string) core.AuditEntry {
		return core.AuditEntry{Workspace: e.wsp, Kind: core.AuditAdmin, Event: core.EventAppKeysSeen, Fields: map[string]any{
			"app": app, "source": "jwks", "keys": []map[string]any{{"kid": "k1", "jkt": "t-" + app}}}}
	}
	e.append(t, keys("app_board"), keys("app_other"),
		audit.ApprovalDecided(e.wsp, apr, "usr_alice", "approve", []byte("st"), []byte{}, nil, e.clock.Now(),
			map[string]any{"via": "client", "app": "app_board", "client_decision": "x.y.z"}),
		keys("app_board"),
	)
	e.settle(t)
	got, err := e.log.ApprovalEvidence(ctx, e.wsp, apr)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Decisions) != 1 || len(got.Passkeys) != 0 || len(got.AppKeys) != 2 {
		t.Fatalf("%+v", got)
	}
	for _, k := range got.AppKeys {
		if tlog.EntryField(k.Entry, "app") != "app_board" || tlog.EntryField(k.Entry, "event") != core.EventAppKeysSeen || k.Inclusion == nil {
			t.Fatalf("app keys entry %d: %s", k.Seq, k.Entry)
		}
	}
	ks, _ := e.log.LogKeys(ctx, e.wsp)
	o, err := tlog.OpenPinned(got.Checkpoint.SignedNote, ks)
	if err != nil {
		t.Fatal(err)
	}
	for _, ir := range audit.ApprovalBundle(e.wsp, got).AppKeys {
		if err := tlog.VerifyIncluded(ir.Record, ir.Proof, o.Checkpoint); err != nil {
			t.Fatalf("entry %d: %v", ir.Record.Seq, err)
		}
	}
}
