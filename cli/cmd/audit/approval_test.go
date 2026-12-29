package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/cmd/audit/audittest"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/evidence"
)

const apr = "apr_01testapproval0000000000"

// approvalLog is a log with alice's passkey registered and her decision on apr, plus a decision on apr2 whose
// assertion was made by mallory's key in alice's name.
func approvalLog(t *testing.T) (*audittest.Log, audittest.Passkey) {
	t.Helper()
	l := audittest.New(t)
	alice, mallory := audittest.NewPasskey(t), audittest.NewPasskey(t)
	alice.Register(l, "usr_alice")
	l.AppendN(3)
	st := audittest.Statement(t, l.Workspace, apr)
	alice.Decide(l, apr, "usr_alice", st, alice.Assert(t, st, "usr_alice"))
	st2 := audittest.Statement(t, l.Workspace, apr+"2")
	// The forged decision names alice's credential but carries mallory's signature.
	forged := mallory.Assert(t, st2, "usr_alice")
	alice.Decide(l, apr+"2", "usr_alice", st2, swapCred(t, forged, alice.Cred))
	l.AppendN(2)
	l.Checkpoint()
	return l, alice
}

// swapCred re-encodes evidence with another credential id (the signature stays mallory's).
func swapCred(t *testing.T, ev, cred []byte) []byte {
	t.Helper()
	e, err := evidence.DecodeEvidence(ev)
	if err != nil {
		t.Fatal(err)
	}
	e.Cred = cred
	b, err := e.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyApproval(t *testing.T) {
	l, alice := approvalLog(t)
	srv := audittest.NewServer(l)
	lg := pinned(t, l)
	st := &config.AuditState{}
	ctx := context.Background()

	res, raw, err := audit.VerifyApproval(ctx, srv.Source(), lg, st, apr)
	if err != nil || !res.OK || len(res.Decisions) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	d := res.Decisions[0]
	if d.Decider != "usr_alice" || d.Passkey != 1 || !d.UV || d.SignCount != 7 || d.Credential != alice.CredID() ||
		d.Op != "github.issue.comment.create@1" || res.Checkpoint != l.Size() {
		t.Fatalf("%+v", d)
	}
	if st.Checkpoint != l.Latest() {
		t.Fatal("checkpoint not stored")
	}

	// A statement whose assertion doesn't verify.
	if _, _, err := audit.VerifyApproval(ctx, srv.Source(), lg, st, apr+"2"); !errors.Is(err, audit.ErrApproval) {
		t.Fatalf("forged assertion: %v", err)
	}

	// Offline from the saved document; after the log grew the stored checkpoint has another size.
	off, err := audit.VerifyApprovalFile(raw, lg, st, apr)
	if err != nil || !off.OK || len(off.Notes) != 0 {
		t.Fatalf("%+v %v", off, err)
	}
	if _, err := audit.VerifyApprovalFile(raw, lg, st, "apr_other"); !errors.Is(err, audit.ErrApproval) {
		t.Fatal(err)
	}
	l.AppendN(2)
	l.Checkpoint()
	if _, _, err := audit.VerifyApproval(ctx, srv.Source(), lg, st, apr); err != nil {
		t.Fatal(err)
	}
	// Not comparable with the stored checkpoint offline: partial, not OK.
	off, err = audit.VerifyApprovalFile(raw, lg, st, "")
	if err != nil || off.OK || off.Status != audit.StatusPartial || off.Anchored || len(off.Notes) != 1 {
		t.Fatalf("%+v %v", off, err)
	}

	t.Run("tampered document", func(t *testing.T) {
		cases := map[string]func(m map[string]any){
			"decision entry edited": func(m map[string]any) {
				e := m["decisions"].([]any)[0].(map[string]any)["entry"].(map[string]any)
				e["entry"] = json.RawMessage(bytes.Replace(e["entry"].(json.RawMessage), []byte(`"approve"`), []byte(`"deny"`), 1))
			},
			"passkey removed": func(m map[string]any) { m["passkeys"] = []any{} },
			"proof removed": func(m map[string]any) {
				d := m["decisions"].([]any)[0].(map[string]any)
				delete(d, "inclusion")
				delete(d["entry"].(map[string]any), "inclusion")
			},
			"proof of another size": func(m map[string]any) {
				m["decisions"].([]any)[0].(map[string]any)["inclusion"].(map[string]any)["tree_size"] = 3
			},
			"checkpoint forged": func(m map[string]any) { m["checkpoint"].(map[string]any)["signed_note"] = "x\n\n— y z\n" },
			"other approval":    func(m map[string]any) { m["approval"] = "apr_other" },
		}
		for name, mutate := range cases {
			doc, ok := audittest.Evidence(l, l.Latest(), apr)
			if !ok {
				t.Fatal("no evidence")
			}
			b, _ := json.Marshal(doc)
			var m map[string]any
			d := json.NewDecoder(bytes.NewReader(b))
			_ = d.Decode(&m)
			// Restore raw entries so mutations can edit bytes.
			m["decisions"].([]any)[0].(map[string]any)["entry"].(map[string]any)["entry"] = json.RawMessage(mustRaw(t, doc))
			mutate(m)
			b, _ = json.Marshal(m)
			if _, err := audit.VerifyApprovalFile(b, lg, nil, apr); err == nil {
				t.Errorf("%s: verified", name)
			}
		}
	})
}

func mustRaw(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	w := doc["decisions"].([]any)[0].(map[string]any)["entry"].(map[string]any)
	return w["entry"].(json.RawMessage)
}

func TestVerifyApprovalAdvancesWithProof(t *testing.T) {
	l, _ := approvalLog(t)
	srv := audittest.NewServer(l)
	lg := pinned(t, l)
	st := &config.AuditState{}
	if res, err := verify(t, srv, lg, st, audit.VerifyOptions{}); err != nil || !res.OK {
		t.Fatalf("%+v %v", res, err)
	}
	// The gateway now serves the evidence against a forked history.
	f := l.Fork(l.Size() - 1)
	f.AppendN(3)
	f.Checkpoint()
	srv.SetLog(f)
	if _, _, err := audit.VerifyApproval(context.Background(), srv.Source(), lg, st, apr); !errors.Is(err, audit.ErrFork) {
		t.Fatal(err)
	}
}

// TestVerifyApprovalNewerThanTheCheckpoint: an approval decided after the latest checkpoint has no inclusion proof
// yet. That is a retry-later state (ErrApprovalPending), not invalid evidence; once a checkpoint covers it, it
// verifies.
func TestVerifyApprovalNewerThanTheCheckpoint(t *testing.T) {
	l, alice := approvalLog(t)
	srv := audittest.NewServer(l)
	lg := pinned(t, l)
	st := &config.AuditState{}
	ctx := context.Background()
	const late = apr + "late"
	stmt := audittest.Statement(t, l.Workspace, late)
	alice.Decide(l, late, "usr_alice", stmt, alice.Assert(t, stmt, "usr_alice"))

	res, raw, err := audit.VerifyApproval(ctx, srv.Source(), lg, st, late)
	if !errors.Is(err, audit.ErrApprovalPending) || errors.Is(err, audit.ErrApproval) || res.Status != audit.StatusPending ||
		res.OK || res.Checkpoint != l.Size()-1 {
		t.Fatalf("%+v %v", res, err)
	}
	if off, err := audit.VerifyApprovalFile(raw, lg, st, late); !errors.Is(err, audit.ErrApprovalPending) || off.OK {
		t.Fatalf("saved before a checkpoint covered it: %+v %v", off, err)
	}
	l.Checkpoint()
	if res, _, err := audit.VerifyApproval(ctx, srv.Source(), lg, st, late); err != nil || !res.OK || res.Status != audit.StatusOK {
		t.Fatalf("after the checkpoint: %+v %v", res, err)
	}
}
