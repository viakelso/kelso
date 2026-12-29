package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/cmd/audit/audittest"
	"viakelso.com/kelso/pkg/evidence"
)

// An upstream decision verifies offline from an export, by an auditor who gives the log key; the output names the
// method and says what the decision rests on.
func TestAuditVerifyApprovalExportCommand(t *testing.T) {
	l := audittest.New(t)
	p := audittest.NewProvider(t, "k1")
	audittest.ConfirmationsChanged(l, "upstream", "off")
	audittest.IdPChanged(l, audittest.ClientID)
	audittest.Link(l, "usr_alice", "alice-sub")
	p.KeySeen(t, l)
	now := l.Clock()
	st := audittest.UpstreamStatement(t, l.Workspace, "apr_up", now)
	u := audittest.UpstreamEvidence(st, "usr_alice", "cch_up", "alice-sub", p.Token(st, "cch_up", "alice-sub", now.Add(2*time.Second), audittest.Claims{}))
	audittest.DecideUpstream(l, "apr_up", "usr_alice", st, audittest.EncodeSet(t, evidence.DecisionEvidence{{Upstream: &u}}),
		audittest.UpstreamDecision{Challenge: "cch_up", Created: now.Add(time.Second)})
	l.Checkpoint()
	export := filepath.Join(t.TempDir(), "audit.jsonl")
	var buf bytes.Buffer
	l.Export(&buf, 1)
	if err := os.WriteFile(export, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	auditor := newHarness(t)
	vk := l.Pins()[0].VKey
	r := auditor.run("audit", "verify-approval", "apr_up", "--export", export, "--vkey", vk)
	if r.code != 0 {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	out := r.json(t)
	ds, _ := out["decisions"].([]any)
	if out["ok"] != true || len(ds) != 1 || ds[0].(map[string]any)["method"] != "upstream" || !strings.Contains(r.err, "provider key") {
		t.Fatalf("%v %s", out, r.err)
	}
	if r := auditor.run("audit", "verify-approval", "--export", export, "--vkey", vk); r.code != 2 {
		t.Fatalf("no approval: %d %s", r.code, r.err)
	}
	if r := auditor.run("audit", "verify-approval", "apr_up", "--check-jwks", "--evidence", export, "--vkey", vk); r.code != 2 {
		t.Fatalf("--check-jwks without --export: %d %s", r.code, r.err)
	}
	if r := auditor.run("audit", "verify-approval", "apr_other", "--export", export, "--vkey", vk); r.code != 1 ||
		r.errJSON(t)["code"] != "audit_invalid" {
		t.Fatalf("other approval: %d %s", r.code, r.err)
	}
}
