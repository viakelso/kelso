package app

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/cmd/audit/audittest"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/pkg/brokerlog/brokerlogtest"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/tlog"
)

// newAuditLog is a log of the fake gateway's host and signed-in workspace.
func newAuditLog(h *harness) *audittest.Log {
	h.t.Helper()
	u, err := url.Parse(h.g.URL())
	if err != nil {
		h.t.Fatal(err)
	}
	return audittest.NewFor(h.t, u.Host, fakegw.Workspace)
}

// serve makes the fake gateway announce and serve l.
func (h *harness) serve(l *audittest.Log) *audittest.Server {
	srv := audittest.NewServer(l)
	h.g.AuditOrigin, h.g.AuditKeys, h.g.Audit = l.Origin, l.Served(), srv.Handler()
	return srv
}

// auditHarness is a signed-in CLI against a fake gateway that serves an audit log with a decided approval.
func auditHarness(t *testing.T) (*harness, *audittest.Log, *audittest.Server) {
	t.Helper()
	h := newHarness(t)
	l := newAuditLog(h)
	alice := audittest.NewPasskey(t)
	alice.Register(l, "usr_alice")
	l.AppendN(15)
	st := audittest.Statement(t, l.Workspace, "apr_good")
	alice.Decide(l, "apr_good", "usr_alice", st, alice.Assert(t, st, "usr_alice"))
	bad := audittest.Statement(t, l.Workspace, "apr_bad")
	ev, err := evidence.DecodeEvidence(alice.Assert(t, bad, "usr_alice"))
	if err != nil {
		t.Fatal(err)
	}
	ev.WA.Sig[0] ^= 1 // the signature no longer verifies
	evb, err := ev.Encode()
	if err != nil {
		t.Fatal(err)
	}
	alice.Decide(l, "apr_bad", "usr_alice", bad, evb)
	l.Checkpoint()
	srv := h.serve(l)
	if r := h.run("login", "--gateway", h.g.URL(), "--audit-key", l.Pins()[0].VKey); r.code != 0 {
		t.Fatalf("login: %d %s", r.code, r.err)
	}
	return h, l, srv
}

func (h *harness) auditState() *config.AuditState {
	h.t.Helper()
	st, err := config.Store{Dir: h.dir}.LoadAudit()
	if err != nil {
		h.t.Fatal(err)
	}
	return st
}

func TestLoginPinsAuditKeys(t *testing.T) {
	h, l, _ := auditHarness(t)
	cfg := h.cfg()
	if cfg.AuditOrigin != l.Origin || len(cfg.AuditKeys) != 1 || cfg.AuditKeys[0] != l.Pins()[0] {
		t.Fatalf("pins: %+v", cfg)
	}
	if r := h.run("audit", "verify"); r.code != 0 {
		t.Fatalf("verify: %d %s", r.code, r.err)
	}
	// A key only discovery vouches for (no rotation checkpoint): the pins stay, and the user is warned.
	planted := audittest.NewKey(t, l.Origin).VKey(t)
	h.g.AuditKeys = append(l.Served(), audit.ServedKey{KeyPin: tlog.KeyPin{VKey: planted, From: l.Size()}})
	if r := h.run("login"); r.code != 0 || !strings.Contains(r.err, "warning") || !strings.Contains(r.err, "pinned audit log keys are kept") {
		t.Fatalf("login: %d %s", r.code, r.err)
	}
	if got := h.cfg().AuditKeys; len(got) != 1 {
		t.Fatalf("pinned a key only discovery vouches for: %+v", got)
	}
	// A rotation the way the gateway does it: the new key joins through a checkpoint the pinned key co-signed.
	l.AppendN(2)
	l.Rotate(audittest.NewKey(t, l.Origin))
	l.AppendN(3)
	l.Checkpoint()
	h.g.AuditKeys = l.Served()
	if r := h.run("login"); r.code != 0 || !strings.Contains(r.err, "1 new audit log key") {
		t.Fatalf("login: %d %s", r.code, r.err)
	}
	if got := h.cfg().AuditKeys; len(got) != 2 || got[0].Until != l.Size()-3 {
		t.Fatalf("pins after rotation: %+v", got)
	}
	if r := h.run("audit", "verify"); r.code != 0 || r.json(t)["proven"] != true {
		t.Fatalf("verify across the rotation: %d %s %s", r.code, r.out, r.err)
	}
	// A gateway that drops a pinned key: login works, the pins stay, and the user is warned.
	h.g.AuditKeys = []audit.ServedKey{l.Served()[1]}
	if r := h.run("login"); r.code != 0 || !strings.Contains(r.err, "pinned audit log keys are kept") {
		t.Fatalf("login: %d %s", r.code, r.err)
	}
	if got := h.cfg().AuditKeys; len(got) != 2 {
		t.Fatalf("pins replaced: %+v", got)
	}
	if out := h.run("config", "show").json(t); out["audit_origin"] != l.Origin || out["audit_keys"] != float64(2) {
		t.Fatalf("config show: %v", out)
	}
}

func TestLoginConfirmsFirstAuditKeys(t *testing.T) {
	h := newHarness(t)
	l := newAuditLog(h)
	l.AppendN(2)
	l.Checkpoint()
	h.serve(l)
	vk := l.Pins()[0].VKey
	// Without a terminal and without --audit-key: signed in, nothing pinned, told how to confirm.
	if r := h.run("login", "--gateway", h.g.URL()); r.code != 0 || !strings.Contains(r.err, "not pinned yet") || len(h.cfg().AuditKeys) != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	// Other keys expected than served: refused.
	other := audittest.NewKey(t, l.Origin).VKey(t)
	if r := h.run("login", "--audit-key", other); r.code != 4 || r.errJSON(t)["code"] != "audit_keys_mismatch" || len(h.cfg().AuditKeys) != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	// On a terminal: the fingerprints are shown, and only "yes" pins.
	h.stdinTTY = true
	if r := h.runIn("no\n", "login"); r.code != 0 || !strings.Contains(r.err, vk) || len(h.cfg().AuditKeys) != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if r := h.runIn("yes\n", "login"); r.code != 0 || !strings.Contains(r.err, "Pinned 1 audit log key") || len(h.cfg().AuditKeys) != 1 {
		t.Fatalf("%d %s", r.code, r.err)
	}
}

func TestAuditOriginMustBeTheGatewaysWorkspace(t *testing.T) {
	for name, origin := range map[string]string{
		"another workspace": "",
		"another host":      "elsewhere.test/t/" + fakegw.Workspace,
		"no workspace":      "elsewhere.test/audit",
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			u, _ := url.Parse(h.g.URL())
			l := audittest.NewFor(t, u.Host, "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb")
			if origin != "" {
				l = audittest.NewFor(t, u.Host, fakegw.Workspace)
			}
			l.AppendN(2)
			l.Checkpoint()
			h.serve(l)
			if origin != "" {
				h.g.AuditOrigin = origin
			}
			r := h.run("login", "--gateway", h.g.URL(), "--audit-key", l.Pins()[0].VKey)
			if r.code != 0 || !strings.Contains(r.err, "warning") || len(h.cfg().AuditKeys) != 0 {
				t.Fatalf("login: %d %s", r.code, r.err)
			}
			if r := h.run("audit", "verify", "--expect", l.Pins()[0].VKey); r.code == 0 {
				t.Fatalf("verify: %d %s", r.code, r.err)
			}
		})
	}
}

func TestAuditVerifyCommand(t *testing.T) {
	h, l, srv := auditHarness(t)
	r := h.run("audit", "verify")
	if r.code != 0 {
		t.Fatalf("verify: %d %s %s", r.code, r.out, r.err)
	}
	out := r.json(t)
	if out["ok"] != true || out["mode"] != "full" || out["checkpoint"] != float64(l.Size()) {
		t.Fatalf("%v", out)
	}
	if st := h.auditState(); st.Checkpoint != l.Latest() || st.Verified == nil || st.Verified.Size != l.Size() {
		t.Fatalf("state %+v", st)
	}

	// The log grows: the next run resumes, with a consistency proof from the stored checkpoint.
	l.AppendN(4)
	l.Checkpoint()
	r = h.run("audit", "verify", "--json")
	if r.code != 0 || r.json(t)["mode"] != "resumed" || r.json(t)["proven"] != true {
		t.Fatalf("resume: %d %s %s", r.code, r.out, r.err)
	}
	if !slices.ContainsFunc(srv.Requests(), func(s string) bool { return strings.HasPrefix(s, "/v1/audit/proofs/consistency?from=18&to=22") }) {
		t.Fatalf("no consistency proof asked for: %v", srv.Requests())
	}

	// A tampered entry: exit 1, audit_invalid, the report on stdout names the entry.
	srv.Edit = func(seq uint64, w map[string]any) {
		if seq == 3 {
			w["entry"] = json.RawMessage(bytes.Replace(l.Records()[2].Entry, []byte("entry 1"), []byte("entry 9"), 1))
		}
	}
	r = h.run("audit", "verify", "--full")
	if r.code != 1 || r.errJSON(t)["code"] != "audit_invalid" || !strings.Contains(r.out, `"entry_edited"`) {
		t.Fatalf("tampered: %d %s %s", r.code, r.out, r.err)
	}
	srv.Edit = nil

	// A forked history signed by the pinned key: refused before any entry is read.
	f := l.Fork(10)
	f.AppendN(20)
	f.Checkpoint()
	srv.SetLog(f)
	r = h.run("audit", "verify")
	if r.code != 1 || r.errJSON(t)["code"] != "audit_fork" {
		t.Fatalf("fork: %d %s %s", r.code, r.out, r.err)
	}
	// A rollback.
	g := l.Fork(5)
	g.Checkpoint()
	srv.SetLog(g)
	if r := h.run("audit", "verify"); r.code != 1 || r.errJSON(t)["code"] != "audit_rollback" {
		t.Fatalf("rollback: %d %s %s", r.code, r.out, r.err)
	}
	if st := h.auditState(); st.Checkpoint != l.Latest() {
		t.Fatal("a refused checkpoint replaced the stored one")
	}

	// Usage.
	for _, args := range [][]string{
		{"audit", "verify", "--full", "--since", "3"},
		{"audit", "verify", "--since", "0"},
		{"audit", "verify", "--complete"},
		{"audit", "verify", "--export", "x", "--full"},
	} {
		if r := h.run(args...); r.code != 2 {
			t.Errorf("%v: %d %s", args, r.code, r.err)
		}
	}
}

func TestAuditVerifyPinsOnFirstUse(t *testing.T) {
	h := newHarness(t)
	h.login() // the gateway had no checkpoint yet: nothing to pin
	if len(h.cfg().AuditKeys) != 0 {
		t.Fatal("pinned without keys")
	}
	l := newAuditLog(h)
	l.AppendN(3)
	l.Checkpoint()
	h.serve(l)
	vk := l.Pins()[0].VKey
	// Not confirmed: without a terminal, nothing is pinned and nothing verified.
	if r := h.run("audit", "verify"); r.code != 4 || r.errJSON(t)["code"] != "audit_keys_unconfirmed" || !strings.Contains(r.err, vk) {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	if len(h.cfg().AuditKeys) != 0 {
		t.Fatal("pinned unconfirmed keys")
	}
	h.stdinTTY = true
	if r := h.runIn("nope\n", "audit", "verify"); r.code != 4 || len(h.cfg().AuditKeys) != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	h.stdinTTY = false
	r := h.run("audit", "verify", "--expect", vk)
	if r.code != 0 || !strings.Contains(r.err, "Pinned 1 audit log key") || len(h.cfg().AuditKeys) != 1 {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	if !strings.Contains(r.err, "no checkpoint was verified before") {
		t.Fatalf("no note on the first anchoring: %s", r.err)
	}
	// A gateway without keys at all: a clear error.
	h2 := newHarness(t)
	h2.login()
	if r := h2.run("audit", "verify"); r.code != 4 || r.errJSON(t)["code"] != "audit_keys_missing" {
		t.Fatalf("%d %s", r.code, r.err)
	}
}

func TestAuditVerifyApprovalCommand(t *testing.T) {
	h, l, _ := auditHarness(t)
	saved := filepath.Join(t.TempDir(), "apr.json")
	r := h.run("audit", "verify-approval", "apr_good", "--save", saved)
	if r.code != 0 {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	out := r.json(t)
	ds, _ := out["decisions"].([]any)
	if out["ok"] != true || len(ds) != 1 || ds[0].(map[string]any)["decider"] != "usr_alice" || ds[0].(map[string]any)["user_verified"] != true {
		t.Fatalf("%v", out)
	}
	if fi, err := os.Stat(saved); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("saved evidence: %v %v", fi, err)
	}
	if st := h.auditState(); st.Checkpoint != l.Latest() {
		t.Fatal("checkpoint not stored")
	}

	// A statement whose assertion doesn't verify.
	if r := h.run("audit", "verify-approval", "apr_bad"); r.code != 1 || r.errJSON(t)["code"] != "audit_invalid" ||
		!strings.Contains(r.errJSON(t)["message"].(string), "assertion") {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	// Unknown approval: the gateway's not_found.
	if r := h.run("audit", "verify-approval", "apr_none"); r.code != 3 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	// --save never overwrites.
	if r := h.run("audit", "verify-approval", "apr_good", "--save", saved); r.code != 2 {
		t.Fatalf("%d %s", r.code, r.err)
	}

	// Offline, signed in: the pinned keys.
	if r := h.run("audit", "verify-approval", "--evidence", saved); r.code != 0 || r.json(t)["ok"] != true {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("audit", "verify-approval", "apr_other", "--evidence", saved); r.code != 1 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	raw, _ := os.ReadFile(saved)
	tampered := filepath.Join(t.TempDir(), "tampered.json")
	_ = os.WriteFile(tampered, //nolint:gosec // G703: a path in the test's temp dir
		bytes.Replace(raw, []byte(`"usr_alice"`), []byte(`"usr_mallo"`), 1), 0o600)
	if r := h.run("audit", "verify-approval", "--evidence", tampered); r.code != 1 || r.errJSON(t)["code"] != "audit_invalid" {
		t.Fatalf("%d %s", r.code, r.err)
	}

	// Offline without any sign-in: an auditor gives the log key.
	auditor := newHarness(t)
	vk := l.Pins()[0].VKey
	if r := auditor.run("audit", "verify-approval", "--evidence", saved, "--vkey", vk); r.code != 0 {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	if r := auditor.run("audit", "verify-approval", "--evidence", saved); r.code != 4 || r.errJSON(t)["code"] != "audit_keys_missing" {
		t.Fatalf("%d %s", r.code, r.err)
	}
	other := audittest.NewKey(t, l.Origin).VKey(t)
	if r := auditor.run("audit", "verify-approval", "--evidence", saved, "--vkey", other); r.code != 1 {
		t.Fatalf("%d %s", r.code, r.err)
	}
}

func TestAuditVerifyExportCommand(t *testing.T) {
	h, l, _ := auditHarness(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	var b bytes.Buffer
	l.Export(&b, 1)
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := h.run("audit", "verify", "--export", path, "--complete"); r.code != 0 || r.json(t)["mode"] != "export" {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	// Tampered export.
	bad := filepath.Join(dir, "bad.jsonl")
	_ = os.WriteFile(bad, bytes.Replace(b.Bytes(), []byte("entry 4"), []byte("entry 7"), 1), 0o600)
	if r := h.run("audit", "verify", "--export", bad); r.code != 1 || !strings.Contains(r.out, "entry_edited") {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	// A forked checkpoint: the CLI verified another root for the export's size online before.
	if r := h.run("audit", "verify"); r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	f := l.Fork(8)
	f.AppendN(int(l.Size()) - 8)
	f.Checkpoint()
	var fb bytes.Buffer
	f.Export(&fb, 1)
	forked := filepath.Join(dir, "forked.jsonl")
	_ = os.WriteFile(forked, fb.Bytes(), 0o600)
	if r := h.run("audit", "verify", "--export", forked); r.code != 1 || !strings.Contains(r.out, "checkpoint_fork") {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	// An auditor with the key and no sign-in.
	auditor := newHarness(t)
	if r := auditor.run("audit", "verify", "--export", path, "--vkey", l.Pins()[0].VKey); r.code != 0 {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	if r := auditor.run("audit", "verify", "--export", filepath.Join(dir, "missing")); r.code != 2 && r.code != 4 {
		t.Fatalf("%d %s", r.code, r.err)
	}
}

func TestAuditReset(t *testing.T) {
	h, l, _ := auditHarness(t)
	if r := h.run("audit", "verify"); r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	// Without a terminal: a confirmation is required, and what is lost is said.
	r := h.run("audit", "reset")
	if r.code != 4 || r.errJSON(t)["code"] != "confirmation_required" || !strings.Contains(r.err, "no longer detected") {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if r := h.run("audit", "reset", "--confirm", "kelso.test/t/wsp_x"); r.code != 4 || h.auditState().Checkpoint == "" {
		t.Fatalf("%d %s", r.code, r.err)
	}
	h.stdinTTY = true
	if r := h.runIn("yes\n", "audit", "reset"); r.code != 4 || h.auditState().Checkpoint == "" {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if r := h.runIn(l.Origin+"\n", "audit", "reset"); r.code != 0 || r.json(t)["reset"] != true || h.auditState().Checkpoint != "" {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	h.stdinTTY = false
	if r := h.run("audit", "reset"); r.code != 0 || r.json(t)["reset"] != false {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	// After a reset the next fetch anchors again.
	if r := h.run("audit", "verify"); r.code != 0 || !strings.Contains(r.err, "no checkpoint was verified before") {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if r := h.run("audit", "reset", "--confirm", l.Origin); r.code != 0 || r.json(t)["reset"] != true {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
}

// TestAuditStateAlarmKeepsTheState: a stored checkpoint the pinned keys no longer open is an alarm; the hint never
// suggests deleting the state, and the state is kept.
func TestAuditStateAlarmKeepsTheState(t *testing.T) {
	h, l, _ := auditHarness(t)
	if r := h.run("audit", "verify"); r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	forged := audittest.NewKey(t, l.Origin)
	l.SetSigners(forged)
	stored := l.Sign(l.Size(), l.Root(l.Size()))
	if err := (config.Store{Dir: h.dir}).UpdateAudit(t.Context(), func(a *config.AuditState) error {
		a.Checkpoint = stored
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r := h.run("audit", "verify")
	e := r.errJSON(t)
	if r.code != 1 || e["code"] != "audit_state" || !strings.Contains(r.err, "ALARM") || !strings.Contains(r.err, "keep audit.json") {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if h.auditState().Checkpoint != stored {
		t.Fatal("the state was changed")
	}
}

// TestAuditVerifyExportPartial: offline, an export that can't be compared with the checkpoint verified before is
// reported partial with exit 1, not OK.
func TestAuditVerifyExportPartial(t *testing.T) {
	h, l, _ := auditHarness(t)
	var b bytes.Buffer
	l.Export(&b, 1)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	l.AppendN(3)
	l.Checkpoint()
	if r := h.run("audit", "verify"); r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	r := h.run("audit", "verify", "--export", path)
	if r.code != 1 || r.errJSON(t)["code"] != "audit_partial" || r.json(t)["status"] != "partial" {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
}

// TestAuditVerifyApprovalNotCheckpointedYet: an approval decided after the latest checkpoint is a retry-later state
// (audit_pending, exit 7), never audit_invalid.
func TestAuditVerifyApprovalNotCheckpointedYet(t *testing.T) {
	h := newHarness(t)
	l := newAuditLog(h)
	alice := audittest.NewPasskey(t)
	alice.Register(l, "usr_alice")
	l.AppendN(3)
	l.Checkpoint()
	st := audittest.Statement(t, l.Workspace, "apr_late")
	alice.Decide(l, "apr_late", "usr_alice", st, alice.Assert(t, st, "usr_alice"))
	h.serve(l)
	if r := h.run("login", "--gateway", h.g.URL(), "--audit-key", l.Pins()[0].VKey); r.code != 0 {
		t.Fatalf("login: %d %s", r.code, r.err)
	}
	r := h.run("audit", "verify-approval", "apr_late")
	if r.code != 7 || r.errJSON(t)["code"] != "audit_pending" {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	l.Checkpoint()
	if r := h.run("audit", "verify-approval", "apr_late"); r.code != 0 || r.json(t)["ok"] != true {
		t.Fatalf("after the checkpoint: %d %s %s", r.code, r.out, r.err)
	}
}

// TestAuditVerifyApprovalWithheld: evidence the gateway withholds from the caller (another member's personal
// connection) is audit_withheld and points to an export, never audit_invalid.
func TestAuditVerifyApprovalWithheld(t *testing.T) {
	h := newHarness(t)
	l := newAuditLog(h)
	alice := audittest.NewPasskey(t)
	alice.Register(l, "usr_alice")
	st := audittest.Statement(t, l.Workspace, "apr_theirs")
	alice.Decide(l, "apr_theirs", "usr_alice", st, alice.Assert(t, st, "usr_alice"))
	doc, ok := audittest.Evidence(l, l.Checkpoint(), "apr_theirs")
	if !ok {
		t.Fatal("no evidence document")
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	d := m["decisions"].([]any)[0].(map[string]any)
	d["statement"], d["evidence"], d["credential_id"], m["passkeys"] = "", "", "", []any{}
	entry := d["entry"].(map[string]any)
	entry["entry"], entry["redacted"] = map[string]any{"event": "approval.decided", "connection": "con_theirs", "redacted": true}, true
	delete(entry, "salt")
	if raw, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "apr.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r := h.run("audit", "verify-approval", "--evidence", file, "--vkey", l.Pins()[0].VKey)
	if r.code != 4 || r.errJSON(t)["code"] != "audit_withheld" || !strings.Contains(r.err, "--export") {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
}

// Item: the gateway identity the CLI pinned vouches for the audit log keys, so the first login pins them without a
// prompt; a statement that doesn't vouch for exactly the served keys pins nothing.
func TestLoginPinsAuditKeysTheIdentitySigned(t *testing.T) {
	h := newHarness(t)
	l := newAuditLog(h)
	l.AppendN(3)
	l.Checkpoint()
	h.serve(l)
	h.g.SignAuditKeys, h.g.TamperAuditKeys = true, true
	r := h.run("login", "--gateway", h.g.URL(), "--gateway-identity", h.g.Fingerprint())
	if r.code != 4 || !strings.Contains(r.err, "not the ones its identity key signed") || len(h.cfg().AuditKeys) != 0 {
		t.Fatalf("tampered statement: %d %s", r.code, r.err)
	}
	h.g.TamperAuditKeys = false
	r = h.run("login")
	if r.code != 0 || !strings.Contains(r.err, "signed by the gateway identity "+h.g.Fingerprint()) || len(h.cfg().AuditKeys) != 1 {
		t.Fatalf("vouched: %d %s", r.code, r.err)
	}
	if r := h.run("audit", "verify"); r.code != 0 {
		t.Fatalf("verify: %d %s", r.code, r.err)
	}
}

// Without a statement, the prompt says where to compare the key id.
func TestAuditKeysPromptSaysWhereToCompare(t *testing.T) {
	h := newHarness(t)
	h.login()
	l := newAuditLog(h)
	l.AppendN(3)
	l.Checkpoint()
	h.serve(l)
	r := h.runTTYIn("yes\n", "audit", "verify")
	id := audit.KeyHash(l.Pins()[0].VKey)
	if r.code != 0 || !strings.Contains(r.err, "key id "+id) || !strings.Contains(r.err, "Audit page") || len(h.cfg().AuditKeys) != 1 {
		t.Fatalf("%d %s", r.code, r.err)
	}
}

// After a chained identity rotation the audit keys statement is signed by the new identity key. The first audit
// command after the rotation still checks the keys against it: the served rotation chain leads from the pinned
// identity to the signer. A rotation without a chain is refused before any audit key is looked at.
//
// An audit command pins first keys only once the user confirms them, as its --expect help says, even
// when the identity signed them: off a terminal without --expect it refuses and pins nothing; with --expect, or yes
// on a terminal, it pins. Only kelso login takes the identity's statement alone.
func TestAuditKeysVouchedAcrossAnIdentityRotation(t *testing.T) {
	h := newHarness(t)
	h.login()
	old := h.g.Fingerprint()
	l := newAuditLog(h)
	l.AppendN(3)
	l.Checkpoint()
	h.serve(l)
	h.g.SignAuditKeys = true
	h.g.RotateIdentity(true)
	vk := l.Pins()[0].VKey
	if r := h.run("audit", "verify"); r.code != 4 || r.errJSON(t)["code"] != "audit_keys_unconfirmed" || !strings.Contains(r.err, vk) ||
		!strings.Contains(r.err, "signed by the gateway identity "+old) || len(h.cfg().AuditKeys) != 0 {
		t.Fatalf("off a terminal without --expect: %d %s %s", r.code, r.out, r.err)
	}
	// The refused run still moved the identity pin along the verified chain: later runs name the new identity.
	if r := h.runTTYIn("no\n", "audit", "verify"); r.code != 4 || !strings.Contains(r.err, "signed by the gateway identity "+h.g.Fingerprint()) ||
		len(h.cfg().AuditKeys) != 0 {
		t.Fatalf("refused on a terminal: %d %s", r.code, r.err)
	}
	r := h.run("audit", "verify", "--expect", vk)
	if r.code != 0 || !strings.Contains(r.err, "signed by the gateway identity "+h.g.Fingerprint()) || len(h.cfg().AuditKeys) != 1 {
		t.Fatalf("after a chained rotation: %d %s %s", r.code, r.out, r.err)
	}
	if h.cfg().GatewayIdentity != h.g.Fingerprint() {
		t.Fatalf("pin not moved: %s", h.cfg().GatewayIdentity)
	}
}

// TestAuditVerifyNamesAnOriginChange covers a changed origin: the profile pinned the log of the workspace the gateway
// had when it signed in; the gateway's workspace changed since, its tokens are of the new one, and every checkpoint
// it serves is the new log's. Verify says so (both origins and key ids, the way to repin) instead of a bare
// audit_invalid; --repin pins the new log's keys after --expect vouches for them, and the next run verifies.
func TestAuditVerifyNamesAnOriginChange(t *testing.T) {
	h := newHarness(t)
	l := newAuditLog(h) // the signed-in workspace's log, as the gateway serves it now
	l.AppendN(3)
	l.Checkpoint()
	h.serve(l)
	h.login()
	u, err := url.Parse(h.g.URL())
	if err != nil {
		t.Fatal(err)
	}
	old := audittest.NewFor(t, u.Host, "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb") // the workspace the profile pinned
	old.AppendN(2)
	old.Checkpoint()
	st := config.Store{Dir: h.dir}
	cfg := h.cfg()
	cfg.AuditOrigin, cfg.AuditKeys = old.Origin, old.Pins()
	if err := st.Save(cfg); err != nil {
		t.Fatal(err)
	}
	r := h.run("audit", "verify")
	e := r.errJSON(t)
	msg, _ := e["message"].(string)
	if r.code != 4 || e["code"] != "audit_origin_changed" || !strings.Contains(msg, old.Origin) || !strings.Contains(msg, l.Origin) ||
		!strings.Contains(msg, audit.KeyHash(old.Pins()[0].VKey)) || !strings.Contains(msg, audit.KeyHash(l.Pins()[0].VKey)) ||
		!strings.Contains(r.err, "kelso audit verify --repin") {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	if got := h.cfg(); got.AuditOrigin != old.Origin {
		t.Fatal("the pins changed without --repin")
	}
	// --repin off a terminal needs --expect, and only the served keys.
	if r := h.run("audit", "verify", "--repin"); r.code != 4 || h.cfg().AuditOrigin != old.Origin {
		t.Fatalf("repin unconfirmed: %d %s", r.code, r.err)
	}
	if r := h.run("audit", "verify", "--repin", "--expect", old.Pins()[0].VKey); r.code == 0 || h.cfg().AuditOrigin != old.Origin {
		t.Fatalf("repin with the old key: %d %s", r.code, r.err)
	}
	r = h.run("audit", "verify", "--repin", "--expect", l.Pins()[0].VKey)
	if r.code != 0 || h.cfg().AuditOrigin != l.Origin || !strings.Contains(r.err, "Replacing the pins of "+old.Origin) {
		t.Fatalf("repin: %d %s %s", r.code, r.out, r.err)
	}
	if r := h.run("audit", "verify"); r.code != 0 {
		t.Fatalf("verify after the repin: %d %s %s", r.code, r.out, r.err)
	}
	// Nothing to repin when the pinned log is the gateway's.
	if r := h.run("audit", "verify", "--repin"); r.code != 2 {
		t.Fatalf("repin of the same log: %d %s", r.code, r.err)
	}
	// A new origin of another workspace than the signed-in one is no workspace change: audit_origin.
	other := audittest.NewFor(t, u.Host, "wsp_cccccccccccccccccccccccccc")
	other.AppendN(1)
	other.Checkpoint()
	h.serve(other)
	if r := h.run("audit", "verify"); r.code != 4 || r.errJSON(t)["code"] != "audit_origin" {
		t.Fatalf("another workspace's log: %d %s %s", r.code, r.out, r.err)
	}
}

// The same at login: signing in again to a profile whose pins are another workspace's log (the gateway's workspace
// changed) pins the signed-in workspace's log as at first use, after --audit-key vouches for it, instead of keeping
// the old pins with a warning; without the confirmation the old pins stay and audit verify explains.
func TestLoginRepinsAfterAWorkspaceChange(t *testing.T) {
	h := newHarness(t)
	l := newAuditLog(h)
	l.AppendN(3)
	l.Checkpoint()
	h.serve(l)
	h.login()
	u, _ := url.Parse(h.g.URL())
	old := audittest.NewFor(t, u.Host, "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb")
	cfg := h.cfg()
	cfg.AuditOrigin, cfg.AuditKeys = old.Origin, old.Pins()
	if err := (config.Store{Dir: h.dir}).Save(cfg); err != nil {
		t.Fatal(err)
	}
	if r := h.run("login", "--gateway", h.g.URL()); r.code != 0 || h.cfg().AuditOrigin != old.Origin {
		t.Fatalf("unconfirmed: %d %s; pinned %s", r.code, r.err, h.cfg().AuditOrigin)
	}
	r := h.run("login", "--gateway", h.g.URL(), "--audit-key", l.Pins()[0].VKey)
	if r.code != 0 || h.cfg().AuditOrigin != l.Origin || !strings.Contains(r.err, "another workspace's log, are replaced") {
		t.Fatalf("login: %d %s; pinned %s", r.code, r.err, h.cfg().AuditOrigin)
	}
	if r := h.run("audit", "verify"); r.code != 0 {
		t.Fatalf("verify: %d %s %s", r.code, r.out, r.err)
	}
}

// The same with a compromised gateway: it names the workspace (/me) and holds the identity key, so its signed audit
// keys statement can't replace another workspace's pins on its own, at login or with --repin. Off a terminal the old
// pins stay until --audit-key or --expect names the new key; on a terminal the user confirms after the change is shown.
func TestWorkspaceChangeNeedsConfirmationOverTheStatement(t *testing.T) {
	h := newHarness(t)
	l := newAuditLog(h)
	l.AppendN(3)
	l.Checkpoint()
	h.serve(l)
	h.g.SignAuditKeys = true
	h.login()
	u, _ := url.Parse(h.g.URL())
	old := audittest.NewFor(t, u.Host, "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb")
	cfg := h.cfg()
	cfg.AuditOrigin, cfg.AuditKeys = old.Origin, old.Pins()
	if err := (config.Store{Dir: h.dir}).Save(cfg); err != nil {
		t.Fatal(err)
	}
	if r := h.run("login", "--gateway", h.g.URL()); r.code != 0 || h.cfg().AuditOrigin != old.Origin ||
		!strings.Contains(r.err, "Replacing the pins needs your confirmation") {
		t.Fatalf("login, statement only: %d %s; pinned %s", r.code, r.err, h.cfg().AuditOrigin)
	}
	if r := h.run("audit", "verify", "--repin"); r.code != 4 || h.cfg().AuditOrigin != old.Origin {
		t.Fatalf("repin, statement only: %d %s; pinned %s", r.code, r.err, h.cfg().AuditOrigin)
	}
	r := h.runTTYIn("yes\n", "audit", "verify", "--repin")
	if r.code != 0 || h.cfg().AuditOrigin != l.Origin || !strings.Contains(r.err, "another workspace's log; the gateway now serves "+l.Origin) {
		t.Fatalf("repin confirmed on a terminal: %d %s; pinned %s", r.code, r.err, h.cfg().AuditOrigin)
	}
}

// Entries redacted for the signed-in user are reported, and the command succeeds.
func TestAuditVerifyRedactedEntries(t *testing.T) {
	h, _, srv := auditHarness(t)
	srv.Edit = func(seq uint64, w map[string]any) {
		if seq == 7 {
			w["entry"], w["redacted"] = map[string]any{"kind": "call", "redacted": true}, true
			delete(w, "salt")
		}
	}
	r := h.run("audit", "verify")
	if r.code != 0 || !strings.Contains(r.out, "redacted for you") {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	if rep, _ := r.json(t)["report"].(map[string]any); rep["n_redacted"] != float64(1) || rep["problems"] != nil {
		t.Fatalf("report %v", rep)
	}
}

// An entry without a receipt just before the export's end can't be judged: the command names it, asks for a newer export
// and exits as for a retry, not as for a mismatch.
func TestAuditReconcileUndecidedEntry(t *testing.T) {
	h, l, _ := auditHarness(t)
	b := brokerlogtest.New(t)
	b.Tally("grant_expired", 1, 1)
	e := l.Append(map[string]any{"event": "call.completed", "call": "call_x", "broker": b.ID,
		"grant": hex.EncodeToString(brokerlogtest.Grant()), "receipt": "aa", "result": map[string]any{"status": "ok"}})
	l.Checkpoint()
	b.ExportAt = uint64(e.Time.UnixMilli()) + 1000
	file := filepath.Join(t.TempDir(), "receipts.cbor")
	if err := os.WriteFile(file, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	r := h.run("audit", "reconcile", "--broker", b.ID, "--receipts", file)
	if r.code != int(clierr.ExitRetry) || r.errJSON(t)["code"] != "reconcile_incomplete" || !strings.Contains(r.err, "undecided_entries") ||
		!strings.Contains(r.err, "with --since 1970-01-01T00:00:00.001Z or earlier") { // the export's only entry
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	if seqs, _ := r.json(t)["undecided_entries"].([]any); len(seqs) != 1 || seqs[0] != float64(e.Seq) {
		t.Fatalf("undecided_entries %v, want %d", seqs, e.Seq)
	}
	r = h.run("audit", "reconcile", "--broker", b.ID, "--receipts", file, "--grace", "0s")
	if r.code != 1 || r.errJSON(t)["code"] != "reconcile_mismatch" || !strings.Contains(r.err, "a broker older than this kelso") {
		t.Fatalf("without grace: %d %s %s", r.code, r.out, r.err)
	}
}

// A receipt withheld by a redacted entry is named with its connection and owner; one on a shared connection, or on the
// user's own, is a finding whatever the entry says.
func TestAuditReconcileWithheldReceipts(t *testing.T) {
	h, l, srv := auditHarness(t)
	b := brokerlogtest.New(t)
	g := brokerlogtest.Grant()
	at := uint64(l.Append(map[string]any{"event": "other"}).Time.UnixMilli())
	r := b.ReceiptOn(g, "call_x", "github.issue.get@1", "con_x", at+1)
	seq := l.Append(map[string]any{"event": "call.completed", "call": "call_x", "broker": b.ID, "grant": hex.EncodeToString(g),
		"receipt": hex.EncodeToString(brokerlogtest.Hash(r)), "connection": "con_x", "op": "github.issue.get@1", "tier": "op",
		"result": map[string]any{"status": "ok"}}).Seq
	l.Append(map[string]any{"event": "other"})
	l.Checkpoint()
	srv.Edit = func(s uint64, w map[string]any) {
		if s == seq {
			w["entry"], w["redacted"] = map[string]any{"kind": "call", "event": "call.completed", "call": "call_x", "connection": "con_x", "redacted": true}, true
			delete(w, "salt")
		}
	}
	file := filepath.Join(t.TempDir(), "receipts.cbor")
	if err := os.WriteFile(file, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	const me = "dev_aaaaaaaaaaaaaaaaaaaaaaaaaa" // fakegw's GetMe, which names no chain
	for _, c := range []struct {
		name, owner string
		scope       gen.ConnectionScope
		code        string
	}{
		{"another member's", "usr_bob", gen.ConnectionScopePersonal, "reconcile_incomplete"},
		{"the user's own", me, gen.ConnectionScopePersonal, "reconcile_mismatch"},
		{"shared", "", gen.ConnectionScopeShared, "reconcile_mismatch"},
	} {
		con := gen.Connection{Id: "con_x", Label: "work", Connector: "github", Scope: c.scope}
		if c.owner != "" {
			con.Owner = &c.owner
		}
		h.g.Connections = []gen.Connection{con}
		r := h.run("audit", "reconcile", "--broker", b.ID, "--receipts", file)
		if r.code != 1 || r.errJSON(t)["code"] != c.code {
			t.Fatalf("%s: %d %s %s", c.name, r.code, r.out, r.err)
		}
		out := r.json(t)
		ws, _ := out["withheld_receipts"].([]any)
		if len(ws) != 1 {
			t.Fatalf("%s: %s", c.name, r.out)
		}
		w, _ := ws[0].(map[string]any)
		if w["connection"] != "con_x" || w["call"] != "call_x" || w["op"] != "github.issue.get@1" || w["label"] != "work" ||
			(c.owner != "" && w["owner"] != c.owner) {
			t.Fatalf("%s: %v", c.name, w)
		}
	}
}
