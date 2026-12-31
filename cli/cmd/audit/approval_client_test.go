package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/cmd/audit/audittest"
	"viakelso.com/kelso/cli/internal/config"
)

// A decision a client app made (docs/design/35-client-approvals.md) verifies offline, from the gateway's evidence
// document and from an export: the JWS with the JWK the entry records, over the entry's statement, and that key is
// one an app.keys_seen entry logged for the app before the decision. The output says it was the app's, with its
// step-up as the app's claim; a decision signed with another key fails, and so does an entry that records the key
// it was signed with when nothing logged that key for the app before it (a forged entry with a key of its own).
func TestVerifyApprovalClientDecision(t *testing.T) {
	const good, forged, ownKey, otherApp, late = "apr_client01", "apr_client02", "apr_client03", "apr_client04", "apr_client05"
	l := audittest.New(t)
	app, mallory := audittest.NewClientApp(t, "app_board"), audittest.NewClientApp(t, "app_board")
	other, rotated := audittest.NewClientApp(t, "app_other"), audittest.NewClientApp(t, "app_board")
	l.AppendN(2)
	app.KeysSeen(l)
	other.KeysSeen(l)
	st := audittest.Statement(t, l.Workspace, good)
	app.Decide(l, good, "usr_alice", st, app.Sign(t, good, "usr_alice", st, nil), app)
	st2 := audittest.Statement(t, l.Workspace, forged)
	app.Decide(l, forged, "usr_alice", st2, mallory.Sign(t, forged, "usr_alice", st2, nil), app)
	st3 := audittest.Statement(t, l.Workspace, ownKey)
	mallory.Decide(l, ownKey, "usr_alice", st3, mallory.Sign(t, ownKey, "usr_alice", st3, nil), mallory)
	// app_other's logged key, signing as app_board: logged, but not for this app.
	st4 := audittest.Statement(t, l.Workspace, otherApp)
	signedByOther := audittest.ClientApp{ID: "app_board", JWK: other.JWK, JKT: other.JKT}
	app.Decide(l, otherApp, "usr_alice", st4, other.Sign(t, otherApp, "usr_alice", st4, func(c map[string]any) { c["iss"] = "app_board" }), signedByOther)
	st5 := audittest.Statement(t, l.Workspace, late)
	rotated.Decide(l, late, "usr_alice", st5, rotated.Sign(t, late, "usr_alice", st5, nil), rotated)
	rotated.KeysSeen(l)
	// app's key after the app's latest set (rotated's) no longer held it: verifies, with a warning.
	const afterRotation = "apr_client06"
	st6 := audittest.Statement(t, l.Workspace, afterRotation)
	app.Decide(l, afterRotation, "usr_alice", st6, app.Sign(t, afterRotation, "usr_alice", st6, nil), app)
	const rejected = "apr_client07"
	app.Decide(l, rejected, "usr_alice", nil, app.Sign(t, rejected, "usr_alice", nil, func(c map[string]any) {
		c["decision"] = "reject"
		delete(c, "st_hash")
	}), app)
	l.AppendN(1)
	l.Checkpoint()
	srv := audittest.NewServer(l)
	lg := pinned(t, l)
	check := func(res audit.ApprovalResult, err error) {
		t.Helper()
		if err != nil || !res.OK || len(res.Decisions) != 1 {
			t.Fatalf("%+v %v", res, err)
		}
		d := res.Decisions[0]
		if d.Method != audit.MethodClient || d.App != "app_board" || d.ClientKey != app.JKT || !slices.Equal(d.AMR, []string{"totp"}) ||
			d.AuthTime == nil || d.Op != "github.issue.comment.create@1" || len(res.Notes) == 0 ||
			slices.ContainsFunc(res.Notes, func(n string) bool { return strings.Contains(n, "names no statement") }) {
			t.Fatalf("%+v %v", d, res.Notes)
		}
	}
	res, _, err := audit.VerifyApproval(context.Background(), srv.Source(), lg, &config.AuditState{}, good)
	check(res, err)
	for _, apr := range []string{forged, ownKey, otherApp, late} {
		if _, _, err := audit.VerifyApproval(context.Background(), srv.Source(), lg, &config.AuditState{}, apr); !errors.Is(err, audit.ErrApproval) {
			t.Errorf("%s: %v", apr, err)
		}
	}
	rotatedOK := func(res audit.ApprovalResult, err error) {
		t.Helper()
		if err != nil || !res.OK || len(res.Decisions) != 1 || res.Decisions[0].KeyReplacedBy == 0 ||
			!slices.ContainsFunc(res.Notes, func(n string) bool { return strings.Contains(n, "rotated out") }) {
			t.Fatalf("a key rotated out before the decision: %+v %v", res, err)
		}
	}
	res, _, err = audit.VerifyApproval(context.Background(), srv.Source(), lg, &config.AuditState{}, afterRotation)
	rotatedOK(res, err)
	if res, _, err := audit.VerifyApproval(context.Background(), srv.Source(), lg, &config.AuditState{}, good); err != nil ||
		res.Decisions[0].KeyReplacedBy != 0 || slices.ContainsFunc(res.Notes, func(n string) bool { return strings.Contains(n, "rotated out") }) {
		t.Fatalf("a current key flagged: %+v %v", res, err)
	}
	noStatement := func(res audit.ApprovalResult, err error) {
		t.Helper()
		if err != nil || !res.OK || len(res.Decisions) != 1 || res.Decisions[0].Decision != "deny" ||
			res.Decisions[0].ClientKey != app.JKT || !res.Decisions[0].IssuedAt.IsZero() {
			t.Fatalf("a reject without a statement: %+v %v", res, err)
		}
		if !slices.ContainsFunc(res.Notes, func(n string) bool { return strings.Contains(n, "names no statement") }) {
			t.Errorf("the notes don't say that it names no statement: %v", res.Notes)
		}
		out, _ := json.Marshal(res.Decisions[0]) //nolint:gosec // client_key is a thumbprint of a public key
		if bytes.Contains(out, []byte(`"issued_at"`)) || bytes.Contains(out, []byte(`"op"`)) {
			t.Errorf("shows fields it doesn't know: %s", out)
		}
	}
	res, _, err = audit.VerifyApproval(context.Background(), srv.Source(), lg, &config.AuditState{}, rejected)
	noStatement(res, err)
	var buf bytes.Buffer
	l.Export(&buf, 1)
	res, err = audit.VerifyApprovalExport(context.Background(), bytes.NewReader(buf.Bytes()), lg, &config.AuditState{}, rejected, audit.ExportOptions{})
	noStatement(res, err)
	res, err = audit.VerifyApprovalExport(context.Background(), bytes.NewReader(buf.Bytes()), lg, &config.AuditState{}, afterRotation, audit.ExportOptions{})
	rotatedOK(res, err)
	res, err = audit.VerifyApprovalExport(context.Background(), bytes.NewReader(buf.Bytes()), lg, &config.AuditState{}, good, audit.ExportOptions{})
	check(res, err)
	for _, apr := range []string{forged, ownKey, otherApp, late} {
		if _, err := audit.VerifyApprovalExport(context.Background(), bytes.NewReader(buf.Bytes()), lg, &config.AuditState{}, apr, audit.ExportOptions{}); !errors.Is(err, audit.ErrApproval) {
			t.Errorf("%s from an export: %v", apr, err)
		}
	}
}
