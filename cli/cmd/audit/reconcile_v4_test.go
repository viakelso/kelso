package audit_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/cmd/audit/audittest"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/tlog"
)

// opening is a fresh opening of a request to hosts (none: not a file step).
func opening(hosts ...string) grant.ReceiptOpening {
	salt := make([]byte, grant.ReceiptSaltSize)
	_, _ = rand.Read(salt)
	respd := sha256.Sum256([]byte("file bytes"))
	return grant.ReceiptOpening{Salt: salt, RH: bytes.Repeat([]byte{1}, 32), RespD: respd[:], Acct: "acct_1", Hosts: hosts}
}

// receiptV4 signs and appends the v4 receipt of a request with opening o.
func (b *fileBroker) receiptV4(gid []byte, call, out string, o grant.ReceiptOpening, at uint64) []byte {
	b.t.Helper()
	c, err := o.Commitment()
	if err != nil {
		b.t.Fatal(err)
	}
	r := grant.Receipt{V: grant.ReceiptV4, Brk: b.id, Gid: gid, Call: call, St: 200, Out: out, T0: at, T1: at,
		Op: "chat.file.download@1", Con: "con_chat", C: c, File: len(o.Hosts) > 0, Consumer: grant.ConsumerKelso}
	if err := grant.ValidateReceipt(r); err != nil {
		b.t.Fatal(err)
	}
	p, err := dcbor.Marshal(r)
	if err != nil {
		b.t.Fatal(err)
	}
	return b.signed(p, at)
}

func openings(receipt []byte, o grant.ReceiptOpening) []any {
	h := sha256.Sum256(receipt)
	m := map[string]any{"receipt": hex.EncodeToString(h[:]), "salt": hex.EncodeToString(o.Salt), "rh": hex.EncodeToString(o.RH),
		"respd": hex.EncodeToString(o.RespD), "acct": o.Acct}
	if len(o.Hosts) > 0 {
		m["hosts"] = o.Hosts
	}
	return []any{m}
}

// callV4 logs a call with a v4 receipt as an entry of two parts. mod may change either part before it is logged; a nil
// content logs an entry of version 1.
func (w *fileWorld) callV4(o grant.ReceiptOpening, mod func(fields, content map[string]any) map[string]any) {
	gid := make([]byte, 16)
	_, _ = rand.Read(gid)
	call := callOf(gid)
	at := uint64(w.l.Append(map[string]any{"event": "other"}).Time.UnixMilli())
	signed := w.b.receiptV4(gid, call, "ok", o, at+1)
	h := sha256.Sum256(signed)
	f := map[string]any{"event": "call.completed", "call": call, "broker": w.b.id, "grant": hex.EncodeToString(gid),
		"receipt": hex.EncodeToString(h[:]), "result": map[string]any{"status": "ok"}, "op": "chat.file.download@1", "connection": "con_chat",
		"consumer": grant.ConsumerKelso}
	content := map[string]any{"summary": "a file", "openings": openings(signed, o)}
	if len(o.Hosts) > 0 {
		f["file"] = map[string]any{"direction": "download", "binding": "metadata"}
		content["file"] = map[string]any{"hosts": o.Hosts, "sha256_source": hex.EncodeToString(o.RespD)}
	}
	if mod != nil {
		content = mod(f, content)
	}
	if content == nil {
		w.l.Append(f)
		return
	}
	w.l.AppendV2(f, content)
}

func same(_, c map[string]any) map[string]any { return c }

// A receipt with a commitment is compared through the opening in the entry's content: with it everything is checked that
// a v3 receipt says in the open, and an entry that names the receipt can't avoid the comparison.
func TestReconcileReceiptV4(t *testing.T) {
	hosts := []string{"api.chat.example", "media.example"}
	for name, c := range map[string]struct {
		o    grant.ReceiptOpening
		mod  func(f, c map[string]any) map[string]any
		want []string
	}{
		"a file step": {opening(hosts...), same, nil},
		"a call":      {opening(), same, nil},
		"no consumer": {opening(), func(f, c map[string]any) map[string]any {
			delete(f, "consumer")
			return c
		}, []string{tlog.FindingConsumerMismatch}},
		"another consumer": {opening(), func(f, c map[string]any) map[string]any {
			f["consumer"] = grant.ConsumerPrograms
			return c
		}, []string{tlog.FindingConsumerMismatch}},
		"no content": {opening(), func(_, _ map[string]any) map[string]any { return nil }, []string{tlog.FindingContentMissing}},
		"no opening": {opening(hosts...), func(_, c map[string]any) map[string]any {
			delete(c, "openings")
			return c
		}, []string{tlog.FindingContentMissing}},
		"another answer": {opening(), func(_, c map[string]any) map[string]any {
			c["openings"].([]any)[0].(map[string]any)["respd"] = strings.Repeat("00", 32)
			return c
		}, []string{tlog.FindingContentMismatch}},
		"openings that don't parse": {opening(), func(_, c map[string]any) map[string]any {
			c["openings"] = "none"
			return c
		}, []string{tlog.FindingContentMismatch}},
		"an opening of another receipt": {opening(), func(_, c map[string]any) map[string]any {
			c["openings"].([]any)[0].(map[string]any)["receipt"] = strings.Repeat("00", 32)
			return c
		}, []string{tlog.FindingContentMissing}},
		"a hop hidden": {opening(hosts...), func(_, c map[string]any) map[string]any {
			c["file"].(map[string]any)["hosts"] = hosts[:1]
			return c
		}, []string{tlog.FindingFileMismatch}},
		"other bytes": {opening(hosts...), func(_, c map[string]any) map[string]any {
			c["file"].(map[string]any)["sha256_source"] = strings.Repeat("00", 32)
			return c
		}, []string{tlog.FindingFileMismatch}},
		"no file object": {opening(hosts...), func(f, c map[string]any) map[string]any {
			delete(f, "file")
			delete(c, "file")
			return c
		}, []string{tlog.FindingFileMismatch}},
	} {
		w := &fileWorld{l: audittest.New(t), b: newFileBroker(t)}
		w.callV4(c.o, c.mod)
		res, err := w.reconcile(t)
		if err != nil || res.Receipts != 1 || !slices.Equal(kinds(res.Findings), append([]string{}, c.want...)) || res.OK != (c.want == nil) {
			t.Errorf("%s: %+v %v", name, res, err)
		}
		if len(res.FilesNotCompared) != 0 {
			t.Errorf("%s: listed as not compared too: %+v", name, res.FilesNotCompared)
		}
	}
}

// A file step whose entry names no receipt, as when the answer was lost, is no finding and doesn't pass unseen either. One
// whose entry describes no file at all is still a mismatch, and a call that isn't a file step is only learned.
func TestReconcileFileStepWithoutItsReceipt(t *testing.T) {
	lost := func(f, c map[string]any) map[string]any {
		delete(f, "receipt")
		delete(f, "consumer")
		delete(c, "openings")
		f["result"] = map[string]any{"status": "unknown"}
		return c
	}
	for name, c := range map[string]struct {
		o      grant.ReceiptOpening
		mod    func(f, c map[string]any) map[string]any
		status string
		listed int
	}{
		"a file step": {opening("media.example"), lost, audit.ReconcileOK, 1},
		"a call":      {opening(), lost, audit.ReconcileOK, 0},
		"no file object": {opening("media.example"), func(f, c map[string]any) map[string]any {
			delete(f, "file")
			delete(c, "file")
			return lost(f, c)
		}, audit.ReconcileMismatch, 0},
	} {
		w := &fileWorld{l: audittest.New(t), b: newFileBroker(t)}
		w.callV4(c.o, c.mod)
		res, err := w.reconcile(t)
		if err != nil || res.Status != c.status || len(res.FilesNotCompared) != c.listed || len(res.Learned) != 1 {
			t.Errorf("%s: %+v %v", name, res, err)
		}
		if noted := slices.ContainsFunc(res.Notes, func(n string) bool { return strings.HasPrefix(n, "file_not_compared: ") }); noted != (c.listed > 0) {
			t.Errorf("%s: notes %v", name, res.Notes)
		}
	}
}

// A content that is gone, with nothing that says it was deleted, fails the log before anything is compared.
func TestReconcileContentTakenAway(t *testing.T) {
	w := &fileWorld{l: audittest.New(t), b: newFileBroker(t)}
	w.callV4(opening(), nil)
	w.l.Append(map[string]any{"event": "other"})
	w.l.Checkpoint()
	srv := audittest.NewServer(w.l)
	srv.Edit = func(_ uint64, wire map[string]any) {
		delete(wire, "content")
		delete(wire, "content_salt")
	}
	res, err := audit.Reconcile(context.Background(), srv.Source(), pinned(t, w.l), &config.AuditState{}, w.b.export(),
		audit.ReconcileOptions{Broker: w.b.id, Grace: -1})
	if err != nil || res.Status != audit.ReconcileInvalid || !slices.ContainsFunc(res.Audit.Report.Problems, func(p tlog.Problem) bool {
		return p.Code == tlog.ProblemContentUnrecorded
	}) {
		t.Fatalf("%+v %v", res, err)
	}
}

// A poll's v4 receipt says itself whether it returned pages: a poll with pages needs its batch, an empty one doesn't
// become a hidden batch.
func TestReconcilePollReceiptV4(t *testing.T) {
	for _, empty := range []bool{true, false} {
		w := &fileWorld{l: audittest.New(t), b: newFileBroker(t)}
		at := uint64(w.l.Append(map[string]any{"event": "other"}).Time.UnixMilli())
		p, err := dcbor.Marshal(grant.Receipt{V: grant.ReceiptV4, Brk: w.b.id, Gid: bytes.Repeat([]byte{3}, 16), Call: grant.ReceiptCallPoll,
			Src: "src_1", St: 200, Out: "ok", T0: at, T1: at, Op: "chat.poll@1", Con: "con_chat", Empty: empty})
		if err != nil {
			t.Fatal(err)
		}
		w.b.signed(p, at+1)
		w.l.Append(map[string]any{"event": "other"})
		res, err := w.reconcile(t)
		if err != nil || res.Polls != 1 {
			t.Fatalf("%+v %v", res, err)
		}
		if empty && (len(res.Findings) != 0 || res.OpenPolls != 1) || !empty && len(res.Findings) != 1 {
			t.Errorf("empty %v: %+v", empty, res)
		}
	}
}

// The evidence of an approval verifies from the content of an entry of two parts, from the evidence document and from an
// export, and not when the content is changed.
func TestVerifyApprovalFromContent(t *testing.T) {
	const apr = "apr_content01"
	l := audittest.New(t)
	pk := audittest.NewPasskey(t)
	pk.Register(l, "usr_alice")
	st := audittest.Statement(t, l.Workspace, apr)
	l.AppendV2(map[string]any{"kind": tlog.KindApproval, "event": tlog.EventApprovalDecided, "approval": apr, "decider": "usr_alice",
		"decision": "approve", "credential_id": pk.CredID()}, map[string]any{"evidence": pk.Assert(t, st, "usr_alice")})
	l.AppendN(1)
	l.Checkpoint()
	srv, lg := audittest.NewServer(l), pinned(t, l)
	res, _, err := audit.VerifyApproval(context.Background(), srv.Source(), lg, &config.AuditState{}, apr)
	if err != nil || !res.OK || len(res.Decisions) != 1 || res.Decisions[0].Credential != pk.CredID() {
		t.Fatalf("%+v %v", res, err)
	}
	var buf bytes.Buffer
	l.Export(&buf, 1)
	res, err = audit.VerifyApprovalExport(context.Background(), bytes.NewReader(buf.Bytes()), lg, &config.AuditState{}, apr, audit.ExportOptions{})
	if err != nil || !res.OK || len(res.Decisions) != 1 || res.Decisions[0].Op == "" {
		t.Fatalf("from an export: %+v %v", res, err)
	}
	other := audittest.NewPasskey(t)
	changed := bytes.Replace(buf.Bytes(), []byte(`"content_salt":"`), []byte(`"content_salt":"AAAA`), 1)
	if _, err := audit.VerifyApprovalExport(context.Background(), bytes.NewReader(changed), lg, &config.AuditState{}, apr, audit.ExportOptions{}); err == nil {
		t.Fatal("an export with another content salt verified")
	}
	l2 := audittest.New(t)
	pk.Register(l2, "usr_alice")
	l2.AppendV2(map[string]any{"kind": tlog.KindApproval, "event": tlog.EventApprovalDecided, "approval": apr, "decider": "usr_alice",
		"decision": "approve", "credential_id": pk.CredID()}, map[string]any{"evidence": other.Assert(t, audittest.Statement(t, l2.Workspace, apr), "usr_alice")})
	l2.Checkpoint()
	if _, _, err := audit.VerifyApproval(context.Background(), audittest.NewServer(l2).Source(), pinned(t, l2), &config.AuditState{}, apr); err == nil {
		t.Fatal("evidence of another passkey verified")
	}
}
