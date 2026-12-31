package audit_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/cmd/audit/audittest"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/tlog"
)

// fileBroker is a broker receipt log that can hold any signed receipt: v3 for file steps, and versions a verifier
// doesn't know yet.
type fileBroker struct {
	t       *testing.T
	id      string
	pub     ed25519.PublicKey
	signer  cose.Ed25519Signer
	entries [][]byte
	prev    []byte
	seq     uint64
}

func newFileBroker(t *testing.T) *fileBroker {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := grant.BrokerID(pub)
	return &fileBroker{t: t, id: id, pub: pub, signer: cose.Ed25519Signer{Kid: id, Priv: priv}, prev: make([]byte, 32)}
}

func (b *fileBroker) signed(payload []byte, at uint64) []byte {
	b.t.Helper()
	s, err := cose.Sign(context.Background(), b.signer, grant.ReceiptContentType, payload)
	if err != nil {
		b.t.Fatal(err)
	}
	b.seq++
	enc, err := dcbor.Marshal(brokerlog.ReceiptEntry{Seq: b.seq, At: at, Receipt: s, Prev: b.prev})
	if err != nil {
		b.t.Fatal(err)
	}
	h := brokerlog.HashEntry(brokerlog.ReceiptLogTag, enc)
	b.prev = h[:]
	b.entries = append(b.entries, enc)
	return s
}

// receipt signs and appends a receipt of version v (3 with hosts, anything else with an extra key).
func (b *fileBroker) receipt(v uint, gid []byte, call string, hosts []string, respd []byte, at uint64) []byte {
	b.t.Helper()
	r := grant.Receipt{V: v, Brk: b.id, Gid: gid, Call: call, RH: bytes.Repeat([]byte{1}, 32), St: 200, Out: "ok",
		RespD: respd, T0: at, T1: at, Op: "chat.file.download@1", Con: "con_chat", Hosts: hosts}
	if v == grant.ReceiptV3 {
		p, err := dcbor.Marshal(r)
		if err != nil {
			b.t.Fatal(err)
		}
		return b.signed(p, at)
	}
	type future struct {
		grant.Receipt
		Next string `cbor:"next"`
	}
	p, err := dcbor.Marshal(future{Receipt: r, Next: "x"})
	if err != nil {
		b.t.Fatal(err)
	}
	return b.signed(p, at)
}

func (b *fileBroker) export() []byte {
	b.t.Helper()
	cp := brokerlog.Checkpoint{V: brokerlog.CheckpointVersion, Brk: b.id, Seq: b.seq, Head: b.prev, At: 1}
	payload, err := dcbor.Marshal(cp)
	if err != nil {
		b.t.Fatal(err)
	}
	head, err := cose.Sign(context.Background(), b.signer, brokerlog.ReceiptCheckpointContentType, payload)
	if err != nil {
		b.t.Fatal(err)
	}
	out, err := dcbor.Marshal(brokerlog.Export{Anchors: [][]byte{}, Entries: b.entries, Head: head, Pub: b.pub})
	if err != nil {
		b.t.Fatal(err)
	}
	return out
}

type fileWorld struct {
	l *audittest.Log
	b *fileBroker
}

// download logs a download call entry with the given file object (nil: none) and has the broker sign a receipt
// of version v for its file step.
func (w *fileWorld) download(v uint, hosts []string, file map[string]any) {
	gid := make([]byte, 16)
	_, _ = rand.Read(gid)
	call := callOf(gid)
	respd := sha256.Sum256([]byte("file bytes"))
	at := uint64(w.l.Append(map[string]any{"event": "other"}).Time.UnixMilli())
	signed := w.b.receipt(v, gid, call, hosts, respd[:], at+1)
	h := sha256.Sum256(signed)
	f := map[string]any{"event": "call.completed", "call": call, "broker": w.b.id, "grant": hex.EncodeToString(gid),
		"receipt": hex.EncodeToString(h[:]), "result": map[string]any{"status": "ok"},
		"op": "chat.file.download@1", "connection": "con_chat"} // a v2 or later receipt names both
	if file != nil {
		f["file"] = file
	}
	w.l.Append(f)
}

func (w *fileWorld) reconcile(t *testing.T) (audit.ReconcileResult, error) {
	t.Helper()
	w.l.Append(map[string]any{"event": "other"})
	w.l.Checkpoint()
	return audit.Reconcile(context.Background(), audittest.NewServer(w.l).Source(), pinned(t, w.l), &config.AuditState{},
		w.b.export(), audit.ReconcileOptions{Broker: w.b.id, Grace: -1, PageSize: 5})
}

func fileObj(hosts []string) map[string]any {
	respd := sha256.Sum256([]byte("file bytes"))
	hs := make([]any, len(hosts))
	for i, h := range hosts {
		hs[i] = h
	}
	return map[string]any{"hosts": hs, "sha256_source": hex.EncodeToString(respd[:]), "binding": "metadata",
		"sha256": "00", "class": "binary"}
}

func TestReconcileReceiptV3(t *testing.T) {
	hosts := []string{"api.chat.example", "media.example"}
	w := &fileWorld{l: audittest.New(t), b: newFileBroker(t)}
	w.download(grant.ReceiptV3, hosts, fileObj(hosts))
	res, err := w.reconcile(t)
	if err != nil || !res.OK || res.Receipts != 1 || len(res.Findings) != 0 {
		t.Fatalf("v3 agrees: %+v %v", res, err)
	}

	for name, file := range map[string]map[string]any{
		"no file object": nil,
		"a hop hidden":   fileObj(hosts[:1]),
		"other bytes": func() map[string]any {
			f := fileObj(hosts)
			f["sha256_source"] = hex.EncodeToString(make([]byte, 32))
			return f
		}(),
		"hosts reordered": fileObj([]string{hosts[1], hosts[0]}),
	} {
		w := &fileWorld{l: audittest.New(t), b: newFileBroker(t)}
		w.download(grant.ReceiptV3, hosts, file)
		res, err := w.reconcile(t)
		if err != nil || res.Status != audit.ReconcileMismatch || !slices.Contains(kinds(res.Findings), tlog.FindingFileMismatch) {
			t.Errorf("%s: %+v %v", name, res, err)
		}
	}
}

// The upload steps of a call whose gateway ended before the call did are shown with what the broker says of them, and the
// comparison is still ok. The same mark on a completed call is a finding.
func TestReconcileUnfinishedUpload(t *testing.T) {
	for status, want := range map[string]string{"unknown": audit.ReconcileOK, "ok": audit.ReconcileMismatch} {
		w := &fileWorld{l: audittest.New(t), b: newFileBroker(t)}
		gid := bytes.Repeat([]byte{9}, 16)
		at := uint64(w.l.Append(map[string]any{"event": "other"}).Time.UnixMilli())
		w.b.receipt(grant.ReceiptV3, gid, callOf(gid), []string{"files.example"}, bytes.Repeat([]byte{1}, 32), at+1)
		f := map[string]any{"event": "call.failed", "call": callOf(gid), "broker": w.b.id, "grant": hex.EncodeToString(gid),
			"op": "chat.file.download@1", "connection": "con_chat", "result": map[string]any{"status": status},
			"file": map[string]any{"direction": "upload", "unfinished": true}}
		if status == "unknown" {
			f["refusal"] = map[string]any{"code": "gateway_restart", "step": "execute"}
		}
		w.l.Append(f)
		res, err := w.reconcile(t)
		if err != nil || res.Status != want {
			t.Fatalf("%s: %+v %v", status, res, err)
		}
		if status == "unknown" && (len(res.FilesUnfinished) != 1 || res.FilesUnfinished[0].Hosts[0] != "files.example" ||
			!slices.ContainsFunc(res.Notes, func(n string) bool { return strings.HasPrefix(n, "file_unfinished: ") })) {
			t.Errorf("not shown: %+v", res)
		}
	}
}

// TestReconcileSkipsUnknownReceiptVersions: a signed receipt of a later version is skipped with an alert, its
// grant left out on both sides; the rest is still compared, and a forged one still breaks the chain.
func TestReconcileSkipsUnknownReceiptVersions(t *testing.T) {
	hosts := []string{"api.chat.example"}
	w := &fileWorld{l: audittest.New(t), b: newFileBroker(t)}
	w.download(grant.ReceiptV3, hosts, fileObj(hosts))
	w.download(9, hosts, fileObj(hosts))
	res, err := w.reconcile(t)
	if err != nil || res.Status != audit.ReconcileIncomplete || res.OK || res.UnknownVersions != 1 || len(res.Findings) != 0 ||
		res.Receipts != 1 || res.Entries != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if len(res.Notes) == 0 || !bytes.Contains([]byte(res.Notes[len(res.Notes)-1]), []byte(tlog.FindingReceiptVersionUnknown)) {
		t.Fatalf("no alert in %v", res.Notes)
	}

	// A receipt of an unknown version signed by another key is not skipped: the export doesn't verify.
	w = &fileWorld{l: audittest.New(t), b: newFileBroker(t)}
	other := newFileBroker(t)
	own := w.b.signer.Priv
	w.b.signer.Priv = other.signer.Priv
	w.download(9, hosts, fileObj(hosts))
	w.b.signer.Priv = own
	if _, err := w.reconcile(t); !errors.Is(err, audit.ErrReceipts) {
		t.Fatalf("a forged receipt was skipped: %v", err)
	}
}

// TestReconcileHandleFetches: a handle fetched twice, a failed attempt then a delivered one, writes a
// file.fetched entry per file step with its broker, grant, receipt hash and status, as audit.FileFetched builds
// them; both v3 receipts reconcile against them, and nothing is a hidden call.
func TestReconcileHandleFetches(t *testing.T) {
	hosts := []string{"api.chat.example", "media.example"}
	w := &fileWorld{l: audittest.New(t), b: newFileBroker(t)}
	call := "call_handle_1"
	w.l.Append(map[string]any{"event": "call.completed", "call": call, "result": map[string]any{"status": "ok"}})
	for _, out := range []string{"failed", "ok"} {
		gid := make([]byte, 16)
		_, _ = rand.Read(gid)
		respd := sha256.Sum256([]byte("file bytes"))
		at := uint64(w.l.Append(map[string]any{"event": "other"}).Time.UnixMilli())
		r := grant.Receipt{V: grant.ReceiptV3, Brk: w.b.id, Gid: gid, Call: call, RH: bytes.Repeat([]byte{1}, 32),
			St: 200, Out: out, RespD: respd[:], T0: at, T1: at, Op: "chat.file.download@1", Con: "con_chat", Hosts: hosts}
		if out == "failed" {
			r.Ref = grant.RefusalStalled
		}
		p, err := dcbor.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		signed := w.b.signed(p, at+1)
		h := sha256.Sum256(signed)
		f := map[string]any{"event": "file.fetched", "call": call, "handle": "fh_1", "broker": w.b.id,
			"op": "chat.file.download@1", "connection": "con_chat", "grant": hex.EncodeToString(gid), "receipt": hex.EncodeToString(h[:]),
			"result": map[string]any{"status": out}, "file": fileObj(hosts)}
		if out == "failed" {
			f["outcome"] = "failed"
			f["refusal"] = map[string]any{"code": "transient", "broker": grant.RefusalStalled}
		} else {
			f["outcome"] = "delivered"
		}
		w.l.Append(f)
	}
	res, err := w.reconcile(t)
	if err != nil || !res.OK || res.Receipts != 2 || len(res.Findings) != 0 {
		t.Fatalf("handle fetches: %+v %v", res, err)
	}
}

// An erased file.fetched (kind call, like a call entry) is entry_unreadable, so the receipt of its file step that
// now matches no entry is explained, not read as a fetch the gateway never logged.
func TestReconcileErasedFileFetch(t *testing.T) {
	hosts := []string{"api.chat.example", "media.example"}
	w := &fileWorld{l: audittest.New(t), b: newFileBroker(t)}
	call := "call_handle_2"
	w.l.Append(map[string]any{"event": "call.completed", "call": call, "result": map[string]any{"status": "ok"}})
	gid := make([]byte, 16)
	_, _ = rand.Read(gid)
	respd := sha256.Sum256([]byte("file bytes"))
	at := uint64(w.l.Append(map[string]any{"event": "other"}).Time.UnixMilli())
	p, err := dcbor.Marshal(grant.Receipt{V: grant.ReceiptV3, Brk: w.b.id, Gid: gid, Call: call,
		RH: bytes.Repeat([]byte{1}, 32), St: 200, Out: "ok", RespD: respd[:], T0: at, T1: at,
		Op: "chat.file.download@1", Con: "con_chat", Hosts: hosts})
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(w.b.signed(p, at+1))
	fetched := w.l.Append(map[string]any{"kind": "call", "event": "file.fetched", "call": call, "handle": "fh_1",
		"op": "chat.file.download@1", "connection": "con_chat",
		"outcome": "delivered", "broker": w.b.id, "grant": hex.EncodeToString(gid), "receipt": hex.EncodeToString(h[:]),
		"result": map[string]any{"status": "ok"}, "file": fileObj(hosts)})
	w.l.Erase(fetched.Seq)
	res, err := w.reconcile(t)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	unreadable := false
	for _, f := range res.Findings {
		kinds = append(kinds, f.Kind)
		unreadable = unreadable || f.Kind == tlog.FindingEntryUnreadable && f.Seq == fetched.Seq
	}
	if res.OK || !unreadable {
		t.Fatalf("erased file.fetched: findings %v (%+v)", kinds, res)
	}
}
