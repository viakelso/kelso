package tlog

import (
	"bytes"
	"encoding/hex"
	"slices"
	"testing"
)

func TestFileObject(t *testing.T) {
	body := []byte(`{"call":"call_1","file":{"hosts":["api.example","media.example"],"sha256_source":"` +
		hex.EncodeToString(bytes.Repeat([]byte{7}, 32)) + `","binding":"metadata","name":{"len":3}}}`)
	f, ok := parseFileObject(body)
	if !ok || len(f.Hosts) != 2 || f.Binding != "metadata" {
		t.Fatalf("parseFileObject = %+v %v", f, ok)
	}
	for _, b := range []string{`{"call":"call_1"}`, `not json`, `{"file":null}`} {
		if _, ok := parseFileObject([]byte(b)); ok {
			t.Errorf("%s: parsed", b)
		}
	}
}

func TestReconcileFiles(t *testing.T) {
	g := func(n byte) []byte { return bytes.Repeat([]byte{n}, 16) }
	resp := bytes.Repeat([]byte{7}, 32)
	hosts := []string{"api.example", "media.example"}
	obj := &FileObject{Hosts: hosts, SHA256Source: hex.EncodeToString(resp)}
	calls := []FileCall{
		{Seq: 1, Grant: g(1), File: obj},
		{Seq: 2, Grant: g(2)}, // no file object
		{Seq: 3, Grant: g(3), File: &FileObject{Hosts: []string{"api.example"}, SHA256Source: obj.SHA256Source}}, // a hop hidden
		{Seq: 4, Grant: g(4), File: &FileObject{Hosts: hosts, SHA256Source: hex.EncodeToString(g(9))}},           // other bytes
		{Seq: 5, Grant: g(5), File: &FileObject{Hosts: hosts}},                                                   // failed: no digest needed
		{Seq: 6, Grant: g(6), File: &FileObject{Hosts: []string{"media.example", "api.example"}}},                // order
		{Seq: 7, Grant: g(7), File: &FileObject{Binding: "route"}},                                               // says nothing
	}
	var rs []FileReceipt
	for i := byte(1); i <= 7; i++ {
		rs = append(rs, FileReceipt{Grant: g(i), Hosts: hosts, RespD: resp, Outcome: "ok"})
	}
	rs[4].Outcome = "failed"

	got := ReconcileFiles(calls, rs)
	want := []uint64{2, 3, 4, 6, 7}
	if len(got) != len(want) {
		t.Fatalf("findings %+v", got)
	}
	for i, f := range got {
		if f.Kind != FindingFileMismatch || f.Seq != want[i] {
			t.Errorf("finding %d: %+v", i, f)
		}
	}
	if len(ReconcileFiles(nil, rs)) != 0 {
		t.Error("receipts without entries reported twice")
	}
}

// An upload's file object lists the host of every upload step: each upload step's receipt, on any grant
// of the entry, must name a host the entry lists, whatever its outcome; its respd (the service's answer) is not
// compared with the file object.
func TestReconcileFilesUploads(t *testing.T) {
	g := func(n byte) []byte { return bytes.Repeat([]byte{n}, 16) }
	up := func(hosts ...string) *FileObject { return &FileObject{Direction: FileDirectionUpload, Hosts: hosts} }
	calls := []FileCall{
		// One step: the upload is the entry's only grant.
		{Seq: 1, Grant: g(1), Grants: [][]byte{g(1)}, File: up("api.telegram.org")},
		// Metadata, upload, completion: the upload step's receipt is on the middle grant.
		{Seq: 2, Grant: g(4), Grants: [][]byte{g(2), g(3), g(4)}, File: up("files.slack.com")},
		// Two upload steps to two hosts.
		{Seq: 3, Grant: g(6), Grants: [][]byte{g(5), g(6)}, File: up("uploads.example", "storage.example:8443")},
		// The service refused the file: its receipt is compared all the same and matches.
		{Seq: 4, Grant: g(7), Grants: [][]byte{g(7)}, File: up("api.notion.com")},
		// The entry hides where the bytes went.
		{Seq: 5, Grant: g(8), Grants: [][]byte{g(8)}, File: up("api.github.com")},
		// An upload entry listing no host.
		{Seq: 6, Grant: g(9), Grants: [][]byte{g(9)}, File: up()},
		// An upload step's receipt on an entry with no file object.
		{Seq: 7, Grant: g(10), Grants: [][]byte{g(10)}},
	}
	other := bytes.Repeat([]byte{1}, 32)
	rs := []FileReceipt{
		{Grant: g(1), Hosts: []string{"api.telegram.org"}, RespD: other, Outcome: "ok"},
		{Grant: g(3), Hosts: []string{"files.slack.com"}, RespD: other, Outcome: "ok"},
		{Grant: g(5), Hosts: []string{"uploads.example"}, RespD: other, Outcome: "ok"},
		{Grant: g(6), Hosts: []string{"storage.example:8443"}, RespD: other, Outcome: "ok"},
		{Grant: g(7), Hosts: []string{"api.notion.com"}, RespD: other, Outcome: "ok"},
		{Grant: g(8), Hosts: []string{"uploads.github.com"}, RespD: other, Outcome: "ok"},
		{Grant: g(9), Hosts: []string{"gitlab.example"}, RespD: other, Outcome: "failed"},
		{Grant: g(10), Hosts: []string{"gitlab.example"}, RespD: other, Outcome: "ok"},
	}
	got := ReconcileFiles(calls, rs)
	want := []uint64{5, 6, 7}
	if len(got) != len(want) {
		t.Fatalf("findings %+v", got)
	}
	for i, f := range got {
		if f.Kind != FindingFileMismatch || f.Seq != want[i] {
			t.Errorf("finding %d: %+v", i, f)
		}
	}
	// A file step's receipt on an earlier grant of an entry without a file object: the entry hides it.
	plain := []FileCall{{Seq: 9, Grant: g(14), Grants: [][]byte{g(13), g(14)}}}
	if f := ReconcileFiles(plain, []FileReceipt{{Grant: g(13), Hosts: []string{"files.example"}, RespD: other, Outcome: "ok"}}); len(f) != 1 || f[0].Seq != 9 {
		t.Fatalf("a file step hidden on an earlier grant: %+v", f)
	}
	// A download entry's receipt is still compared on its last grant only, with hosts and respd.
	dl := []FileCall{{Seq: 8, Grant: g(12), Grants: [][]byte{g(11), g(12)}, File: &FileObject{Hosts: []string{"api.example"}}}}
	if f := ReconcileFiles(dl, []FileReceipt{{Grant: g(11), Hosts: []string{"elsewhere.example"}, RespD: other, Outcome: "ok"}}); len(f) != 0 {
		t.Fatalf("a download's earlier grant compared: %+v", f)
	}
}

// The upload of a call whose gateway ended before the call did can't be compared: every step the broker ran is listed, and
// is no finding. The mark excuses nothing else: not a completed upload, not a failure of another kind, not a download.
func TestReconcileFilesUnfinished(t *testing.T) {
	g := func(n byte) []byte { return bytes.Repeat([]byte{n}, 16) }
	entry := func(file, status, code string) *FileObject {
		f, ok := parseFileObject([]byte(`{"file":` + file + `,"result":{"status":"` + status + `"},"refusal":{"code":"` + code + `"}}`))
		if !ok {
			t.Fatal("no file object")
		}
		return &f
	}
	const mark = `{"direction":"upload","unfinished":true}`
	calls := []FileCall{
		{Seq: 1, Grant: g(2), Grants: [][]byte{g(1), g(2)}, File: entry(mark, "unknown", CodeGatewayRestart)},
		{Seq: 2, Grant: g(3), Grants: [][]byte{g(3)}, File: entry(mark, "ok", "")},
		{Seq: 3, Grant: g(4), Grants: [][]byte{g(4)}, File: entry(mark, "unknown", "unknown_outcome")},
		{Seq: 4, Grant: g(5), Grants: [][]byte{g(5)}, File: entry(`{"unfinished":true}`, "unknown", CodeGatewayRestart)},
		{Seq: 5, Grant: g(6), Grants: [][]byte{g(6)}, File: entry(`{"direction":"upload"}`, "unknown", CodeGatewayRestart)},
		{Seq: 6, Grant: g(7), Grants: [][]byte{g(7)}, File: entry(mark, "failed", "transient")}, // the broker has no receipt
	}
	var rs []FileReceipt
	for n := byte(1); n <= 6; n++ {
		rs = append(rs, FileReceipt{Grant: g(n), Hosts: []string{"files.example"}, RespD: bytes.Repeat([]byte{1}, 32), Outcome: "ok"})
	}
	var seqs []uint64
	for _, f := range ReconcileFiles(calls, rs) {
		seqs = append(seqs, f.Seq)
	}
	if !slices.Equal(seqs, []uint64{2, 3, 4, 5, 6}) {
		t.Errorf("findings on entries %v", seqs)
	}
	got := UnfinishedFiles(calls, rs)
	if len(got) != 2 || got[0].Grant != hex.EncodeToString(g(1)) || got[1].Seq != 1 || got[1].Hosts[0] != "files.example" ||
		got[1].RespD == "" || got[1].Outcome != "ok" {
		t.Errorf("listed %+v", got)
	}
}

// The hosts and the digest come from the content; what decides how a file step is compared only from the entry, which says
// the same after its content is deleted.
func TestFileObjectOfTwoParts(t *testing.T) {
	r := Record{Entry: []byte(`{"file":{"binding":"route"},"result":{"status":"failed"}}`),
		Content: []byte(`{"file":{"direction":"upload","unfinished":true,"hosts":["a.example"],"sha256_source":"aa"},"refusal":{"code":"gateway_restart"}}`)}
	f, ok := r.FileObject()
	if !ok || f.Direction != "" || f.Unfinished || f.interrupted || f.Binding != "route" || len(f.Hosts) != 1 || f.SHA256Source != "aa" {
		t.Errorf("%+v %v", f, ok)
	}
	r.Entry = []byte(`{"result":{"status":"ok"}}`)
	if f, ok = r.FileObject(); !ok || f.Unfinished || len(f.Hosts) != 1 {
		t.Errorf("a file object in the content alone: %+v %v", f, ok)
	}
	r.Content = nil
	if _, ok = r.FileObject(); ok {
		t.Error("a file object from nowhere")
	}
}
