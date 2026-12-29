package tlog

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestParseFileObject(t *testing.T) {
	body := []byte(`{"call":"call_1","file":{"hosts":["api.example","media.example"],"sha256_source":"` +
		hex.EncodeToString(bytes.Repeat([]byte{7}, 32)) + `","binding":"metadata","name":{"len":3}}}`)
	f, ok := ParseFileObject(body)
	if !ok || len(f.Hosts) != 2 || f.Binding != "metadata" {
		t.Fatalf("ParseFileObject = %+v %v", f, ok)
	}
	for _, b := range []string{`{"call":"call_1"}`, `not json`, `{"file":null}`} {
		if _, ok := ParseFileObject([]byte(b)); ok {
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
