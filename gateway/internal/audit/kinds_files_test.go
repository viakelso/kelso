package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/tlog"
)

func TestFileExt(t *testing.T) {
	for in, want := range map[string]string{
		"report.PDF": "pdf", "a.tar.gz": "gz", "noext": "", "trailing.": "", ".bashrc": "bashrc",
		"x.abcdefgh": "abcdefgh", "x.abcdefghi": "", "x.p-d": "", "x.pdf ": "", "x.ünï": "", "": "",
		"secret-name.7z": "7z",
	} {
		if got := FileExt(in); got != want {
			t.Errorf("FileExt(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzFileExt(f *testing.F) {
	f.Add("a.pdf")
	f.Fuzz(func(t *testing.T, name string) {
		ext := FileExt(name)
		if len(ext) > 8 || ext != strings.ToLower(ext) || !strings.HasSuffix(strings.ToLower(name), "."+ext) && ext != "" {
			t.Fatalf("FileExt(%q) = %q", name, ext)
		}
	})
}

func TestFileEntries(t *testing.T) {
	at := time.Unix(1_760_000_000, 0)
	size := int64(10)
	f := File{Deliver: "handle", Name: &QueryDigest{Len: 9, MAC: "ab"}, Ext: "pdf", Class: "binary", Size: &size,
		Hosts: []string{"api.example"}, Binding: "metadata"}
	for _, e := range []core.AuditEntry{
		FileHandleCreated("wsp_a", "call_1", "fh_1", at.Add(10*time.Minute), at),
		FileFetched("wsp_a", "call_1", "fh_1", core.FileDelivered, FileStep{Broker: "brk_1", Grant: []byte{1, 2},
			Receipt: bytes.Repeat([]byte{3}, 32), Status: "ok"}, f, at),
		FileRefused("wsp_a", "call_1", "", "file_changed", f, at),
	} {
		if !kinds[e.Kind] {
			t.Fatalf("%s: unknown kind %s", e.Event, e.Kind)
		}
		for k := range e.Fields {
			if reserved[k] {
				t.Fatalf("%s sets reserved %s", e.Event, k)
			}
		}
		b, err := json.Marshal(e.Fields)
		if err != nil {
			t.Fatal(err)
		}
		if e.Event == EventFileRefused && strings.Contains(string(b), `"name"`) {
			t.Fatalf("file.refused carries a name: %s", b)
		}
	}
	if f.Name == nil {
		t.Fatal("FileRefused changed the caller's File")
	}
}

// TestFileFetchedReadsAsACallEntry: reconciliation reads a file.fetched entry like a call entry: the broker, the grant,
// the receipt hash, the outcome, the op and connection from the part that stays, and its file object from both.
func TestFileFetchedReadsAsACallEntry(t *testing.T) {
	gid := bytes.Repeat([]byte{0xab}, 16)
	rh := bytes.Repeat([]byte{0xcd}, 32)
	e := FileFetched("wsp_a", "call_1", "fh_1", core.FileFailed, FileStep{Broker: "brk_1", Grant: gid, Receipt: rh,
		Op: "chat.file.download@1", Connection: "con_chat", Status: "refused", Refusal: "broker_refused", BrokerRefusal: "secret_in_file"},
		File{Deliver: "handle", Hosts: []string{"api.example"}, SHA256Source: strings.Repeat("ef", 32)}, time.Unix(1, 0))
	// Kind call: an erased or pruned file.fetched is entry_unreadable in reconcile, like a call entry.
	if e.Kind != core.AuditCall {
		t.Fatalf("kind %s", e.Kind)
	}
	fields := map[string]json.RawMessage{}
	for k, v := range e.Fields {
		fields[k], _ = json.Marshal(v)
	}
	first, second := split(e.Event, fields)
	b := encodeMembers(first)
	ce, ok := tlog.ParseCallEntry(b)
	if !ok || ce.Broker != "brk_1" {
		t.Fatalf("ParseCallEntry = %+v %v", ce, ok)
	}
	calls := ce.Calls(7)
	if len(calls) != 1 || !bytes.Equal(calls[0].Grant, gid) || !bytes.Equal(calls[0].Receipt, rh) ||
		calls[0].Outcome != "refused" || calls[0].Call != "call_1" {
		t.Fatalf("Calls = %+v", calls)
	}
	// A v2 or later receipt names the op and connection, which reconcile compares with the entry's.
	if _, ex, ok := tlog.Executions(b, 7); !ok || len(ex) != 1 || ex[0].Op != "chat.file.download@1" || ex[0].Con != "con_chat" {
		t.Fatalf("Executions = %+v %v", ex, ok)
	}
	fo, ok := tlog.Record{Entry: b, Content: encodeMembers(second)}.FileObject()
	if !ok || len(fo.Hosts) != 1 || fo.SHA256Source == "" {
		t.Fatalf("FileObject = %+v %v", fo, ok)
	}
}
