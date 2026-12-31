package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"viakelso.com/kelso/pkg/tlog"
	kelso "viakelso.com/kelso/sdk/go"
)

// auditVKeys returns the audit log keys (note verifier keys) the gateway announces in its discovery document,
// read over the owner's browser connection: the operator's out-of-band copy of what clients pin on first use.
func (w *world) auditVKeys(b *browser) []string {
	w.t.Helper()
	r := b.get(w.origin + "/.well-known/kelso")
	keys := reVKey.FindAllString(string(r.body), -1)
	if len(keys) == 0 {
		w.t.Fatalf("no audit log key in the discovery document: %s", r.body)
	}
	return keys
}

// auditKeys returns the --expect flags of the CLI for the announced audit log keys.
func (w *world) auditKeys(b *browser) []string {
	var flags []string
	for _, k := range w.auditVKeys(b) {
		flags = append(flags, "--expect", k)
	}
	return flags
}

// servedLog is the whole workspace log as the gateway serves it to the owner's admin:audit session: every entry from
// the first to the latest signed checkpoint, the checkpoint, and the log keys the discovery document announces.
type servedLog struct {
	origin, workspace string
	vkeys             []string
	entries           []json.RawMessage // seq 1..size, in order
	note              string            // the checkpoint's signed note
	size              uint64
}

func (w *world) readAuditLog(b *browser) servedLog {
	w.t.Helper()
	l := servedLog{vkeys: w.auditVKeys(b)}
	l.origin, _, _ = strings.Cut(l.vkeys[0], "+")
	_, l.workspace, _ = strings.Cut(l.origin, "/t/")
	var cp struct {
		SignedNote string `json:"signed_note"`
		TreeSize   uint64 `json:"tree_size"`
	}
	b.must(http.StatusOK, request{method: "GET", route: "/v1/audit/checkpoints/latest"}).decode(w.t, &cp)
	l.note, l.size = cp.SignedNote, cp.TreeSize
	var since uint64
	for since < l.size {
		var page struct {
			Items []json.RawMessage `json:"items"`
		}
		b.must(http.StatusOK, request{method: "GET", route: "/v1/audit/entries",
			query: map[string][]string{"since_seq": {fmt.Sprint(since)}, "limit": {"500"}}}).decode(w.t, &page)
		if len(page.Items) == 0 {
			w.t.Fatalf("the log ends at %d, before the checkpoint's size %d", since, l.size)
		}
		for _, raw := range page.Items {
			r, err := kelso.ParseAuditRecord(raw)
			if err != nil {
				w.t.Fatalf("entry after %d: %v", since, err)
			}
			if r.Seq > l.size {
				break
			}
			var e struct{ V int }
			if r.State == tlog.StatePresent && (json.Unmarshal(r.Entry, &e) != nil || e.V != 2 || r.Content == nil) {
				w.t.Fatalf("entry %d isn't one of two parts: %s", r.Seq, raw)
			}
			l.entries = append(l.entries, raw)
			since = r.Seq
		}
	}
	return l
}

// verify runs the open verifier (pkg/tlog), as `kelso audit verify --full` does, over entries and the signed note
// as an export, trusting only vkeys: the whole log must be there and match the checkpoint.
func (l servedLog) verify(entries []json.RawMessage, note string, vkeys []string) (*tlog.Report, error) {
	pins := make([]tlog.KeyPin, 0, len(vkeys))
	for _, k := range vkeys {
		pins = append(pins, tlog.KeyPin{VKey: k, From: 1})
	}
	keys, err := tlog.NewKeyPins(l.origin, pins)
	if err != nil {
		return nil, err
	}
	var export bytes.Buffer
	ew := tlog.NewExportWriter(&export)
	for _, raw := range entries {
		r, err := kelso.ParseAuditRecord(raw)
		if err != nil {
			return nil, err
		}
		if err := ew.Entry(r.Record); err != nil {
			return nil, err
		}
	}
	if err := ew.Checkpoint(tlog.CheckpointLine{SignedNote: note}); err != nil {
		return nil, err
	}
	rep, err := tlog.VerifyExport(&export, tlog.VerifierOptions{Origin: l.origin, Keys: keys, Workspace: l.workspace, Complete: true})
	if err != nil {
		return nil, err
	}
	return &rep, nil
}

// verifyAuditLog verifies the whole workspace log the way `kelso audit verify --full` does: every entry from the
// first, read with the owner's admin:audit session, and the latest signed checkpoint, fed as an export to the open
// verifier against the announced log key. It returns the size the checkpoint covers.
func (w *world) verifyAuditLog(b *browser) uint64 {
	w.t.Helper()
	l := w.readAuditLog(b)
	rep, err := l.verify(l.entries, l.note, l.vkeys)
	if err != nil {
		w.t.Fatalf("audit verify: %v", err)
	}
	if !rep.OK() || rep.Covered != l.size || rep.Entries != l.size || rep.Checkpoints != 1 {
		w.t.Fatalf("audit log does not verify: %+v", rep)
	}
	return rep.Covered
}

// checkAuditTamperDetected shows that the verification above can fail: the real log, as a gateway or a database
// writer could change it before a verifier reads it, is refused when one entry's content changes, an entry goes
// missing, two swap, the tail is cut off, the checkpoint is altered, or the verifier is given another log key. (SQL
// outside the store is forbidden in tests, see sqlguard; to the verifier, which trusts only the pinned key, a
// changed row and a changed answer are the same.)
func (w *world) checkAuditTamperDetected(b *browser) {
	w.t.Helper()
	l := w.readAuditLog(b)
	if len(l.entries) < 4 {
		w.t.Fatalf("the log has %d entries, too few to tamper with", len(l.entries))
	}
	// An entry in the middle that still has its body (not erased or pruned).
	mid := -1
	for i := len(l.entries) / 2; i < len(l.entries)-1; i++ {
		var e struct {
			Entry map[string]any `json:"entry"`
		}
		if json.Unmarshal(l.entries[i], &e) == nil && e.Entry["event"] != nil {
			mid = i
			break
		}
	}
	if mid < 0 {
		w.t.Fatal("no entry with a body after the middle of the log")
	}
	edited := func(f func(entries []json.RawMessage) []json.RawMessage) []json.RawMessage {
		return f(append([]json.RawMessage(nil), l.entries...))
	}
	changed := edited(func(es []json.RawMessage) []json.RawMessage {
		var m map[string]any
		_ = json.Unmarshal(es[mid], &m)
		m["entry"].(map[string]any)["event"] = "connection.deleted"
		es[mid], _ = json.Marshal(m)
		return es
	})
	missing := edited(func(es []json.RawMessage) []json.RawMessage { return append(es[:mid], es[mid+1:]...) })
	swapped := edited(func(es []json.RawMessage) []json.RawMessage { es[mid], es[mid+1] = es[mid+1], es[mid]; return es })
	cut := l.entries[:len(l.entries)-1]
	size := fmt.Sprintf("\n%d\n", l.size)
	note := strings.Replace(l.note, size, fmt.Sprintf("\n%d\n", l.size-1), 1)
	if note == l.note {
		w.t.Fatalf("no tree size line in the checkpoint %q", l.note)
	}
	otherKey := make([]string, len(l.vkeys))
	for i, k := range l.vkeys {
		parts := strings.SplitN(k, "+", 3) // name+hash+key; the base64 key may itself hold a "+"
		raw, err := base64.StdEncoding.DecodeString(parts[len(parts)-1])
		if err != nil || len(raw) < 2 {
			w.t.Fatalf("log key %q: %v", k, err)
		}
		raw[len(raw)-1] ^= 0x01 // another public key under the same name and hash
		parts[len(parts)-1] = base64.StdEncoding.EncodeToString(raw)
		otherKey[i] = strings.Join(parts, "+")
	}
	for name, c := range map[string]struct {
		entries []json.RawMessage
		note    string
		vkeys   []string
	}{
		"an entry's content changed":       {changed, l.note, l.vkeys},
		"an entry deleted":                 {missing, l.note, l.vkeys},
		"two entries swapped":              {swapped, l.note, l.vkeys},
		"the last entry cut off":           {cut, l.note, l.vkeys},
		"the checkpoint's size changed":    {l.entries, note, l.vkeys},
		"a key the gateway didn't publish": {l.entries, l.note, otherKey},
	} {
		rep, err := l.verify(c.entries, c.note, c.vkeys)
		if err == nil && rep.OK() {
			w.t.Errorf("the verifier accepted the log with %s: %+v", name, rep)
		}
	}
}
