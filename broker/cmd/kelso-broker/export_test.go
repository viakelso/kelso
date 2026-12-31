package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// What the gateway says in its welcome reaches the receipt log: to one that reads version 4 the broker sends the receipt with
// its opening, to an older one neither.
func TestReceiptVersionReachesTheLog(t *testing.T) {
	for reads, want := range map[uint32]uint{0: grant.ReceiptV2, grant.ReceiptV4: grant.ReceiptV4} {
		h := newHost(t)
		h.gw.ReceiptVersion = reads
		h.join()
		var rec recordJSON
		if err := json.Unmarshal([]byte(h.ok(wideCeiling, "connection", "add", "--connector", "github", "--ceiling", "-")), &rec); err != nil {
			t.Fatal(err)
		}
		h.ok(fakes.GitHubToken+"\n", "credential", "set", "--connection", rec.ID)
		a, s := h.run()
		waitFor(t, "the gateway's Welcome", a.client.Connected)
		r, _ := s.Exec(t, h.httpExec(a, "v1", rec.ID, "github.issue.get@1", http.MethodGet, issueURL, nil, "read"), nil)
		m, err := cose.Parse(r.GetReceipt(), grant.ReceiptContentType)
		if err != nil {
			t.Fatal(err)
		}
		var got grant.Receipt
		if err := dcbor.Unmarshal(m.Payload, &got); err != nil || got.V != want || (r.GetReceiptOpening() != nil) != (want == grant.ReceiptV4) {
			t.Errorf("a gateway that reads %d: receipt v%d, opening %v, %v", reads, got.V, r.GetReceiptOpening() != nil, err)
		}
	}
}

// TestReceiptsExport exports the receipt log of a running broker and verifies it offline with the broker id alone:
// every executed call has its receipt, the receipt bytes are the ones the gateway got, and any edit fails.
func TestReceiptsExport(t *testing.T) {
	h := newHost(t)
	h.join()
	var rec recordJSON
	if err := json.Unmarshal([]byte(h.ok(wideCeiling, "connection", "add", "--connector", "github", "--ceiling", "-")), &rec); err != nil {
		t.Fatal(err)
	}
	h.ok(fakes.GitHubToken+"\n", "credential", "set", "--connection", rec.ID)
	a, s := h.run()
	got := map[string][]byte{}
	for _, id := range []string{"r1", "r2", "r3"} {
		r, _ := s.Exec(t, h.httpExec(a, id, rec.ID, "github.issue.get@1", http.MethodGet, issueURL, nil, "read"), nil)
		if r.GetStatus() != brokerv1.ExecResult_OK {
			t.Fatalf("call %s: %v", id, r)
		}
		got[id] = r.GetReceipt()
	}
	if _, _, code := h.cmd("", "receipts", "export"); code == 0 {
		t.Fatal("export without --out")
	}
	file := filepath.Join(t.TempDir(), "receipts.cbor")
	h.ok("", "receipts", "export", "--out", file)
	if _, _, code := h.cmd("", "receipts", "export", "--out", file); code == 0 {
		t.Fatal("an export replaced an existing file")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := brokerlog.DecodeExport(b, "brk_aaaaaaaaaaaaaaaaaaaaaaaaaa"); !errors.Is(err, brokerlog.ErrOtherBroker) {
		t.Fatalf("another broker id: %v", err)
	}
	ex, pub, err := brokerlog.DecodeExport(b, a.cfg.BrokerID)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := brokerlog.VerifyReceipts(ex, pub)
	if err != nil || rs.Broker != a.cfg.BrokerID || !rs.Complete {
		t.Fatalf("verify: %+v %v", rs, err)
	}
	have := map[[32]byte]bool{}
	for _, r := range rs.Receipts {
		have[sha256.Sum256(r.Signed)] = true
	}
	for id, r := range got {
		if !have[sha256.Sum256(r)] {
			t.Errorf("the receipt of %s is not in the export", id)
		}
	}
	// Any edit to an entry breaks the chain or a signature.
	bad := ex
	bad.Entries = append([][]byte(nil), ex.Entries...)
	e := bytes.Clone(bad.Entries[len(bad.Entries)/2])
	e[len(e)-1] ^= 1
	bad.Entries[len(bad.Entries)/2] = e
	if _, err := brokerlog.VerifyReceipts(bad, pub); !errors.Is(err, brokerlog.ErrChainBroken) {
		t.Fatalf("an edited entry verified: %v", err)
	}
	cut := ex
	cut.Entries = ex.Entries[:len(ex.Entries)-1]
	if _, err := brokerlog.VerifyReceipts(cut, pub); !errors.Is(err, brokerlog.ErrChainBroken) {
		t.Fatalf("a cut export verified: %v", err)
	}

	// --since in the future keeps the newest entry only; the export is partial and still verifies.
	late := filepath.Join(t.TempDir(), "late.cbor")
	h.ok("", "receipts", "export", "--out", late, "--since", "2100-01-01T00:00:00Z")
	b, _ = os.ReadFile(late)
	ex, pub, err = brokerlog.DecodeExport(b, a.cfg.BrokerID)
	if err != nil {
		t.Fatal(err)
	}
	if rs, err := brokerlog.VerifyReceipts(ex, pub); err != nil || rs.Complete || len(ex.Entries) != 1 || ex.From == 0 {
		t.Fatalf("since: %+v %v", rs, err)
	}

	// The change log exports the same way.
	cl := filepath.Join(t.TempDir(), "changes.cbor")
	h.ok("", "state", "log", "--export", cl)
	b, _ = os.ReadFile(cl)
	ex, pub, err = brokerlog.DecodeExport(b, a.cfg.BrokerID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := state.VerifyChangeLogExport(ex, pub); err != nil || len(ex.Entries) == 0 {
		t.Fatalf("change log export: %v", err)
	}
}

// Root runs an export (the CLI's hint: kelso-broker receipts export --out receipts.cbor) in its own directory: the
// file is found in the arguments, opened before the drop to the broker's user, and the export writes to it.
func TestExportOutOpenedBeforeTheDrop(t *testing.T) {
	for args, want := range map[string]string{
		"receipts export --out r.cbor":          "r.cbor",
		"receipts export --since 24h -out=x":    "x",
		"receipts export --out -":               "-",
		"state log --export s.cbor --since 24h": "s.cbor",
		"state log --from 3":                    "",
		"connection list":                       "",
		"receipts export":                       "",
		// As flag parses it: the last --out wins; a command line that won't parse opens nothing (it fails on its
		// usage after the drop, with no file made).
		"receipts export --out a --out b":           "b",
		"receipts export --out x --bogus":           "",
		"receipts export --out x extra":             "",
		"receipts export --out x --since yesterday": "",
		"state log --since 24h":                     "",
	} {
		if got := exportOutArg(strings.Fields(args)); got != want {
			t.Errorf("%s: %q, want %q", args, got, want)
		}
	}
	path := filepath.Join(t.TempDir(), "receipts.cbor")
	var e env
	if err := e.openExportOut([]string{"receipts", "export", "--out", path}); err != nil || e.exportOut == nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = e.exportOut.Close() }()
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the file: %v %v", fi, err)
	}
	if err := (&env{}).openExportOut([]string{"receipts", "export", "--out", path}); err == nil {
		t.Fatal("an existing file is not replaced")
	}

	// The command failed after the file was opened: it is removed where this process still can (root that didn't
	// become the broker's user), and the error is the command's own.
	boom := errors.New("the broker isn't running")
	if err := e.discardExportOut(boom); err == nil || err.Error() != boom.Error() || e.exportOut != nil {
		t.Fatalf("discard: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the file is still there: %v", err)
	}
	// Where it can't (the broker's user in root's directory), the error says the file was left behind.
	if os.Geteuid() != 0 {
		dir := t.TempDir()
		path := filepath.Join(dir, "receipts.cbor")
		var e env
		if err := e.openExportOut([]string{"receipts", "export", "--out", path}); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // G302: a read-only directory, to fail the removal
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(dir, 0o700) }() //nolint:gosec // G302: t.TempDir's cleanup removes it
		err := e.discardExportOut(boom)
		if !errors.Is(err, boom) || !strings.Contains(err.Error(), path+" was left behind") {
			t.Fatalf("discard where the file can't be removed: %v", err)
		}
	}
	if err := (&env{}).discardExportOut(boom); err == nil || err.Error() != boom.Error() {
		t.Fatalf("nothing opened: %v", err)
	}
}
