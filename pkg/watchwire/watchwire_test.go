package watchwire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const vectorFile = "../../api/testvectors/watch-hashes.json"

type batchVector struct {
	Name        string   `json:"name"`
	CursorAfter string   `json:"cursor_after"` // hex
	Pages       []string `json:"pages"`        // hex
	Gap         bool     `json:"gap"`
	Preimage    string   `json:"preimage"`
	BatchHash   string   `json:"batch_hash"`
}

type receiptsVector struct {
	Name         string   `json:"name"`
	Receipts     []string `json:"receipts"`
	Preimage     string   `json:"preimage"`
	ReceiptsHash string   `json:"receipts_hash"`
}

type vectorFileT struct {
	Description string           `json:"description"`
	Batches     []batchVector    `json:"batches"`
	Receipts    []receiptsVector `json:"receipts"`
}

func build(t *testing.T) vectorFileT {
	t.Helper()
	f := vectorFileT{Description: "Watch frame hashes (pkg/watchwire; tunnel.proto WatchBatch.batch_hash and " +
		"PollSummary.receipts_hash). batch_hash = SHA-256(\"kelso-batch-v1\" || lp(cursor_after) || u32(count) || " +
		"lp(page)... || gap byte); receipts_hash = SHA-256(\"kelso-receipts-v1\" || u32(count) || lp(receipt)...); " +
		"lp = 4-byte big-endian length then the bytes. All binary values are hex; preimage is what is hashed."}
	batches := []struct {
		name   string
		cursor []byte
		pages  [][]byte
		gap    bool
	}{
		{"empty", nil, nil, false},
		{"one page", []byte(`{"since":"2026-12-06T09:12:03Z"}`), [][]byte{[]byte(`[{"id":1}]`)}, false},
		{"two pages with gap", []byte("tok-2"), [][]byte{[]byte(`[{"id":1}]`), []byte(`[{"id":2}]`)}, true},
		{"empty page differs from no page", []byte("tok-2"), [][]byte{{}}, false},
	}
	for _, b := range batches {
		h, err := BatchHash(b.cursor, b.pages, b.gap)
		if err != nil {
			t.Fatal(err)
		}
		v := batchVector{Name: b.name, CursorAfter: hex.EncodeToString(b.cursor), Gap: b.gap, Pages: []string{},
			BatchHash: hex.EncodeToString(h[:]), Preimage: hex.EncodeToString(batchPreimage(b.cursor, b.pages, b.gap))}
		for _, p := range b.pages {
			v.Pages = append(v.Pages, hex.EncodeToString(p))
		}
		f.Batches = append(f.Batches, v)
	}
	for _, r := range []struct {
		name string
		rs   [][]byte
	}{{"none", nil}, {"two", [][]byte{{0xd2, 0x84, 1}, {0xd2, 0x84, 2}}}} {
		h := ReceiptsHash(r.rs)
		v := receiptsVector{Name: r.name, Receipts: []string{}, ReceiptsHash: hex.EncodeToString(h[:])}
		var pre bytes.Buffer
		pre.WriteString(ReceiptsTag)
		writeU32(&pre, len(r.rs))
		for _, x := range r.rs {
			v.Receipts = append(v.Receipts, hex.EncodeToString(x))
			writeLP(&pre, x)
		}
		v.Preimage = hex.EncodeToString(pre.Bytes())
		f.Receipts = append(f.Receipts, v)
	}
	return f
}

// batchPreimage is written out separately from BatchHash, so the vectors check the documented layout.
func batchPreimage(cursor []byte, pages [][]byte, gap bool) []byte {
	var b bytes.Buffer
	b.WriteString(BatchTag)
	writeLP(&b, cursor)
	writeU32(&b, len(pages))
	for _, p := range pages {
		writeLP(&b, p)
	}
	if gap {
		b.WriteByte(1)
	} else {
		b.WriteByte(0)
	}
	return b.Bytes()
}

func TestVectors(t *testing.T) {
	got := build(t)
	if *updateVectors {
		b, _ := json.MarshalIndent(got, "", "  ")
		if err := os.WriteFile(vectorFile, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var want vectorFileT
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	gb, _ := json.Marshal(got)
	wb, _ := json.Marshal(want)
	if !bytes.Equal(gb, wb) {
		t.Fatalf("vectors changed; run go test ./watchwire -update-vectors after a deliberate format change")
	}
	for _, v := range want.Batches {
		pre, _ := hex.DecodeString(v.Preimage)
		if sum := sha256.Sum256(pre); hex.EncodeToString(sum[:]) != v.BatchHash {
			t.Errorf("batch %q: preimage does not hash to batch_hash", v.Name)
		}
	}
}

func TestBatchHashDistinguishes(t *testing.T) {
	a, _ := BatchHash([]byte("c"), [][]byte{[]byte("ab")}, false)
	for name, h := range map[string]func() ([32]byte, error){
		"gap":           func() ([32]byte, error) { return BatchHash([]byte("c"), [][]byte{[]byte("ab")}, true) },
		"split page":    func() ([32]byte, error) { return BatchHash([]byte("c"), [][]byte{[]byte("a"), []byte("b")}, false) },
		"cursor":        func() ([32]byte, error) { return BatchHash([]byte("d"), [][]byte{[]byte("ab")}, false) },
		"cursor shifts": func() ([32]byte, error) { return BatchHash([]byte("ca"), [][]byte{[]byte("b")}, false) },
	} {
		b, err := h()
		if err != nil || b == a {
			t.Errorf("%s: same hash or %v", name, err)
		}
	}
	if !Equal(a[:], a) || Equal(a[:31], a) || Equal(nil, a) {
		t.Error("Equal")
	}
}

func TestBounds(t *testing.T) {
	if _, err := BatchHash(make([]byte, MaxCursorBytes+1), nil, false); err == nil {
		t.Error("oversize cursor hashed")
	}
	if _, err := BatchHash(nil, make([][]byte, MaxPages+1), false); err == nil {
		t.Error("too many pages hashed")
	}
	big := make([]byte, MaxPageBytes)
	pages := [][]byte{big, big, big, big, {0}}
	if err := CheckBatch(nil, pages); err == nil {
		t.Error("oversize batch accepted")
	}
}
