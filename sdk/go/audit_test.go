package kelso

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/tlog"
)

func b64s(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// entryJSON is a served AuditEntry whose body has members a map[string]any would change on the way: an integer
// above 2^53, a float spelt with an exponent, an escaped character, member order.
func entryJSON(t *testing.T) (string, []byte) {
	t.Helper()
	body := []byte(`{"v":1,"kind":"call","time":"2026-12-05T10:41:07.123Z","big":123456789012345678901234567890,"f":1E2,"s":" <","a":1}`)
	h := sha256.Sum256([]byte("x"))
	salt := bytes.Repeat([]byte{7}, 16)
	return `{"seq":3,"kind":"call","time":"2026-12-05T10:41:07.123Z","entry":` + string(body) + `,"salt":"` + b64s(salt) +
		`","commit":"` + b64s(h[:]) + `","leaf":"` + b64s(h[:]) + `","prev":"` + b64s(h[:]) + `","state":"present",` +
		`"inclusion":{"leaf_index":2,"tree_size":9,"hashes":["` + b64s(h[:]) + `"]},"future_member":true}`, body
}

func TestParseAuditRecordKeepsTheExactBody(t *testing.T) {
	raw, body := entryJSON(t)
	r, err := ParseAuditRecord([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.Entry, body) {
		t.Fatalf("entry changed:\n%s\n%s", r.Entry, body)
	}
	if r.Seq != 3 || len(r.Salt) != 16 || len(r.Commit) != 32 || r.State != tlog.StatePresent || r.InclusionSize != 9 || len(r.Inclusion) != 1 ||
		!r.Time.Equal(time.Date(2026, 12, 5, 10, 41, 7, 123e6, time.UTC)) {
		t.Fatalf("%+v", r)
	}
}

func TestParseAuditRecordRejects(t *testing.T) {
	raw, _ := entryJSON(t)
	h := sha256.Sum256([]byte("x"))
	good := b64s(h[:])
	for name, bad := range map[string]string{
		"not json":           raw[:20],
		"seq 0":              strings.Replace(raw, `"seq":3`, `"seq":0`, 1),
		"seq negative":       strings.Replace(raw, `"seq":3`, `"seq":-3`, 1),
		"seq huge":           strings.Replace(raw, `"seq":3`, `"seq":18446744073709551615`, 1),
		"padded hash":        strings.Replace(raw, `"commit":"`+good, `"commit":"`+good+"=", 1),
		"std base64":         strings.Replace(raw, `"leaf":"`+good, `"leaf":"`+strings.ReplaceAll(good, "_", "/")+"/", 1),
		"short hash":         strings.Replace(raw, `"prev":"`+good, `"prev":"`+good[:20], 1),
		"salt not base64":    strings.Replace(raw, `"salt":"`, `"salt":"!`, 1),
		"proof of another":   strings.Replace(raw, `"leaf_index":2`, `"leaf_index":5`, 1),
		"proof hash invalid": strings.Replace(raw, `"hashes":["`, `"hashes":["x`, 1),
		"time":               strings.Replace(raw, `"time":"2026`, `"time":"x2026`, 1),
	} {
		if _, err := ParseAuditRecord([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "123456789012345678901234567890") {
			t.Errorf("%s: the error quotes the entry: %v", name, err)
		}
	}
	// A pruned entry: no body, no salt.
	r, err := ParseAuditRecord([]byte(`{"seq":1,"kind":"call","time":"2026-12-05T10:41:07Z","entry":null,"commit":"` + good + `","leaf":"` + good + `","prev":"` + good + `","state":"pruned"}`))
	if err != nil || r.Entry != nil || r.Salt != nil || r.State != tlog.StatePruned {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestParseApprovalEvidence(t *testing.T) {
	raw, body := entryJSON(t)
	doc := `{"approval":"apr_1","checkpoint":{"origin":"o","tree_size":9,"root_hash":"","signed_note":"note\n","cosignatures":[]},` +
		`"decisions":[{"seq":3,"statement":"","evidence":"","credential_id":"","entry":` + raw + `}],"passkeys":[` + raw + `],"app_keys":[` + raw + `]}`
	b, err := ParseApprovalEvidence([]byte(doc), "wsp_x")
	if err != nil {
		t.Fatal(err)
	}
	if b.Approval != "apr_1" || b.Workspace != "wsp_x" || b.Checkpoint != "note\n" || len(b.Decisions) != 1 || len(b.Passkeys) != 1 ||
		!bytes.Equal(b.Decisions[0].Record.Entry, body) || len(b.Decisions[0].Proof) != 1 {
		t.Fatalf("%+v", b)
	}
	for name, bad := range map[string]string{
		"seq differs":     strings.Replace(doc, `{"seq":3,"statement"`, `{"seq":4,"statement"`, 1),
		"proof elsewhere": strings.Replace(doc, `"tree_size":9,"root_hash"`, `"tree_size":10,"root_hash"`, 1),
		"not json":        doc[:40],
		"too large":       `{"approval":"` + strings.Repeat("a", MaxApprovalEvidenceBody) + `"}`,
	} {
		if _, err := ParseApprovalEvidence([]byte(bad), "wsp_x"); !errors.Is(err, ErrAuditResponse) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The largest page of the largest entries is read: a check of the log would stop at one that is refused.
func TestAuditEntriesReadsTheLargestPage(t *testing.T) {
	raw, body := entryJSON(t)
	large := `{"s":"` + strings.Repeat("a", tlog.MaxEntryBytes-len(`{"s":""}`)) + `"}`
	item := strings.Replace(raw, string(body), large+`,"content":{"s":"`+strings.Repeat("a", tlog.MaxContentBytes-len(`{"s":""}`))+`"}`, 1)
	hash := strings.SplitN(strings.SplitN(raw, `"hashes":[`, 2)[1], `]`, 2)[0]
	item = strings.Replace(item, `"hashes":[`+hash, `"hashes":[`+strings.Repeat(hash+",", 63)+hash, 1)
	page := `{"complete":true,"pending":0,"items":[` + strings.Repeat(item+",", MaxAuditPage-1) + item + `]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, page) }))
	defer srv.Close()
	c := newClient(t, &as{t: t, srv: srv}, NewMemoryTokenStore(&Tokens{Refresh: "rt-x", Access: map[string]AccessToken{ResourceAPI: {Token: "at-1", Expiry: time.Now().Add(time.Hour)}}}))
	got, err := c.AuditEntries(t.Context(), 0, MaxAuditPage)
	if err != nil || len(got.Records) != MaxAuditPage || len(got.Records[MaxAuditPage-1].Entry) != tlog.MaxEntryBytes ||
		len(got.Records[MaxAuditPage-1].Content) != tlog.MaxContentBytes {
		t.Fatalf("a page of %d bytes: %v", len(page), err)
	}
}

func TestAuditMethodsReturnProblems(t *testing.T) {
	a := newAS(t)
	a.mu.Lock()
	a.access["at-1"] = true
	a.mu.Unlock()
	c := newClient(t, a, NewMemoryTokenStore(&Tokens{Refresh: "rt-x", Access: map[string]AccessToken{ResourceAPI: {Token: "at-1", Expiry: time.Now().Add(time.Hour)}}}))
	ctx := context.Background()
	if _, err := c.AuditCheckpoint(ctx); ProblemCode(err) != "policy_denied" {
		t.Fatal(err)
	}
	if _, err := c.AuditEntries(ctx, 0, 10); ProblemCode(err) != "policy_denied" {
		t.Fatal(err)
	}
	if _, err := c.AuditConsistencyProof(ctx, 1, 2); ProblemCode(err) != "policy_denied" {
		t.Fatal(err)
	}
	if _, err := c.AuditApprovalEvidence(ctx, "apr_1"); ProblemCode(err) != "policy_denied" {
		t.Fatal(err)
	}
	if _, err := c.AuditConsistencyProof(ctx, 0, 2); err == nil {
		t.Fatal("from 0")
	}
	if _, err := c.AuditConsistencyProof(ctx, 3, 2); err == nil {
		t.Fatal("from > to")
	}
}

func FuzzParseAuditRecord(f *testing.F) {
	raw, _ := entryJSON(&testing.T{})
	f.Add([]byte(raw))
	f.Add([]byte(`{"seq":1,"entry":null}`))
	f.Add([]byte(`{"seq":1,"commit":"","leaf":"","inclusion":{"hashes":[]}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseAuditRecord(b)
		if err != nil {
			return
		}
		if r.Seq == 0 || len(r.Commit) != tlog.HashSize || len(r.Leaf) != tlog.HashSize {
			t.Fatalf("accepted a malformed record: %+v", r)
		}
		_ = tlog.CheckRecord(r.Record)
	})
}

func FuzzParseApprovalEvidence(f *testing.F) {
	raw, _ := entryJSON(&testing.T{})
	f.Add([]byte(`{"approval":"apr_1","checkpoint":{"tree_size":9,"signed_note":"x"},"decisions":[{"seq":3,"entry":` + raw + `}],"passkeys":[` + raw + `]}`))
	f.Add([]byte(`{"decisions":[{}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		bundle, err := ParseApprovalEvidence(b, "wsp_x")
		if err != nil {
			return
		}
		keys, _ := tlog.NewKeyPins("kelso.test/t/wsp_x", nil)
		if _, err := tlog.VerifyApprovalBundle(bundle, keys); err == nil {
			t.Fatal("a bundle verified without any pinned key")
		}
	})
}

// The second part of an entry reaches the verifier as it was sent: with it the record checks, and one the gateway leaves
// out is missed.
func TestParseAuditRecordContent(t *testing.T) {
	salt, contentSalt := bytes.Repeat([]byte{1}, tlog.SaltSize), bytes.Repeat([]byte{2}, tlog.SaltSize)
	content := `{"summary":"a <b>", "n": 1.0}`
	cc, err := tlog.ContentCommit(contentSalt, []byte(content))
	if err != nil {
		t.Fatal(err)
	}
	entry := `{"kind":"call","content_commit":"` + hex.EncodeToString(cc[:]) + `"}`
	commit, err := tlog.Commit(salt, []byte(entry))
	if err != nil {
		t.Fatal(err)
	}
	leaf := tlog.Leaf(commit)
	enc := base64.RawURLEncoding.EncodeToString
	first := `{"seq":1,"kind":"call","time":"2026-12-05T10:00:00Z","entry":` + entry + `,"salt":"` + enc(salt) + `","commit":"` + enc(commit[:]) +
		`","leaf":"` + enc(leaf[:]) + `","state":"present"`
	r, err := ParseAuditRecord([]byte(first + `,"content":` + content + `,"content_salt":"` + enc(contentSalt) + `"}`))
	if err != nil || string(r.Content) != content || tlog.CheckRecord(r.Record) != nil {
		t.Fatalf("%+v %v", r, err)
	}
	if r, err = ParseAuditRecord([]byte(first + `}`)); err != nil || !errors.Is(tlog.CheckRecord(r.Record), tlog.ErrContentMissing) {
		t.Fatalf("without its content: %+v %v", r, err)
	}
}
