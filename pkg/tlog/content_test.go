package tlog_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/tlog"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const contentVectorFile = "../../api/testvectors/entry-content.json"

type contentVector struct {
	Name          string `json:"name"`
	Entry         string `json:"entry"` // JSON text of the first part, with content_commit
	Salt          string `json:"salt"`
	Commit        string `json:"commit"`
	Content       string `json:"content"` // JSON text as given
	ContentJCS    string `json:"content_jcs"`
	ContentSalt   string `json:"content_salt"`
	ContentCommit string `json:"content_commit"`
}

type contentVectors struct {
	Description string          `json:"description"`
	Entries     []contentVector `json:"entries"`
}

func buildContentVectors(t *testing.T) contentVectors {
	t.Helper()
	f := contentVectors{Description: "Entries of version 2 (docs/design/12-audit-log.md, The entry). content_commit = " +
		"SHA-256(\"kelso-entry-content-v1\" || content_salt || JCS(content)), a member of the entry in lower-case hex; commit = " +
		"SHA-256(salt || JCS(entry)). Binary values are hex."}
	for i, c := range []struct{ name, content string }{
		{"call", `{"summary":"Read \"a\" <b>", "openings":[{"salt":"` + strings.Repeat("05", 16) + `","receipt":"` + strings.Repeat("0a", 32) +
			`","respd":"` + strings.Repeat("0c", 32) + `","rh":"` + strings.Repeat("0b", 32) + `","acct":"acct_1"}], "n": 1.0}`},
		{"empty", `{}`},
	} {
		salt, contentSalt := bytes.Repeat([]byte{byte(i + 1)}, tlog.SaltSize), bytes.Repeat([]byte{byte(i + 0x81)}, tlog.SaltSize)
		jcs, err := tlog.Canonical([]byte(c.content))
		if err != nil {
			t.Fatal(err)
		}
		cc, err := tlog.ContentCommit(contentSalt, []byte(c.content))
		if err != nil {
			t.Fatal(err)
		}
		entry := `{"call":"call_1","content_commit":"` + hex.EncodeToString(cc[:]) + `","event":"call.completed","kind":"call","v":2}`
		commit, err := tlog.Commit(salt, []byte(entry))
		if err != nil {
			t.Fatal(err)
		}
		f.Entries = append(f.Entries, contentVector{Name: c.name, Entry: entry, Salt: hex.EncodeToString(salt), Commit: hex.EncodeToString(commit[:]),
			Content: c.content, ContentJCS: string(jcs), ContentSalt: hex.EncodeToString(contentSalt), ContentCommit: hex.EncodeToString(cc[:])})
	}
	return f
}

func TestContentVectors(t *testing.T) {
	var got bytes.Buffer
	enc := json.NewEncoder(&got)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(buildContentVectors(t)); err != nil {
		t.Fatal(err)
	}
	if *updateVectors {
		if err := os.WriteFile(contentVectorFile, got.Bytes(), 0o644); err != nil { //nolint:gosec // shared test data
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(contentVectorFile)
	if err != nil {
		t.Fatalf("read vectors (run go test -update-vectors once): %v", err)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatalf("%s differs from what pkg/tlog produces; a format changed", contentVectorFile)
	}
}

// appendV2 appends an entry of two parts.
func (l *memLog) appendV2(fields, content map[string]any) tlog.Record {
	l.t.Helper()
	c, err := json.Marshal(content)
	if err != nil {
		l.t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{9}, tlog.SaltSize)
	h, err := tlog.ContentCommit(salt, c)
	if err != nil {
		l.t.Fatal(err)
	}
	fields["v"], fields[tlog.MemberContentCommit] = 2, hex.EncodeToString(h[:])
	r := l.append(fields)
	r.Content, r.ContentSalt = c, salt
	l.recs[len(l.recs)-1] = r
	return r
}

// A log with entries of both versions verifies, and every way to take away or change a content is one problem at that
// entry: the first part, the chain and the tree still hold.
func TestVerifyContent(t *testing.T) {
	build := func() *memLog {
		l := newMemLog(t)
		l.appendN(2)
		l.appendV2(map[string]any{"call": "call_1", "file": map[string]any{"direction": "upload"}},
			map[string]any{"summary": "s", "file": map[string]any{"hosts": []string{"media.example"}}})
		l.appendN(1)
		l.checkpoint()
		return l
	}
	if rep := build().verify(); !rep.OK() || rep.Entries != 4 {
		t.Fatalf("%+v", rep)
	}
	for name, c := range map[string]struct {
		mod  func(r *tlog.Record)
		want string
	}{
		"content and salt gone": {func(r *tlog.Record) { r.Content, r.ContentSalt = nil, nil }, tlog.ProblemContentUnrecorded},
		"content gone":          {func(r *tlog.Record) { r.Content = nil }, tlog.ProblemContentMismatch},
		"salt gone":             {func(r *tlog.Record) { r.ContentSalt = nil }, tlog.ProblemContentMismatch},
		"content changed":       {func(r *tlog.Record) { r.Content = json.RawMessage(`{"summary":"t"}`) }, tlog.ProblemContentMismatch},
		"salt changed":          {func(r *tlog.Record) { r.ContentSalt = make([]byte, tlog.SaltSize) }, tlog.ProblemContentMismatch},
		"a member twice": {func(r *tlog.Record) {
			r.Content = json.RawMessage(`{"summary":"x",` + string(r.Content[1:]))
		}, tlog.ProblemContentMismatch},
	} {
		l := build()
		c.mod(&l.recs[2])
		if rep := l.verify(); !slices.Equal(codes(rep), []string{c.want}) || rep.Problems[0].Seq != 3 {
			t.Errorf("%s: %+v", name, rep.Problems)
		}
		if tlog.CheckRecord(l.recs[2]) == nil {
			t.Errorf("%s: the record alone passes", name)
		}
	}
	// A content beside an entry that commits to none, and one left behind by an erasure.
	l := build()
	l.recs[1].Content, l.recs[1].ContentSalt = json.RawMessage(`{}`), make([]byte, tlog.SaltSize)
	if rep := l.verify(); !slices.Equal(codes(rep), []string{tlog.ProblemContentMismatch}) {
		t.Errorf("uncommitted content: %+v", rep.Problems)
	}
	// An entry of version 2 that commits to no content: what it leaves out would go unnoticed.
	l = newMemLog(t)
	l.append(map[string]any{"v": 2, "call": "call_1"})
	l.checkpoint()
	if rep := l.verify(); !slices.Equal(codes(rep), []string{tlog.ProblemContentMismatch}) {
		t.Errorf("no commitment: %+v", rep.Problems)
	}
	l = build()
	l.recs[2].Entry, l.recs[2].Salt, l.recs[2].State = nil, nil, tlog.StateErased
	l.append(map[string]any{"kind": tlog.KindAdmin, "event": tlog.EventErased, tlog.MemberErasedSeq: 3})
	l.checkpoint()
	if rep := l.verify(); !slices.Equal(codes(rep), []string{tlog.ProblemBodyMissing}) {
		t.Errorf("content of an erased entry: %+v", rep.Problems)
	}
}

// A content that was deleted with a record is counted. The record excuses nothing else: neither another entry's missing
// content, nor half of one, nor one that was changed.
func TestVerifyDeletedContent(t *testing.T) {
	gone := func(r *tlog.Record) { r.Content, r.ContentSalt = nil, nil }
	for name, c := range map[string]struct {
		mod     func(r *tlog.Record)
		at      int
		want    []string
		deleted []uint64
	}{
		"recorded":              {gone, 0, nil, []uint64{1}},
		"another entry's":       {gone, 1, []string{tlog.ProblemContentUnrecorded}, nil},
		"the salt is left":      {func(r *tlog.Record) { r.Content = nil }, 0, []string{tlog.ProblemContentMismatch}, nil},
		"changed, not deleted":  {func(r *tlog.Record) { r.Content = json.RawMessage(`{"summary":"t"}`) }, 0, []string{tlog.ProblemContentMismatch}, nil},
		"recorded, still there": {func(*tlog.Record) {}, 0, nil, nil},
	} {
		l := newMemLog(t)
		for range 2 {
			l.appendV2(map[string]any{"call": "call_1"}, map[string]any{"summary": "s"})
		}
		l.checkpoint()
		c.mod(&l.recs[c.at])
		rep := l.verifyWith(func(o *tlog.VerifierOptions) { o.ContentDeleted = func(seq uint64) bool { return seq == 1 } })
		if !slices.Equal(codes(rep), c.want) || !slices.Equal(rep.ContentDeleted, c.deleted) || rep.NContentDeleted != uint64(len(c.deleted)) || rep.Covered != 2 {
			t.Errorf("%s: %+v", name, rep)
		}
	}
}

// The two parts can't say different things of one member, though both hash to what was committed.
func TestContentCannotContradictTheEntry(t *testing.T) {
	for name, content := range map[string]map[string]any{
		"a member again":         {"decision": "approve"},
		"a member of a member":   {"file": map[string]any{"direction": "download"}},
		"an object for a string": {"decision": map[string]any{"a": 1}},
	} {
		l := newMemLog(t)
		r := l.appendV2(map[string]any{"decision": "deny", "file": map[string]any{"direction": "upload"}}, content)
		l.checkpoint()
		if rep := l.verify(); !slices.Equal(codes(rep), []string{tlog.ProblemContentMismatch}) {
			t.Errorf("%s: %+v", name, rep.Problems)
		}
		if _, err := r.Body(); err == nil {
			t.Errorf("%s: merged", name)
		}
	}
}

// What the log counts on after a content is deleted is read from the first part only: a record of an erasure in the
// content accounts for nothing.
func TestARemovalIsNotRecordedInTheContent(t *testing.T) {
	l := newMemLog(t)
	l.appendN(1)
	l.recs[0].Entry, l.recs[0].Salt, l.recs[0].State = nil, nil, tlog.StateErased
	l.appendV2(map[string]any{"kind": tlog.KindAdmin, "event": tlog.EventErased}, map[string]any{tlog.MemberErasedSeq: 1})
	l.checkpoint()
	if rep := l.verify(); !slices.Equal(codes(rep), []string{tlog.ProblemErasureUnrecorded}) {
		t.Fatalf("%+v", rep.Problems)
	}
}

// The largest content the format allows, with every character escaped, is still one readable line of an export.
func TestLargestContentIsReadable(t *testing.T) {
	l := newMemLog(t)
	l.appendV2(map[string]any{}, map[string]any{"s": strings.Repeat("x", tlog.MaxContentBytes-len(`{"s":""}`))})
	l.checkpoint()
	if rep := l.verify(); !rep.OK() {
		t.Fatalf("%+v", rep.Problems)
	}
	if _, err := tlog.ContentCommit(make([]byte, tlog.SaltSize), []byte(`{"s":"`+strings.Repeat("x", tlog.MaxContentBytes)+`"}`)); err == nil {
		t.Fatal("a content over the limit was accepted")
	}
}

func TestParseOpenings(t *testing.T) {
	h, salt := strings.Repeat("0a", 32), strings.Repeat("05", 16)
	one := `{"receipt":"` + h + `","salt":"` + salt + `","rh":"` + h + `","respd":"` + h + `","hosts":["media.example"]}`
	got, err := tlog.ParseOpenings([]byte(`{"openings":[` + one + `]}`))
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	for _, o := range got {
		if len(o.Salt) != 16 || len(o.RH) != 32 || !slices.Equal(o.Hosts, []string{"media.example"}) {
			t.Fatalf("%+v", o)
		}
	}
	if got, err := tlog.ParseOpenings([]byte(`{"summary":"s"}`)); err != nil || len(got) != 0 {
		t.Fatalf("no openings: %v %v", got, err)
	}
	for name, c := range map[string]string{
		"twice":          `{"openings":[` + one + `,` + one + `]}`,
		"not a list":     `{"openings":` + one + `}`,
		"unknown member": `{"openings":[{"x":1,` + one[1:] + `]}`,
		"not hex":        `{"openings":[{"receipt":"zz"}]}`,
		"no receipt":     `{"openings":[{}]}`,
	} {
		if _, err := tlog.ParseOpenings([]byte(c)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}
