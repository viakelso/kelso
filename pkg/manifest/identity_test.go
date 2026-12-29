package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/eventref"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const identityVectorFile = "../../api/testvectors/item-identity.json"

// identityVector is one item-identity vector: the same items read through an op (identity over the op output) and
// polled by a watch kind (poll_item over a page) get the same item references.
type identityVector struct {
	Name       string          `json:"name"`
	Connection string          `json:"connection"`
	Identity   ItemIdentity    `json:"identity"`
	ScopeValue string          `json:"scope_value,omitempty"` // the scope argument's value, for a scoped identity
	Output     json.RawMessage `json:"output"`
	PollItem   PollItem        `json:"poll_item"`
	Page       json.RawMessage `json:"page"`
	IDs        []string        `json:"ids"`  // "" for an item without a usable id
	Refs       []string        `json:"refs"` // "" for an item without a reference
}

type identityVectors struct {
	Description string           `json:"description"`
	Vectors     []identityVector `json:"vectors"`
}

func refsOf(t *testing.T, con, typ string, ids []string) []string {
	t.Helper()
	out := make([]string, len(ids))
	for i, id := range ids {
		if id == "" {
			continue
		}
		r, err := eventref.ItemRef(eventref.Item{Connection: con, Type: typ, ID: id})
		if err != nil {
			t.Fatal(err)
		}
		out[i] = r
	}
	return out
}

func TestItemIdentityVectors(t *testing.T) {
	b, err := os.ReadFile(identityVectorFile)
	if err != nil {
		t.Fatal(err)
	}
	var f identityVectors
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		t.Fatal(err)
	}
	for i := range f.Vectors {
		v := &f.Vectors[i]
		read, err := ItemIDs(v.Output, v.Identity.List, v.Identity.ID)
		if err != nil {
			t.Fatalf("%s: op output: %v", v.Name, err)
		}
		polled, err := ItemIDs(v.Page, v.PollItem.List, v.PollItem.ID)
		if err != nil {
			t.Fatalf("%s: page: %v", v.Name, err)
		}
		for i := range read {
			if read[i] != "" {
				read[i] = ItemKey(v.ScopeValue, read[i])
			}
		}
		for i := range polled {
			if polled[i] != "" {
				polled[i] = ItemKey(v.ScopeValue, polled[i])
			}
		}
		readRefs := refsOf(t, v.Connection, v.Identity.Type, read)
		pollRefs := refsOf(t, v.Connection, v.Identity.Type, polled)
		if !slices.Equal(readRefs, pollRefs) {
			t.Fatalf("%s: the op and the poll disagree: %v vs %v", v.Name, readRefs, pollRefs)
		}
		if *updateVectors {
			v.IDs, v.Refs = read, readRefs
			continue
		}
		if !slices.Equal(read, v.IDs) || !slices.Equal(readRefs, v.Refs) {
			t.Errorf("%s: ids %q refs %q, want %q %q", v.Name, read, readRefs, v.IDs, v.Refs)
		}
	}
	if *updateVectors {
		out, err := json.MarshalIndent(f, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(identityVectorFile, append(out, '\n'), 0o644); err != nil { //nolint:gosec // G306: a checked-in vector file
			t.Fatal(err)
		}
	}
}

func TestItemKey(t *testing.T) {
	if ItemKey("", "a:b") != "a:b" || ItemKey("C1", "17.2") != "C1:17.2" || ItemKey("a:b", "c%d") != "a%3Ab:c%25d" {
		t.Fatal("item keys")
	}
	if ItemKey("a:b", "c") == ItemKey("a", "b:c") {
		t.Fatal("an ambiguous join")
	}
}

func TestItemIDs(t *testing.T) {
	ids, err := ItemIDs([]byte(`{"id":7,"title":"x"}`), "", "/id")
	if err != nil || !slices.Equal(ids, []string{"7"}) {
		t.Fatalf("one item: %v %v", ids, err)
	}
	ids, err = ItemIDs([]byte(`[{"id":"a"},{"id":""},{"id":{}},{"x":1},{"id":12345678901234567890}]`), "", "/id")
	if err != nil || !slices.Equal(ids, []string{"a", "", "", "", "12345678901234567890"}) {
		t.Fatalf("list: %q %v", ids, err)
	}
	for name, in := range map[string][2]string{
		"not json":     {`{`, ""},
		"two values":   {`{} {}`, ""},
		"scalar":       {`3`, ""},
		"missing list": {`{"a":[]}`, "/b"},
	} {
		if _, err := ItemIDs([]byte(in[0]), in[1], "/id"); !errors.Is(err, ErrItems) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestItemIDsOfOrdered(t *testing.T) {
	doc := []byte(`{"order":["b","a","x",7,"b"],"posts":{"a":{"id":"a"},"b":{"id":"b"},"c":{"id":"c"}}}`)
	got, err := ItemIDsOf(doc, PollItem{List: "/posts", Order: "/order", ID: "/id"})
	if err != nil || len(got) != 2 || got[0] != "b" || got[1] != "a" {
		t.Fatalf("ItemIDsOf = %v, %v", got, err)
	}
	if got, err := ItemIDsOf([]byte(`[{"id":1}]`), PollItem{ID: "/id"}); err != nil || len(got) != 1 || got[0] != "1" {
		t.Fatalf("without order: %v %v", got, err)
	}
	for _, bad := range []string{`{"order":{},"posts":{}}`, `{"order":[],"posts":[]}`, `{"order":`, `[]`} {
		if _, err := ItemIDsOf([]byte(bad), PollItem{List: "/posts", Order: "/order", ID: "/id"}); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}

// A version is shown as the service gives it, a time in RFC 3339 form; what doesn't read as one gives none.
func TestShownVersion(t *testing.T) {
	for _, tc := range []struct{ order, version, want string }{
		{VersionTime, "2026-01-15T09:00:00.000+0000", "2026-01-15T09:00:00.000+00:00"},
		{VersionTime, "2026-01-15T09:00:00-0330", "2026-01-15T09:00:00-03:30"},
		{VersionTime, "2026-01-15T09:00:00.123+02:00", "2026-01-15T09:00:00.123+02:00"},
		{VersionTime, "2026-01-15T09:00:00Z", "2026-01-15T09:00:00Z"},
		{VersionTime, "2026-01-15", ""},
		{VersionTime, "yesterday+0000", ""},
		{VersionTime, "", ""},
		{VersionNumber, "9007199254740993", "9007199254740993"},
		{VersionEquality, "2026-01-15T09:00:00.000+0000", "2026-01-15T09:00:00.000+0000"},
		{VersionFixed, "INBOX/7/42", "INBOX/7/42"},
		{VersionFixed, "Sent Items/7/42", ""},
		{VersionFixed, "Entw\u00fcrfe/7/42", ""},
		{VersionEquality, strings.Repeat("a", MaxItemVersionLen+1), ""},
	} {
		if got := ShownVersion(tc.order, tc.version); got != tc.want {
			t.Errorf("%s %q: %q, want %q", tc.order, tc.version, got, tc.want)
		}
	}
}
