package eventref

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

var updateVectors = flag.Bool("update-vectors", false, "rewrite the shared vectors in api/testvectors")

const (
	eventVectorFile = "../../api/testvectors/event-ids.json"
	itemVectorFile  = "../../api/testvectors/item-refs.json"
)

type vector struct {
	Name       string `json:"name"`
	Connection string `json:"connection"`
	Type       string `json:"item_type"`
	ID         string `json:"item_id"`
	Version    string `json:"item_version,omitempty"`
	Preimage   string `json:"preimage"` // hex
	SHA256     string `json:"sha256"`   // hex of the full digest
	Ref        string `json:"ref"`
}

type vectorFile struct {
	Description string   `json:"description"`
	Vectors     []vector `json:"vectors"`
}

var items = []struct {
	name string
	it   Item
}{
	{"gitlab issue", Item{Connection: "con_gitlab_main", Type: "gitlab.issue", ID: "gitlab:42#118", Version: "2026-12-06T09:12:03Z"}},
	{"same issue, next version", Item{Connection: "con_gitlab_main", Type: "gitlab.issue", ID: "gitlab:42#118", Version: "2026-12-06T09:14:41Z"}},
	{"same id on another connection", Item{Connection: "con_gitlab_other", Type: "gitlab.issue", ID: "gitlab:42#118", Version: "2026-12-06T09:12:03Z"}},
	{"mail message, history id", Item{Connection: "con_mail", Type: "google.mail.message", ID: "18c2f0a9b1d2e3f4", Version: "987654"}},
	{"non-ASCII id", Item{Connection: "con_notion", Type: "notion.page", ID: "seite-ü-1", Version: "1"}},
	// Shifting bytes between fields must change the reference: the length prefixes see to it.
	{"field boundary a", Item{Connection: "con_a", Type: "x.yz", ID: "1", Version: "1"}},
	{"field boundary b", Item{Connection: "con_a", Type: "x.y", ID: "z1", Version: "1"}},
}

func build(t *testing.T, event bool) vectorFile {
	t.Helper()
	f := vectorFile{}
	if event {
		f.Description = "Stable event ids (pkg/eventref.EventID; docs/design/23-events-and-watches.md, Normalisation): " +
			"evt_ + lower-case base32 without padding of SHA-256(\"kelso-event-v1\" || lp(connection) || lp(item type) || " +
			"lp(item id) || lp(item version))[:16], lp = 4-byte big-endian length then the bytes. preimage and sha256 are hex."
	} else {
		f.Description = "Item references (pkg/eventref.ItemRef; 23 Taint): itm_ + lower-case base32 without padding of " +
			"SHA-256(\"kelso-item-v1\" || lp(connection) || lp(item type) || lp(item id))[:16]; no version, so every " +
			"version of an item has one reference. preimage and sha256 are hex."
	}
	for _, x := range items {
		v := vector{Name: x.name, Connection: x.it.Connection, Type: x.it.Type, ID: x.it.ID}
		var pre []byte
		var err error
		if event {
			v.Version = x.it.Version
			pre, err = Preimage(EventTag, x.it.Connection, x.it.Type, x.it.ID, x.it.Version)
			if err == nil {
				v.Ref, err = EventID(x.it)
			}
		} else {
			pre, err = Preimage(ItemTag, x.it.Connection, x.it.Type, x.it.ID)
			if err == nil {
				v.Ref, err = ItemRef(x.it)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(pre)
		v.Preimage, v.SHA256 = hex.EncodeToString(pre), hex.EncodeToString(sum[:])
		f.Vectors = append(f.Vectors, v)
	}
	return f
}

func TestVectors(t *testing.T) {
	for _, c := range []struct {
		file  string
		event bool
	}{{eventVectorFile, true}, {itemVectorFile, false}} {
		got := build(t, c.event)
		if *updateVectors {
			b, _ := json.MarshalIndent(got, "", "  ")
			if err := os.WriteFile(c.file, append(b, '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			continue
		}
		raw, err := os.ReadFile(c.file)
		if err != nil {
			t.Fatal(err)
		}
		var want vectorFile
		if err := json.Unmarshal(raw, &want); err != nil {
			t.Fatal(err)
		}
		if len(want.Vectors) != len(got.Vectors) {
			t.Fatalf("%s: %d vectors, want %d", c.file, len(got.Vectors), len(want.Vectors))
		}
		for i, w := range want.Vectors {
			if w != got.Vectors[i] {
				t.Errorf("%s: vector %q: got %+v, want %+v", c.file, w.Name, got.Vectors[i], w)
			}
			// Independent of the derivation code: the reference is the prefix and the first 16 digest bytes.
			pre, _ := hex.DecodeString(w.Preimage)
			sum := sha256.Sum256(pre)
			prefix := ItemPrefix
			if c.event {
				prefix = EventPrefix
			}
			if ref := prefix + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:16])); ref != w.Ref {
				t.Errorf("%s: vector %q: preimage hashes to %s, file says %s", c.file, w.Name, ref, w.Ref)
			}
		}
	}
}

func TestBoundariesAndVersions(t *testing.T) {
	a, _ := EventID(items[5].it)
	b, _ := EventID(items[6].it)
	if a == b {
		t.Error("moving bytes between fields kept the event id")
	}
	r1, _ := ItemRef(items[0].it)
	r2, _ := ItemRef(items[1].it)
	e1, _ := EventID(items[0].it)
	e2, _ := EventID(items[1].it)
	if r1 != r2 || e1 == e2 {
		t.Error("an item ref must ignore the version and an event id must not")
	}
}

func TestInputBounds(t *testing.T) {
	for name, it := range map[string]Item{
		"empty connection": {Type: "t", ID: "1", Version: "1"},
		"empty version":    {Connection: "c", Type: "t", ID: "1"},
		"oversize id":      {Connection: "c", Type: "t", ID: strings.Repeat("x", MaxFieldLen+1), Version: "1"},
	} {
		if _, err := EventID(it); err == nil {
			t.Errorf("%s: EventID accepted", name)
		}
	}
	if _, err := ItemRef(Item{Connection: "c", Type: "t", ID: "1"}); err != nil {
		t.Errorf("ItemRef needs no version: %v", err)
	}
}

func TestParse(t *testing.T) {
	e, _ := EventID(items[0].it)
	i, _ := ItemRef(items[0].it)
	if k, err := Parse(e); err != nil || k != KindEvent {
		t.Errorf("Parse(event) = %v, %v", k, err)
	}
	if k, err := Parse(i); err != nil || k != KindItem {
		t.Errorf("Parse(item) = %v, %v", k, err)
	}
	for _, s := range []string{"", "evt_", "evt_" + strings.Repeat("a", 25), strings.ToUpper(e), "itm_" + strings.Repeat("a", 27),
		"wat_" + e[4:], "evt_" + strings.Repeat("1", 26), e[:len(e)-1] + "b"} {
		if _, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) accepted", s)
		}
	}
}

// Property: every derived reference parses as its kind, and distinct items give distinct references.
func TestDerivedParses(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		field := rapid.StringN(1, 40, -1)
		it := Item{Connection: field.Draw(t, "con"), Type: field.Draw(t, "type"), ID: field.Draw(t, "id"), Version: field.Draw(t, "ver")}
		e, err := EventID(it)
		if err != nil {
			t.Fatal(err)
		}
		r, err := ItemRef(it)
		if err != nil {
			t.Fatal(err)
		}
		if k, err := Parse(e); err != nil || k != KindEvent {
			t.Fatalf("event id %q does not parse", e)
		}
		if k, err := Parse(r); err != nil || k != KindItem {
			t.Fatalf("item ref %q does not parse", r)
		}
		other := it
		other.ID += "x"
		if o, _ := ItemRef(other); o == r {
			t.Fatal("two items share a reference")
		}
	})
}

// FuzzParse: Parse never panics, and accepts only canonical references.
func FuzzParse(f *testing.F) {
	e, _ := EventID(items[0].it)
	f.Add(e)
	f.Add("itm_aaaaaaaaaaaaaaaaaaaaaaaaaa")
	f.Fuzz(func(t *testing.T, s string) {
		k, err := Parse(s)
		if err != nil {
			return
		}
		prefix := EventPrefix
		if k == KindItem {
			prefix = ItemPrefix
		}
		raw, derr := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(s[len(prefix):]))
		if derr != nil || prefix+strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)) != s {
			t.Fatalf("Parse accepted a non-canonical %q", s)
		}
	})
}
