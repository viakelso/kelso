package events

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

func testKeys(sub core.SubscriptionID, keys ...string) *cursorKeys {
	ck := &cursorKeys{sub: sub}
	for _, k := range keys {
		ck.keys = append(ck.keys, []byte(k))
	}
	return ck
}

func TestCursorRoundTripAndRotation(t *testing.T) {
	sub := core.SubscriptionID(ids.New(ids.PrefixSubscription))
	old := testKeys(sub, "old key")
	rotated := testKeys(sub, "new key", "old key") // active first, then retiring
	for _, pos := range []uint64{1, 2, 255, 1 << 40, ^uint64(0)} {
		c := old.format(pos, 0)
		if !strings.HasPrefix(c, "cur_") || len(c) > maxCursorLen {
			t.Fatalf("cursor %q", c)
		}
		for name, ck := range map[string]*cursorKeys{"same": old, "rotated": rotated} {
			if got, ep, err := ck.parse(c); err != nil || got != pos || ep != 0 {
				t.Fatalf("%s: parse(%d) = %d, %v", name, pos, got, err)
			}
		}
		if _, _, err := testKeys(sub, "new key").parse(c); kelso.CodeOf(err) != problem.CursorInvalid {
			t.Fatal("a cursor checks under a key it wasn't made with")
		}
		other := testKeys(core.SubscriptionID(ids.New(ids.PrefixSubscription)), "old key")
		if _, _, err := other.parse(c); kelso.CodeOf(err) != problem.CursorInvalid {
			t.Fatal("a cursor checks on another subscription")
		}
	}
	if _, _, err := old.parse(formatCursor([]byte("old key"), sub, 0, 0)); kelso.CodeOf(err) != problem.CursorInvalid {
		t.Fatal("position 0 accepted")
	}
	// A stream's cursor carries its epoch under the tag: changing the epoch breaks it.
	c := old.format(7, 3)
	if pos, ep, err := old.parse(c); err != nil || pos != 7 || ep != 3 {
		t.Fatalf("stream cursor: %d, %d, %v", pos, ep, err)
	}
	if c == old.format(7, 4) || c == old.format(7, 0) {
		t.Fatal("the epoch doesn't change the cursor")
	}
}

// property: every single-bit change of a cursor's bytes makes it invalid.
func TestCursorBitFlipsAreInvalid(t *testing.T) {
	sub := core.SubscriptionID(ids.New(ids.PrefixSubscription))
	ck := testKeys(sub, "k")
	c := ck.format(42, 5)
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(c, "cur_"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range raw {
		for bit := range 8 {
			b := bytes.Clone(raw)
			b[i] ^= 1 << bit
			if _, _, err := ck.parse("cur_" + base64.RawURLEncoding.EncodeToString(b)); err == nil {
				t.Fatalf("flip of byte %d bit %d accepted", i, bit)
			}
		}
	}
}

// FuzzParseCursor: no input panics, and only what format made parses.
func FuzzParseCursor(f *testing.F) {
	sub := core.SubscriptionID("sub_aaaaaaaaaaaaaaaaaaaaaaaaaa")
	ck := testKeys(sub, "k")
	for _, s := range []string{ck.format(1, 0), ck.format(1<<33, 9), "cur_", "cur_AAAA", "", "cur_" + strings.Repeat("A", 200)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		pos, ep, err := ck.parse(s)
		if err != nil {
			return
		}
		if ck.format(pos, ep) != s {
			t.Fatalf("parse accepted %q for position %d epoch %d, which formats differently", s, pos, ep)
		}
	})
}

// FuzzThinEvent: no input panics, and a thin event never carries more than the allowed fields.
func FuzzThinEvent(f *testing.F) {
	f.Add([]byte(`{"id":"evt_x","type":"issue.updated","subject":{"type":"t","id":"1","version":"2","url":"u","title":"secret"},"item":{"a":1}}`))
	f.Add([]byte(`{"subject":[1]}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, b []byte) {
		out, err := thinEvent(b, "left")
		if err != nil {
			return
		}
		m, err := jsonObject(out)
		if err != nil {
			t.Fatalf("thin event is not an object: %s", out)
		}
		allowed := map[string]bool{"id": true, "type": true, "source": true, "subject": true, "time": true, "seen": true, "taint": true,
			"changes": true}
		for k := range m {
			if !allowed[k] {
				t.Fatalf("thin event keeps %q", k)
			}
		}
		if string(m["changes"]) != `["left"]` {
			t.Fatalf("thin event's changes are %s, want the mark alone", m["changes"])
		}
		if s, ok := m["subject"]; ok {
			sm, err := jsonObject(s)
			if err != nil {
				t.Fatalf("subject %s", s)
			}
			for k := range sm {
				if k != "type" && k != "id" && k != "version" {
					t.Fatalf("thin subject keeps %q", k)
				}
			}
		}
	})
}

// FuzzCheckQueued: arbitrary events never panic the validation.
func FuzzCheckQueued(f *testing.F) {
	f.Add("evt_aaaaaaaaaaaaaaaaaaaaaaaaaa", "issue.updated", "src_aaaaaaaaaaaaaaaaaaaaaaaaaa", "base", []byte(`{}`))
	f.Fuzz(func(t *testing.T, id, typ, src, taint string, body []byte) {
		_ = checkQueued(core.QueuedEvent{ID: id, Type: typ, Source: core.SourceID(src), Taint: core.Taint(taint), Body: body})
	})
}
