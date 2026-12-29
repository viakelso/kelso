package events

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"
)

func TestParseEvent(t *testing.T) {
	const id = "evt_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	e, err := parseEvent([]byte(`{"id":"` + id + `","type":"issue.updated","time":"2026-12-06T09:12:03Z","taint":"high","subject":{"type":"gitlab.issue","id":"1","version":"2026-12-06T09:12:03Z"},"item":{"n":12345678901234567890}}`))
	if err != nil {
		t.Fatal(err)
	}
	if e.ID != id || e.Type != "issue.updated" || e.Taint != "high" || e.Version != "2026-12-06T09:12:03Z" || !e.Time.Equal(time.Date(2026, 12, 6, 9, 12, 3, 0, time.UTC)) {
		t.Fatalf("%+v", e)
	}
	// Raw keeps the event byte for byte (large numbers stay exact).
	var v struct {
		Item struct {
			N json.Number `json:"n"`
		} `json:"item"`
	}
	if err := e.Decode(&v); err != nil || v.Item.N != "12345678901234567890" {
		t.Fatalf("%v %v", v, err)
	}
	for _, bad := range []string{
		``, `[]`, `null`, `{"type":"x"}`, `{"id":"evt_x","type":"x"}`, `{"id":"` + id + `"}`,
		`{"id":"` + id + `","type":""}`, `{"id":"EVT_AAAAAAAAAAAAAAAAAAAAAAAAAA","type":"x"}`,
	} {
		if _, err := parseEvent([]byte(bad)); !errors.Is(err, errBadEvent) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	// A time that isn't one is left zero, not an error: the id and type are what the consumer needs.
	if e, err := parseEvent([]byte(`{"id":"` + id + `","type":"x","time":"yesterday"}`)); err != nil || !e.Time.IsZero() {
		t.Fatalf("%+v %v", e, err)
	}
}

func FuzzParseEvent(f *testing.F) {
	f.Add([]byte(`{"id":"evt_aaaaaaaaaaaaaaaaaaaaaaaaaa","type":"issue.updated","time":"2026-12-06T09:12:03Z"}`))
	f.Add([]byte(`{"id":1}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		e, err := parseEvent(in)
		if err == nil && (!eventID.MatchString(e.ID) || e.Type == "") {
			t.Fatalf("accepted %+v", e)
		}
	})
}

func TestMemoryStoreForgetsTheOldestFirst(t *testing.T) {
	ctx := context.Background()
	m := NewMemoryStore(3)
	for _, id := range []string{"a", "b", "c"} {
		if err := m.Done(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	_ = m.Done(ctx, "a") // a is the most recent again
	_ = m.Done(ctx, "d") // b goes
	for id, want := range map[string]bool{"a": true, "b": false, "c": true, "d": true} {
		if got, _ := m.Seen(ctx, id); got != want {
			t.Errorf("%s: seen %v", id, got)
		}
	}
	if m.Len() != 3 {
		t.Fatalf("len %d", m.Len())
	}
	if err := m.Done(ctx, ""); err == nil {
		t.Fatal("empty id accepted")
	}
	if NewMemoryStore(0).max != DefaultMemoryIDs {
		t.Fatal("default bound")
	}
}

func TestOnceRecordsOnlyAfterSuccess(t *testing.T) {
	ctx := context.Background()
	m := NewMemoryStore(0)
	fail := true
	calls := 0
	h := Once(m, func(context.Context, Event) error {
		calls++
		if fail {
			return errors.New("not now")
		}
		return nil
	})
	e := Event{ID: "evt_aaaaaaaaaaaaaaaaaaaaaaaaaa"}
	if err := h(ctx, e); err == nil {
		t.Fatal("error swallowed")
	}
	fail = false
	for range 3 {
		if err := h(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatalf("handler ran %d times, want 2 (one failure, one success)", calls)
	}
}

type brokenStore struct{}

func (brokenStore) Seen(context.Context, string) (bool, error) { return false, errors.New("db down") }
func (brokenStore) Done(context.Context, string) error         { return nil }

func TestOnceFailsClosedWhenTheStoreFails(t *testing.T) {
	ran := false
	err := Once(brokenStore{}, func(context.Context, Event) error { ran = true; return nil })(context.Background(), Event{ID: "x"})
	if err == nil || ran {
		t.Fatalf("err %v, ran %v", err, ran)
	}
}

// TestOnceProperty: for any delivery sequence with duplicates (at-least-once), the handler sees each id exactly
// once, in the order of first delivery, as long as the store holds every id.
func TestOnceProperty(t *testing.T) {
	intN := func(n int) int {
		v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
		if err != nil {
			t.Fatal(err)
		}
		return int(v.Int64())
	}
	for round := range 200 {
		n := 1 + intN(50)
		var seq []string
		for len(seq) < n*3 {
			seq = append(seq, fmt.Sprintf("evt_%026d", intN(n)))
		}
		var got []string
		h := Once(NewMemoryStore(n), func(_ context.Context, e Event) error { got = append(got, e.ID); return nil })
		for _, id := range seq {
			if err := h(context.Background(), Event{ID: id}); err != nil {
				t.Fatal(err)
			}
		}
		seen := map[string]bool{}
		var want []string
		for _, id := range seq {
			if !seen[id] {
				seen[id] = true
				want = append(want, id)
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("round %d: got %v, want %v", round, got, want)
		}
	}
}
