package google_test

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
)

// Pages are service content: Normalize must never panic, and what it returns must hold the kinds' invariants.
func FuzzNormalizeMail(f *testing.F) {
	f.Add([]byte(`{"history":[{"id":"5","messagesAdded":[{"message":{"id":"m","threadId":"t","labelIds":["INBOX"]}}]}],"historyId":"5"}`), 200)
	f.Add([]byte(`{"history":[{"id":"5","messagesAdded":[null,{"message":null}]}]}`), 200)
	f.Add([]byte(`{"history":null}`), 200)
	f.Add([]byte(`[]`), 200)
	f.Add([]byte(``), 304)
	f.Fuzz(func(t *testing.T, body []byte, status int) {
		fuzzKind(t, google.MailReceived, kit.RawPage{Status: status, Body: body})
	})
}

func FuzzNormalizeCalendar(f *testing.F) {
	f.Add([]byte(`{"items":[{"id":"e1","etag":"\"1\"","status":"confirmed","created":"2026-01-01T00:00:00Z","updated":"2026-01-01T00:00:00Z","start":{"date":"2026-01-02"},"attendees":[{"email":"a@b.example"}]}]}`), 200)
	f.Add([]byte(`{"items":[{"id":"e1","etag":"x","status":"cancelled"},null,{"attendees":[null]}]}`), 200)
	f.Add([]byte(`{"items":[{"id":"e1","etag":"x","description":"<a href=x>y</a><div style=\"display:none\">z"}]}`), 200)
	f.Fuzz(func(t *testing.T, body []byte, status int) {
		fuzzKind(t, google.CalendarChanged, kit.RawPage{Status: status, Body: body})
	})
}

func fuzzKind(t *testing.T, k kit.WatchKind, page kit.RawPage) {
	evs, err := k.Normalize(connOnly{}, page)
	if err != nil {
		return
	}
	evs, _ = conformance.Usable(t, evs)
	checkEvents(t, k, evs)
	for _, ev := range evs {
		if len(ev.Item) > 0 && !json.Valid(ev.Item) {
			t.Fatalf("item not JSON")
		}
	}
}

// connOnly is the ctx Normalize gets: the connection only (kit.WatchKind), here one without settings.
type connOnly struct{ kit.Ctx }

func (connOnly) Connection() kit.Connection { return conn }

// Watch arguments come from API callers: Canonicalize never panics and its output is canonical.
func FuzzCanonicalizeWatchArgs(f *testing.F) {
	f.Add(`{"label":"inbox"}`)
	f.Add(`{"calendar":"Team@Example.com"}`)
	f.Add(`{"calendar":null,"label":[1]}`)
	f.Fuzz(func(t *testing.T, in string) {
		var args map[string]any
		if json.Unmarshal([]byte(in), &args) != nil {
			return
		}
		for _, k := range []kit.WatchKind{google.MailReceived, google.CalendarChanged} {
			out, err := k.Canonicalize(nil, args)
			if err != nil {
				continue
			}
			again, err := k.Canonicalize(nil, out)
			a, _ := json.Marshal(out)
			b, _ := json.Marshal(again)
			if err != nil || string(a) != string(b) {
				t.Fatalf("%s: not idempotent: %s → %s (%v)", k.Spec().Kind, a, b, err)
			}
		}
	})
}
