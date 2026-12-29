package google_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/pollspec"
)

// primeDoer sends the poll executor's requests to the Google fakes.
type primeDoer struct {
	m   manifest.Manifest
	env *fakes.Env
}

func (d primeDoer) Do(ctx context.Context, r pollspec.Request) (pollspec.Response, error) {
	u := r.URL
	if u == "" {
		base, err := kit.RouteBaseURL(d.m, nil, r.Slot, r.Base)
		if err != nil {
			return pollspec.Response{}, err
		}
		u = strings.TrimSuffix(base, "/") + r.Path + "?" + r.Query
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u, nil)
	if err != nil {
		return pollspec.Response{}, err
	}
	req.Header.Set("Authorization", "Bearer "+fakes.GoogleToken)
	resp, err := d.env.Client().Do(req)
	if err != nil {
		return pollspec.Response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return pollspec.Response{Status: resp.StatusCode, Header: resp.Header, Body: body, URL: u}, err
}

// TestNewCalendarWatchPrimes: a new google.calendar.event.changed source, polled by the broker's poll
// executor (created since the broker records creations), reads the calendar's full listing for its first sync token and reports none of it (doc 23: a token
// source without a start request primes); a change after it is reported on the next poll.
func TestNewCalendarWatchPrimes(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	m := loadManifest(t)
	w := m.Watches["google.calendar.event.changed"]
	args, err := google.CalendarChanged.Canonicalize(e.ctx(google.EventList), map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	cur, seen := pollspec.Start(w), pollspec.NewSeen(0)
	born := time.Now() // the broker records a new source's creation (pollspec.Poll.Born): it primes
	poll := func() pollspec.Result {
		t.Helper()
		pl := pollspec.ForSpec(w)
		pl.Args, pl.Cursor, pl.Seen, pl.Born = args, cur, seen, born
		res, err := pollspec.Run(t.Context(), primeDoer{m, e.fakes}, pl)
		if err != nil {
			t.Fatal(err)
		}
		cur = res.Cursor
		seen.Add(res.Items...)
		return res
	}
	if res := poll(); len(res.Pages) != 0 || len(res.Items) == 0 || cur.Value == "" {
		t.Fatalf("the first poll of a new watch: %d pages, %d items, token %t; want none delivered and a token",
			len(res.Pages), len(res.Items), cur.Value != "")
	}
	at := e.fakes.Calendar.Script.Clock().Now()
	e.fakes.Calendar.Script.At(fakes.Change{At: at.Add(time.Minute), Kind: fakes.ChangeCreate, Target: "primary", ID: "evplanning06",
		Data: map[string]any{"summary": "Planning", "start": "2026-01-21T10:00:00Z", "end": "2026-01-21T11:00:00Z"}})
	e.fakes.Calendar.Script.Advance(2 * time.Minute)
	res := poll()
	if len(res.Pages) != 1 {
		t.Fatalf("the change after the watch: %d pages", len(res.Pages))
	}
	evs := normalize(t, e, google.CalendarChanged, kit.RawPage{Status: http.StatusOK, Body: res.Pages[0]})
	if len(evs) != 1 || evs[0].Type != "calendar.event.created" || evs[0].Subject.ID != "evplanning06" {
		t.Fatalf("second poll: %+v", evs)
	}
}
