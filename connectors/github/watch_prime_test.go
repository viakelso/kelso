package github_test

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/pollspec"
)

// primeDoer sends the poll executor's requests to the GitHub fake.
type primeDoer struct{ env *fakes.Env }

func (d primeDoer) Do(ctx context.Context, r pollspec.Request) (pollspec.Response, error) {
	u := r.URL
	if u == "" {
		u = "https://" + fakes.HostGitHubAPI + r.Path + "?" + r.Query
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u, nil)
	if err != nil {
		return pollspec.Response{}, err
	}
	for k, vs := range r.Header {
		req.Header[k] = vs
	}
	req.Header.Set("Authorization", "Bearer "+fakes.GitHubToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := d.env.Client().Do(req)
	if err != nil {
		return pollspec.Response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return pollspec.Response{Status: resp.StatusCode, Header: resp.Header, Body: body, URL: u}, err
}

// TestNewETagWatchesPrime: a new github.pull.changed or github.notification.received source, polled by
// the broker's poll executor, reports none of the listing it starts on (doc 23: an etag source primes); a change
// after it is reported on the next poll, once, and an unchanged listing is a 304.
func TestNewETagWatchesPrime(t *testing.T) {
	m := loadManifest(t)
	repo := fakes.GitHubOrg + "/" + fakes.GitHubRepo
	for _, tc := range []struct {
		kind   string
		args   map[string]any
		change fakes.Change
		want   func(kit.Event) bool
	}{
		{github.KindPullChanged, map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubRepo},
			fakes.Change{Target: repo, Kind: fakes.ChangeUpdate, ID: "3", Data: map[string]any{"title": "Retry the uploader"}},
			func(e kit.Event) bool { return number(e) == fakes.GitHubPull }},
		{github.KindNotificationReceived, map[string]any{},
			fakes.Change{Target: repo, Kind: fakes.ChangeComment, ID: "1",
				Data: map[string]any{"body": "@" + fakes.GitHubLogin + " a look?", "author": "octocat"}},
			func(e kit.Event) bool { return e.Type == "notification.mentioned" }},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			env := fakes.Start(t)
			script := env.GitHub.Script
			w := m.Watches[tc.kind]
			cur, seen := pollspec.Start(w), pollspec.NewSeen(0)
			born := script.Clock().Now()
			poll := func() pollspec.Result {
				t.Helper()
				pl := pollspec.ForSpec(w)
				// Born: the broker records a new source's creation, and such a source primes.
				pl.Args, pl.Cursor, pl.Seen, pl.Now, pl.Born = tc.args, cur, seen, script.Clock().Now(), born
				res, err := pollspec.Run(t.Context(), primeDoer{env}, pl)
				if err != nil {
					t.Fatal(err)
				}
				cur = res.Cursor
				seen.Add(res.Items...)
				return res
			}
			if res := poll(); len(res.Pages) != 0 || len(res.Items) == 0 {
				t.Fatalf("the first poll of a new watch: %d pages, %d items primed; want none delivered, the listing primed",
					len(res.Pages), len(res.Items))
			}
			if res := poll(); !res.Unchanged {
				t.Fatalf("an idle re-poll: %+v, want a 304", res)
			}
			tc.change.At = script.Clock().Now().Add(10 * time.Second)
			script.At(tc.change)
			script.Advance(30 * time.Second)
			res := poll()
			if len(res.Pages) != 1 {
				t.Fatalf("the change after the watch: %d pages", len(res.Pages))
			}
			evs, err := kindOf(t, tc.kind).Normalize(nil, kit.RawPage{Status: http.StatusOK, Body: res.Pages[0]})
			if err != nil || len(evs) != 1 || !tc.want(evs[0]) {
				t.Fatalf("second poll: %+v %v, want one event of the change", evs, err)
			}
			if res := poll(); len(res.Pages) != 0 {
				t.Fatalf("a re-poll after the change reported %d pages", len(res.Pages))
			}
		})
	}
}
