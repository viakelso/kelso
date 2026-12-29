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

// fakeDoer sends the poll executor's requests to the GitHub fake.
type fakeDoer struct{ env *fakes.Env }

func (d fakeDoer) Do(ctx context.Context, r pollspec.Request) (pollspec.Response, error) {
	u := r.URL
	if u == "" {
		u = "https://" + fakes.HostGitHubAPI + r.Path + "?" + r.Query
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, u, nil)
	if err != nil {
		return pollspec.Response{}, err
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

// TestNewIssueWatchSkipsHistory: a new github.issue.changed source's first poll, run by the broker's
// poll executor, reports no issue changed before the watch existed (doc 23, start_s), as the other ascending since
// kinds don't; a change after it is reported on the next poll.
func TestNewIssueWatchSkipsHistory(t *testing.T) {
	m := loadManifest(t)
	env := fakes.Start(t)
	script := env.GitHub.Script
	w := m.Watches[github.KindIssueChanged]
	args := map[string]any{"owner": fakes.GitHubOrg, "name": fakes.GitHubRepo}
	cur, seen := pollspec.Start(w), pollspec.NewSeen(0)
	poll := func() [][]byte {
		t.Helper()
		pl := pollspec.ForSpec(w)
		pl.Args, pl.Cursor, pl.Seen, pl.Now = args, cur, seen, script.Clock().Now()
		res, err := pollspec.Run(t.Context(), fakeDoer{env}, pl)
		if err != nil {
			t.Fatal(err)
		}
		cur = res.Cursor
		seen.Add(res.Items...)
		pollspec.PruneSeen(w, cur, seen)
		return res.Pages
	}
	script.Advance(time.Hour) // the fixtures are an hour old
	if pages := poll(); len(pages) != 0 {
		t.Fatalf("the first poll of a new watch reported the existing issues: %d pages", len(pages))
	}
	script.At(fakes.Change{At: script.Clock().Now().Add(10 * time.Second), Target: fakes.GitHubOrg + "/" + fakes.GitHubRepo,
		Kind: fakes.ChangeComment, ID: "1", Data: map[string]any{"body": "a comment after the watch"}})
	script.Advance(30 * time.Second)
	pages := poll()
	if len(pages) == 0 {
		t.Fatal("the comment after the watch was not reported")
	}
	evs, err := kindOf(t, github.KindIssueChanged).Normalize(nil, kit.RawPage{Status: http.StatusOK, Body: pages[0]})
	if err != nil || len(evs) != 1 || number(evs[0]) != 1 {
		t.Fatalf("second poll: %v %v, want one event for #1", evs, err)
	}
	if pages := poll(); len(pages) != 0 {
		t.Fatalf("an idle re-poll reported %d pages", len(pages))
	}
}
