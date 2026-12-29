package fakes_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/manifest"
)

const glAPI = "https://" + fakes.HostGitLab + "/api/v4"

// The GitLab test manifest is the first-party manifest (it has no OAuth variant to repoint), decodes strictly,
// lints, and its account probe names the fake's account.
func TestGitLabManifest(t *testing.T) {
	b, err := fakes.ManifestJSON(fakes.ServiceGitLab)
	if err != nil {
		t.Fatal(err)
	}
	mf, err := manifests.Get(fakes.ServiceGitLab, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(b), bytes.TrimSpace(mf.JSON)) {
		t.Error("manifests/gitlab.json differs from api/manifests/gitlab/v1.json; copy it again")
	}
	m, err := fakes.Manifest(fakes.ServiceGitLab)
	if err != nil {
		t.Fatal(err)
	}
	if err := manifest.Lint(m); err != nil {
		t.Fatal(err)
	}
	c := newCaller(t)
	status, _, body := c.do(m.Account.Probe.Method, glAPI+m.Account.Probe.Path, fakes.GitLabToken, nil)
	var u map[string]any
	_ = json.Unmarshal(body, &u)
	if status != http.StatusOK || pointer(u, m.Account.ID[0]) != "7001" || pointer(u, m.Account.Label) != fakes.GitLabUsername {
		t.Errorf("probe %d %s", status, body)
	}
	if status, _, _ := c.do("GET", glAPI+"/user", fakes.GitLabToken+"x", nil); status != http.StatusUnauthorized {
		t.Errorf("a wrong token: %d", status)
	}
}

// The change script drives what a GitLab poll sees: a scripted issue shows in updated_after lists from its time on,
// a scripted comment shows in the project's events, and a deleted issue answers 404.
func TestGitLabScript(t *testing.T) {
	c := newCaller(t)
	gl := c.env.GitLab
	start := gl.Script.Clock().Now()
	since := url.QueryEscape(start.UTC().Format(time.RFC3339))
	at := start.Add(time.Minute)
	gl.Script.At(
		fakes.Change{At: at, Kind: fakes.ChangeCreate, Target: "42", ID: "50", Data: map[string]any{"type": "issue", "title": "Scripted"}},
		fakes.Change{At: at.Add(time.Second), Kind: fakes.ChangeComment, Target: "42", ID: "50", Data: map[string]any{"body": "hi", "author": "alice-dev"}},
	)
	list := func() []map[string]any {
		t.Helper()
		status, _, body := c.do("GET", glAPI+"/projects/42/issues?scope=all&order_by=updated_at&sort=asc&updated_after="+since, fakes.GitLabReadToken, nil)
		var out []map[string]any
		if status != http.StatusOK || json.Unmarshal(body, &out) != nil {
			t.Fatalf("list %d %s", status, body)
		}
		return out
	}
	if got := list(); len(got) != 0 {
		t.Fatalf("before the change: %v", got)
	}
	gl.Script.Advance(2 * time.Second)
	if got := list(); len(got) != 0 {
		t.Fatalf("a change applied early: %v", got)
	}
	gl.Script.Advance(time.Minute)
	got := list()
	if len(got) != 1 || got[0]["iid"] != float64(50) || got[0]["title"] != "Scripted" {
		t.Fatalf("after the change: %v", got)
	}
	_, _, body := c.do("GET", glAPI+"/projects/42/events?target_type=note&action=commented&sort=desc", fakes.GitLabReadToken, nil)
	if !strings.Contains(string(body), `"hi"`) || !strings.Contains(string(body), `"alice-dev"`) {
		t.Errorf("events %s", body)
	}
	gl.Script.At(fakes.Change{At: gl.Script.Clock().Now(), Kind: fakes.ChangeDelete, Target: "42", ID: "50", Data: map[string]any{"type": "issue"}})
	if status, _, _ := c.do("GET", glAPI+"/projects/42/issues/50", fakes.GitLabReadToken, nil); status != http.StatusNotFound {
		t.Errorf("deleted issue: %d", status)
	}
	// A read_api token can't write; the other account can't see the private project.
	if status, _, _ := c.do("PUT", glAPI+"/projects/42/issues/2", fakes.GitLabReadToken, map[string]any{"state_event": "close"}); status != http.StatusForbidden {
		t.Errorf("read_api write: %d", status)
	}
	if status, _, _ := c.do("GET", glAPI+"/projects/42", fakes.GitLabOtherToken, nil); status != http.StatusNotFound {
		t.Errorf("other account: %d", status)
	}
}

// The quick-action model: commands at the start of a line after carriage returns are deleted, any case, with their
// argument; fenced, inline-code, HTML and quote blocks are skipped; a longer word is not a command.
func TestGitLabQuickActions(t *testing.T) {
	for _, tt := range []struct {
		body, cmds, rest string
	}{
		{"/close", "close", ""},
		{"/CLOSE", "close", ""},
		{"Done.\r\n/label ~bug ~\"needs review\"", "label:~bug ~\"needs review\"", "Done."},
		{"Done.\r/close", "", "Done./close"},
		{"Done.\n  /close", "", "Done.\n  /close"},
		{"/closed", "", "/closed"},
		{"```\n/approve\n```", "", "```\n/approve\n```"},
		{">>>\n/merge\n>>>", "", ">>>\n/merge\n>>>"},
		{"a\n/merge\n/move group/other\nb", "merge,move:group/other", "a\nb"},
	} {
		cmds, rest := fakes.GitLabQuickActions(tt.body)
		var got []string
		for _, c := range cmds {
			if c.Arg != "" {
				got = append(got, c.Name+":"+c.Arg)
			} else {
				got = append(got, c.Name)
			}
		}
		if strings.Join(got, ",") != tt.cmds || rest != tt.rest {
			t.Errorf("%q: %v %q, want %s %q", tt.body, got, rest, tt.cmds, tt.rest)
		}
	}
}
