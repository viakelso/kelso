package fakes_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/manifest"
)

// notionDo sends one request to the Notion fake with a token and, unless version is "", the version header.
func notionDo(t *testing.T, env *fakes.Env, method, path, token, version string, body string) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = bytes.NewReader([]byte(body))
	}
	req, err := http.NewRequestWithContext(t.Context(), method, "https://"+fakes.HostNotion+"/v1"+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if version != "" {
		req.Header.Set("Notion-Version", version)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// TestNotionManifest: the Notion test manifest is the first-party manifest (a token connector, nothing to repoint),
// decodes strictly and lints.
func TestNotionManifest(t *testing.T) {
	b, err := fakes.ManifestJSON(fakes.ServiceNotion)
	if err != nil {
		t.Fatal(err)
	}
	mf, err := manifests.Get(fakes.ServiceNotion, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(b), bytes.TrimSpace(mf.JSON)) {
		t.Error("manifests/notion.json differs from api/manifests/notion/v1.json; copy it again")
	}
	m, err := fakes.Manifest(fakes.ServiceNotion)
	if err != nil {
		t.Fatal(err)
	}
	if err := manifest.Check(m); err != nil {
		t.Fatal(err)
	}
	if m.Headers.Fixed["Notion-Version"] != fakes.NotionVersion {
		t.Errorf("the manifest fixes Notion-Version %q, the fake wants %q", m.Headers.Fixed["Notion-Version"], fakes.NotionVersion)
	}
}

// TestNotionFakeRefusals: the fake refuses as Notion does: no version header, a bad token, an empty start_cursor,
// a page not shared, and a write the token's capabilities don't cover.
func TestNotionFakeRefusals(t *testing.T) {
	env := fakes.Start(t)
	v := fakes.NotionVersion
	for _, tc := range []struct {
		name, method, path, token, version, body string
		status                                   int
		code                                     string
	}{
		{"no version", "GET", "/users/me", fakes.NotionToken, "", "", 400, "missing_version"},
		{"other version", "GET", "/users/me", fakes.NotionToken, "2021-05-13", "", 400, "missing_version"},
		{"bad token", "GET", "/users/me", fakes.GitHubToken, v, "", 401, "unauthorized"},
		{"empty cursor", "POST", "/search", fakes.NotionToken, v, `{"start_cursor":""}`, 400, "validation_error"},
		{"null cursor", "POST", "/search", fakes.NotionToken, v, `{"start_cursor":null}`, 400, "validation_error"},
		{"hidden page", "GET", "/pages/" + fakes.NotionHidden, fakes.NotionToken, v, "", 404, "object_not_found"},
		{"hidden database", "GET", "/databases/" + fakes.NotionDBHidden, fakes.NotionToken, v, "", 404, "object_not_found"},
		{"other workspace", "GET", "/pages/" + fakes.NotionTask1, fakes.NotionOtherToken, v, "", 404, "object_not_found"},
		{"read-only write", "POST", "/comments", fakes.NotionReadToken, v, `{"parent":{"page_id":"` + fakes.NotionTask1 + `"},"rich_text":[{"text":{"content":"x"}}]}`, 403, "restricted_resource"},
		{"bad id", "GET", "/pages/nope", fakes.NotionToken, v, "", 400, "validation_error"},
	} {
		status, body := notionDo(t, env, tc.method, tc.path, tc.token, tc.version, tc.body)
		if status != tc.status || body["code"] != tc.code || body["object"] != "error" {
			t.Errorf("%s: %d %v, want %d %s", tc.name, status, body, tc.status, tc.code)
		}
	}
	if status, body := notionDo(t, env, "GET", "/users/me", fakes.NotionToken, v, ""); status != 200 || body["id"] != fakes.NotionBotID || body["type"] != "bot" {
		t.Errorf("users/me: %d %v", status, body)
	}
}

// TestNotionScript: scripted changes show in the API with edit times kept to the minute; a comment moves no edit
// time, and a page moved to the trash leaves the search.
func TestNotionScript(t *testing.T) {
	env := fakes.Start(t)
	s := env.Notion.Script
	at := fakes.ScriptEpoch.Add(90 * time.Second)
	s.At(
		fakes.Change{At: at, Kind: fakes.ChangeCreate, Target: fakes.NotionDBTasks, ID: "k", Data: map[string]any{"title": "New", "status": "Done"}},
		fakes.Change{At: at.Add(time.Minute), Kind: fakes.ChangeComment, Target: fakes.NotionDBTasks, ID: "k", Data: map[string]any{"body": "hi"}},
		fakes.Change{At: at.Add(2 * time.Minute), Kind: fakes.ChangeDelete, Target: fakes.NotionDBTasks, ID: fakes.NotionTask2},
		fakes.Change{At: at, Kind: fakes.ChangeUpdate, Target: fakes.NotionDBOther, ID: fakes.NotionTask1, Data: map[string]any{"title": "ignored: another database"}},
	)
	s.Advance(5 * time.Minute)
	id, ok := env.Notion.NotionScripted("k")
	p, found := env.Notion.Page(id)
	if !ok || !found || p.Title != "New" || !p.Edited.Equal(fakes.ScriptEpoch.Add(time.Minute)) {
		t.Fatalf("created page %+v", p)
	}
	if len(env.Notion.Comments(id)) != 1 {
		t.Error("the scripted comment is missing")
	}
	if t1, _ := env.Notion.Page(fakes.NotionTask1); t1.Title != "Fix login" {
		t.Errorf("a change for another database applied: %q", t1.Title)
	}
	_, body := notionDo(t, env, "POST", "/search", fakes.NotionToken, fakes.NotionVersion, `{"filter":{"property":"object","value":"page"}}`)
	results, _ := body["results"].([]any)
	for _, r := range results {
		if r.(map[string]any)["id"] == fakes.NotionTask2 {
			t.Error("a page in the trash is in the search")
		}
	}
	if len(results) == 0 || results[0].(map[string]any)["id"] != id {
		t.Errorf("search is not newest first: %v", results)
	}
}
