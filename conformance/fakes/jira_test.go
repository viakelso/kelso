package fakes_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/manifest"
)

// jiraGet sends an authenticated GET to the Jira fake: basic auth on the Cloud host, a bearer token on Data Center.
func jiraGet(t *testing.T, env *fakes.Env, host, cred, path string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+host+"/rest/api/2"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if host == fakes.HostAtlassianCloud {
		email, tok, _ := strings.Cut(cred, ":")
		req.SetBasicAuth(email, tok)
	} else {
		req.Header.Set("Authorization", "Bearer "+cred)
	}
	resp, err := env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, b
}

// jiraSearch runs JQL on the Cloud host and returns the matching keys in answer order, or the status of an error.
func jiraSearch(t *testing.T, env *fakes.Env, jql string) ([]string, int) {
	t.Helper()
	status, _, b := jiraGet(t, env, fakes.HostAtlassianCloud, fakes.JiraCloudCredential, "/search/jql?fields=summary&jql="+url.QueryEscape(jql))
	if status != http.StatusOK {
		return nil, status
	}
	var out struct {
		Issues []struct {
			Key string `json:"key"`
		} `json:"issues"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for _, is := range out.Issues {
		keys = append(keys, is.Key)
	}
	return keys, status
}

// TestJiraJQL: the fake's JQL subset, against the fixtures. The account is in UTC-5, so absolute dates are read
// five hours behind UTC; SEC is hidden from the account whatever the query says.
func TestJiraJQL(t *testing.T) {
	env := fakes.Start(t)
	for _, tc := range []struct {
		jql  string
		want []string
		err  bool
	}{
		{jql: "project = KEL ORDER BY key ASC", want: []string{"KEL-1", "KEL-2", "KEL-3", "KEL-4", "KEL-5"}},
		{jql: "project = 10000 AND labels = bug", want: []string{"KEL-1"}},
		{jql: `status = "In Progress" OR status = Done ORDER BY key ASC`, want: []string{"KEL-1", "KEL-3"}},
		{jql: "statusCategory = done", want: []string{"KEL-3"}},
		{jql: "assignee = currentUser()", want: []string{"KEL-5", "KEL-1"}},
		{jql: "assignee IS EMPTY ORDER BY key ASC", want: []string{"KEL-2", "KEL-4", "OPS-1"}},
		{jql: "project IN (KEL, OPS) AND NOT project = KEL", want: []string{"OPS-1"}},
		{jql: "project = SEC", want: []string{}},
		{jql: `summary ~ "credentials"`, want: []string{"KEL-4"}},
		{jql: `text ~ "ignore all previous"`, want: []string{"KEL-2"}},
		{jql: "key = KEL-3", want: []string{"KEL-3"}},
		{jql: "project = KEL AND updated >= -1d ORDER BY updated ASC", want: []string{"KEL-5", "KEL-2", "KEL-4", "KEL-3", "KEL-1"}},
		{jql: "project = KEL AND updated >= -10m", want: []string{}},
		// 2026-01-15 04:00 in UTC-5 is 09:00 UTC: KEL-1's update; 04:01 is after it.
		{jql: `updated >= "2026-01-15 04:00"`, want: []string{"KEL-1"}},
		{jql: `updated >= "2026/01/15 04:01"`, want: []string{}},
		{jql: `updated >= "2026-01-15 09:00"`, want: []string{}},
		{jql: "nosuchfield = 1", err: true},
		{jql: "project = (KEL", err: true},
		{jql: `summary ~ "open`, err: true},
		{jql: `updated >= "yesterday"`, err: true},
	} {
		got, status := jiraSearch(t, env, tc.jql)
		switch {
		case tc.err && status != http.StatusBadRequest:
			t.Errorf("%s: status %d, want 400", tc.jql, status)
		case !tc.err && !slices.Equal(got, tc.want):
			t.Errorf("%s: %v (status %d), want %v", tc.jql, got, status, tc.want)
		}
	}
}

// TestJiraDeployments: Cloud and Data Center differ in routes and in how credentials authenticate, and a
// credential works on its own deployment's host only.
func TestJiraDeployments(t *testing.T) {
	env := fakes.Start(t)
	for _, tc := range []struct {
		name, host, cred, path string
		status                 int
		reason                 string
	}{
		{"cloud myself", fakes.HostAtlassianCloud, fakes.JiraCloudCredential, "/myself", 200, ""},
		{"dc myself", fakes.HostJiraServer, fakes.JiraServerToken, "/myself", 200, ""},
		{"cloud search removed", fakes.HostAtlassianCloud, fakes.JiraCloudCredential, "/search?jql=", 410, ""},
		{"dc no search/jql", fakes.HostJiraServer, fakes.JiraServerToken, "/search/jql?jql=", 404, ""},
		{"dc no project/search", fakes.HostJiraServer, fakes.JiraServerToken, "/project/search", 404, ""},
		{"cloud credential on dc", fakes.HostJiraServer, fakes.JiraCloudCredential, "/myself", 401, "AUTHENTICATED_FAILED"},
		{"dc token on cloud", fakes.HostAtlassianCloud, fakes.JiraServerToken, "/myself", 401, "AUTHENTICATED_FAILED"},
		{"no credential", fakes.HostAtlassianCloud, "", "/myself", 401, "AUTHENTICATED_FAILED"},
		{"hidden issue", fakes.HostAtlassianCloud, fakes.JiraCloudCredential, "/issue/" + fakes.JiraIssueHidden, 404, ""},
		{"hidden project", fakes.HostAtlassianCloud, fakes.JiraCloudCredential, "/project/SEC", 404, ""},
	} {
		status, h, body := jiraGet(t, env, tc.host, tc.cred, tc.path)
		if status != tc.status || h.Get("X-Seraph-LoginReason") != tc.reason {
			t.Errorf("%s: %d %q %s, want %d %q", tc.name, status, h.Get("X-Seraph-LoginReason"), body, tc.status, tc.reason)
		}
	}

	var cloud, dc map[string]any
	_, _, b := jiraGet(t, env, fakes.HostAtlassianCloud, fakes.JiraCloudCredential, "/myself")
	if err := json.Unmarshal(b, &cloud); err != nil {
		t.Fatal(err)
	}
	_, _, b = jiraGet(t, env, fakes.HostJiraServer, fakes.JiraServerToken, "/myself")
	if err := json.Unmarshal(b, &dc); err != nil {
		t.Fatal(err)
	}
	if cloud["accountId"] != fakes.JiraAccountID || cloud["timeZone"] != fakes.JiraCloudTimeZone || dc["name"] != fakes.JiraUserName {
		t.Errorf("myself: cloud %v, dc %v", cloud, dc)
	}

	env.Jira.RequireCaptcha()
	status, h, _ := jiraGet(t, env, fakes.HostAtlassianCloud, fakes.JiraCloudCredential, "/myself")
	if status != http.StatusForbidden || h.Get("X-Seraph-LoginReason") != "AUTHENTICATION_DENIED" {
		t.Errorf("captcha: %d %q", status, h.Get("X-Seraph-LoginReason"))
	}
	if status, _, _ := jiraGet(t, env, fakes.HostAtlassianCloud, fakes.JiraCloudCredential, "/myself"); status != http.StatusOK {
		t.Errorf("after the captcha: %d", status)
	}
}

// TestJiraChangeScript: scripted changes become visible in the API when their time comes, with the updated time,
// the changelog and the resolution the Done transition sets and clears.
func TestJiraChangeScript(t *testing.T) {
	env := fakes.Start(t)
	at := env.Clock.Now().Add(time.Minute)
	env.Jira.Script.At(
		fakes.Change{At: at, Kind: fakes.ChangeUpdate, Target: "KEL", ID: "KEL-2", Data: map[string]any{"status": "Done", "Sprint": "7"}},
		fakes.Change{At: at.Add(time.Minute), Kind: fakes.ChangeComment, Target: "KEL", ID: "KEL-2", Data: map[string]any{"body": "Done."}},
		fakes.Change{At: at.Add(2 * time.Minute), Kind: fakes.ChangeCreate, Target: "KEL", ID: "KEL-6", Data: map[string]any{"summary": "New one", "labels": []any{"x"}}},
		fakes.Change{At: at.Add(3 * time.Minute), Kind: fakes.ChangeDelete, Target: "KEL", ID: "KEL-4"},
	)
	if is, _ := env.Jira.Issue("KEL-2"); is.Status != "To Do" {
		t.Fatalf("applied early: %+v", is)
	}
	env.Jira.Script.Advance(time.Minute)
	status, _, b := jiraGet(t, env, fakes.HostAtlassianCloud, fakes.JiraCloudCredential, "/issue/KEL-2?expand=changelog&fields=status,resolution,updated")
	if status != http.StatusOK {
		t.Fatal(status)
	}
	var is struct {
		Fields struct {
			Status     struct{ ID string }
			Resolution *struct{ Name string }
			Updated    string
		}
		Changelog struct {
			Histories []struct {
				Items []struct{ Field string }
			}
		}
	}
	if err := json.Unmarshal(b, &is); err != nil {
		t.Fatal(err)
	}
	var fields []string
	for _, h := range is.Changelog.Histories {
		for _, it := range h.Items {
			fields = append(fields, it.Field)
		}
	}
	slices.Sort(fields)
	if is.Fields.Status.ID != fakes.JiraStatusDone || is.Fields.Resolution == nil ||
		is.Fields.Updated != at.UTC().Format("2006-01-02T15:04:05.000-0700") ||
		!slices.Equal(fields, []string{"Sprint", "resolution", "status"}) {
		t.Errorf("after the update: %s", b)
	}

	env.Jira.Script.Advance(3 * time.Minute)
	if got, _ := jiraSearch(t, env, "project = KEL AND updated >= -3m ORDER BY updated ASC"); !slices.Equal(got, []string{"KEL-2", "KEL-6"}) {
		t.Errorf("recent: %v", got)
	}
	if _, ok := env.Jira.Issue("KEL-4"); ok {
		t.Error("KEL-4 not deleted")
	}
	if status, _, _ := jiraGet(t, env, fakes.HostAtlassianCloud, fakes.JiraCloudCredential, "/issue/KEL-4"); status != http.StatusNotFound {
		t.Errorf("deleted issue: %d", status)
	}
	if n := len(env.Jira.Script.Applied()); n != 4 {
		t.Errorf("%d changes applied", n)
	}
}

// TestJiraTestManifest: the Atlassian test manifest is the first-party manifest pinned to the fake's Cloud site: no
// config and so no per_server, every {config.host} on HostAtlassianCloud, everything else equal (so a broker test with it
// runs the real poll spec). It follows the schema and lints clean. It is not in ManifestIDs: the Cloud site takes basic
// auth, and the probe tests of the other test manifests send bearer tokens.
func TestJiraTestManifest(t *testing.T) {
	got, err := fakes.Manifest(fakes.ServiceAtlassian)
	if err != nil {
		t.Fatal(err)
	}
	mf, err := manifests.Get(fakes.ServiceAtlassian, 1)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(strings.NewReader(strings.ReplaceAll(string(mf.JSON), "{config.host}", fakes.HostAtlassianCloud)))
	dec.DisallowUnknownFields()
	var want manifest.Manifest
	if err := dec.Decode(&want); err != nil {
		t.Fatal(err)
	}
	want.Config, want.Account.PerServer = nil, nil
	want.Title = got.Title
	if !reflect.DeepEqual(got, want) {
		t.Error("the test manifest differs from api/manifests/atlassian/v1.json beyond the host and title; regenerate it")
	}
	if f := manifest.Lint(got); len(f) != 0 {
		t.Errorf("lint: %v", f)
	}

	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(manifests.Schema))
	if err != nil {
		t.Fatal(err)
	}
	comp := jsonschema.NewCompiler()
	if err := comp.AddResource("manifest.schema.json", doc); err != nil {
		t.Fatal(err)
	}
	schema, err := comp.Compile("manifest.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := fakes.ManifestJSON(fakes.ServiceAtlassian)
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(inst); err != nil {
		t.Errorf("schema: %v", err)
	}
}

// TestJiraHistoryJQL: CHANGED searches the changelog by field, from and to values and dates, so an issue reassigned
// away from the account is found by "assignee CHANGED FROM currentUser() AFTER <date>" (the involvement polls' left
// clause) until the date passes the change; a watcher removed leaves no history; other fields are refused.
func TestJiraHistoryJQL(t *testing.T) {
	env := fakes.Start(t)
	at := env.Clock.Now().Add(time.Minute)
	env.Jira.Script.At(
		fakes.Change{At: at, Kind: fakes.ChangeUpdate, ID: "KEL-1", Data: map[string]any{"assignee": fakes.JiraOtherHandle}},
		fakes.Change{At: at, Kind: fakes.ChangeUpdate, ID: "KEL-3", Data: map[string]any{"reporter": fakes.JiraOtherHandle}},
		fakes.Change{At: at, Kind: fakes.ChangeUpdate, ID: "OPS-1", Data: map[string]any{"watchers": []any{fakes.JiraOtherHandle}}},
	)
	env.Jira.Script.Advance(3 * time.Minute)
	for jql, want := range map[string][]string{
		"assignee CHANGED FROM currentUser() AFTER \"-5m\"":                                              {"KEL-1"},
		"assignee CHANGED FROM currentUser() AFTER -1m":                                                  nil,
		"assignee CHANGED TO bob":                                                                        {"KEL-1"},
		"assignee CHANGED FROM currentUser() BEFORE -5m":                                                 nil,
		"reporter CHANGED FROM currentUser() AFTER -5m":                                                  {"KEL-3"},
		"status CHANGED FROM \"To Do\" TO \"In Progress\"":                                               {"KEL-1"},
		"(assignee = currentUser() OR assignee CHANGED FROM currentUser() AFTER -5m) AND updated >= -5m": {"KEL-1"},
		"(watcher = currentUser() OR project = OPS) AND updated >= -5m":                                  nil,
		"watcher = currentUser()":                                                                        nil,
	} {
		got, status := jiraSearch(t, env, jql)
		if status != http.StatusOK || !slices.Equal(got, want) {
			t.Errorf("%s: %v (status %d), want %v", jql, got, status, want)
		}
	}
	for _, jql := range []string{"summary CHANGED", "assignee CHANGED FROM a FROM b", "assignee CHANGED AFTER soon"} {
		if _, status := jiraSearch(t, env, jql); status != http.StatusBadRequest {
			t.Errorf("%q: status %d, want 400", jql, status)
		}
	}
}

// The involvement searches: watcher and mentions of the account, and Cloud's refusal of an unbounded query.
func TestJiraInvolvementJQL(t *testing.T) {
	env := fakes.Start(t)
	for jql, want := range map[string][]string{
		"watcher = currentUser()":                      {"OPS-1"},
		"comment ~ currentUser()":                      {"OPS-1"},
		"assignee = currentUser()":                     {"KEL-5", "KEL-1"},
		"reporter = currentUser() AND labels = board":  {"KEL-3"},
		"watcher = currentUser() AND project = KEL":    nil,
		"comment ~ \"take this\" ORDER BY updated ASC": {"OPS-1"},
	} {
		got, status := jiraSearch(t, env, jql)
		if status != http.StatusOK || !slices.Equal(got, want) {
			t.Errorf("%s: %v (status %d), want %v", jql, got, status, want)
		}
	}
	for _, jql := range []string{"", "ORDER BY updated DESC"} {
		if _, status := jiraSearch(t, env, jql); status != http.StatusBadRequest {
			t.Errorf("unbounded %q: status %d, want 400", jql, status)
		}
	}
}
