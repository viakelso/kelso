package pipeline_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	cfakes "viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/linear"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/taint"
	"viakelso.com/kelso/pkg/issued"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen/filter"
)

// longCursorPad lengthens every service cursor the fakes answer with to the length the real services use (a Jira
// nextPageToken is past 300 characters, Linear's and Gmail's past 100): the fakes' own cursors are a few characters,
// so a sealed cursor around them stays under the 64 characters past which an unmapped string counts as free text.
var longCursorPad = "Kq" + strings.Repeat("0123456789abcdefABCDEF-_", 12)

var serviceCursorKey = regexp.MustCompile(`"(nextPageToken|endCursor|next_cursor)"\s*:\s*"([^"]+)"`)

// TestSecondPageThroughTheCall reads a second page of each op whose cursor carries state: page 1 through the whole call
// (the connector's real op code, the runtime's sealing under the versioned cursor key, the content filter, the
// injection layer and the delimiters with nobody trusted), next taken from the output as the CLI prints it (indented
// JSON, read back by `jq -r .next`), and page 2 with that cursor and the same arguments. The service must see its own
// long cursor back on page 2.
func TestSecondPageThroughTheCall(t *testing.T) {
	gmailAuth := "Bearer " + cfakes.GmailToken
	cases := []struct {
		op, connector string
		con           func(*catalog.Connection)
		auth          string
		input         map[string]any
	}{
		{op: "linear.issue.list", connector: "linear", auth: "Bearer " + cfakes.LinearToken, input: map[string]any{"limit": 1, "team": "ENG"}},
		{op: "linear.notification.list", connector: "linear", auth: "Bearer " + cfakes.LinearToken, input: map[string]any{"limit": 1}},
		{op: "atlassian.jira.issue.search", connector: "atlassian", con: func(c *catalog.Connection) {
			c.Config = map[string]string{"host": cfakes.HostAtlassianCloud}
		}, auth: "Basic " + base64.StdEncoding.EncodeToString([]byte(cfakes.JiraCloudCredential)),
			input: map[string]any{"limit": 1, "jql": "status != Done"}},
		{op: "google.message.list", connector: "google", con: func(c *catalog.Connection) {
			c.AccountID = strings.ToLower(cfakes.GmailAddress)
		}, auth: gmailAuth, input: map[string]any{"limit": 1}},
		{op: "notion.page.search", connector: "notion", auth: "Bearer " + cfakes.NotionToken, input: map[string]any{"limit": 1}},
		{op: "slack.message.list", connector: "slack", auth: "Bearer " + cfakes.SlackUserToken,
			input: map[string]any{"limit": 1, "channel": cfakes.SlackGeneral}},
		{op: "slack.user.list", connector: "slack", auth: "Bearer " + cfakes.SlackUserToken, input: map[string]any{"limit": 1}},
	}
	connectors := map[string]kit.Connector{"linear": linear.Connector(), "atlassian": atlassian.Connector(),
		"google": google.Connector(), "notion": notion.Connector(), "slack": slack.Connector()}
	for _, c := range cases {
		t.Run(c.op, func(t *testing.T) {
			conn := connectors[c.connector]
			mf, err := manifests.Get(conn.ID, conn.Major)
			if err != nil {
				t.Fatal(err)
			}
			m, err := manifest.Decode(mf.JSON)
			if err != nil {
				t.Fatal(err)
			}
			m.ProviderRules = nil // a service's rule begins on a day; this test holds on any
			reg, err := catalog.NewRegistry(catalog.Source{Connector: conn, Manifest: m, Digest: mf.Digest})
			if err != nil {
				t.Fatal(err)
			}
			w := newWorldReg(t, c.connector, c.con, reg)
			env := cfakes.Start(t)
			upstream := fakeBroker(env, c.auth)
			var long []string // the lengthened service cursors answered so far
			var echoed int    // requests that carried one back
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				h := req.Exec.GetHttp()
				if strings.Contains(h.GetUrl(), longCursorPad) || bytes.Contains(req.Body, []byte(longCursorPad)) {
					echoed++
				}
				u, err := url.Parse(h.GetUrl())
				if err != nil {
					t.Fatal(err)
				}
				u.RawQuery = strings.ReplaceAll(u.RawQuery, longCursorPad, "")
				h.Url = u.String()
				if m.Headers != nil { // as the broker: the manifest's fixed headers (Notion-Version)
					for name, v := range m.Headers.Fixed {
						h.Headers = append(h.Headers, &brokerv1.Header{Name: name, Value: v})
					}
				}
				req.Body = bytes.ReplaceAll(req.Body, []byte(longCursorPad), nil)
				res, err := upstream(req)
				if err != nil {
					return res, err
				}
				res.Body = serviceCursorKey.ReplaceAllFunc(res.Body, func(b []byte) []byte {
					sub := serviceCursorKey.FindSubmatch(b)
					v := string(sub[2]) + longCursorPad
					long = append(long, v)
					return []byte(`"` + string(sub[1]) + `":"` + v + `"`)
				})
				if res.Result.GetHttp().GetStatus() >= 400 {
					t.Logf("%s %s %s -> %d %s", h.GetMethod(), h.GetUrl(), req.Body, res.Result.GetHttp().GetStatus(), res.Body)
				}
				res.Result.Http.BodySize = uint64(len(res.Body))
				return res, nil
			}
			p, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: w.cat, Runtime: w.rt, Planner: w.rt, Policy: w.policy,
				Approvals: w.approvals, Filter: &taint.Filter{Inner: filter.New()}, Delimiter: taint.Delimiter{},
				FieldMaps: w.cat, Audit: w.audit, Results: w.results,
				Tx: func(ctx context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) }})
			if err != nil {
				t.Fatal(err)
			}
			call := func(in map[string]any) pipeline.CallResponse {
				t.Helper()
				b, _ := json.Marshal(in)
				resp, err := p.Call(context.Background(), pipeline.CallRequest{Principal: w.principal(),
					Connection: "work-github", Op: c.op, Input: b})
				if err != nil || resp.Status != pipeline.StatusOK {
					t.Fatalf("%s %s: %s %v", c.op, b, resp.Status, err)
				}
				return resp
			}
			resp := call(c.input)
			if len(long) == 0 {
				t.Fatalf("the service answered no cursor on page 1: the fixture has a single page for %v", c.input)
			}
			next := nextAsTheCLIPrintsIt(t, resp.Output)
			if !issued.Cursor(next) || len(next) < filter.UnmappedMinRunes {
				t.Fatalf("next = %q, want a sealed cursor past %d characters", next, filter.UnmappedMinRunes)
			}
			in := map[string]any{}
			for k, v := range c.input {
				in[k] = v
			}
			in["cursor"] = next
			call(in)
			if echoed == 0 {
				t.Fatalf("page 2 didn't send the service's cursor back")
			}
		})
	}
}

// nextAsTheCLIPrintsIt is a page's next as `kelso call … | jq -r .next` reads it: the output decoded and printed as
// indented JSON (cli/internal/output), then decoded again.
func nextAsTheCLIPrintsIt(t *testing.T, out json.RawMessage) string {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(out))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	var page struct {
		Next string `json:"next"`
	}
	if err := json.Unmarshal(buf.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	return page.Next
}
