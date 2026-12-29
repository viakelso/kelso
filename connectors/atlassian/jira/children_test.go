package jira_test

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/atlassian/jira"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// childStub is a kit.Ctx for atlassian.jira.issue.children.list that answers every request with one body, for answers the
// Jira fake can't give (an issue the JQL excludes). Each request is checked with kit.Prepare against the op's
// manifest entry, as the gateway's runtime does.
type childStub struct {
	context.Context
	conformance.TestSealer
	m    manifest.Manifest
	op   manifest.Op
	body string
	sent []*kit.Prepared
}

func newChildStub(t *testing.T, body string) *childStub {
	t.Helper()
	m := loadManifest(t)
	for _, o := range m.Ops {
		if o.ID == "atlassian.jira.issue.children.list" {
			return &childStub{Context: t.Context(), m: m, op: o, body: body}
		}
	}
	t.Fatal("no manifest op atlassian.jira.issue.children.list")
	return nil
}

func (c *childStub) Request(method, path string, opts ...kit.RequestOption) *kit.Request {
	return kit.NewRequest(method, path, opts...)
}

func (c *childStub) Connection() kit.Connection {
	return kit.Connection{ID: "con_stub", Label: "work", Connector: "jira", Config: map[string]string{"host": "acme" + jira.CloudSuffix}}
}

func (c *childStub) Do(req *kit.Request, out any) error {
	resp, err := c.DoRaw(req)
	if err != nil {
		return err
	}
	return kit.DecodeResponse(resp, out, time.Now())
}

func (c *childStub) DoRaw(req *kit.Request) (*kit.Response, error) {
	p, err := kit.Prepare(c.op, c.m.Headers, c.m.Limits, req)
	if err != nil {
		return nil, err
	}
	c.sent = append(c.sent, p)
	return &kit.Response{Status: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(c.body)}, nil
}

// TestChildrenWithheld: an issue Jira answers outside the asked project or parent is withheld (omitted), so the page
// is incomplete and carries no progress, and its text never passes.
func TestChildrenWithheld(t *testing.T) {
	issue := func(id, project, parent, summary, category string) string {
		return `{"id":"` + id + `","key":"K-` + id + `","fields":{"summary":"` + summary + `","project":{"id":"` + project +
			`"},"status":{"name":"S","statusCategory":{"key":"` + category + `"}},"labels":[],"parent":{"id":"` + parent + `","key":"K-` + parent + `"}}}`
	}
	ctx := newChildStub(t, `{"isLast":true,"issues":[`+issue("11", "100", "10", "kept", "done")+`,`+
		issue("12", "200", "10", "OTHER PROJECT", "done")+`,`+issue("13", "100", "99", "OTHER PARENT", "new")+`]}`)
	out, err := jira.IssueChildren.Invoke(ctx, []byte(`{"project":"100","issue":"10"}`))
	if err != nil {
		t.Fatal(err)
	}
	page := out.(jira.ChildPage)
	if len(page.Items) != 1 || page.Items[0].ID != "11" || page.Omitted != 2 || page.Complete ||
		!slices.Equal(page.Incomplete, kit.Incomplete{kit.IncompleteWithheld}) || page.Progress != nil {
		t.Errorf("page %+v", page)
	}

	ctx = newChildStub(t, `{"isLast":true,"issues":[`+issue("11", "100", "10", "a", "done")+`,`+issue("14", "100", "10", "b", "new")+`]}`)
	out, err = jira.IssueChildren.Invoke(ctx, []byte(`{"project":"100","issue":"10"}`))
	if p := out.(jira.ChildPage).Progress; err != nil || p == nil || *p != (jira.Progress{Total: 2, Completed: 1, PercentCompleted: 50}) {
		t.Errorf("progress %+v, %v", p, err)
	}
	if q := ctx.sent[0].RawQuery; !strings.Contains(q, "jql=project+%3D+100+AND+parent+%3D+10+ORDER+BY+created+ASC") {
		t.Errorf("jql: %s", q)
	}
}

// TestChildrenIDsOnly: the JQL is built from the two ids alone; a value that isn't a canonical numeric id is refused
// before any request, even when Run is called without the input schema.
func TestChildrenIDsOnly(t *testing.T) {
	for _, in := range []jira.IssueChildrenIn{
		{IssueRef: jira.IssueRef{ProjectRef: jira.ProjectRef{Project: "100 OR project = 7"}, Issue: "10"}},
		{IssueRef: jira.IssueRef{ProjectRef: jira.ProjectRef{Project: "100"}, Issue: "10) OR (parent = 11"}},
		{IssueRef: jira.IssueRef{ProjectRef: jira.ProjectRef{Project: "0100"}, Issue: "10"}},
		{IssueRef: jira.IssueRef{ProjectRef: jira.ProjectRef{Project: "100"}, Issue: ""}},
	} {
		ctx := newChildStub(t, `{"isLast":true,"issues":[]}`)
		if _, err := jira.IssueChildren.Run(ctx, in); err == nil || len(ctx.sent) != 0 {
			t.Errorf("%+v: err %v, %d requests", in, err, len(ctx.sent))
		}
	}
}
