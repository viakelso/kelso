package gitlab_test

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/kit"
)

// The manifest declares max_items as the connector applies it: a count from 1 up, default 20, a widening to change.
func TestSettingsManifest(t *testing.T) {
	conformance.CountSettings(t, gitlab.ID, gitlab.Major, loadManifest(t), map[string]string{"host": "gitlab.com"},
		map[string]int{"max_items": gitlab.DefaultMaxItems})
}

func names(n int) string {
	ls := make([]string, n)
	for i := range ls {
		ls[i] = "l" + strconv.Itoa(i)
	}
	b, _ := json.Marshal(ls)
	return string(b)
}

func ids(n int) string {
	ls := make([]string, n)
	for i := range ls {
		ls[i] = strconv.Itoa(i + 1)
	}
	return "[" + strings.Join(ls, ",") + "]"
}

// statuses is n job statuses (GitLab has nine; repeats count as GitLab reads them, one scope[] each).
func statuses(n int) string {
	ls := make([]string, n)
	for i := range ls {
		ls[i] = "failed"
	}
	b, _ := json.Marshal(ls)
	return string(b)
}

// max_items bounds the labels of a list filter and of a change (to add and to remove, each), the assignees of a
// write and the statuses of a job list's filter: 20 by default, any count the owner sets, refused before the preview and before any request; a stored value
// that isn't a count refuses the op.
func TestSettingMaxItems(t *testing.T) {
	m := loadManifest(t)
	ok := func(*kit.Prepared) *kit.Response { return jsonResp(200, `[]`) }
	cases := []struct {
		op    kit.AnyOp
		field string
		input func(n int) string
		write bool
	}{
		{gitlab.IssueList, "labels", func(n int) string { return `{"project":42,"labels":` + names(n) + `}` }, false},
		{gitlab.MRList, "labels", func(n int) string { return `{"project":42,"labels":` + names(n) + `}` }, false},
		{gitlab.IssueCreate, "labels", func(n int) string { return `{"project":42,"title":"x","labels":` + names(n) + `}` }, true},
		{gitlab.IssueCreate, "assignee_ids", func(n int) string { return `{"project":42,"title":"x","assignee_ids":` + ids(n) + `}` }, true},
		{gitlab.IssueLabelsUpdate, "add", func(n int) string { return `{"project":42,"iid":1,"add":` + names(n) + `}` }, true},
		{gitlab.MRLabelsUpdate, "remove", func(n int) string { return `{"project":42,"iid":1,"remove":` + names(n) + `}` }, true},
		{gitlab.IssueAssigneesUpdate, "assignee_ids", func(n int) string { return `{"project":42,"iid":1,"assignee_ids":` + ids(n) + `}` }, true},
		{gitlab.MRAssigneesUpdate, "assignee_ids", func(n int) string { return `{"project":42,"iid":1,"assignee_ids":` + ids(n) + `}` }, true},
		{gitlab.JobList, "status", func(n int) string { return `{"project":42,"pipeline":9001,"status":` + statuses(n) + `}` }, false},
	}
	for _, c := range cases {
		id := c.op.Definition().ID
		call := func(cfg map[string]string, n int) (*stubCtx, error) {
			ctx := newStub(t, m, id, ok)
			ctx.settings = cfg
			_, err := c.op.Invoke(ctx, json.RawMessage(c.input(n)))
			return ctx, err
		}
		var ce *kit.CallError
		refused := func(ctx *stubCtx, err error) bool {
			return errors.As(err, &ce) && ce.Code == problem.InvalidInput && strings.HasPrefix(ce.Reason, "input."+c.field+": at most ") && len(ctx.sent) == 0
		}
		if ctx, err := call(nil, 20); len(ctx.sent) == 0 {
			t.Errorf("%s: 20 by default not sent: %v", id, err)
		}
		if ctx, err := call(nil, 21); !refused(ctx, err) || ce.Reason != "input."+c.field+": at most 20 (the connection's max_items)" {
			t.Errorf("%s: 21 by default: %v", id, err)
		}
		if ctx, err := call(map[string]string{"max_items": "50"}, 50); len(ctx.sent) == 0 {
			t.Errorf("%s: 50 at max_items 50 not sent: %v", id, err)
		}
		if ctx, err := call(map[string]string{"max_items": "2"}, 3); !refused(ctx, err) {
			t.Errorf("%s: 3 at max_items 2: %v", id, err)
		}
		if ctx, err := call(map[string]string{"max_items": "0"}, 1); !conformance.CountRefused(err, "max_items") || len(ctx.sent) != 0 {
			t.Errorf("%s: a bad max_items: %v", id, err)
		}
		if c.write {
			if _, err := c.op.RenderPreview(newStub(t, m, id, ok), json.RawMessage(c.input(21))); !errors.As(err, &ce) || ce.Code != problem.InvalidInput || ce.Reason != "input."+c.field+": at most 20 (the connection's max_items)" {
				t.Errorf("%s: the preview of 21: %v", id, err)
			}
		}
	}
}
