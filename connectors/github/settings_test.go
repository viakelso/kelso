package github_test

import (
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
)

// The manifest declares max_items as the connector applies it: a count from 1 up, default 20, a widening to change.
func TestSettingsManifest(t *testing.T) {
	conformance.CountSettings(t, github.ID, github.Major, loadManifest(t), nil, map[string]int{"max_items": github.DefaultMaxItems})
}

func labelsJSON(n int) string {
	ls := make([]string, n)
	for i := range ls {
		ls[i] = "l" + strconv.Itoa(i)
	}
	b, _ := json.Marshal(ls)
	return string(b)
}

// max_items bounds the labels of a list filter, a new issue and a label add: 20 by default, any count the owner
// sets, refused before the preview and before any request; a stored value that isn't a count refuses the op.
func TestSettingMaxItems(t *testing.T) {
	m := loadManifest(t)
	ok := func(*kit.Prepared) *kit.Response { return jsonResp(200, `[]`) }
	created := func(*kit.Prepared) *kit.Response {
		return jsonResp(201, `{"id":1,"number":1,"title":"t","state":"open","user":{"login":"a"},"repository_url":"https://api.github.com/repos/o/r"}`)
	}
	repo := `"owner":"o","name":"r"`
	cases := []struct {
		op     kit.AnyOp
		answer func(*kit.Prepared) *kit.Response
		input  func(n int) string
		write  bool
	}{
		{github.IssueList, ok, func(n int) string { return `{` + repo + `,"labels":` + labelsJSON(n) + `}` }, false},
		{github.IssueCreate, created, func(n int) string { return `{` + repo + `,"title":"t","labels":` + labelsJSON(n) + `}` }, true},
		{github.IssueLabelAdd, ok, func(n int) string { return `{` + repo + `,"number":1,"labels":` + labelsJSON(n) + `}` }, true},
	}
	for _, c := range cases {
		id := c.op.Definition().ID
		call := func(cfg map[string]string, n int) (*stubCtx, error) {
			ctx := newStub(t, m, id, c.answer)
			ctx.config = cfg
			_, err := c.op.Invoke(ctx, json.RawMessage(c.input(n)))
			return ctx, err
		}
		if _, err := call(nil, 20); err != nil {
			t.Errorf("%s: 20 labels by default: %v", id, err)
		}
		ctx, err := call(nil, 21)
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != problem.InvalidInput || ce.Reason != "input.labels: at most 20 (the connection's max_items)" || len(ctx.sent) != 0 {
			t.Errorf("%s: 21 labels by default: %v, sent %d", id, err, len(ctx.sent))
		}
		if _, err := call(map[string]string{"max_items": "50"}, 50); err != nil {
			t.Errorf("%s: 50 labels at max_items 50: %v", id, err)
		}
		if ctx, err := call(map[string]string{"max_items": "2"}, 3); !errors.As(err, &ce) || ce.Code != problem.InvalidInput || len(ctx.sent) != 0 {
			t.Errorf("%s: 3 labels at max_items 2: %v", id, err)
		}
		if ctx, err := call(map[string]string{"max_items": "0"}, 1); !conformance.CountRefused(err, "max_items") || len(ctx.sent) != 0 {
			t.Errorf("%s: a bad max_items: %v", id, err)
		}
		if !c.write {
			continue
		}
		ctx = newStub(t, m, id, c.answer)
		if _, err := c.op.RenderPreview(ctx, json.RawMessage(c.input(21))); !errors.As(err, &ce) || ce.Code != problem.InvalidInput || ce.Reason != "input.labels: at most 20 (the connection's max_items)" {
			t.Errorf("%s: the preview of 21 labels: %v", id, err)
		}
	}
}
