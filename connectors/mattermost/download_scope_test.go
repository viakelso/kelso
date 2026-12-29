package mattermost_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/mattermost"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// screenedDownload screens a download result of op on input with rule, as the gateway does: the result's target is
// the call's canonical targets from the op's own Describe (kit.FileResult.Target), and the screen uses
// the manifest's content map. It reports whether the file's text was withheld.
func screenedDownload(t *testing.T, opID, input string, rule screen.DataRule) bool {
	t.Helper()
	m := loadManifest(t)
	var mo manifest.Op
	for _, o := range m.Ops {
		if o.ID == opID {
			mo = o
		}
	}
	var op kit.AnyOp
	for _, o := range mattermost.Ops() {
		if o.Definition().ID == opID {
			op = o
		}
	}
	if op == nil || mo.Content == nil {
		t.Fatalf("no op %s or no content map", opID)
	}
	ctx := conformance.NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_x", Connector: mattermost.ID}, nil, time.Unix(1767225600, 0))
	d, err := op.Describe(ctx, json.RawMessage(input))
	if err != nil {
		t.Fatal(err)
	}
	const text = "Quarterly numbers, do not share"
	out, err := json.Marshal(kit.FileResult{File: kit.FileInfo{Name: "q3.txt"},
		Content: kit.FileContent{Deliver: kit.DeliverInline, Class: "text", Text: text}, Target: d.Targets})
	if err != nil {
		t.Fatal(err)
	}
	c := screen.Connection{ID: "con_x", Label: "x", Connector: mattermost.ID, Mode: "enforce", Rules: []screen.DataRule{rule}}
	r := (&filter.Filter{}).Run(context.Background(), c, screen.Op{ID: opID, Version: 1, PrincipalKind: "agent"}, *mo.Content, out)
	return !strings.Contains(string(r.Response.JSON), text)
}

// TestDownloadChannelScope: mattermost.file.download's content is in its channel's partition (scope: {channel:
// target.channel_id}), so a data rule scoped to that channel withholds the file's text and one scoped to another
// channel doesn't.
func TestDownloadChannelScope(t *testing.T) {
	const ch, other, file = "kelsochan00000000000000001", "kelsochan00000000000000002", "kelsofile00000000000000001"
	in := `{"channel_id":"` + ch + `","file_id":"` + file + `","deliver":"inline"}`
	rule := func(channel string) screen.DataRule {
		return screen.DataRule{Name: "ch", Match: screen.Match{Scope: map[string]string{"channel": channel}},
			Action: screen.ActionWithhold, Unit: screen.UnitField}
	}
	if !screenedDownload(t, "mattermost.file.download", in, rule(ch)) {
		t.Error("a rule scoped to the file's channel didn't withhold its text")
	}
	if screenedDownload(t, "mattermost.file.download", in, rule(other)) {
		t.Error("a rule scoped to another channel withheld the file's text")
	}
}
