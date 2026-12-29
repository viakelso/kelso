package telegram_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/telegram"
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
	for _, o := range telegram.Ops() {
		if o.Definition().ID == opID {
			op = o
		}
	}
	if op == nil || mo.Content == nil {
		t.Fatalf("no op %s or no content map", opID)
	}
	ctx := conformance.NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_x", Connector: telegram.ID}, nil, time.Unix(1767225600, 0))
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
	c := screen.Connection{ID: "con_x", Label: "x", Connector: telegram.ID, Mode: "enforce", Rules: []screen.DataRule{rule}}
	r := (&filter.Filter{}).Run(context.Background(), c, screen.Op{ID: opID, Version: 1, PrincipalKind: "agent"}, *mo.Content, out)
	return !strings.Contains(string(r.Response.JSON), text)
}

// TestDownloadConnectionScope: telegram.file.download has no chat target (the Bot API can't say which chat a file
// came from: binding connection), so its content has no chat partition. A rule for the connection or the op
// withholds the file's text; a rule scoped to a chat doesn't reach it, the screen's counterpart of the policy's
// connection-wide binding (the manifest's files comment says so).
func TestDownloadConnectionScope(t *testing.T) {
	in := `{"file_id":"BQADdoc","deliver":"inline"}`
	wide := screen.DataRule{Name: "files", Match: screen.Match{Op: []string{"telegram.file.*"}}, Action: screen.ActionWithhold, Unit: screen.UnitField}
	if !screenedDownload(t, "telegram.file.download", in, wide) {
		t.Error("a rule for the file ops didn't withhold the file's text")
	}
	chat := screen.DataRule{Name: "chat", Match: screen.Match{Scope: map[string]string{"chat_id": "-1001234567890"}},
		Action: screen.ActionWithhold, Unit: screen.UnitField}
	if screenedDownload(t, "telegram.file.download", in, chat) {
		t.Error("a chat-scoped rule withheld a file that names no chat: the test's premise changed")
	}
}
