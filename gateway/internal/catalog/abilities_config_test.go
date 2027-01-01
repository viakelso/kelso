package catalog

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// A connection's statement about one app selects both the reported app and that app's history permission.
func TestHistoryUsesTheConnectionsAppSlots(t *testing.T) {
	op := &regOp{mop: manifest.Op{LongRead: true, Routes: []manifest.Route{{Tool: &manifest.ToolRoute{Name: "history"}}}}, def: core.OpDef{TiedHistory: true}}
	e := &regEntry{manifest: manifest.Manifest{MCP: manifest.MCPServers{{Slot: "mcp", Client: manifest.MCPClientOwn, OneClient: "one_app"}}}, ops: []*regOp{op}}
	for _, one := range []bool{false, true} {
		for _, permit := range []bool{false, true} {
			conn := Connection{Ref: core.ConnectionRef{ID: "con_test"}, Config: map[string]string{}}
			if one {
				conn.Config["one_app"] = "yes"
			}
			own := appuse.Slot{Mode: appuse.Hosted, Occupied: true, Caller: appuse.CallerNamed, App: appuse.OwnApp, Entries: []appuse.SlotEntry{{Workspace: true}}, OwnHistories: permit}
			other := own
			other.App, other.OwnHistories = appuse.OtherApp, !permit
			slots := map[string]appuse.Slot{"default": other, "mcp": own}
			if one {
				slots["default"], slots["mcp"] = own, other
			}
			got := e.history(conn, grant.ConsumerPrograms, consents.Known{"con_test": slots})
			if !got.Possible || got.Permitted != permit || got.App != appuse.OwnApp {
				t.Errorf("one app %v, permitted %v: %+v", one, permit, got)
			}
		}
	}
}
