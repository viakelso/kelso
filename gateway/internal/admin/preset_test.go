package admin

import (
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// A new connection asks for nothing that its service doesn't have, or its page would name it as not open yet.
func TestPresetCeilingAsksForWhatTheServiceHas(t *testing.T) {
	const deny, allow = brokerlocal.TierDeny, brokerlocal.TierAllow
	for id, want := range map[string]struct{ raw, mcp string }{
		"mail":   {deny, deny},
		"gitlab": {allow, deny},
		"linear": {allow, allow}, // raw requests only as GraphQL
		"github": {allow, allow},
	} {
		mf, err := manifests.Get(id, 1)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := manifest.Decode(mf.JSON)
		if err != nil {
			t.Fatal(err)
		}
		m := &decoded
		c := presetCeiling("", m)
		if c.Access != brokerlocal.AccessReadWrite || c.Files != allow || c.Raw != want.raw || c.MCP != want.mcp {
			t.Errorf("%s: %+v", id, c)
		}
		m.Ops = nil
		if c = presetCeiling("", m); c.Files != "" {
			t.Errorf("%s without uploads: %+v", id, c)
		}
		if c = presetCeiling("read-only", m); c.Access != brokerlocal.AccessRead || c.Raw != deny || c.MCP != deny {
			t.Errorf("%s, read-only: %+v", id, c)
		}
	}
}
