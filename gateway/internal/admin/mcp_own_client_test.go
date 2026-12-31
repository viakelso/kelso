package admin_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/manifest"
)

// A connection whose MCP servers have a client and a sign-in of their own: neither says anything of the connection's own
// credential. A sign-in there that turned the health to ok would hide that every other call fails.
func TestAnMCPClientOfItsOwnLeavesTheConnectionAlone(t *testing.T) {
	const probe = "https://api.github.com/user"
	c := github.Connector()
	mf, err := manifests.Get(c.ID, c.Major)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	m.MCP[0].Client = manifest.MCPClientOwn
	m.Account.Probe, m.Account.Alt = manifest.Probe{Method: "GET", URL: probe}, nil
	m.Fence["mcp"] = []string{m.MCP[0].URL, probe}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: c, Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldWith(t, func(cfg *admin.Config) { cfg.Registry = reg })
	w.create("work", gen.ShortcutReadOnly, nil)
	put := func(slot string) {
		t.Helper()
		if _, err := w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work",
			Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: string(w.broker.brk), Op: gen.Put, Slot: slot,
				Sealed: base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16)), Number: testNumber}}); err != nil {
			t.Fatalf("%s: %v", slot, err)
		}
	}
	refuse := func(code string) {
		w.broker.mu.Lock()
		w.broker.checkRefusal = code
		w.broker.mu.Unlock()
	}
	check := func(slot *string) gen.CheckConnection200JSONResponse {
		t.Helper()
		res, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: "work",
			Body: &gen.CheckConnectionJSONRequestBody{Slot: slot}})
		if err != nil {
			t.Fatal(err)
		}
		return res.(gen.CheckConnection200JSONResponse)
	}
	put("default")
	refuse(grant.RefusalChangeRequired)
	w.clock.Advance(admin.CheckInterval)
	check(nil)
	if h := w.get("work").Health; h != gen.ConnectionHealthFailing {
		t.Fatalf("the connection's own credential was refused: %s", h)
	}
	refuse("")
	put("mcp_app")
	put("mcp")
	if got := w.get("work"); got.Health != gen.ConnectionHealthFailing {
		t.Errorf("after the MCP servers' sign-in: %s", got.Health)
	} else if got.AppClientId != nil {
		t.Errorf("the MCP servers' client is shown as the connection's: %s", *got.AppClientId)
	}
	if r := check(ptr("mcp")); r.SlotCheck == nil || r.SlotCheck.State != gen.ConnectionSlotCheckStateAccepted {
		t.Errorf("the check of the sign-in: %+v", r.SlotCheck)
	}
	if h := w.get("work").Health; h != gen.ConnectionHealthFailing {
		t.Errorf("after the check of the MCP servers' sign-in: %s", h)
	}
	if _, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: "work",
		Body: &gen.CheckConnectionJSONRequestBody{Slot: ptr("mcp_app")}}); err == nil {
		t.Error("the client's secret was checked: nothing can probe it")
	}
	// The host's commands for a connection without an account name the second client's own slots.
	w.broker.mu.Lock()
	w.broker.opened = true
	w.broker.mu.Unlock()
	_, err = w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work",
		Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: string(w.broker.brk), Op: gen.Put, Slot: "mcp_app",
			Sealed: base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16)), Number: testNumber}})
	var ke *kelso.Error
	if !errors.As(err, &ke) || !strings.Contains(ke.Detail, "--slot mcp_app --client-id CLIENT_ID, then") ||
		!strings.Contains(ke.Detail, " --slot mcp.") {
		t.Errorf("on the host: %v", err)
	}
}
