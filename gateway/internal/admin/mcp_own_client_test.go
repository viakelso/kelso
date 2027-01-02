package admin_test

import (
	"encoding/base64"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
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
	m.MCP[0].Client, m.MCP[0].OneClient = manifest.MCPClientOwn, "one_app"
	m.Config = append(m.Config, manifest.ConfigField{Name: "one_app", Description: "One app for all.", Pattern: "yes", Optional: true})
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

	// A connection that states that its one client serves the servers too has no place for a second one and shows none.
	res, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{BrokerGroup: "default",
		Connector: "github", Label: "one", Config: &map[string]string{"one_app": manifest.OneClientStated}}})
	if err != nil {
		t.Fatal(err)
	}
	one := gen.Connection(res.(gen.CreateConnection201JSONResponse))
	if one.McpSignInSlot != nil || one.CredentialSlots == nil || slices.Contains(*one.CredentialSlots, "mcp") ||
		slices.Contains(*one.CredentialSlots, "mcp_app") || !slices.Contains(*one.CredentialSlots, "default") {
		t.Errorf("one client for everything: sign-in slot %v, slots %v", one.McpSignInSlot, one.CredentialSlots)
	}
	if one.Fence == nil || !slices.Contains(*one.Fence, m.MCP[0].URL) {
		t.Errorf("the places the sign-in goes to don't name the server: %v", one.Fence)
	}
	if got := w.get("work"); got.McpSignInSlot == nil || *got.McpSignInSlot != "mcp" || !slices.Contains(*got.CredentialSlots, "mcp_app") {
		t.Errorf("a connection without the statement: %v, %v", got.McpSignInSlot, got.CredentialSlots)
	}

	// A connection from before the connector had those places says so, and nothing asks the broker for them.
	if got := w.get("work"); got.UpdateFirst != nil {
		t.Errorf("an updated connection waits for an update: %+v", got.UpdateFirst)
	}
	id := w.get("work").Id
	w.broker.mu.Lock()
	rec := w.broker.records[id]
	rec.Slots = slices.DeleteFunc(slices.Clone(rec.Slots), func(s string) bool { return s == "mcp" || s == "mcp_app" })
	rec.Fence = maps.Clone(rec.Fence)
	delete(rec.Fence, "mcp")
	w.broker.records[id] = rec
	asked := len(w.broker.numbered)
	w.broker.mu.Unlock()
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	w.q(func(q *store.Queries) error {
		return routing.Reported(w.ctx, q, w.wsp, w.broker.brk, rec, obj, time.Now())
	})
	if got := w.get("work").UpdateFirst; got == nil || !got.Tools || !slices.Equal(got.Slots, []string{"mcp", "mcp_app"}) {
		t.Errorf("a connection from before: %+v", got)
	}
	_, err = w.admin.GetSealTarget(w.as(), gen.GetSealTargetRequestObject{Connection: "work", Params: gen.GetSealTargetParams{Slot: ptr("mcp_app")}})
	if !errors.As(err, &ke) || ke.Code != problem.Conflict || !strings.Contains(ke.Detail, "update the connector first") || !strings.Contains(ke.Detail, "kelso connections refresh work") {
		t.Errorf("a seal target for a slot it lacks: %v", err)
	}
	if n := len(w.broker.numbered); n != asked {
		t.Errorf("the broker was asked %d times", n-asked)
	}
}
