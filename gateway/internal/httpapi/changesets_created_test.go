package httpapi_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/policy"
)

// newCreatedWorld is a world over the real policy store, where no connection exists yet, and a set that sets the rules
// of a connection and creates it.
func newCreatedWorld(t *testing.T) (c *csWorld, ps *policy.Store, adm *renameAdmin, set []map[string]any) {
	adm = &renameAdmin{id: "con_" + strings.Repeat("a", 26), label: "work"}
	c = newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
		ps = policy.NewStore(policy.StoreConfig{WithWorkspace: c.st.WithWorkspace, Clock: c.clock, Log: slog.New(slog.DiscardHandler)})
		adm.c, cfg.Admin, cfg.PolicyStore, cfg.Names, cfg.ChangeSetPolicy = c, adm, ps, ps, ps
	})
	ctx := context.Background()
	v, err := ps.Create(ctx, c.wsp, c.owner, "version: 1\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ps.Activate(ctx, c.wsp, v.Version, c.owner, "", true); err != nil {
		t.Fatal(err)
	}
	return c, ps, adm, []map[string]any{
		item("POST", "/v1/admin/policies", map[string]any{"source": "version: 1\nconnections: { github@gh: { shortcut: read-only } }\n"}),
		item("POST", "/v1/admin/connections", map[string]any{"connector": "github", "label": "gh", "broker_group": testGroup}),
	}
}

// A set creates a connection and sets its rules: the policy, stored first, holds the id that the connection then gets.
// With another id the connection would run without the rules the person confirmed.
func TestChangeSetSetsRulesForTheConnectionItCreates(t *testing.T) {
	c, ps, adm, set := newCreatedWorld(t)
	v := c.proposed(c.agentP(c.agent), set...)
	id, _ := (*v.Items[1].Body)["connection_id"].(string)
	source, _ := (*v.Items[0].Body)["source"].(string)
	if !strings.HasPrefix(id, "con_") || !strings.Contains(source, id) || strings.Contains(source, "github@gh") {
		t.Fatalf("the connection gets the id %q, the policy is %q", id, source)
	}
	shown, _ := json.Marshal(v.Items[0].Diff)
	if !strings.Contains(string(shown), "github@gh") || strings.Contains(string(shown), id) {
		t.Fatalf("the person reads %s", shown)
	}
	if r := c.confirm(c.web(), v.Id, v.Digest, true); r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	if len(adm.ids) != 1 || string(adm.ids[0]) != id {
		t.Fatalf("created %v, want %s", adm.ids, id)
	}
	act, err := ps.Active(context.Background(), c.wsp)
	if err != nil || !strings.Contains(string(act.Document), id) {
		t.Fatalf("active %s, %v", act.Document, err)
	}
}

// Without the item that creates the connection its rules lead nowhere, so the policy isn't stored.
func TestChangeSetWithoutTheConnectionKeepsThePolicy(t *testing.T) {
	c, ps, adm, set := newCreatedWorld(t)
	v := c.proposed(c.agentP(c.agent), set...)
	r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/narrow", map[string]any{"keep": []int{0}})
	if r.code != http.StatusCreated {
		t.Fatalf("narrow: %d %s", r.code, r.body)
	}
	var kept gen.ChangeSet
	r.json(&kept)
	before, _ := ps.Active(context.Background(), c.wsp)
	if r = c.confirm(c.web(), kept.Id, kept.Digest, true); !strings.Contains(string(r.body), "Connections come first") {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	after, _ := ps.Active(context.Background(), c.wsp)
	if after.Version != before.Version || len(adm.created) != 0 {
		t.Fatalf("version %d after %d, created %d", after.Version, before.Version, len(adm.created))
	}
}

// Only the gateway gives an id: one of the proposer's choosing could be an earlier connection's, whose rules still stand.
func TestChangeSetRefusesAChosenConnectionID(t *testing.T) {
	c, _, _, set := newCreatedWorld(t)
	set[1]["body"].(map[string]any)["connection_id"] = "con_" + strings.Repeat("b", 26)
	r := c.propose(c.agentP(c.agent), set...)
	if r.code < 400 || !strings.Contains(string(r.body), "connection_id") {
		t.Fatalf("propose: %d %s", r.code, r.body)
	}
}
