package httpapi_test

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

type bundleBook struct {
	core.Bundles
	wrote core.BundleWrite
}

func (k *bundleBook) UpdateBundle(_ context.Context, _ core.Principal, id string, w core.BundleWrite) (core.Bundle, error) {
	k.wrote = w
	return core.Bundle{ID: id, Name: w.Name, Version: w.Version + 1, Entries: []core.BundleEntry{
		{Connection: "con_a", Label: "work", State: core.EntryUsable}, {Connection: "con_b", State: core.EntryUnavailable}}}, nil
}

// The version that was read and every entry reach the service, and an entry the person can't use comes back without a label:
// an empty one would look like a connection without a name.
func TestBundleRoutes(t *testing.T) {
	k := &bundleBook{}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.Bundles = k })
	user, path := w.principal(core.ScopeOpsRead), "/v1/me/access-bundles/bdl_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	body := map[string]any{"name": "work", "version": 3, "entries": []any{map[string]any{"connection": "work"}, map[string]any{"connection": "con_b"}}}
	r := w.send(user, http.MethodPut, path, body)
	if r.code != http.StatusOK || k.wrote.Version != 3 || !slices.Equal(k.wrote.Connections, []string{"work", "con_b"}) {
		t.Fatalf("%d %s, wrote %+v", r.code, r.body, k.wrote)
	}
	var got struct {
		Version int
		Entries []map[string]any
	}
	r.json(&got)
	if _, named := got.Entries[1]["label"]; got.Version != 4 || got.Entries[0]["label"] != "work" || named || got.Entries[1]["state"] != "unavailable" {
		t.Fatalf("answered %s", r.body)
	}
	delete(body, "version") // it would overwrite what another window saved
	k.wrote = core.BundleWrite{}
	if r := w.send(user, http.MethodPut, path, body); r.code != http.StatusBadRequest || r.problem()["code"] != string(problem.InvalidInput) || k.wrote.Name != "" {
		t.Fatalf("without a version: %d %s", r.code, r.body)
	}
}
