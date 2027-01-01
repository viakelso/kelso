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
	wrote     core.BundleWrite
	confirmed bool // the step-up of the request came with the change
	shown     core.ShownFollowers
}

func (k *bundleBook) UpdateBundle(ctx context.Context, _ core.Principal, id string, w core.BundleWrite) (core.Bundle, error) {
	k.wrote, k.confirmed = w, core.SteppedUp(ctx)
	return core.Bundle{ID: id, Name: w.Name, Version: w.Version + 1, Entries: []core.BundleEntry{
		{Connection: "con_a", Label: "work", State: core.EntryUsable}, {Connection: "con_b", State: core.EntryUnavailable}}}, nil
}

// The version that was read and every entry reach the service, and an entry the person can't use comes back without a label:
// an empty one would look like a connection without a name.
func (k *bundleBook) DeleteBundle(_ context.Context, _ core.Principal, _ string, shown core.ShownFollowers) error {
	k.shown = shown
	return nil
}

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
	if k.confirmed {
		t.Error("confirmed without a passkey")
	}
	if r := w.send(user, http.MethodPut, path, body, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK || !k.confirmed {
		t.Errorf("with a passkey: %d %s, confirmed %v", r.code, r.body, k.confirmed)
	}
	if r := w.send(user, http.MethodPut, path, body, "Kelso-Step-Up", "!"); r.code == http.StatusOK {
		t.Error("a broken step-up was taken")
	}
	// Read wrongly, a list would refuse every deletion, or name somebody the person was not shown.
	if r := w.send(user, http.MethodDelete, path+"?followers=agt_a,agt_b&only_this=agt_b", nil); r.code != http.StatusNoContent ||
		!slices.Equal(k.shown.All, []string{"agt_a", "agt_b"}) || !slices.Equal(k.shown.OnlyThis, []string{"agt_b"}) {
		t.Errorf("delete: %d %s, shown %+v", r.code, r.body, k.shown)
	}
	if r := w.send(user, http.MethodDelete, path, nil); r.code != http.StatusNoContent || len(k.shown.All)+len(k.shown.OnlyThis) != 0 {
		t.Errorf("delete with nobody shown: %d %s, shown %+v", r.code, r.body, k.shown)
	}
	delete(body, "version") // it would overwrite what another window saved
	k.wrote = core.BundleWrite{}
	if r := w.send(user, http.MethodPut, path, body); r.code != http.StatusBadRequest || r.problem()["code"] != string(problem.InvalidInput) || k.wrote.Name != "" {
		t.Fatalf("without a version: %d %s", r.code, r.body)
	}
}

type familyList struct {
	core.TokenAdmin
	list []core.TokenFamily
}

func (l familyList) ListFamilies(context.Context, core.Principal, core.TokenPage) ([]core.TokenFamily, string, error) {
	return l.list, "", nil
}

// A login that reaches no connection is shown with an empty list. A missing one says that it reaches all of them, and the mark the
// gateway keeps for none is no connection's id.
func TestALoginThatReachesNoConnectionIsShownSo(t *testing.T) {
	w, _ := appsWorld(t, func(c *httpapi.Config) {
		c.TokenAdmin = familyList{TokenAdmin: c.TokenAdmin, list: []core.TokenFamily{
			{ID: "fam_a", Reach: core.ReachAll},
			{ID: "fam_b", Reach: core.ReachBundles, Constraints: core.Constraints{Connections: []string{core.NoConnection}},
				Follows: []core.Named{{ID: "bdl_a", Name: "work"}}},
			{ID: "fam_c", Reach: core.ReachBundles, Constraints: core.Constraints{Connections: []string{"con_a"}}}}}
	})
	r := w.send(w.principal(core.ScopeOpsRead), http.MethodGet, "/v1/tokens", nil)
	var got struct {
		Items []struct {
			Reach       string
			Constraints map[string]any
			Follows     []struct{ ID, Name string }
		}
	}
	if r.json(&got); len(got.Items) != 3 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if _, limited := got.Items[0].Constraints["connections"]; limited || got.Items[0].Reach != "all" {
		t.Errorf("one that reaches all: %+v", got.Items[0])
	}
	if none, ok := got.Items[1].Constraints["connections"].([]any); !ok || len(none) != 0 || got.Items[1].Reach != "bundles" ||
		len(got.Items[1].Follows) != 1 || got.Items[1].Follows[0].Name != "work" {
		t.Errorf("one that reaches none: %+v", got.Items[1])
	}
	if one, ok := got.Items[2].Constraints["connections"].([]any); !ok || len(one) != 1 {
		t.Errorf("one that reaches a connection: %+v", got.Items[2])
	}
}

type deviceList struct {
	core.DeviceAdmin
	list []core.SignedInDevice
}

func (l deviceList) ListSignedIn(context.Context, core.Principal) ([]core.SignedInDevice, error) {
	return l.list, nil
}

// The list of logins says which bundles one follows. Without it a person can't tell which logins an addition to a bundle reaches.
func TestASignedInAgentShowsWhatItFollows(t *testing.T) {
	w, _ := appsWorld(t, func(c *httpapi.Config) {
		c.Devices = deviceList{list: []core.SignedInDevice{{ID: "agt_a", Kind: "agent", Name: "bot", Reach: core.ReachBundles, Connections: []string{},
			Follows: []core.Named{{ID: "bdl_a", Name: "work"}}}}}
	})
	r := w.send(w.principal(core.ScopeOpsRead), http.MethodGet, "/v1/me/devices", nil)
	var got struct {
		Items []struct {
			Reach       string
			Connections *[]string
			Follows     []struct{ ID, Name string }
		}
	}
	if r.json(&got); len(got.Items) != 1 || got.Items[0].Reach != "bundles" || got.Items[0].Connections == nil || len(*got.Items[0].Connections) != 0 ||
		len(got.Items[0].Follows) != 1 || got.Items[0].Follows[0].Name != "work" {
		t.Fatalf("%d %s", r.code, r.body)
	}
}
