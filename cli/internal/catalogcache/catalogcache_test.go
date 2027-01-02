package catalogcache

import (
	"context"
	"testing"

	"viakelso.com/kelso/sdk/go/api"
)

func TestTheCatalogIsReusedByETag(t *testing.T) {
	dir := t.TempDir()
	label := "github-work"
	cat := &api.Catalog{Ops: []api.CatalogOp{{Id: "github.issue.get", Version: 1}}}
	cat.Ops[0].Connections = append(cat.Ops[0].Connections, struct {
		BrokerUpgradeNeeded *bool                           `json:"broker_upgrade_needed,omitempty"`
		Connection          string                          `json:"connection"`
		Label               *string                         `json:"label,omitempty"`
		Outcome             api.CatalogOpConnectionsOutcome `json:"outcome"`
		ProviderRule        *string                         `json:"provider_rule,omitempty"`
	}{Connection: "con_a", Label: &label, Outcome: "allow"})
	var sent []string
	fetch := func(etag string, answer Fetched) func(context.Context, string) (Fetched, error) {
		return func(_ context.Context, e string) (Fetched, error) {
			sent = append(sent, e)
			if e != "" && e == etag {
				return Fetched{NotModified: true}, nil
			}
			return answer, nil
		}
	}
	c := &Cache{Dir: dir, View: "v1", FetchCatalog: fetch("e1", Fetched{Catalog: cat, ETag: "e1"})}
	if got, err := c.Catalog(context.Background()); err != nil || got.Ops[0].Id != "github.issue.get" {
		t.Fatal(got, err)
	}
	// A new run sends the ETag and reuses the file on a 304.
	c2 := &Cache{Dir: dir, View: "v1", FetchCatalog: fetch("e1", Fetched{})}
	if got, err := c2.Catalog(context.Background()); err != nil || len(got.Ops) != 1 {
		t.Fatal(got, err)
	}
	// Another view doesn't reuse it.
	c3 := &Cache{Dir: dir, View: "v2", FetchCatalog: fetch("e1", Fetched{Catalog: &api.Catalog{}, ETag: "e2"})}
	if got, err := c3.Catalog(context.Background()); err != nil || len(got.Ops) != 0 {
		t.Fatal(got, err)
	}
	if len(sent) != 3 || sent[0] != "" || sent[1] != "e1" || sent[2] != "" {
		t.Fatalf("If-None-Match sent: %q", sent)
	}
	identity := "octo-work"
	c4 := Static(cat, []api.Connection{{Id: "con_a", Connector: "github", Label: "github-work", AccountLabel: &identity, Scope: "shared"},
		{Id: "con_b", Connector: "atlassian", Label: "jira-main"}})
	conns, err := c4.Connections(context.Background())
	if err != nil || len(conns) != 2 || conns[1].Identity != "octo-work" || conns[1].Service != "github" || conns[0].Service != "atlassian" {
		t.Fatalf("%+v %v", conns, err)
	}
}

// Each view has its own cache file: a narrower view never reuses a wider view's catalog, not even when the gateway
// answers its ETag with a 304, and the wider view's file survives the narrower one's.
func TestTheCacheIsKeyedByTheView(t *testing.T) {
	dir := t.TempDir()
	wide := &api.Catalog{Ops: []api.CatalogOp{{Id: "github.issue.get", Version: 1}, {Id: "atlassian.jira.issue.get", Version: 1}}}
	narrow := &api.Catalog{Ops: []api.CatalogOp{{Id: "github.issue.get", Version: 1}}}
	var sent []string
	// A gateway that ignores the view and its own ETags: it answers every If-None-Match with a 304.
	careless := func(cat *api.Catalog) func(context.Context, string) (Fetched, error) {
		return func(_ context.Context, etag string) (Fetched, error) {
			sent = append(sent, etag)
			if etag != "" {
				return Fetched{NotModified: true}, nil
			}
			return Fetched{Catalog: cat, ETag: "same"}, nil
		}
	}
	if _, err := (&Cache{Dir: dir, FetchCatalog: careless(wide)}).Catalog(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := (&Cache{Dir: dir, View: "narrow-view", FetchCatalog: careless(narrow)}).Catalog(context.Background())
	if err != nil || len(got.Ops) != 1 {
		t.Fatalf("the narrow view got %d ops: %v", len(got.Ops), err)
	}
	got, err = (&Cache{Dir: dir, FetchCatalog: careless(nil)}).Catalog(context.Background())
	if err != nil || len(got.Ops) != 2 {
		t.Fatalf("the wide view's file: %v %v", got, err)
	}
	if len(sent) != 3 || sent[0] != "" || sent[1] != "" || sent[2] != "same" {
		t.Fatalf("If-None-Match sent: %q", sent)
	}
}
