package policy

import (
	"context"
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

type oneConnection struct{ catalog.Connection }

func (c oneConnection) List(context.Context, core.WorkspaceID) ([]catalog.Connection, error) {
	return []catalog.Connection{c.Connection}, nil
}

func (c oneConnection) Get(context.Context, core.WorkspaceID, string) (catalog.Connection, error) {
	return c.Connection, nil
}

// The store looks an action up in the catalog's index, as the gateway wires the two. If they called a connection by different
// things, nothing would be found, and an ask that opens an action needing its own choice would pass without a step-up.
func TestAnOverrideIsJudgedByTheCatalogsIndex(t *testing.T) {
	mf, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: github.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	cat := catalog.New(reg, oneConnection{catalog.Connection{Ref: core.ConnectionRef{ID: conID("github-org"), Label: "github-org",
		Connector: "github", Scope: "shared"}, Major: 1, Status: catalog.StatusActive}}, nil)
	cats, err := cat.OpCategories(t.Context(), wspA)
	if err != nil {
		t.Fatal(err)
	}
	doc := func(ops string) *Document {
		return mustDoc(t, "connections: { github-org: {} }\npermissions: { shortcut: trusted-writes, services: { github-org: { ops: {"+ops+"} } } }\n")
	}
	got := allByLabel(wideningReasons(doc(""), doc("github.search.issues: { permission: ask, categories: [outward] }"), NewOpIndex(cats)))
	if !slices.Contains(got, "permissions for github-org: the override of github.search.issues is looser") {
		t.Fatalf("reasons: %q", got)
	}
}
