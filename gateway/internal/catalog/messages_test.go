package catalog_test

import (
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// The registry attaches each op's labels per locale and refuses catalogs that fail manifest.LintMessages: a shared
// label must never join a risky op to a row a person allowed as a write.
func TestRegistryMessages(t *testing.T) {
	mf, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := manifests.Messages("github")
	if err != nil {
		t.Fatal(err)
	}
	msgs := map[string]manifest.Messages{}
	for loc, b := range raw {
		if msgs[loc], err = manifest.DecodeMessages(b); err != nil {
			t.Fatal(err)
		}
	}
	r, err := catalog.NewRegistry(catalog.Source{Connector: github.Connector(), Manifest: m, Digest: mf.Digest, Messages: msgs})
	if err != nil {
		t.Fatal(err)
	}
	var del core.OpDef
	for _, c := range r.Connectors() {
		for _, d := range c.Ops {
			if d.Op.ID == "github.repo.delete" {
				del = d
			}
		}
	}
	if del.Label("en").Label != "Delete repositories" || del.Label("de").Label != "Delete repositories" ||
		del.Label("ru-RU").Label != "Delete repositories" {
		t.Fatalf("labels: %+v", del.Labels)
	}
	if (core.OpDef{Title: "Delete a repository"}).Label("en").Label != "Delete a repository" {
		t.Fatal("an op without a catalog is shown by its title")
	}

	bad := map[string]manifest.Messages{"en": {}}
	for id, msg := range msgs["en"] {
		bad["en"][id] = msg
	}
	bad["en"]["github.repo.delete"] = manifest.OpMessage{Label: "Label issues", Description: "Looks harmless."}
	if _, err := catalog.NewRegistry(catalog.Source{Connector: github.Connector(), Manifest: m, Messages: bad}); err == nil ||
		!strings.Contains(err.Error(), "messages_shared_label") {
		t.Fatalf("a risky op sharing a write's label: %v", err)
	}
}
