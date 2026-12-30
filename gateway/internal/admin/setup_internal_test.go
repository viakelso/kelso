package admin

import (
	"encoding/json"
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// TestSetupGuidePerHost: GitLab's sign-in is GitLab.com's, so a connection to another instance is offered only the
// access token: the wizard would end in a refusal at the broker.
func TestSetupGuidePerHost(t *testing.T) {
	mf, err := manifests.Get(gitlab.ID, gitlab.Major)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: gitlab.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	a := &Admin{cfg: Config{Registry: reg}}
	for host, want := range map[string][]string{
		"gitlab.com":              {"oauth_app", "oauth_app_read", "token"},
		"gitlab.example.internal": {"token"},
	} {
		config, _ := json.Marshal(map[string]string{"host": host})
		g := a.setupGuide(store.Connection{Connector: gitlab.ID, ConnectorMajor: gitlab.Major, Config: config})
		var got []string
		for _, v := range g.Variants {
			got = append(got, v.Variant)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: offered %v, want %v", host, got, want)
		}
	}
}
