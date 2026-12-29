package admin_test

import (
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/pkg/manifest"
)

// TestCreateConnectionWritesDefaultLocks: a new connection gets its connector's default locks (the manifest's
// defaults) in the policy, written there as ordinary entries; a connector without defaults gets none.
func TestCreateConnectionWritesDefaultLocks(t *testing.T) {
	w := googleWorld(t)
	if _, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "google", Label: "work-mail"}}); err != nil {
		t.Fatal(err)
	}
	locks := w.policy.DefaultLocks["work-mail"]
	if len(locks) != 1 || locks[0].Scope["mailbox"] != "*" || len(locks[0].NeverPass) != 3 {
		t.Fatalf("default locks %+v", locks)
	}
	w.create("work", gen.ShortcutTrustedWrites, nil)
	if l, ok := w.policy.DefaultLocks["work"]; !ok || len(l) != 0 {
		t.Fatalf("github's default locks %+v", l)
	}
}

// googleWorld is newWorld with the GitHub and Google connectors registered.
func googleWorld(t *testing.T) *world {
	t.Helper()
	return newWorldWith(t, func(c *admin.Config) {
		var srcs []catalog.Source
		for _, k := range []kit.Connector{github.Connector(), google.Connector()} {
			mf, err := manifests.Get(k.ID, k.Major)
			if err != nil {
				t.Fatal(err)
			}
			m, err := manifest.Decode(mf.JSON)
			if err != nil {
				t.Fatal(err)
			}
			srcs = append(srcs, catalog.Source{Connector: k, Manifest: m, Digest: mf.Digest})
		}
		reg, err := catalog.NewRegistry(srcs...)
		if err != nil {
			t.Fatal(err)
		}
		c.Registry = reg
	})
}
