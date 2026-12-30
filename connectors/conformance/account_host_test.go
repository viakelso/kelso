package conformance_test

import (
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// Which connectors' account ids need the server next to them. Products compare connector, account_host and account_id:
// a connector missing here would merge accounts of two servers, one too many would split what one id already tells apart.
func TestAccountHostOfEachConnector(t *testing.T) {
	const host = "service.example.org"
	want := map[string]string{"gitlab": host, "mattermost": host}
	for _, f := range manifests.All() {
		m, err := manifest.Decode(f.JSON)
		if err != nil {
			t.Fatal(err)
		}
		// A connector whose accounts could be one server's has to say so (account_per_server).
		for _, f := range manifest.Lint(m) {
			t.Errorf("%s: %s %s: %s", m.ID, f.Path, f.Code, f.Msg)
		}
		if got := manifest.AccountHost(m, map[string]string{"host": host}); got != want[m.ID] {
			t.Errorf("%s: %q, want %q", m.ID, got, want[m.ID])
		}
		delete(want, m.ID)
	}
	for id := range want {
		t.Errorf("no connector %s", id)
	}
}
