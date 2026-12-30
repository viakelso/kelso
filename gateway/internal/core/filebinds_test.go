package core

import (
	"maps"
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// Every bind field of a download op is listed as a hash of the file or not, and nothing else is.
func TestFileBinds(t *testing.T) {
	seen := map[string]bool{}
	for _, raw := range manifests.All() {
		m, err := manifest.Decode(raw.JSON)
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range m.Ops {
			if !manifest.IsDownload(op) {
				continue
			}
			seen[op.ID] = true
			if got, want := slices.Sorted(maps.Keys(fileBinds[op.ID])), slices.Sorted(slices.Values(op.Bind)); !slices.Equal(got, want) {
				t.Errorf("%s binds %v, fileBinds lists %v: say of each field whether it is the service's hash of the file", op.ID, want, got)
			}
		}
	}
	for id := range fileBinds {
		if !seen[id] {
			t.Errorf("%s is no download op", id)
		}
	}
	bind := map[string]string{"owner": "acme", "name": "web", "sha": "aa"}
	if got := DeciderBinds("github.file.download@1", bind); !slices.Equal(got, []string{"sha"}) {
		t.Errorf("a repository file's download: %v", got)
	}
	if got := DeciderBinds("github.pull.merge@1", bind); got != nil { // a commit id
		t.Errorf("a merge: %v", got)
	}
}
