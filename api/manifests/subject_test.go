package manifests_test

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// TestWatchSubjectsDeclared: every published watch kind documents its subject id grammar (manifest.WatchSubject),
// so an app never has to guess what subject.id is; the conformance kit checks the args against the ops.
func TestWatchSubjectsDeclared(t *testing.T) {
	for _, mf := range manifests.All() {
		var m manifest.Manifest
		if err := json.Unmarshal(mf.JSON, &m); err != nil {
			t.Fatal(err)
		}
		for name, w := range m.Watches {
			if w.Subject == nil || w.Subject.ID == "" {
				t.Errorf("%s: watch kind %s has no subject grammar", m.ID, name)
			}
		}
	}
}
