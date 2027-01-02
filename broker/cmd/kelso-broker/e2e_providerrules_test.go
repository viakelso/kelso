//go:build kelso_e2e

package main

import (
	"io"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// The hook moves the day a service's rule begins and nothing else of it.
func TestE2EProviderRules(t *testing.T) {
	for from, forbids := range map[string]bool{"2020-01-01T00:00:00Z": true, "2200-01-01T00:00:00Z": false} {
		t.Setenv(e2eProviderRulesEnv, from)
		e := &env{stderr: io.Discard}
		if err := e2eProviderRules(e); err != nil {
			t.Fatal(err)
		}
		m, ok := e.opts.manifests.Get("google", 1)
		if !ok {
			t.Fatal("no google manifest")
		}
		if got := m.Manifest.Forbids(grant.UseAgent, manifest.WayAPI, time.Now()) != nil; got != forbids {
			t.Errorf("from %s: forbids %v", from, got)
		}
		if m.Manifest.Forbids(grant.UseWithoutAgent, manifest.WayAPI, time.Now()) != nil {
			t.Errorf("from %s: the rule holds for a use without an agent", from)
		}
	}
	t.Setenv(e2eProviderRulesEnv, "tomorrow")
	if err := e2eProviderRules(&env{stderr: io.Discard}); err == nil {
		t.Error("a date that is none was taken")
	}
}
