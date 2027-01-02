//go:build kelso_e2e

package main

import (
	"fmt"
	"os"
	"time"

	"viakelso.com/kelso/broker/internal/state"
)

// e2eProviderRulesEnv names the variable that dates the services' own rules (provider_rules), here and in the gateway.
const e2eProviderRulesEnv = "KELSO_E2E_PROVIDER_RULES_FROM"

// e2eProviderRules lets every rule of a service begin at KELSO_E2E_PROVIDER_RULES_FROM (RFC 3339): the processes have only the
// real clock, and a test must not change its result on the day a service's rule begins.
func e2eProviderRules(e *env) error {
	from := os.Getenv(e2eProviderRulesEnv)
	if from == "" {
		return nil
	}
	if _, err := time.Parse(time.RFC3339, from); err != nil {
		return fmt.Errorf("%s: %w", e2eProviderRulesEnv, err)
	}
	if e.opts.manifests == nil {
		ms, err := state.EmbeddedManifests()
		if err != nil {
			return err
		}
		e.opts.manifests = ms
	}
	for _, m := range e.opts.manifests.All() {
		for i := range m.Manifest.ProviderRules {
			m.Manifest.ProviderRules[i].From = from
		}
	}
	_, _ = fmt.Fprintln(e.stderr, "kelso-broker: WARNING: end-to-end test build: the services' rules begin at "+from+" ("+
		e2eProviderRulesEnv+"); never run this binary in production")
	return nil
}
