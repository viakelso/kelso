//go:build kelso_e2e

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/manifest"
)

// e2eRateGroupsEnv names the variable of the end-to-end rate group override. Like KELSO_E2E_SERVICES and
// KELSO_E2E_WATCH_CLOCK it is compiled in only with the kelso_e2e build tag; conformance/e2e/apps checks that the
// default build doesn't contain it.
const e2eRateGroupsEnv = "KELSO_E2E_RATE_GROUPS"

// e2eRateGroups shrinks rate group bursts of the broker's embedded manifests for an end-to-end test
// (conformance/e2e/apps TestPollBudgets): KELSO_E2E_RATE_GROUPS lists <connector>/<group>=<burst> pairs, comma
// separated. A first-party burst (github core: 300) is far more than a test's poll storm can spend, so neither the
// poll share nor the calls' reserve would ever gate a poll; with a burst of a dozen requests both do within a few
// polls. Only the broker's copy changes (ceiling.Groups and the watch budgets read it): the gateway's catalog, and so
// admission, keep the first-party manifest. A listed connector or group the manifests don't have is an error.
func e2eRateGroups(e *env) error {
	spec := os.Getenv(e2eRateGroupsEnv)
	if spec == "" {
		return nil
	}
	bursts := map[string]map[string]float64{} // connector → group → burst
	for _, kv := range strings.Split(spec, ",") {
		key, val, ok := strings.Cut(strings.TrimSpace(kv), "=")
		con, group, ok2 := strings.Cut(key, "/")
		if !ok || !ok2 || con == "" || group == "" {
			return fmt.Errorf("%s: want <connector>/<group>=<burst>, got %q", e2eRateGroupsEnv, kv)
		}
		b, err := strconv.ParseFloat(val, 64)
		if err != nil || !(b >= 1) {
			return fmt.Errorf("%s: %q: the burst must be a number of at least 1", e2eRateGroupsEnv, kv)
		}
		if bursts[con] == nil {
			bursts[con] = map[string]float64{}
		}
		bursts[con][group] = b
	}
	var src []state.ManifestSource
	for _, m := range manifests.All() {
		dm, err := manifest.Decode(m.JSON)
		if err != nil {
			return fmt.Errorf("%s: embedded manifest %q: %w", e2eRateGroupsEnv, m.ID, err)
		}
		if len(dm.Ops) == 0 {
			continue // as state.EmbeddedManifests
		}
		js := m.JSON
		if want, ok := bursts[dm.ID]; ok {
			if js, err = setBursts(js, want); err != nil {
				return fmt.Errorf("%s: %s: %w", e2eRateGroupsEnv, dm.ID, err)
			}
			delete(bursts, dm.ID)
		}
		src = append(src, state.ManifestSource{JSON: js})
	}
	for con := range bursts {
		return fmt.Errorf("%s: no manifest %q", e2eRateGroupsEnv, con)
	}
	ms, err := state.NewManifests(src)
	if err != nil {
		return fmt.Errorf("%s: %w", e2eRateGroupsEnv, err)
	}
	_, _ = fmt.Fprintln(e.stderr, "kelso-broker: WARNING: end-to-end test build: rate group bursts set by "+
		e2eRateGroupsEnv+"; never run this binary in production")
	e.opts.manifests = ms
	return nil
}

// setBursts sets the burst of rate groups of a manifest in JSON; every group must exist.
func setBursts(js []byte, bursts map[string]float64) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(js, &doc); err != nil {
		return nil, err
	}
	groups, _ := doc["rate_groups"].(map[string]any)
	for name, b := range bursts {
		g, ok := groups[name].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("no rate group %q", name)
		}
		g["burst"] = b
	}
	return json.Marshal(doc)
}
