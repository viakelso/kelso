package policy

import (
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// A login that has no connection left is refused by the policy too, whatever the rules say, like one with other connections.
func TestALoginWithoutAConnectionMayDoNothing(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	c := coverPairs(t, ix)[0]
	p := coversPolicy(t, ix, "version: 1\nconnections: { svc: {} }\npermissions: { shortcut: full-access }\nrules: [ "+opening(c.op)+" ]\n")
	d := callOf(c.connector, c.op)
	own := string(d.Connection.ID)
	for list, want := range map[string]core.Outcome{own: core.OutcomeAllow, "con_other": core.OutcomeDeny, core.NoConnection: core.OutcomeDeny} {
		d.Principal.Constraints.Connections = []string{list}
		got := decide(p, d)
		if got.Outcome != want || want == core.OutcomeDeny && !slices.Equal(got.Rules, []string{"hard.constraints_connections"}) {
			t.Errorf("a token for %q: %+v", list, got)
		}
	}
}
