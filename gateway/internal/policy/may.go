package policy

import (
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// mayGate holds a call to what the login may do on its connection (05 Act chains): every category of the call has to be
// among them, whatever permission, rule or approval allows it. Like the ceiling it speaks about what a call does, so it
// holds for what the called operation covers too.
func mayGate(d *core.Descriptor, cats []string, outcome core.Outcome, dec *core.Decision, x *core.Explanation) core.Outcome {
	con := d.Connection.ID
	out := d.Principal.Constraints.LeavesOut(con, core.LimitCategories(d, cats))
	if out == "" {
		return outcome
	}
	why := "this login has no right to " + out + " on this connection"
	if d.Principal.Constraints.LeavesOut(con, []string{manifest.CategoryRead}) == "" && len(d.Principal.Constraints.May[string(con)]) == 1 {
		why = "this login may only read on this connection"
	}
	x.Hard = append(x.Hard, why)
	if outcome == core.OutcomeDeny && dec.DenyCode == DenyCeiling { // the ceiling is named first: nothing below it would help
		return outcome
	}
	dec.Relaxed = false
	dec.DenyCode = DenyPolicy
	dec.Rules = []string{core.RuleMay}
	dec.Reasons = []string{why}
	return core.OutcomeDeny
}
