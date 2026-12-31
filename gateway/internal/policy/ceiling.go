package policy

import (
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// ceilingGate holds a call to the loosest permissions the operator gave the app that manages the workspace (37 Policy within
// the ceiling): the strictest of the policy and the ceiling counts, whatever permission, override or rule allowed the call.
// It speaks about what a call does, so it holds for what the called operation covers too. Which operations may be called at
// all is a hard invariant (core.AppCeiling.Outside).
func ceilingGate(d *core.Descriptor, cats []string, outcome core.Outcome, dec *core.Decision, x *core.Explanation) core.Outcome {
	c := d.Principal.Ceiling
	if c == nil {
		return outcome
	}
	if d.Op != nil && d.Op.ID == core.OpBrowserOpen().ID {
		cats = manifest.Categories // whoever opens a browser may do everything its signed-in accounts can do
	}
	loosest, by := c.Loosest(cats)
	// Where both refuse, the ceiling is named: a looser policy wouldn't help.
	if loosest != core.OutcomeDeny && loosest.Restrictiveness() <= outcome.Restrictiveness() {
		return outcome
	}
	why := "the ceiling of the app that manages the workspace: " + by + " is " + string(loosest)
	x.Floor = append(x.Floor, why)
	dec.Relaxed = false
	dec.Rules = []string{"floor.app_ceiling." + by}
	dec.Reasons = []string{why}
	if loosest == core.OutcomeDeny {
		dec.DenyCode, dec.CeilingOut = DenyCeiling, by
	}
	return loosest
}
