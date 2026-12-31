package taint

import (
	"context"

	"viakelso.com/kelso/gateway/internal/core"
)

// Engine wraps the policy engine so every decision sees the work session's taint now (07 Taint gate), including
// decisions made over descriptors built outside the call path (the catalog's per-connection outcome and
// /v1/policy/explain, which describe with taint none). Engine fills in the higher of the descriptor's taint and
// TaintTracker.Current before the inner engine decides; Runtime does the same at the describe step, so the
// descriptor the pipeline keeps is right too. When the current taint can't be read, the decision is made as if the
// session were highly tainted: writes ask, opaque writes are denied.
type Engine struct {
	Inner  core.PolicyEngine
	Taints core.TaintTracker
}

var _ core.PolicyEngine = Engine{}

// Decide implements core.PolicyEngine.
func (e Engine) Decide(ctx context.Context, d core.Descriptor, dc core.DecisionContext) core.Decision {
	if !dc.KeepTaint {
		d = withTaint(ctx, e.Taints, d)
	}
	return e.Inner.Decide(ctx, d, dc)
}

// Explain implements core.PolicyEngine.
func (e Engine) Explain(ctx context.Context, d core.Descriptor, dc core.DecisionContext) (core.Explanation, error) {
	return e.Inner.Explain(ctx, withTaint(ctx, e.Taints, d), dc)
}

// withTaint returns d with its session taint raised to the session's current taint (high when it can't be read).
func withTaint(ctx context.Context, taints core.TaintTracker, d core.Descriptor) core.Descriptor {
	if taints == nil || d.Session.ID == "" || d.Session.Taint == core.TaintHigh {
		return d
	}
	cur, err := taints.Current(ctx, d.Workspace, d.Session.ID)
	if err != nil {
		cur = core.TaintHigh
	}
	d.Session.Taint = Max(d.Session.Taint, cur)
	return d
}
