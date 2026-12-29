package taint

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
)

// Runtime wraps the op runtime so the descriptor of every call carries its work session's taint from the describe
// step on (07 Taint gate). opruntime builds descriptors with the session id and taint none; the pipeline keeps the
// descriptor it gets here and hands the same one to the policy engine, the approval it holds (whose record, join
// rule and batch rule read the taint) and the screening block. When the current taint can't be read, the descriptor
// says high: writes ask with no batch, opaque writes are denied.
//
// Run and every other method pass through unchanged.
type Runtime struct {
	Inner  core.OpRuntime
	Taints core.TaintTracker
}

var _ core.OpRuntime = Runtime{}

// Describe implements core.OpRuntime.
func (r Runtime) Describe(ctx context.Context, p core.Principal, def core.OpDef, op kit.AnyOp, input json.RawMessage) (core.Descriptor, string, error) {
	d, summary, err := r.Inner.Describe(ctx, p, def, op, input)
	if err != nil {
		return d, summary, err
	}
	return withTaint(ctx, r.Taints, d), summary, nil
}

// Run implements core.OpRuntime.
func (r Runtime) Run(ctx context.Context, call core.RunRequest) (core.RunResult, error) {
	return r.Inner.Run(ctx, call)
}
