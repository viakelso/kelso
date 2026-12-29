package core

import "context"

// AdminVia names how an admin change is being made when it isn't the person's own request (30 Agent-driven setup):
// an item of a confirmed change set, or a request of the named agent in setup mode. Every audit entry written while
// it is in the context carries it as "via", so each applied change names its set or mode and the agent. Only the
// gateway's own code puts it in a context; nothing a client sends does.
type AdminVia struct {
	ChangeSet string      `json:"change_set,omitempty"`
	SetupMode string      `json:"setup_mode,omitempty"`
	Agent     PrincipalID `json:"agent,omitempty"`
}

type adminViaKey struct{}

// WithAdminVia returns ctx carrying v.
func WithAdminVia(ctx context.Context, v AdminVia) context.Context {
	return context.WithValue(ctx, adminViaKey{}, v)
}

// AdminViaFrom returns the AdminVia of ctx, if any.
func AdminViaFrom(ctx context.Context) (AdminVia, bool) {
	v, ok := ctx.Value(adminViaKey{}).(AdminVia)
	return v, ok
}
