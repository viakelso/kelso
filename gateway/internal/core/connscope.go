package core

import "context"

type connectionScopeKey struct{}

// WithConnectionScope returns ctx with the scope a person was already shown for a connection whose create names none
// (an owner confirmation's record, a setup mode's log). The create takes it instead of working the default out again:
// somebody who joins in between would otherwise turn a personal connection into a shared one.
func WithConnectionScope(ctx context.Context, scope string) context.Context {
	return context.WithValue(ctx, connectionScopeKey{}, scope)
}

// ConnectionScope is the scope WithConnectionScope left in ctx, "" when none.
func ConnectionScope(ctx context.Context) string {
	s, _ := ctx.Value(connectionScopeKey{}).(string)
	return s
}
