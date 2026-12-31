package core

import "context"

// NewConnection is a connection that a change set is to create. It has its id from when the set is proposed, so that
// the set's policy can hold a rule for it before it exists. Like AdminVia, only the gateway's own code puts one in a
// context.
type NewConnection struct {
	ID        ConnectionID
	Label     string
	Connector string
}

type newConnectionsKey struct{}

// WithNewConnections returns ctx in which a policy may name cons.
func WithNewConnections(ctx context.Context, cons []NewConnection) context.Context {
	return context.WithValue(ctx, newConnectionsKey{}, cons)
}

// NewConnectionsFrom returns the connections that the change set of ctx creates.
func NewConnectionsFrom(ctx context.Context) []NewConnection {
	cons, _ := ctx.Value(newConnectionsKey{}).([]NewConnection)
	return cons
}

type knownConnectionsKey struct{}

// WithKnownConnections returns ctx for a caller who may learn only the names of the connections that known reports, besides
// those that their own change set creates. A nil known is for a caller who may learn every name, which is also what a ctx
// without one means: the gateway's own work.
func WithKnownConnections(ctx context.Context, known func(context.Context, ConnectionID) bool) context.Context {
	return context.WithValue(ctx, knownConnectionsKey{}, known)
}

// KnowsConnection reports whether the caller of ctx may learn the name of connection id.
func KnowsConnection(ctx context.Context, id ConnectionID) bool {
	known, _ := ctx.Value(knownConnectionsKey{}).(func(context.Context, ConnectionID) bool)
	return known == nil || known(ctx, id)
}

type createdIDKey struct{}

// WithCreatedID returns ctx for the request that creates connection id.
func WithCreatedID(ctx context.Context, id ConnectionID) context.Context {
	return context.WithValue(ctx, createdIDKey{}, id)
}

// CreatedIDFrom returns the id that the connection created in ctx gets; "" for a new one.
func CreatedIDFrom(ctx context.Context) ConnectionID {
	id, _ := ctx.Value(createdIDKey{}).(ConnectionID)
	return id
}
