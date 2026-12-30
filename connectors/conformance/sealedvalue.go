package conformance

import (
	"context"

	"viakelso.com/kelso/connectors/kit"
)

// valueCtx is as much of a Ctx as kit.SealValue and kit.OpenValue use.
type valueCtx struct {
	kit.Ctx
	TestSealer
	parent context.Context
	conn   kit.Connection
}

func (c valueCtx) Value(key any) any          { return c.parent.Value(key) }
func (c valueCtx) Connection() kit.Connection { return c.conn }

// SealedValue is value as an op of a conformance suite gives it on conn (kit.SealValue under TestSealer), for a case's
// input; "" when it can't be sealed, which no op takes as a sealed value.
func SealedValue(conn kit.Connection, value string, item ...string) string {
	s, err := kit.SealValue(valueCtx{parent: context.Background(), conn: conn}, value, item...)
	if err != nil {
		return ""
	}
	return s
}

// OpenedValue is the value SealedValue or an op of a suite sealed, "" when sealed isn't one of that item on conn.
func OpenedValue(conn kit.Connection, sealed string, item ...string) string {
	v, ok, err := kit.OpenValue(valueCtx{parent: context.Background(), conn: conn}, sealed, item...)
	if err != nil || !ok {
		return ""
	}
	return v
}
