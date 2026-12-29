package tunnelhub

// Body credit of streamed executions (25 Streaming, tunnel.proto BodyCredit). All executions share one tunnel stream,
// so a streamed answer must not outrun the gateway: the broker may send an implicit window of InitialWindow bytes for
// each streamed execution and no more than the gateway has credited on top. The gateway credits what its reader has
// consumed, in steps of at least CreditStep, so the bytes it buffers for one stream stay below InitialWindow plus
// CreditStep whatever the broker does: a broker that sends beyond its credit breaks the protocol and its session ends.

// Credit limits.
const (
	InitialWindow = 1 << 20   // the implicit window of every streamed execution
	CreditStep    = 256 << 10 // the gateway credits consumed bytes once at least this many are waiting
)

// credit tracks one stream's window: how much the broker may send in all, how much it sent, how much the reader
// consumed and how much of that is not credited back yet. Its methods are called with the stream's lock held.
type credit struct {
	allowed  uint64 // InitialWindow plus every credit sent
	received uint64 // body bytes received
	pending  uint64 // consumed bytes not yet credited back
}

func newCredit() credit { return credit{allowed: InitialWindow} }

// receive accounts for n bytes from the broker; false when they exceed the credit.
func (c *credit) receive(n int) bool {
	if n < 0 || uint64(n) > c.allowed-c.received {
		return false
	}
	c.received += uint64(n)
	return true
}

// consume accounts for n bytes the reader took and returns the credit to send now (0: none yet).
func (c *credit) consume(n int) uint64 {
	if n <= 0 {
		return 0
	}
	c.pending += uint64(n)
	if c.pending < CreditStep {
		return 0
	}
	grant := c.pending
	c.pending = 0
	c.allowed += grant
	return grant
}
