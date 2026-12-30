package store

// DeletedAtBroker reports whether c's broker has no such connection, as far as the gateway knows: it said so, and nothing
// came from a later place in its order since. It is kelso_deleted_at_broker (migration 0024), which the queries use. While
// it holds the broker is owed no stop, but none is confirmed by it: once a later record comes, a stop is owed again.
func (c Connection) DeletedAtBroker() bool {
	return c.AbsentRun > 0 && c.AbsentRun == c.RecordRun && c.AbsentRevision == c.RecordRevision
}
