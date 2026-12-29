package kit

// SelfActor is implemented by a WatchKind whose events name their actor by an id spelled unlike the connection's
// account id. The gateway marks an
// event's actor.self when the actor is the connection's own account. Without this interface it compares the
// actor id with the account id, or, when the manifest's account id joins several pointers ("team:user"), with its
// last part. IsSelf must be exact: a false true makes an app treat someone else's change as its user's own.
type SelfActor interface {
	// IsSelf reports whether actor (kit.Actor.ID of an event of this kind) is account (kit.Connection.Account,
	// the id the broker pinned). Both are untrusted service text; neither is ever empty here.
	IsSelf(account, actor string) bool
}
