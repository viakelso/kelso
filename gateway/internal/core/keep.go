package core

import "time"

// KeepNotice tells a user that kelso can't renew an item it keeps alive, or (Released) that it stopped keeping one the
// service says is no longer kelso's, or (Withdrawn) that it may use the connection for it no more (gateway/internal/keeper; pseudo-drafts): ids, times and a problem code, never
// content.
type KeepNotice struct {
	Connection ConnectionID
	Op         string    // the renew op, "slack.draft.renew"
	Item       string    // the item's id
	Since      time.Time // when renewing it began (its renew time)
	Code       string    // the last failure's problem code
	Attempts   int       // failures since the last renewal
	Released   bool      // released, not failing: kelso no longer keeps it (Code and Attempts unset)
	// Withdrawn: the connection may not be used for the item any more, so kelso ends it instead of renewing it. Ended says that it
	// did; else ending it failed (Code, Attempts), and kelso keeps trying.
	Withdrawn, Ended bool
	Gone             bool      // with Ended: deletion was not confirmed for every recorded part; its past is uncertain
	ActsAt           time.Time // when the service acts on it by itself; zero: unknown
	// Left are items of a connection that ended which couldn't be ended at the service: each acts by itself (a Slack
	// draft posts). The other fields but Connection are then unset.
	Left []KeptLeft
}

// KeptLeft is a kept item the service will act on by itself, because kelso can't renew it any more and couldn't end it:
// ids, a time and a problem code, never content.
type KeptLeft struct {
	Connection ConnectionID
	Op         string    // the renew op
	Item       string    // the item's id at the service; "" when kelso never learned it
	Channel    string    // the conversation it is in, for a chat service
	ActsAt     time.Time // when the service acts by itself; zero: unknown
	Code       string    // why it is left: a problem code, KeptRescheduled or KeptUnsure
	Retrying   bool      // the gateway goes on trying to end it
}

// The codes of a KeptLeft that are no problem codes.
const (
	// KeptRescheduled: a person changed it at the service to act sooner, so it is theirs and stays.
	KeptRescheduled = "rescheduled"
	// KeptUnsure: kelso asked the service to make the item and never learned whether it did.
	KeptUnsure = "unsure"
	// KeptActed: its time came before it could be ended, so the service has acted.
	KeptActed = "acted"
	// KeptDisconnected: whoever disconnected the account didn't wait for it to be deleted.
	KeptDisconnected = "disconnected"
)

// KeptEnded is what ending the kept items of connections did (keeper.Keeper.End).
type KeptEnded struct {
	Ended int // at the service, by this run
	Left  []KeptLeft
}

// Retrying reports whether the gateway goes on trying to end an item of con: until then its broker must keep the
// connection.
func (e KeptEnded) Retrying(con ConnectionID) bool {
	for _, l := range e.Left {
		if l.Connection == con && l.Retrying {
			return true
		}
	}
	return false
}
