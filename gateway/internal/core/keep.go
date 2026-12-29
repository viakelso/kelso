package core

import "time"

// KeepNotice tells a user that kelso can't renew an item it keeps alive, or (Released) that it stopped keeping one the
// service says is no longer kelso's (gateway/internal/keeper; pseudo-drafts): ids, times and a problem code, never
// content.
type KeepNotice struct {
	Connection ConnectionID
	Op         string    // the renew op, "slack.draft.renew"
	Item       string    // the item's id
	Since      time.Time // when renewing it began (its renew time)
	Code       string    // the last failure's problem code
	Attempts   int       // failures since the last renewal
	Released   bool      // released, not failing: kelso no longer keeps it (Code and Attempts unset)
}
