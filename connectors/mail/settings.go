package mail

import (
	"math"

	"viakelso.com/kelso/connectors/kit"
)

// Sizing settings (32 Settings): how much one op returns or sends. Each is a count from 1 up with a plain default,
// the manifest's default too; there is no upper bound, the owner chooses. The gateway checks a value against the
// manifest's pattern before it stores it, so a value that isn't a count only reaches this code from a record written
// elsewhere: the op then refuses to run (conflict), naming the setting, rather than guessing.
const (
	cfgMaxItems      = "max_items"      // messages one list, search, draft list or thread returns
	cfgMaxBodyChars  = "max_body_chars" // characters of a body (and of its hidden text) one read returns
	cfgMaxRecipients = "max_recipients" // recipients in to, cc and bcc together of one message

	defaultMaxItems      = 100
	defaultMaxBodyChars  = 200000
	defaultMaxRecipients = 100
)

// countSetting reads a sizing setting of the connection (kit.CountSetting): its value, or def when it has none.
func countSetting(ctx kit.Ctx, name string, def int) (int, error) {
	return kit.CountSetting(ctx.Connection(), name, def)
}

func maxItems(ctx kit.Ctx) (int, error) { return countSetting(ctx, cfgMaxItems, defaultMaxItems) }

func maxBodyChars(ctx kit.Ctx) (int, error) {
	return countSetting(ctx, cfgMaxBodyChars, defaultMaxBodyChars)
}

func maxRecipients(ctx kit.Ctx) (int, error) {
	return countSetting(ctx, cfgMaxRecipients, defaultMaxRecipients)
}

// wireCount fits a count into a uint32 field of a verb's arguments (a search limit, a section's byte limit): the
// wire's own width, the most any IMAP server can be asked for.
func wireCount(n int) uint32 {
	if n >= math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(max(n, 0))
}
