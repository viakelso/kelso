package google

import "viakelso.com/kelso/connectors/kit"

// Sizing settings (connection config, 1.10.0): how much one op returns or sends. Each is a count from 1 up
// (kit.CountPattern) with a plain default, the manifest's default too; there is no upper bound, the owner chooses.
// A stored value that isn't a count refuses the op with conflict naming the setting (kit.CountSetting). The names
// and meanings are the mail connector's where they overlap (32 Settings).
const (
	cfgMaxItems      = "max_items"      // messages one list, search or draft list page, thread or history record returns
	cfgMaxBodyChars  = "max_body_chars" // characters of a body one read returns, and of a text one write sends
	cfgMaxRecipients = "max_recipients" // recipients of one message (to, cc and bcc together); addresses a header lists
	cfgMaxAttendees  = "max_attendees"  // attendees one event write names and one event read lists

	defaultMaxItems      = 100
	defaultMaxBodyChars  = 200000
	defaultMaxRecipients = 100
	defaultMaxAttendees  = 200
)

// Each op reads only the settings it applies, so a bad value of one refuses only the ops it sizes.

func maxItems(ctx kit.Ctx) (int, error) {
	return kit.CountSetting(ctx.Connection(), cfgMaxItems, defaultMaxItems)
}

func maxBodyChars(ctx kit.Ctx) (int, error) {
	return kit.CountSetting(ctx.Connection(), cfgMaxBodyChars, defaultMaxBodyChars)
}

func maxRecipients(ctx kit.Ctx) (int, error) {
	return kit.CountSetting(ctx.Connection(), cfgMaxRecipients, defaultMaxRecipients)
}

func maxAttendees(ctx kit.Ctx) (int, error) {
	return kit.CountSetting(ctx.Connection(), cfgMaxAttendees, defaultMaxAttendees)
}
