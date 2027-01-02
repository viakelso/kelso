package microsoft

import "viakelso.com/kelso/connectors/kit"

// Sizing settings (connection config): how much one op returns, as the mail and Google connectors have them (32 Settings).
// Each is a count from 1 up with a plain default; the owner chooses.
const (
	cfgMaxItems      = "max_items"
	cfgMaxBodyChars  = "max_body_chars"
	cfgMaxRecipients = "max_recipients"

	defaultMaxItems      = 100
	defaultMaxBodyChars  = 200000
	defaultMaxRecipients = 100
)

// sizes are the settings a message projection applies: the addresses listed per header, the message ids of References
// and the longest text.
type sizes struct{ recipients, items, chars int }

// sizesOf reads them before a request is sent, so a stored setting that isn't a count costs none.
func sizesOf(ctx kit.Ctx) (sizes, error) {
	var z sizes
	for _, s := range []struct {
		name string
		def  int
		into *int
	}{{cfgMaxItems, defaultMaxItems, &z.items}, {cfgMaxBodyChars, defaultMaxBodyChars, &z.chars},
		{cfgMaxRecipients, defaultMaxRecipients, &z.recipients}} {
		n, err := kit.CountSetting(ctx.Connection(), s.name, s.def)
		if err != nil {
			return sizes{}, err
		}
		*s.into = n
	}
	return z, nil
}
