package slack

import (
	"strings"
	"testing"
)

// FuzzSearchQuery: whatever the input, a query searchQuery builds holds no operator but the in:<#…>
// and from:<@…> it built from the validated channel and user ids.
func FuzzSearchQuery(f *testing.F) {
	f.Add("budget draft", "D0KELSODM1", "U0KELSOUSR")
	f.Add("in:C1 budget", "", "")
	f.Add("a꞉b cːd", "", "")
	f.Add("-x \"y\" z*", "C0KELSOGEN", "")
	f.Fuzz(func(t *testing.T, text, channel, from string) {
		q, err := searchQuery(SearchIn{Text: text, Channel: channel, From: from})
		if err != nil {
			return
		}
		for _, w := range strings.Fields(q) {
			switch {
			case w == "in:<#"+channel+">" && channel != "":
			case w == "from:<@"+from+">" && from != "":
			case strings.ContainsAny(w, ":\"*<>@#~꞉ː") || strings.HasPrefix(w, "-"):
				t.Fatalf("query %q holds operator-like word %q", q, w)
			}
		}
	})
}
