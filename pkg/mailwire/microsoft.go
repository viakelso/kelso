package mailwire

import (
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Microsoft's domains for mail: those of its customers' servers and organisations, and the names under which it gives people an
// address in many countries, such as hotmail.de and live.co.uk.
var (
	microsoftDomains = []string{"msn.com", "office.com", "office365.com", "onmicrosoft.com"}
	microsoftNames   = []string{"hotmail", "live", "outlook"}
)

// Microsoft reports whether host, in lower case, is one of Microsoft's for mail or below one. One of its names counts only
// directly under a public suffix: live.example.org is somebody else's.
func Microsoft(host string) bool {
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return false
	}
	// A suffix that isn't ICANN's is a company's, or nobody knows it: somebody else gives out the names there.
	suffix, icann := publicsuffix.PublicSuffix(host)
	return slices.Contains(microsoftDomains, domain) || icann && slices.Contains(microsoftNames, strings.TrimSuffix(domain, "."+suffix))
}
