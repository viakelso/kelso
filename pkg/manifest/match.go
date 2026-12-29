package manifest

import (
	"errors"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

// These string-level matchers are the broker's own rules behind a small surface, for callers that hold manifest
// text rather than a Router or a resolved record: the connector kit's conformance checks, and differential tests
// against them.

var errNoConfig = errors.New("manifest: fence entry still has a {config.*} placeholder")

// MatchTemplate reports whether an escaped path, relative to the slot's fence base, is an instance of a route
// template: the path passes netguard.CheckPath, has the template's number of segments, equals its literal
// segments exactly, and fills each placeholder with exactly one non-empty segment. It is PathTemplate.Match
// without case folding; an invalid template matches nothing.
func MatchTemplate(tpl, path string) bool {
	pt, err := ParsePathTemplate(tpl)
	if err != nil || netguard.CheckPath(path) != nil {
		return false
	}
	_, ok := pt.Match(path, false)
	return ok
}

// FenceHolds reports whether an absolute URL lies inside one of a slot's resolved fence entries, given as manifest
// fence strings without placeholders ("https://api.github.com/", "https://github.com/login/oauth/access_token").
// The URL must pass netguard.ParseURL; an entry ending in "/" holds the URLs under it at that boundary, any other
// entry only itself (brokerlocal.InFence). The query is ignored. Entries that are not valid resolved fence
// entries hold nothing.
func FenceHolds(entries []string, rawURL string) bool {
	t, err := netguard.ParseURL(rawURL)
	if err != nil {
		return false
	}
	fence := make([]brokerlocal.FenceEntry, 0, len(entries))
	for _, s := range entries {
		e, err := fillTemplate(s, func(string) (string, error) { return "", errNoConfig })
		if err == nil {
			fence = append(fence, e)
		}
	}
	return brokerlocal.InFence(fence, t)
}
