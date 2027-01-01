package kit

import "viakelso.com/kelso/pkg/manifest"

// Wanted is the body of a request on a route with find (09 Watch specs): the broker answers with this item alone.
type Wanted = manifest.Wanted

// PlainText is a text as TextDigest compares it: a service may keep &, < and > as entities.
func PlainText(text string) string { return manifest.PlainText(text) }

// TextDigest is the SHA-256 (hex) of a text, by which Wanted names an item whose id isn't known.
func TextDigest(text string) string { return manifest.TextDigest(text) }
