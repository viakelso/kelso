package kit

import (
	"slices"
	"strings"
)

// PastedLink is a link somebody pasted without what often comes with one: white space around it, and <…>.
func PastedLink(link string) string {
	link = strings.TrimSpace(link)
	if s, ok := strings.CutPrefix(link, "<"); ok {
		link = strings.TrimSuffix(s, ">")
	}
	return link
}

// LinkPathMoves reports whether a browser asks for another path than the one written, without its first slash: it resolves dots,
// takes a backslash for a slash, and leaves tabs and line breaks out. An empty part, but for the last, counts too: a service's own
// addresses have none. A link that is read from its text names something else then than what its reader would open.
func LinkPathMoves(path string) bool {
	return slices.ContainsFunc(strings.Split(strings.TrimSuffix(path, "/"), "/"), func(part string) bool {
		dots := strings.ReplaceAll(strings.ToLower(part), "%2e", ".")
		return dots == "" || dots == "." || dots == ".." || strings.ContainsAny(part, "\\\t\r\n")
	})
}
