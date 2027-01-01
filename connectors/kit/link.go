package kit

import (
	"slices"
	"strings"
)

// PastedLink is a link somebody pasted without what often comes with one: white space around it, <…>, a name after | in those,
// and &amp; for & in its query.
func PastedLink(link string) string {
	link = strings.TrimSpace(link)
	if s, ok := strings.CutPrefix(link, "<"); ok {
		link, _, _ = strings.Cut(s, ">")
		link, _, _ = strings.Cut(link, "|")
	}
	if i := strings.IndexByte(link, '?'); i >= 0 {
		link = link[:i] + strings.ReplaceAll(link[i:], "&amp;", "&")
	}
	return link
}

// CutLinkEnd leaves off the full stops and brackets of the text that a link stood in. It is for a link whose own end can't be one
// of them. Dots that are a part of the path by themselves stay, since they change it (LinkPathMoves).
func CutLinkEnd(link string) string {
	s := strings.TrimRight(link, ".)]>")
	if s == "" {
		return link
	}
	if c := s[len(s)-1]; c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' {
		return s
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
