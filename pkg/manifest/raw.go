package manifest

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/netguard"
)

// CheckRawPath checks the path of a raw HTTP request (09 Tier 3): it must pass netguard.CheckPath, its first
// segment must not look like a URL scheme ("/https:/…"), and it must lie under one of the raw prefixes. A prefix
// ending in "/" or "." holds the paths that start with it ("/repos/", Slack's "/conversations."); any other prefix
// holds itself and the paths below it at a "/" boundary ("/user" holds "/user" and "/user/repos", never "/users").
func CheckRawPath(path string, prefixes []string) error {
	if err := netguard.CheckPath(path); err != nil {
		return fmt.Errorf("%w: %w", ErrBadPath, err)
	}
	first, _, _ := strings.Cut(path[1:], "/")
	if strings.Contains(first, ":") {
		return fmt.Errorf("%w: absolute URLs are refused", ErrBadPath)
	}
	for _, p := range prefixes {
		if RawPrefixHolds(p, path) {
			return nil
		}
	}
	return ErrOutsideRaw
}

// RawPrefixHolds reports whether a raw prefix holds path (see CheckRawPath).
func RawPrefixHolds(prefix, path string) bool {
	if prefix == "" {
		return false
	}
	if strings.HasSuffix(prefix, "/") || strings.HasSuffix(prefix, ".") {
		return strings.HasPrefix(path, prefix)
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

var methodFieldRE = regexp.MustCompile(`(?i)name\s*=\s*["']?_method\b`)

// OverridesMethod reports whether a raw request carries a "_method" parameter, in the query or in a non-JSON body:
// some stacks read it as the request's real method, so a POST a rule allows could become a DELETE it does not.
// Both "&" and ";" separate parameters; names are percent-decoded, trimmed and compared case-insensitively;
// multipart field names count too.
func OverridesMethod(query, contentType string, body []byte) bool {
	if hasMethodParam(strings.TrimPrefix(query, "?")) {
		return true
	}
	if len(body) == 0 || isJSON(contentType) {
		return false
	}
	text := string(body)
	return hasMethodParam(text) || methodFieldRE.MatchString(text)
}

func hasMethodParam(s string) bool {
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '&' || r == ';' }) {
		name, _, _ := strings.Cut(part, "=")
		if dec, err := url.QueryUnescape(name); err == nil {
			name = dec
		}
		if strings.EqualFold(strings.TrimSpace(name), "_method") {
			return true
		}
	}
	return false
}

func isJSON(contentType string) bool {
	mt, _, _ := strings.Cut(contentType, ";")
	mt = strings.ToLower(strings.TrimSpace(mt))
	sub, ok := strings.CutPrefix(mt, "application/")
	return ok && (sub == "json" || strings.HasSuffix(sub, "+json"))
}

// AllBases returns the raw bases in order: the first (Base and Prefixes), then Bases.
func (r *Raw) AllBases() []RawBase {
	if r == nil {
		return nil
	}
	out := []RawBase{{Base: r.Base, Prefixes: slices.Clone(r.Prefixes)}}
	for _, b := range r.Bases {
		out = append(out, RawBase{Base: b.Base, Prefixes: slices.Clone(b.Prefixes)})
	}
	return out
}

// AllPrefixes returns the prefixes of every raw base.
func (r *Raw) AllPrefixes() []string {
	var out []string
	for _, b := range r.AllBases() {
		out = append(out, b.Prefixes...)
	}
	return out
}

// rawBaseOf returns the index of the raw base whose prefixes hold path, or -1. Lint keeps the prefixes of different
// bases apart, so at most one does; the first wins in a manifest that skipped lint.
func rawBaseOf(bases []RawBase, path string) int {
	for i, b := range bases {
		for _, p := range b.Prefixes {
			if RawPrefixHolds(p, path) {
				return i
			}
		}
	}
	return -1
}

// rawRouteTemplate returns a route's path template relative to a raw base: the route's own base
// (its named fence entry, else its slot's first prefix entry) must be the raw base or lie below it, and the part of
// it below the raw base becomes the template's leading segments ("/calendar/v3" + "/calendars/{calendar}" under
// the raw base https://www.googleapis.com). ok is false for a route outside the raw base.
func rawRouteTemplate(m Manifest, rt Route, rawBase string) (PathTemplate, bool) {
	rb, err := baseTemplate(m, slotOf(rt), rt.Base)
	if err != nil {
		return PathTemplate{}, false
	}
	b := strings.TrimSuffix(rawBase, "/") + "/"
	below, ok := strings.CutPrefix(rb, b)
	if !ok {
		return PathTemplate{}, false
	}
	pre := ""
	if below = strings.TrimSuffix(below, "/"); below != "" {
		pre = "/" + below
	}
	tpl, err := ParsePathTemplate(pre + rt.Path)
	return tpl, err == nil
}

// rawRelative returns a template's path below a raw base ("/graphql" for "https://api.github.com/graphql" under
// "https://api.github.com"), if the base holds it.
func rawRelative(full, rawBase string) (string, bool) {
	b := strings.TrimSuffix(rawBase, "/")
	rel, ok := strings.CutPrefix(full, b+"/")
	if !ok {
		return "", false
	}
	return "/" + rel, true
}
