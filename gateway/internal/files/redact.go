package files

import (
	"context"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
)

// File secrets in the gateway's logs (25 Following redirects, File secrets). A file secret is a bearer link: a
// signed URL (a route's query: signed, a Notion file URL) and the path and query of every hop after the first.
// The gateway sees only the first kind: it builds the file step's first request, signed query included, and the
// broker reports later hops by host only. No log line, audit entry, error, metric label or panic message of the
// gateway may carry one; only the host may appear.
//
// The op runtime never logs a request URL and its errors name no URL. As a second line, the gateway's logger is
// wrapped with Handler, which rewrites every URL that carries a query (and every URL on a host the caller marks
// as a file host) in string attributes, errors and the message to its scheme and host.

// Redacted replaces the path and query of a URL that may be a file secret.
const Redacted = "/[file-secret]"

// urlPattern finds absolute http(s) URLs in free text: the scheme, the authority, and everything up to a space,
// quote or angle bracket.
var urlPattern = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`)

// Host returns the lower-cased host (without port or userinfo) of an absolute URL, "" when raw isn't one. It is
// what a log line or an audit entry may name of a file step's URL.
func Host(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// Scrub returns s with every URL that carries a query, or whose host is in fileHosts, cut to its scheme and host
// followed by Redacted. Other text is unchanged.
func Scrub(s string, fileHosts map[string]bool) string {
	if !strings.Contains(s, "://") {
		return s
	}
	return urlPattern.ReplaceAllStringFunc(s, func(m string) string {
		u, err := url.Parse(m)
		if err != nil || u.Host == "" {
			// Not a URL we can read: keep only what precedes the authority's end.
			return cutAuthority(m) + Redacted
		}
		host := strings.ToLower(u.Hostname())
		if u.RawQuery == "" && !u.ForceQuery && !strings.Contains(m, "?") && !fileHosts[host] && u.User == nil {
			return m
		}
		return strings.ToLower(u.Scheme) + "://" + host + Redacted
	})
}

// cutAuthority returns scheme://authority of a URL-looking string, dropping userinfo.
func cutAuthority(m string) string {
	i := strings.Index(m, "://")
	rest := m[i+3:]
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		rest = rest[at+1:]
	}
	return strings.ToLower(m[:i]) + "://" + strings.ToLower(rest)
}

// Handler wraps a slog.Handler so that no record it passes on carries a file secret: the message, every string
// attribute, every error attribute and every group member are scrubbed (Scrub). fileHosts are hosts whose URLs are
// always redacted, query or not (the manifests' cred: none file hosts, whose paths can be bearer links).
func Handler(next slog.Handler, fileHosts ...string) slog.Handler {
	hosts := make(map[string]bool, len(fileHosts))
	for _, h := range fileHosts {
		hosts[strings.ToLower(h)] = true
	}
	return &redactHandler{next: next, hosts: hosts}
}

type redactHandler struct {
	next  slog.Handler
	hosts map[string]bool
}

func (h *redactHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}

func (h *redactHandler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, Scrub(r.Message, h.hosts), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(h.attr(a))
		return true
	})
	return h.next.Handle(ctx, out)
}

func (h *redactHandler) WithAttrs(as []slog.Attr) slog.Handler {
	clean := make([]slog.Attr, len(as))
	for i, a := range as {
		clean[i] = h.attr(a)
	}
	return &redactHandler{next: h.next.WithAttrs(clean), hosts: h.hosts}
}

func (h *redactHandler) WithGroup(name string) slog.Handler {
	return &redactHandler{next: h.next.WithGroup(name), hosts: h.hosts}
}

func (h *redactHandler) attr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, Scrub(v.String(), h.hosts))
	case slog.KindGroup:
		g := v.Group()
		clean := make([]any, len(g))
		for i, m := range g {
			clean[i] = h.attr(m)
		}
		return slog.Group(a.Key, clean...)
	case slog.KindAny:
		switch x := v.Any().(type) {
		case error:
			return slog.String(a.Key, Scrub(x.Error(), h.hosts))
		case interface{ String() string }:
			return slog.String(a.Key, Scrub(x.String(), h.hosts))
		case []byte:
			return slog.String(a.Key, Scrub(string(x), h.hosts))
		}
	}
	return slog.Attr{Key: a.Key, Value: v}
}
