package kit

import (
	"net/http"
	"net/url"
	"strings"
)

// LinkNext finds the rel="next" target of RFC 8288 Link headers (GitHub, GitLab) and returns its query parameters,
// which a connector keeps as its service cursor. ok is false when there is no next link or it doesn't parse. The
// target's scheme, host and path are ignored: the next request is built from the op's own route.
func LinkNext(h http.Header) (url.Values, bool) {
	for _, line := range h.Values("Link") {
		if len(line) > 8192 {
			continue
		}
		for _, link := range splitLinks(line) {
			target, params, ok := parseLink(link)
			if !ok || !relHas(params, "next") {
				continue
			}
			u, err := url.Parse(target)
			if err != nil {
				return nil, false
			}
			q, err := url.ParseQuery(u.RawQuery)
			if err != nil {
				return nil, false
			}
			return q, true
		}
	}
	return nil, false
}

// splitLinks splits a Link header value at commas outside <…> and quoted strings.
func splitLinks(s string) []string {
	var out []string
	inURI, inQuote, start := false, false, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case inQuote && c == '\\':
			i++
		case inQuote:
			inQuote = c != '"'
		case c == '<':
			inURI = true
		case c == '>':
			inURI = false
		case c == '"' && !inURI:
			inQuote = true
		case c == ',' && !inURI:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// parseLink parses `<target>; name=value; name="value"`.
func parseLink(s string) (string, map[string]string, bool) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "<") {
		return "", nil, false
	}
	end := strings.IndexByte(s, '>')
	if end < 0 {
		return "", nil, false
	}
	target := s[1:end]
	params := map[string]string{}
	for p := range strings.SplitSeq(s[end+1:], ";") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		k, v, _ := strings.Cut(p, "=")
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		params[strings.ToLower(strings.TrimSpace(k))] = v
	}
	return target, params, true
}

func relHas(params map[string]string, rel string) bool {
	for r := range strings.FieldsSeq(params["rel"]) {
		if strings.EqualFold(r, rel) {
			return true
		}
	}
	return false
}
