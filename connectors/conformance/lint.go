package conformance

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
)

// LintManifest checks a manifest against the rules of 09 (kelso connector lint) that need no previous release:
//
//   - id lower-case, version semver, contract = manifest.ContractVersion;
//   - op ids "<connector>.<noun>[.<sub-noun>].<verb>", unique per version;
//   - reads: risk 1, no effects, routes GET or HEAD or a POST marked read_post;
//   - writes: risk 2..4, an idempotency class; verb delete carries destructive; risk 4 carries irreversible;
//   - known effects, flow roles and wire modes; cache_ttl only on reads and at most 60 s; covers name known ops;
//   - every route is absolute, has whole-segment placeholders, each named once, and lies inside its slot's fence;
//   - a read_post route is never the GraphQL path (in any case, with a trailing slash, or below it): GraphQL goes
//     through the GraphQL tier and its classifier, not a templated read;
//   - fence entries may hold {config.*} templates (filled from the connection config); lint fills them with a
//     sample value before checking.
//   - a connector with credentials has an account probe inside the fence; an OAuth token URL is an exact entry of
//     the oauth fence.
//
// The comparison with the previous release ("a minor version only adds or narrows") and the full lint are
// pkg/manifest's (manifest.CompatFindings, manifest.Lint). InFence and MatchTemplate restate the broker's matchers
// (manifest.FenceHolds, manifest.MatchTemplate) independently; differential tests keep them equal, and the
// conformance Ctx requires both to accept every request.
func LintManifest(m manifest.Manifest) []string {
	templates := m // the fence before the sample config, for a token URL at one well-known host
	m.Fence = sampleFence(m.Fence)
	var out []string
	add := func(s string) { out = append(out, s) }
	if !regexp.MustCompile(`^[a-z][a-z0-9-]*$`).MatchString(m.ID) {
		add("id must be lower-case kebab")
	}
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(m.Version) {
		add("version must be semver")
	}
	if m.Contract != manifest.ContractVersion {
		add("contract must be " + strconv.Itoa(manifest.ContractVersion))
	}
	mailM := m.IsMail()
	for slot, entries := range m.Fence {
		for _, e := range entries {
			if mailM {
				u, err := url.Parse(strings.ReplaceAll(e, ":config-sample", ":1")) // a templated port
				// A mail connector's fence names servers (ADR-0060): imap:// and submission:// with a host and port.
				if err != nil || (u.Scheme != "imap" && u.Scheme != "submission") || u.Host == "" || u.Port() == "" ||
					(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
					add("fence " + slot + ": entry " + e + " is not an imap:// or submission:// server")
				}
				continue
			}
			u, err := url.Parse(e)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
				add("fence " + slot + ": entry " + e + " is not an https URL without query")
			}
		}
	}
	ids := map[string]bool{}
	for _, o := range m.Ops {
		ids[o.ID] = true
	}
	seen := map[string]bool{}
	for _, o := range m.Ops {
		out = append(out, lintOp(m, o, ids, seen)...)
	}
	out = append(out, LintFiles(m)...) // files.go
	if len(m.Auth.Variants) > 0 {
		if m.Account == nil {
			add("a connector with credentials declares an account probe (06 Identity probe)")
		} else if m.Account.Probe.Mail {
			if !mailM || m.Account.Alt != nil {
				add("a mail probe is for mail manifests only, without an alternative probe")
			}
		} else {
			if !probeInFence(m, m.Account.Probe) {
				add("account probe is not inside the default fence")
			}
			if len(m.Account.ID) == 0 {
				add("account probe declares no id pointer")
			}
			if m.Account.Alt != nil && !probeInFence(m, m.Account.Alt.Probe) {
				add("alternative account probe is not inside the default fence")
			}
		}
	}
	for _, v := range m.Auth.Variants {
		switch v.Kind {
		case manifest.AuthOAuth2:
			if v.OAuth == nil {
				add("auth " + v.ID + ": oauth2 without oauth settings")
				continue
			}
			if !manifest.TokenURLListed(templates, v.OAuth.TokenURL) {
				add("auth " + v.ID + ": token_url is not an exact entry of the oauth fence")
			}
			if v.OAuth.PKCE != "S256" {
				add("auth " + v.ID + ": pkce must be S256")
			}
		case manifest.AuthBearer, manifest.AuthHeader, manifest.AuthBasic, manifest.AuthPassword:
		case manifest.AuthQuery:
			if v.Query == nil || v.Query.Name == "" {
				add("auth " + v.ID + ": query placement without a name")
			}
		case manifest.AuthPath:
			if v.Path == nil {
				add("auth " + v.ID + ": path placement without a path block")
			}
		default:
			add("auth " + v.ID + ": unknown kind " + v.Kind)
		}
	}
	return out
}

var knownEffects = []string{manifest.EffectOutward, manifest.EffectMoney, manifest.EffectCost, manifest.EffectDestructive,
	manifest.EffectSecurity, manifest.EffectIrreversible}

var knownFlows = []string{manifest.FlowUntrustedContent, manifest.FlowPrivateData, manifest.FlowPublicSink}

var opID = regexp.MustCompile(`^[a-z][a-z0-9-]*(\.[a-z][a-z0-9_-]*){2,}$`)

func lintOp(m manifest.Manifest, o manifest.Op, ids, seen map[string]bool) []string {
	at := o.ID + "@" + strconv.Itoa(o.Version)
	var out []string
	add := func(s string) { out = append(out, at+": "+s) }
	if !opID.MatchString(o.ID) || !strings.HasPrefix(o.ID, m.ID+".") {
		add("id must be " + m.ID + ".<noun>[.<sub-noun>].<verb> in lower case")
	}
	if seen[at] {
		add("listed twice")
	}
	seen[at] = true
	if o.Version < 1 {
		add("version is a positive integer")
	}
	verb := o.ID[strings.LastIndexByte(o.ID, '.')+1:]
	for _, e := range o.Effects {
		if !slices.Contains(knownEffects, e) {
			add("unknown effect " + e)
		}
	}
	for _, f := range o.Flow {
		if !slices.Contains(knownFlows, f) {
			add("unknown flow role " + f)
		}
	}
	switch o.Kind {
	case manifest.KindRead:
		if o.Risk != 1 {
			add("a read has risk 1")
		}
		if len(o.Effects) > 0 {
			add("a read has no effects")
		}
		if o.Idempotency != "" && o.Idempotency != manifest.IdempotencyNatural {
			add("a read is naturally idempotent")
		}
	case manifest.KindWrite:
		if o.Risk < 2 || o.Risk > 4 {
			add("a write has risk 2..4")
		}
		if !slices.Contains([]string{manifest.IdempotencyKey, manifest.IdempotencyNatural, manifest.IdempotencyAtMostOnce}, o.Idempotency) {
			add("a write declares its idempotency (key, natural or at_most_once)")
		}
		if o.CacheTTL != 0 {
			add("cache_ttl is for reads only")
		}
	default:
		add("kind must be read or write")
	}
	if verb == "delete" && !slices.Contains(o.Effects, manifest.EffectDestructive) {
		add("verb delete carries the destructive effect")
	}
	if o.Risk == 4 && !slices.Contains(o.Effects, manifest.EffectIrreversible) {
		add("risk 4 carries the irreversible effect")
	}
	if o.CacheTTL < 0 || o.CacheTTL > 60 {
		add("cache_ttl is at most 60 s")
	}
	if o.Wire != "" && o.Wire != manifest.WireSingle && o.Wire != manifest.WireMulti {
		add("unknown wire mode " + o.Wire)
	}
	for _, c := range o.Covers {
		if !ids[c] {
			add("covers unknown op " + c)
		}
	}
	if len(o.Routes) == 0 {
		add("declare the routes it sends")
	}
	for _, r := range o.Routes {
		if r.Verb != "" {
			// A mail verb (ADR-0060): a known verb of the op's kind, with no HTTP parts.
			class, ok := mailwire.ClassOf(r.Verb)
			switch {
			case !ok:
				add("route " + r.Verb + ": unknown mail verb")
			case o.Kind == manifest.KindRead && class.Kind != manifest.KindRead:
				add("route " + r.Verb + ": a read's verbs are read verbs")
			case r.Method != "" || r.Path != "" || r.Host != "" || r.Base != "":
				add("route " + r.Verb + ": a mail verb has no method, path, host or base")
			case !m.IsMail():
				add("route " + r.Verb + ": a mail verb in a manifest without a mail fence")
			}
			continue
		}
		if r.Tool != nil {
			// A tool of one of the connector's MCP servers, with no HTTP parts.
			id, _ := manifest.SplitTool(r.Tool.Name)
			if _, ok := m.MCPServer(id); !ok || r.Method != "" || r.Path != "" || r.Host != "" || r.Base != "" || r.Slot != "" {
				add("route " + r.Tool.Name + ": a tool of one of the connector's MCP servers, without method, path, host, base or slot")
			}
			continue
		}
		rt := r.Method + " " + r.Path
		if !slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}, r.Method) {
			add("route " + rt + ": unknown method")
		}
		if r.ReadPost && r.Method != "POST" {
			add("route " + rt + ": read_post on a method other than POST")
		}
		if r.DeleteBody && (r.Method != "DELETE" || o.Kind != manifest.KindWrite) {
			add("route " + rt + ": delete_body on a method other than a write's DELETE")
		}
		readSafe := r.Method == "GET" || r.Method == "HEAD" || r.Method == "POST" && r.ReadPost
		if o.Kind == manifest.KindRead && !readSafe {
			add("route " + rt + ": a read's routes are GET or HEAD, or a POST marked read_post")
		}
		if !strings.HasPrefix(r.Path, "/") || strings.ContainsAny(r.Path, "?#") {
			add("route " + rt + ": path is absolute and has no query")
			continue
		}
		if !wholeSegmentPlaceholders(r.Path) {
			add("route " + rt + ": placeholders must be whole segments")
			continue
		}
		if repeatedPlaceholder(r.Path) {
			add("route " + rt + ": a placeholder is named twice")
		}
		// A read_post route on the GraphQL path would make any document a read, unless it pins its documents: then
		// the broker sends only those (their hashes), and the raw tiers never reach it (raw HTTP refuses the GraphQL
		// path, raw GraphQL is a write unless graphql.queries pins it). Linear's typed reads are such routes.
		if r.ReadPost && len(r.Documents) == 0 && m.GraphQL != nil && underPath(r.Path, m.GraphQL.Path) {
			add("route " + rt + ": read_post on the GraphQL path")
		}
		if r.Host != "" {
			continue // the first hop is on a files host (LintFiles)
		}
		// The fence is sampled (LintManifest), so the base is too: a base is written as its fence template.
		base, err := kit.RouteBaseURL(manifest.Manifest{Fence: m.Fence}, nil, r.Slot, configTemplate.ReplaceAllString(r.Base, "config-sample"))
		if err != nil {
			add("route " + rt + ": slot has no fence prefix")
			continue
		}
		if !InFence(m.Fence[slotName(r.Slot)], base+sample(r.Path)) {
			add("route " + rt + ": outside the fence")
		}
	}
	return out
}

var configTemplate = regexp.MustCompile(`\{config\.[A-Za-z0-9_]+\}`)

// sampleFence returns a copy of a fence with every {config.*} template filled with a sample value.
func sampleFence(f map[string][]string) map[string][]string {
	out := make(map[string][]string, len(f))
	for slot, entries := range f {
		for _, e := range entries {
			out[slot] = append(out[slot], configTemplate.ReplaceAllString(e, "config-sample"))
		}
	}
	return out
}

// repeatedPlaceholder reports whether a route path names a placeholder twice.
func repeatedPlaceholder(p string) bool {
	seen := map[string]bool{}
	for seg := range strings.SplitSeq(p, "/") {
		if strings.HasPrefix(seg, "{") {
			if seen[seg] {
				return true
			}
			seen[seg] = true
		}
	}
	return false
}

// underPath reports whether path is base or lies below it, ignoring case and trailing slashes.
func underPath(path, base string) bool {
	p := strings.TrimRight(strings.ToLower(path), "/")
	b := strings.TrimRight(strings.ToLower(base), "/")
	if b == "" {
		return false
	}
	return p == b || strings.HasPrefix(p, b+"/")
}

func slotName(s string) string {
	if s == "" {
		return "default"
	}
	return s
}

func wholeSegmentPlaceholders(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if !strings.ContainsAny(seg, "{}") {
			continue
		}
		if len(seg) < 3 || seg[0] != '{' || seg[len(seg)-1] != '}' || strings.ContainsAny(seg[1:len(seg)-1], "{}") {
			return false
		}
	}
	return true
}

// sample fills every placeholder with "x".
func sample(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if strings.HasPrefix(s, "{") {
			segs[i] = "x"
		}
	}
	return strings.Join(segs, "/")
}

func probeInFence(m manifest.Manifest, p manifest.Probe) bool {
	u := p.URL
	if u == "" {
		base, err := kit.BaseURL(manifest.Manifest{Fence: m.Fence}, nil, "default")
		if err != nil || !strings.HasPrefix(p.Path, "/") {
			return false
		}
		u = base + p.Path
	}
	return InFence(m.Fence["default"], u)
}

// InFence reports whether an absolute URL lies inside one of a slot's resolved fence entries: under a prefix entry
// (ending in "/") at that boundary, or equal to an exact entry, ignoring the query. It restates the broker's rule
// (manifest.FenceHolds, netguard.ParseURL) independently, so a differential test can hold them equal: the URL is
// printable ASCII, "https://" in lower case, without userinfo, fragment or backslash; the host compares
// case-insensitively and ":443" is the default port; the path is canonical (CanonicalPath); a query, if present,
// is non-empty and well formed.
func InFence(entries []string, raw string) bool {
	host, path, ok := splitURL(raw, true)
	if !ok {
		return false
	}
	for _, e := range entries {
		eh, ep, ok := splitURL(e, false)
		if !ok || eh != host {
			continue
		}
		if strings.HasSuffix(ep, "/") && strings.HasPrefix(path, ep) || path == ep {
			return true
		}
	}
	return false
}

// splitURL returns the lower-cased authority (without a default port) and the escaped path of a strict https URL.
func splitURL(raw string, queryOK bool) (host, path string, ok bool) {
	if len(raw) > 8192 {
		return "", "", false
	}
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c <= 0x20 || c >= 0x7f {
			return "", "", false
		}
	}
	rest, ok := strings.CutPrefix(raw, "https://")
	if !ok || strings.ContainsAny(rest, "#\\") {
		return "", "", false
	}
	end := strings.IndexAny(rest, "/?")
	if end <= 0 || rest[end] != '/' || strings.ContainsRune(rest[:end], '@') {
		return "", "", false
	}
	host = strings.TrimSuffix(strings.ToLower(rest[:end]), ":443")
	path, query, hasQuery := strings.Cut(rest[end:], "?")
	if !CanonicalPath(path) || hasQuery && (!queryOK || !wellFormedQuery(query)) {
		return "", "", false
	}
	return host, path, true
}

func wellFormedQuery(q string) bool {
	if q == "" {
		return false
	}
	for i := 0; i < len(q); i++ {
		switch c := q[i]; {
		case c == '%':
			if i+2 >= len(q) || !isHex(q[i+1]) || !isHex(q[i+2]) {
				return false
			}
			i += 2
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~!$&'()*+,=:@;/?", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

// CanonicalPath reports whether an escaped absolute path is one the broker accepts (netguard.CheckPath): at most
// 4096 bytes, no empty segment except a trailing one, and every segment in its one canonical spelling
// (url.PathEscape of its decoded value) with a decoded value that is a plain segment: not "." or "..", valid
// UTF-8, without "/", "\", ";", ASCII controls or "%" followed by two hex digits.
func CanonicalPath(p string) bool {
	if p == "" || p[0] != '/' || len(p) > 4096 {
		return false
	}
	segs := strings.Split(p[1:], "/")
	for i, seg := range segs {
		if seg == "" && i == len(segs)-1 {
			continue
		}
		d, err := url.PathUnescape(seg)
		if err != nil || url.PathEscape(d) != seg || !plainValue(d) {
			return false
		}
	}
	return true
}

// plainValue is kit.PlainSegment without its length cap (a path segment may be longer than a placeholder value).
func plainValue(v string) bool {
	if v == "" || v == "." || v == ".." || !utf8.ValidString(v) {
		return false
	}
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c == '/' || c == '\\' || c == ';' || c < 0x20 || c == 0x7f:
			return false
		case c == '%' && i+2 < len(v) && isHex(v[i+1]) && isHex(v[i+2]):
			return false
		}
	}
	return true
}

// MatchTemplate reports whether a concrete escaped path, relative to the slot's fence base, is an instance of a
// route template: the path is canonical (CanonicalPath), has the template's number of segments, equals its literal
// segments exactly (case-sensitively) and fills each placeholder with exactly one non-empty segment. It restates
// manifest.MatchTemplate independently; a differential test holds them equal on valid templates.
func MatchTemplate(tpl, path string) bool {
	if strings.HasSuffix(tpl, "+}") {
		return MatchFileTemplate(tpl, path) // "{name+}" (files.go)
	}
	if !CanonicalPath(path) || !strings.HasPrefix(tpl, "/") {
		return false
	}
	ts, ps := strings.Split(tpl[1:], "/"), strings.Split(path[1:], "/")
	if len(ts) != len(ps) {
		return false
	}
	for i, t := range ts {
		if len(t) > 2 && t[0] == '{' && t[len(t)-1] == '}' {
			if ps[i] == "" {
				return false
			}
			continue
		}
		if t != ps[i] {
			return false
		}
	}
	return true
}
