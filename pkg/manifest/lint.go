package manifest

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

// Finding is one lint result.
type Finding struct {
	Code string // stable machine-readable code, e.g. "op_read_effects"
	Path string // where, e.g. "ops[3].routes[0].path"
	Msg  string
}

func (f Finding) String() string { return f.Path + ": " + f.Code + ": " + f.Msg }

// ErrLint is wrapped by Check and CheckCompat when there are findings.
var ErrLint = errors.New("manifest: lint failed")

// Check runs Lint and returns its findings as one error, or nil.
func Check(m Manifest) error { return findingsErr(Lint(m)) }

func findingsErr(fs []Finding) error {
	if len(fs) == 0 {
		return nil
	}
	lines := make([]string, len(fs))
	for i, f := range fs {
		lines[i] = f.String()
	}
	return fmt.Errorf("%w:\n%s", ErrLint, strings.Join(lines, "\n"))
}

type linter struct {
	m  Manifest
	fs []Finding
}

func (l *linter) add(path, code, format string, args ...any) {
	l.fs = append(l.fs, Finding{Code: code, Path: path, Msg: fmt.Sprintf(format, args...)})
}

// Request header names that must never be in the request allow-list: the broker injects or strips them.
var forbiddenRequestHeaders = []string{"authorization", "cookie", "host", "content-length", "transfer-encoding",
	"connection", "te", "upgrade", "keep-alive", "trailer", "proxy-authorization", "proxy-connection", "forwarded",
	"x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-http-method-override", "x-method-override",
	"x-http-method"}

// Response headers that are always dropped (06 Outbound, header hygiene).
var forbiddenResponseHeaders = []string{"set-cookie", "set-cookie2", "www-authenticate", "proxy-authenticate"}

var headerTokenRE = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]{1,64}$`)

// Lint checks a manifest's consistency (09 Manifest, `kelso connector lint`). It reports every finding, sorted by
// path. Checks:
//
//   - id, semver version and contract; config fields; fence templates (a "default" slot, https, placeholders that
//     name config fields);
//   - auth variants (known kinds, the injection spec each kind needs, OAuth with PKCE S256, a confidential client
//     and its token URL inside a fence); an OAuth or token connector has an account probe, whose request lies
//     inside the fence and whose pointers are valid (a probe body is a JSON object, on a POST probe only);
//   - raw, GraphQL and header settings (request headers never include credentials, cookies or hop-by-hop
//     headers; Set-Cookie and auth challenges are never passed back; fixed headers (headers.fixed) never name
//     those, content or proxy headers, and their values are short printable ASCII);
//   - ops: ids "<connector>.<noun>[.<sub-noun>].<verb>", unique per version; reads have risk 1 and no effects;
//     writes have risk ≥ 2 and an idempotency class; a "delete" verb carries destructive; risk 4 carries
//     irreversible; effects and flows are known; every route has a known method, a valid template and a slot whose
//     fence has a prefix entry for the route to be relative to (so the route lies inside the fence); a read op's routes are GET/HEAD or read_post POSTs;
//     documents (GraphQL document pins) are distinct document hashes on POST routes, and a route on a base beside an
//     exact entry is a POST that pins them; covers and
//     replaced_by name ops of this manifest; cache_ttl ≤ 60 s and only on reads; reads name other read ops
//     of this manifest with risk 1 and no effects (reads.go).
//
// That writes have a preview is a property of connector code; the conformance kit checks it, not this lint.
func Lint(m Manifest) []Finding {
	l := &linter{m: m}
	l.top()
	l.config()
	l.fence()
	l.auth()
	l.endAccess()
	l.opScopes()
	l.account()
	l.tiers()
	l.patterns() // patterns.go
	l.mcp()      // tier 2r (mcp.go)
	l.ops()
	l.lintBrowsers()      // browsers.go
	l.surfaces()          // surfaces.go
	l.watches()           // lint_watch.go
	l.rateGroupsOfCalls() // rategroups.go
	l.lintRateShare()
	l.providerRules() // provider_rules.go
	l.tiedUses()      // tied_uses.go
	l.subjects()
	l.files()    // lint_files.go
	l.lintMail() // ADR-0060 (mail.go)
	l.defaults() // defaults.go
	slices.SortStableFunc(l.fs, func(a, b Finding) int { return strings.Compare(a.Path, b.Path) })
	return l.fs
}

// ReservedID is the connector id no manifest may take: approved kelso.* ops are kelso's internal ops.
const ReservedID = "kelso"

func (l *linter) top() {
	m := l.m
	if !brokerlocal.ValidConnectorID(m.ID) {
		l.add("id", "id_invalid", "connector id must be lower-case letters, digits, '_' and '-', starting with a letter")
	}
	if m.ID == ReservedID {
		l.add("id", "id_reserved", "%q is kelso's own: its ops are internal (kelso.*) and never a connector's", ReservedID)
	}
	if _, err := ParseSemver(m.Version); err != nil {
		l.add("version", "version_invalid", "%v", err)
	}
	if m.Contract != ContractVersion {
		l.add("contract", "contract_unsupported", "contract %d, this lint knows %d", m.Contract, ContractVersion)
	}
	if len(m.Extensions) > 0 {
		l.add("x", "extensions_unknown", "extension fields are reserved for later contract versions")
	}
	if m.Partitions != nil && !validIdent(m.Partitions.Field) {
		l.add("partitions.field", "partition_invalid", "partition field must be an identifier")
	}
	if m.Webhooks != nil && m.Webhooks.Scheme == "" {
		l.add("webhooks.scheme", "webhooks_invalid", "a webhook scheme is required")
	}
	for name, g := range m.RateGroups {
		if !validIdent(name) || !(g.RPS > 0) {
			l.add("rate_groups."+name, "rate_group_invalid", "rate groups need an identifier and rps > 0")
		}
	}
	if lim := m.Limits; lim != nil && (lim.MaxRequestBytes < 0 || lim.MaxResponseBytes < 0) {
		l.add("limits", "limits_invalid", "limits must not be negative")
	}
	for i, s := range m.Streams {
		p := fmt.Sprintf("streams[%d]", i)
		if s.Kind == "" {
			l.add(p+".kind", "stream_invalid", "a stream kind is required")
		}
		if s.Slot != "" && m.Fence[s.Slot] == nil {
			l.add(p+".slot", "slot_unknown", "slot %q has no fence", s.Slot)
		}
	}
}

func (l *linter) config() {
	for i, f := range l.m.Config {
		p := fmt.Sprintf("config[%d]", i)
		if !validIdent(f.Name) || slices.ContainsFunc(l.m.Config[:i], func(g ConfigField) bool { return g.Name == f.Name }) {
			l.add(p+".name", "config_name_invalid", "config names are unique identifiers")
		}
		if f.Pattern != "" {
			if _, err := regexp.Compile(`^(?:` + f.Pattern + `)$`); err != nil {
				l.add(p+".pattern", "config_pattern_invalid", "pattern is not RE2")
			}
		}
		l.wellKnown(p, f)
	}
}

// wellKnown checks a config field's well-known host patterns (26 Well-known hosts): each is a host or "*." and a
// host of at least two labels, its instances match the field's own pattern and value grammar, and the field is
// used in the authority of a fence template, never only in a path.
func (l *linter) wellKnown(p string, f ConfigField) {
	if len(f.WellKnown) == 0 {
		return
	}
	if !slices.Contains(fenceHostConfig(l.m), f.Name) {
		l.add(p+".well_known", "config_well_known_unused", "well_known is only for a config field that names a fence host")
	}
	for i, pat := range f.WellKnown {
		q := fmt.Sprintf("%s.well_known[%d]", p, i)
		if err := CheckWellKnownPattern(pat); err != nil {
			l.add(q, "config_well_known_invalid", "%v", err)
			continue
		}
		if slices.Contains(f.WellKnown[:i], pat) {
			l.add(q, "config_well_known_invalid", "duplicate pattern")
		}
		sample := strings.Replace(pat, "*", "a", 1)
		if CheckConfig(Manifest{Config: []ConfigField{{Name: f.Name, Pattern: f.Pattern}}}, map[string]string{f.Name: sample}) != nil {
			l.add(q, "config_well_known_invalid", "an instance of the pattern doesn't match the field's pattern")
		}
	}
}

func (l *linter) fence() {
	if len(l.m.Fence) == 0 || len(l.m.Fence[brokerlocal.SlotDefault]) == 0 {
		l.add("fence", "fence_default_missing", "the default slot needs at least one entry")
	}
	for _, slot := range sortedKeys(l.m.Fence) {
		p := "fence." + slot
		if !validIdent(slot) || brokerlocal.IsAppSlot(slot) {
			l.add(p, "fence_slot_invalid", "slot names are identifiers; the app slot is never sent anywhere")
		}
		for i, tpl := range l.m.Fence[slot] {
			if err := CheckFenceTemplate(tpl, l.m.Config); err != nil {
				l.add(fmt.Sprintf("%s[%d]", p, i), "fence_template_invalid", "%v", err)
			}
			for _, other := range l.m.Fence[slot][:i] {
				if nestedBases(tpl, other) {
					l.add(fmt.Sprintf("%s[%d]", p, i), "fence_nested_base", "prefix entries of one slot must not nest; a route would have two meanings")
				}
			}
		}
	}
}

func (l *linter) auth() {
	if len(l.m.Auth.Variants) == 0 && len(l.m.Ops) > 0 {
		l.add("auth.variants", "auth_missing", "a connector with ops needs an auth variant")
	}
	for i, v := range l.m.Auth.Variants {
		p := fmt.Sprintf("auth.variants[%d]", i)
		if !validIdent(v.ID) || slices.ContainsFunc(l.m.Auth.Variants[:i], func(w AuthVariant) bool { return w.ID == v.ID }) {
			l.add(p+".id", "auth_id_invalid", "variant ids are unique identifiers")
		}
		switch v.Kind {
		case AuthOAuth2, AuthBearer, AuthHeader:
			l.header(p+".header", v.Header)
		case AuthQuery:
			if v.Query == nil || !validQueryName(v.Query.Name) {
				l.add(p+".query", "auth_query_invalid", "query auth needs a parameter name")
			}
		case AuthBasic:
		case AuthPassword:
			if !l.m.IsMail() {
				l.add(p+".kind", "mail_auth", "a password variant is a mail manifest's (its routes are verbs)")
			}
		case AuthPath:
			l.pathAuth(p, v.Path)
		default:
			l.add(p+".kind", "auth_kind_unknown", "unknown kind %q", v.Kind)
		}
		if v.Kind != AuthPath && v.Path != nil {
			l.add(p+".path", "auth_path_invalid", "only path variants carry a path block")
		}
		if v.Kind == AuthOAuth2 {
			l.oauth(p+".oauth", v.OAuth)
		} else if v.OAuth != nil {
			l.add(p+".oauth", "auth_oauth_unexpected", "only oauth2 variants carry an oauth block")
		}
	}
	for _, i := range unreachableTokenVariants(l.m) {
		l.add(fmt.Sprintf("auth.variants[%d]", i), "auth_variant_unreachable",
			"a pasted token goes to the first variant that can carry it (PastedVariant); no token reaches this one")
	}
}

func (l *linter) header(p string, h *HeaderAuth) {
	if h == nil {
		l.add(p, "auth_header_missing", "this kind injects into a header; name it")
		return
	}
	if !headerTokenRE.MatchString(h.Name) {
		l.add(p+".name", "auth_header_invalid", "not a header name")
	}
	if h.Scheme != "" && !headerTokenRE.MatchString(h.Scheme) {
		l.add(p+".scheme", "auth_header_invalid", "not an auth scheme")
	}
}

// pathPrefixRE is the literal text a path variant puts before the secret.
var pathPrefixRE = regexp.MustCompile(`^[A-Za-z0-9_-]{0,16}$`)

// ValidPathPrefix reports whether s is a prefix a path auth variant may put before its secret: at most 16 letters,
// digits, "_" and "-" (lint auth_path_invalid). The broker checks it again when it injects, since it doesn't lint
// the manifests it loads.
func ValidPathPrefix(s string) bool { return pathPrefixRE.MatchString(s) }

// PathSecretOK reports whether a credential can be injected as a path segment: non-empty and only the bytes
// [A-Za-z0-9:_-], so it can't add a segment, a query, a fragment, an escape or a dot segment. The broker and the
// conformance kit refuse any other credential for a path variant, before anything is sent.
func PathSecretOK(b []byte) bool {
	for _, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == ':', c == '_', c == '-':
		default:
			return false
		}
	}
	return len(b) > 0
}

// pathAuth checks a path variant: a valid prefix, and fences whose every entry is a host root, so the broker's
// inserted segment is always the first one of the path and no route can be relative to a deeper base.
func (l *linter) pathAuth(p string, a *PathAuth) {
	if a == nil || !pathPrefixRE.MatchString(a.Prefix) {
		l.add(p+".path", "auth_path_invalid", "path auth needs a prefix of letters, digits, '_' and '-' (at most 16)")
	}
	for _, slot := range sortedKeys(l.m.Fence) {
		if slot == "oauth" {
			continue
		}
		for i, tpl := range l.m.Fence[slot] {
			rest, ok := strings.CutPrefix(tpl, "https://")
			if !ok || strings.Index(rest, "/") != len(rest)-1 {
				l.add(fmt.Sprintf("fence.%s[%d]", slot, i), "auth_path_fence",
					"a connector with path auth has only host-root fence entries (https://host/)")
			}
		}
	}
}

func validQueryName(s string) bool {
	return validIdent(strings.ToLower(strings.ReplaceAll(s, "-", "_")))
}

func (l *linter) oauth(p string, o *OAuth) {
	if o == nil {
		l.add(p, "oauth_missing", "oauth2 variants need an oauth block")
		return
	}
	if _, err := netguard.ParseURL(o.AuthorizeURL); err != nil {
		l.add(p+".authorize_url", "oauth_url_invalid", "%v", err)
	}
	l.inSomeFence(p+".token_url", o.TokenURL)
	if o.UserinfoURL != "" {
		l.inSomeFence(p+".userinfo_url", o.UserinfoURL)
	}
	if o.PKCE != "S256" {
		l.add(p+".pkce", "oauth_pkce", "the broker always uses PKCE S256")
	}
	if o.ClientAuth != "post" && o.ClientAuth != "basic" {
		l.add(p+".client_auth", "oauth_client_auth", "apps are confidential clients: post or basic")
	}
	if none := o.ScopeParam == ScopeParamNone; none != (len(o.Scopes) == 0) {
		l.add(p+".scopes", "oauth_scopes", "name the scopes the connector needs, or none with scope_param none")
	}
	for _, k := range slices.Sorted(maps.Keys(o.AuthorizeParams)) {
		if !slices.Contains(AuthorizeParamsAllowed[k], o.AuthorizeParams[k]) {
			l.add(p+".authorize_params."+k, "oauth_authorize_params", "only access_type, owner and prompt with their listed values")
		}
	}
	l.oauthToken(p, o) // scope_param and token_at (oauth_token.go)
}

// inSomeFence checks that an absolute URL lies inside a fence entry of some slot (resolved with sample config or a
// well-known host).
func (l *linter) inSomeFence(p, raw string) {
	t, err := netguard.ParseURL(raw)
	if err != nil {
		l.add(p, "url_invalid", "%v", err)
		return
	}
	for _, slot := range sortedKeys(l.m.Fence) {
		for _, tpl := range l.m.Fence[slot] {
			if templateHolds(l.m, tpl, t) {
				return
			}
		}
	}
	l.add(p, "url_outside_fence", "not inside any fence entry")
}

func (l *linter) account() {
	a := l.m.Account
	if a == nil {
		if len(l.m.Auth.Variants) > 0 {
			l.add("account", "account_missing", "an OAuth or token connector needs an identity probe")
		}
		return
	}
	l.steady(a)
	if a.Probe.Mail { // ADR-0060: the mail probe has no request and no pointers (lintMail)
		if a.Alt != nil || a.OK != nil || len(a.ID) > 0 {
			l.add("account", "mail_probe", "the mail probe takes no alt, ok or id")
		}
		return
	}
	switch takes := TakesConfig(l.m); {
	case takes && a.PerServer == nil:
		l.add("account.per_server", "account_per_server", "the fence takes config: say whether two servers can give one id to different accounts")
	case !takes && a.PerServer != nil:
		l.add("account.per_server", "account_per_server", "per_server is for a connector whose fence takes config")
	case takes && *a.PerServer:
		if host, _, _ := strings.Cut(accountServer(l.m), ":"); !strings.Contains(host, "{config.") {
			l.add("fence.default[0]", "account_per_server", "account ids are per server, and this entry names the server: its host must come from config")
		}
	}
	l.probe("account", a.Probe, a.OK, a.ID, a.Label)
	l.stableID(a)
	if a.Alt != nil {
		l.probe("account.alt", a.Alt.Probe, a.Alt.OK, a.Alt.ID, a.Alt.Label)
		if len(a.Alt.WhenScopesLack) == 0 {
			l.add("account.alt.when_scopes_lack", "probe_alt_scopes", "an alternative probe names the scopes whose lack selects it")
		}
	}
	if k := a.Kind; k != nil {
		switch {
		case (k.BotWhen == "") == (k.Constant == ""):
			l.add("account.kind", "account_kind", "an account kind has exactly one of bot_when and constant")
		case k.BotWhen != "" && !validPointer(k.BotWhen):
			l.add("account.kind.bot_when", "account_kind", "bot_when is a JSON pointer")
		case k.Constant != "" && k.Constant != ActorBot && k.Constant != ActorPerson:
			l.add("account.kind.constant", "account_kind", "constant is %s or %s", ActorBot, ActorPerson)
		}
	}
}

// steady makes every connector say when its account ids are the accounts' own, by a rule it has the means for.
func (l *linter) steady(a *Account) {
	oauth := slices.ContainsFunc(l.m.Auth.Variants, func(v AuthVariant) bool { return v.Kind == "oauth2" })
	switch {
	case !slices.Contains(SteadyRules, a.Steady):
		l.add("account.steady", "account_steady", "say when the account id stays the same whichever integration signs in and "+
			"when a name or an address changes: %s", strings.Join(SteadyRules, ", "))
	case (a.Steady == SteadyStableID) != (len(a.StableID) > 0):
		l.add("account.steady", "account_steady", "stable_id goes with account.stable_id")
	case a.Steady == SteadyPerson && (a.Kind == nil || a.Kind.BotWhen == ""):
		l.add("account.steady", "account_steady", "person needs account.kind to tell a person from a bot")
	case a.Steady == SteadySignIn && !oauth:
		l.add("account.steady", "account_steady", "sign_in needs an oauth2 variant")
	}
}

// stableID: what else is compared with the pin reads only account.id, and would never match a pin of stable_id.
func (l *linter) stableID(a *Account) {
	if a.ActsAs != "" && !validPointer(a.ActsAs) {
		l.add("account.acts_as", "account_acts_as", "a JSON pointer")
	}
	if a.ActsAsFixed && (a.ActsAs == "" || len(a.StableID) == 0) {
		l.add("account.acts_as_fixed", "account_acts_as", "only with acts_as and stable_id: without them it is the pin itself")
	}
	if len(a.StableID) == 0 {
		return
	}
	for _, ptr := range a.StableID {
		if ptr == "" || !validPointer(ptr) {
			l.add("account.stable_id", "account_stable_id", "non-empty JSON pointers")
		}
	}
	if slices.Equal(a.StableID, a.ID) {
		l.add("account.stable_id", "account_stable_id", "the same as id")
	}
	if a.ActsAs == "" {
		l.add("account.acts_as", "account_stable_id", "say which id the service's answers use for the account")
	}
	if a.Alt != nil || slices.ContainsFunc(l.m.MCP, func(s MCP) bool { return len(s.Identity) > 0 }) {
		l.add("account.stable_id", "account_stable_id", "not together with account.alt or mcp.identity, which name the account by account.id")
	}
	for _, op := range l.m.Ops {
		for _, r := range op.Routes {
			if r.Account != "" {
				l.add("ops."+op.ID, "account_stable_id", "a route can't check a pin made with account.stable_id")
			}
		}
	}
	for name, w := range l.m.Watches {
		if w.StreamMatch != nil && w.StreamMatch.Account != "" {
			l.add("watches."+name, "account_stable_id", "a stream can't check a pin made with account.stable_id")
		}
	}
}

func (l *linter) probe(p string, pr Probe, ok *Predicate, id Pointers, label string) {
	if !slices.Contains(Methods, pr.Method) {
		l.add(p+".probe.method", "probe_method", "unknown method %q", pr.Method)
	}
	switch {
	case (pr.Path == "") == (pr.URL == ""):
		l.add(p+".probe", "probe_target", "a probe has exactly one of path and url")
	case pr.Path != "":
		l.routeInFence(p+".probe.path", brokerlocal.SlotDefault, pr.Path)
	default:
		l.inSomeFence(p+".probe.url", pr.URL)
	}
	if len(pr.Body) > 0 && (pr.Method != "POST" || !json.Valid(pr.Body) || bytes.TrimSpace(pr.Body)[0] != '{') {
		l.add(p+".probe.body", "probe_body", "a probe body is a JSON object sent by a POST probe")
	}
	if ok != nil && (!validPointer(ok.Pointer) || !json.Valid(ok.Equals)) {
		l.add(p+".ok", "probe_predicate", "the predicate needs a JSON pointer and a JSON value")
	}
	if len(id) == 0 {
		l.add(p+".id", "probe_id", "name the account id pointer(s)")
	}
	for _, ptr := range id {
		if ptr == "" || !validPointer(ptr) {
			l.add(p+".id", "probe_id", "account ids are non-empty JSON pointers")
		}
	}
	if label != "" && !validPointer(label) {
		l.add(p+".label", "probe_label", "the label is a JSON pointer")
	}
}

func (l *linter) tiers() {
	m := l.m
	if m.Raw != nil {
		l.rawBases()
		l.rawContent()
	}
	if m.GraphQL != nil {
		l.routeInFence("graphql.path", brokerlocal.SlotDefault, m.GraphQL.Path)
		if b := strings.TrimSuffix(m.GraphQL.Base, "/"); b != "" {
			u := b + m.GraphQL.Path
			if !strings.HasPrefix(b, "https://") || CheckFenceTemplate(b+"/", m.Config) != nil ||
				!slices.ContainsFunc(l.m.Fence[brokerlocal.SlotDefault], func(e string) bool {
					return e == u || strings.HasSuffix(e, "/") && strings.HasPrefix(u, e)
				}) {
				l.add("graphql.base", "graphql_base", "the GraphQL base and path are an entry of the default fence or lie inside a prefix entry")
			}
		}
	}
	if h := m.Headers; h != nil {
		for i, name := range h.Request {
			p := fmt.Sprintf("headers.request[%d]", i)
			n := strings.ToLower(name)
			if !headerTokenRE.MatchString(name) || slices.Contains(forbiddenRequestHeaders, n) || strings.HasPrefix(n, "proxy-") {
				l.add(p, "header_request_forbidden", "%q may not pass to the service", name)
			}
			for _, v := range m.Auth.Variants {
				if v.Header != nil && strings.EqualFold(v.Header.Name, name) {
					l.add(p, "header_request_forbidden", "%q carries the injected credential", name)
				}
			}
		}
		for _, name := range sortedKeys(h.Fixed) {
			p := "headers.fixed." + name
			if !FixedHeaderNameOK(name) {
				l.add(p, "header_fixed_forbidden", "%q may not be fixed", name)
			}
			for _, other := range sortedKeys(h.Fixed) {
				if other < name && strings.EqualFold(other, name) {
					l.add(p, "header_fixed_forbidden", "%q is fixed twice (as %q): header names ignore case", name, other)
				}
			}
			for _, v := range m.Auth.Variants {
				if v.Header != nil && strings.EqualFold(v.Header.Name, name) {
					l.add(p, "header_fixed_forbidden", "%q carries the injected credential", name)
				}
			}
			if !FixedHeaderValueOK(h.Fixed[name]) {
				l.add(p, "header_fixed_forbidden", "a fixed value is printable ASCII, 1 to %d bytes", MaxFixedHeaderValue)
			}
		}
		for i, name := range h.Response {
			if !headerTokenRE.MatchString(name) || slices.Contains(forbiddenResponseHeaders, strings.ToLower(name)) {
				l.add(fmt.Sprintf("headers.response[%d]", i), "header_response_forbidden", "%q may not pass back", name)
			}
		}
	}
}

// fixedOnlyForbidden are names a fixed header may not take beyond the request headers' (forbiddenRequestHeaders):
// the broker overwrites User-Agent, and some upstream stacks rewrite the path from X-Original-URL or X-Rewrite-URL,
// which would leave the fence.
var fixedOnlyForbidden = []string{"user-agent", "accept-encoding", "x-original-url", "x-rewrite-url"}

// FixedHeaderNameOK reports whether name may be a fixed header's name: a header token of at most 64 characters, not
// a credential, cookie, host, hop-by-hop, forwarding, method-override, proxy-*, content-*, user-agent,
// accept-encoding or path-rewriting header. The broker re-checks it on every request (a manifest it installed may
// not have been linted); the auth variant's own header is refused by Lint, and the broker injects the credential
// after the fixed headers in any case.
func FixedHeaderNameOK(name string) bool {
	n := strings.ToLower(name)
	return headerTokenRE.MatchString(name) && !slices.Contains(forbiddenRequestHeaders, n) &&
		!slices.Contains(fixedOnlyForbidden, n) && !strings.HasPrefix(n, "proxy-") && !strings.HasPrefix(n, "content-")
}

// FixedHeaderList returns the fixed headers the broker sends, sorted by name: those with a name FixedHeaderNameOK
// and a value FixedHeaderValueOK accepts, and none whose name equals another's ignoring case (which of the two
// values would win is undefined, so neither is sent). Lint refuses all three; this is the broker's re-check.
func FixedHeaderList(h *Headers) [][2]string {
	if h == nil {
		return nil
	}
	names := sortedKeys(h.Fixed)
	out := make([][2]string, 0, len(names))
	for _, name := range names {
		dup := false
		for _, other := range names {
			if other != name && strings.EqualFold(other, name) {
				dup = true
			}
		}
		if !dup && FixedHeaderNameOK(name) && FixedHeaderValueOK(h.Fixed[name]) {
			out = append(out, [2]string{name, h.Fixed[name]})
		}
	}
	return out
}

// FixedHeaderValueOK reports whether v may be a fixed header value: 1 to MaxFixedHeaderValue bytes of printable
// ASCII (space allowed inside, not at either end), so it can't split or fold a header line.
func FixedHeaderValueOK(v string) bool {
	if v == "" || len(v) > MaxFixedHeaderValue || v[0] == ' ' || v[len(v)-1] == ' ' {
		return false
	}
	for i := range len(v) {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// routeInFence checks a path template relative to a slot's fence base: the template is valid and the slot has a
// prefix entry to be relative to (an exact entry, such as the OAuth token URL, is no base).
func (l *linter) routeInFence(p, slot, path string) {
	if _, err := ParsePathTemplate(path); err != nil {
		l.add(p, "route_path_invalid", "%v", err)
		return
	}
	tpls, ok := l.m.Fence[slot]
	if !ok {
		l.add(p, "slot_unknown", "slot %q has no fence", slot)
		return
	}
	if !slices.ContainsFunc(tpls, func(t string) bool { return strings.HasSuffix(t, "/") }) {
		l.add(p, "route_outside_fence", "slot %q has no prefix entry for %q to be relative to", slot, path)
	}
}

var knownEffects = []string{EffectOutward, EffectMoney, EffectCost, EffectDestructive, EffectSecurity, EffectIrreversible}
var knownFlows = []string{FlowUntrustedContent, FlowPrivateData, FlowPublicSink}

func (l *linter) ops() {
	ids := map[string]bool{}
	for _, op := range l.m.Ops {
		ids[op.ID] = true
	}
	// A verb names ops of one kind: a read-only child profile allows reads as <connector>.*.<verb> (34 Read-only
	// children), which must never cover a write.
	readVerbs := map[string]bool{}
	for _, op := range l.m.Ops {
		if op.Kind == KindRead {
			readVerbs[op.ID[strings.LastIndex(op.ID, ".")+1:]] = true
		}
	}
	seen := map[string]bool{}
	for i, op := range l.m.Ops {
		p := fmt.Sprintf("ops[%d]", i)
		if verb := op.ID[strings.LastIndex(op.ID, ".")+1:]; op.Kind == KindWrite && readVerbs[verb] {
			l.add(p+".id", "op_verb_kind", "the verb %q names reads of this connector; a write takes another verb", verb)
		}
		segs := strings.Split(op.ID, ".")
		switch {
		case !brokerlocal.ValidOpID(op.ID) || len(segs) < 3:
			l.add(p+".id", "op_id_invalid", "ids are <connector>.<noun>[.<sub-noun>].<verb>")
		case segs[0] != l.m.ID:
			l.add(p+".id", "op_id_prefix", "op ids start with the connector id %q", l.m.ID)
		}
		if op.Version < 1 {
			l.add(p+".version", "op_version_invalid", "op versions start at 1")
		}
		ref := OpRef(op)
		if seen[ref] {
			l.add(p, "op_duplicate", "%s appears twice", ref)
		}
		seen[ref] = true
		l.opClass(p, op, segs[len(segs)-1])
		if len(op.Routes) == 0 {
			l.add(p+".routes", "op_routes_missing", "an op declares its routes")
		}
		l.lintCallRateGroup(p+".rate_group", op.RateGroup)
		for j, rt := range op.Routes {
			rp := fmt.Sprintf("%s.routes[%d]", p, j)
			l.lintCallRateGroup(rp+".rate_group", rt.RateGroup)
			l.lintRateCost(rp+".rate_cost", cmp.Or(rt.RateCost, op.RateCost), l.m.CallRateGroup(op, rt))
			l.lintRateCost(rp+".raw_rate_cost", rt.RawRateCost, l.m.CallRateGroup(op, rt))
			if rt.Verb != "" {
				continue // a mail verb (lintMail)
			}
			if rt.Tool != nil {
				if err := checkToolRoute(l.m, op, rt); err != nil {
					l.add(rp+".tool", "tool_route", "%v", err)
				}
				continue
			}
			if !slices.Contains(Methods, rt.Method) {
				l.add(rp+".method", "route_method", "unknown method %q", rt.Method)
			}
			l.routeInFence(rp+".path", slotOf(rt), rt.Path)
			l.routeBase(rp+".base", slotOf(rt), rt.Base, rt.Path)
			if rt.Base != "" && besideBase(l.m, slotOf(rt), rt.Base) && (rt.Method != "POST" || len(rt.Documents) == 0) {
				l.add(rp+".documents", "route_documents", "a route on a base beside an exact entry is a POST that pins its documents")
			}
			if op.Kind == KindRead && !readRoute(rt) {
				l.add(rp, "route_read_method", "a read op's routes are GET/HEAD, or POST marked read_post")
			}
			if rt.ReadPost && (op.Kind != KindRead || rt.Method != "POST") {
				l.add(rp+".read_post", "route_read_post", "read_post marks a POST of a read op")
			}
			if rt.DeleteBody && (op.Kind != KindWrite || rt.Method != "DELETE") {
				l.add(rp+".delete_body", "route_delete_body", "delete_body marks a DELETE of a write op")
			}
			if len(rt.Documents) > 0 && rt.Method != "POST" {
				l.add(rp+".documents", "route_documents", "documents pin the bodies of a POST route")
			}
			for k, d := range rt.Documents {
				if !validDocumentHash(d) || slices.Contains(rt.Documents[:k], d) {
					l.add(rp+".documents", "route_documents", "documents are distinct sha256:<hex> document hashes")
				}
			}
			if rt.Account != "" && !validPointer(rt.Account) {
				l.add(rp+".account", "route_account", "account is a JSON pointer")
			}
		}
		l.opReads(p, op) // reads.go
		l.opLocks(p, op) // google 1.6.0 (locks.go)
		l.opKeep(p, op)  // slack 1.23.0 (keep.go)
		for _, c := range op.Covers {
			if !ids[c] || c == op.ID {
				l.add(p+".covers", "op_covers_unknown", "covers %q names no other op of this connector", c)
			} else if coversReach(l.m.Ops, c, op.ID) {
				l.add(p+".covers", "op_covers_circle", "covers %q, which covers this op", c)
			}
		}
		l.opAnswersWith(p, op)
		l.opRawAnswersWith(p, op)
		for _, c := range op.CoversWhen {
			switch {
			case !ids[c.Op] || c.Op == op.ID:
				l.add(p+".covers_when", "op_covers_unknown", "covers_when %q names no other op of this connector", c.Op)
			case coversReach(l.m.Ops, c.Op, op.ID):
				l.add(p+".covers_when", "op_covers_circle", "covers_when %q, which covers this op", c.Op)
			case slices.Contains(op.Covers, c.Op):
				l.add(p+".covers_when", "op_covers_when_always", "%q is in covers too, which holds for every call", c.Op)
			}
			if !coversInputRE.MatchString(c.Input) {
				l.add(p+".covers_when", "op_covers_when_input", "input is the path of an input field, as in fields.state")
			}
			for i, v := range c.Not {
				if slices.Contains(c.Not[:i], v) {
					l.add(p+".covers_when", "op_covers_when_not", "not lists distinct values")
				}
			}
		}
		if len(op.CoversWhen) > 0 && op.Kind != KindWrite {
			// Data rules follow covers alone, so what a read shows must not depend on its input.
			l.add(p+".covers_when", "op_covers_when_read", "only a write has covers_when; a read names what it shows in covers")
		}
		l.lintBackground(p, op)
		if op.LongRead && (op.Kind != KindRead || !op.Background || op.Transfer != nil || len(op.Effects) > 0) {
			l.add(p+".long_read", "op_long_read", "a long read is a background read without effects and without a file")
		}
		if op.LongRead && l.m.Account == nil {
			// The approval of a whole read holds for one account (39), so without one every page would ask.
			l.add(p+".long_read", "op_long_read_account", "a long read needs a connector that names its connections' accounts (account)")
		}
		l.lintRawReads(p, op)
		l.lintFind(p, op)
		if op.ReplacedBy != "" && (!ids[op.ReplacedBy] || op.ReplacedBy == op.ID) {
			l.add(p+".replaced_by", "op_replaced_by_unknown", "replaced_by %q names no other op", op.ReplacedBy)
		}
		if id := op.Identity; id != nil {
			switch {
			case op.Kind != KindRead:
				l.add(p+".identity", "op_identity_write", "only read ops declare an item identity")
			case !validItemType(id.Type) || !strings.HasPrefix(id.Type, l.m.ID+"."):
				l.add(p+".identity.type", "op_identity_type", "item types are <connector>.<noun> and start with %q", l.m.ID)
			case id.ID == "" || !validPointer(id.ID) || !validPointer(id.List):
				l.add(p+".identity", "op_identity_pointer", "identity id is a JSON pointer; list is an optional one")
			case !validPointer(id.TypeAt):
				l.add(p+".identity.type_at", "op_identity_type_at", "type_at is a JSON pointer to an item's own type")
			case id.Scope != "" && !argNameRE.MatchString(id.Scope):
				l.add(p+".identity.scope", "op_identity_scope", "scope names a canonical argument")
			case !validPointer(id.Version) || (id.Version == "") != (id.VersionOrder == "") ||
				(id.VersionOrder != "" && !slices.Contains(VersionOrders, id.VersionOrder)):
				l.add(p+".identity.version", "op_identity_version", "version is a JSON pointer with a version_order, one of %s",
					strings.Join(VersionOrders, ", "))
			}
		}
		if op.CacheTTL < 0 || op.CacheTTL > 60 || (op.CacheTTL > 0 && op.Kind != KindRead) {
			l.add(p+".cache_ttl", "op_cache_ttl", "cache_ttl is 0..60 s and only for reads")
		}
		if !uniqueNonEmpty(op.Bind) {
			l.add(p+".bind", "op_bind", "bind fields are unique and non-empty")
		}
		switch op.Wire {
		case "", WireSingle, WireMulti:
		default:
			l.add(p+".wire", "op_wire", "unknown wire mode %q", op.Wire)
		}
	}
}

func (l *linter) opClass(p string, op Op, verb string) {
	if !uniqueNonEmpty(op.Effects) || slices.ContainsFunc(op.Effects, func(e string) bool { return !slices.Contains(knownEffects, e) }) {
		l.add(p+".effects", "op_effects_unknown", "effects are distinct known effects")
	}
	if !uniqueNonEmpty(op.Flow) || slices.ContainsFunc(op.Flow, func(f string) bool { return !slices.Contains(knownFlows, f) }) {
		l.add(p+".flow", "op_flow_unknown", "flows are distinct known flow roles")
	}
	if op.Risk < 1 || op.Risk > 4 {
		l.add(p+".risk", "op_risk_range", "risk is 1..4")
	}
	switch op.Idempotency {
	case "", IdempotencyKey, IdempotencyNatural, IdempotencyAtMostOnce:
	default:
		l.add(p+".idempotency", "op_idempotency", "unknown idempotency %q", op.Idempotency)
	}
	switch op.Kind {
	case KindRead:
		if op.Risk != 1 {
			l.add(p+".risk", "op_read_risk", "reads have risk 1")
		}
		if len(op.Effects) > 0 {
			l.add(p+".effects", "op_read_effects", "reads have no effects")
		}
	case KindWrite:
		if op.Risk < 2 {
			l.add(p+".risk", "op_write_risk", "writes have risk 2 or more")
		}
		if op.Idempotency == "" {
			l.add(p+".idempotency", "op_write_idempotency", "writes declare key, natural or at_most_once")
		}
		if verb == "delete" && !slices.Contains(op.Effects, EffectDestructive) {
			l.add(p+".effects", "op_delete_destructive", "delete verbs carry destructive")
		}
	default:
		l.add(p+".kind", "op_kind", "kind is read or write")
	}
	if op.Risk == 4 && !slices.Contains(op.Effects, EffectIrreversible) {
		l.add(p+".effects", "op_risk4_irreversible", "risk 4 carries irreversible")
	}
}

func uniqueNonEmpty(ss []string) bool {
	for i, s := range ss {
		if s == "" || slices.Contains(ss[:i], s) {
			return false
		}
	}
	return true
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// nestedBases reports whether two prefix templates have the same authority and one path extends the other
// ("https://h/" and "https://h/api/"). Compared on the template text, so placeholders count as written.
func nestedBases(a, b string) bool {
	if !strings.HasSuffix(a, "/") || !strings.HasSuffix(b, "/") {
		return false
	}
	return strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

// rawBases checks the raw bases (Raw.Bases): each base is an https template whose every base+prefix
// lies inside a prefix entry of the default fence, so a raw request never leaves the fence; each prefix is a clean
// path; and the prefixes of different bases hold no common path, relative or absolute, so a raw path names one
// base and one URL has one raw path.
func (l *linter) rawBases() {
	m := l.m
	entries := slices.DeleteFunc(slices.Clone(m.Fence[brokerlocal.SlotDefault]), func(e string) bool { return !strings.HasSuffix(e, "/") })
	bases := m.Raw.AllBases()
	type abs struct {
		base     int
		rel, url string
	}
	var all []abs
	for i, rb := range bases {
		p := "raw"
		if i > 0 {
			p = fmt.Sprintf("raw.bases[%d]", i-1)
		}
		b := strings.TrimSuffix(rb.Base, "/")
		if !strings.HasPrefix(b, "https://") || CheckFenceTemplate(b+"/", m.Config) != nil {
			l.add(p+".base", "raw_base_not_a_base", "a raw base is an https URL template")
			continue
		}
		if len(rb.Prefixes) == 0 {
			l.add(p+".prefixes", "raw_prefixes_missing", "name the path prefixes raw requests may use")
		}
		for j, pre := range rb.Prefixes {
			pp := fmt.Sprintf("%s.prefixes[%d]", p, j)
			if err := netguard.CheckPath(pre); err != nil || pre == "/" {
				l.add(pp, "raw_prefix_invalid", "a prefix is a clean path below the base")
				continue
			}
			if !slices.ContainsFunc(entries, func(e string) bool { return strings.HasPrefix(b+pre, e) }) {
				l.add(pp, "raw_base_not_a_base", "the base and prefix lie inside no prefix entry of the default fence")
			}
			all = append(all, abs{base: i, rel: pre, url: b + pre})
		}
	}
	for x, a := range all {
		for _, c := range all[x+1:] {
			if a.base == c.base {
				continue
			}
			if strings.HasPrefix(a.rel, c.rel) || strings.HasPrefix(c.rel, a.rel) ||
				strings.HasPrefix(a.url, c.url) || strings.HasPrefix(c.url, a.url) {
				l.add("raw.bases", "raw_prefix_overlap", "prefixes %q and %q of two raw bases overlap", a.rel, c.rel)
			}
		}
	}
}

// keptPathRE is a path in answers_with.keep.
var keptPathRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}(\.[a-z][a-z0-9_]{0,63}){0,3}$`)

// opAnswersWith checks answers_with: a write names a read of this connector, and keeps no field that the content map
// says holds somebody's text or a person.
func (l *linter) opAnswersWith(p string, op Op) {
	a := op.AnswersWith
	if a == nil {
		return
	}
	p += ".answers_with"
	if op.Kind != KindWrite {
		l.add(p, "op_answers_with_read", "only a write has answers_with; a read names what it shows in covers")
	}
	if !slices.ContainsFunc(l.m.Ops, func(o Op) bool { return o.ID == a.Op && o.Kind == KindRead }) {
		l.add(p+".op", "op_answers_with_unknown", "%q names no read op of this connector", a.Op)
	}
	if len(a.Keep) == 0 || !uniqueNonEmpty(a.Keep) {
		l.add(p+".keep", "op_answers_with_keep", "keep names at least one field, each once")
	}
	var content []string
	if c := op.Content; c != nil {
		content = slices.Concat(c.FreeText, slices.Collect(maps.Keys(c.PII)))
	}
	for _, k := range a.Keep {
		if !keptPathRE.MatchString(k) {
			l.add(p+".keep", "op_answers_with_keep", "%q is no path of a field, as in issue.id", k)
		}
		for _, c := range content {
			c = strings.ReplaceAll(c, "[*]", "")
			if c == k || strings.HasPrefix(c, k+".") || strings.HasPrefix(k, c+".") {
				l.add(p+".keep", "op_answers_with_content", "%q holds content (%s)", k, c)
			}
		}
	}
}

// opRawAnswersWith checks raw_answers_with: a read of this connector other than the op and the one in answers_with, on an
// op that raw requests can reach.
func (l *linter) opRawAnswersWith(p string, op Op) {
	id := op.RawAnswersWith
	if id == "" {
		return
	}
	p += ".raw_answers_with"
	if !slices.ContainsFunc(l.m.Ops, func(o Op) bool { return o.ID == id && o.Kind == KindRead }) {
		l.add(p, "op_raw_answers_with_unknown", "%q names no read op of this connector", id)
	}
	if id == op.ID || op.AnswersWith != nil && op.AnswersWith.Op == id {
		l.add(p, "op_raw_answers_with_twice", "raw requests follow %q already", id)
	}
	if op.TypedOnly || l.m.Raw == nil {
		l.add(p, "op_raw_answers_with_no_raw", "no raw request reaches the op")
	}
}

// lintRawReads checks raw_reads: every route of a long read has it, it names only reads the op covers, and the routes
// together name or cover all of them. Another read has it on a route where a raw request can return more than the op does, and
// names itself among them, unless every read it names has the same route: those say what a request there returns, and the op
// uses it only on its way. A write has it only on a GET route, and so that it leaves itself out. A missing one would let a raw
// request past a rule on what it returns.
func (l *linter) lintRawReads(p string, op Op) {
	named := map[string]bool{}
	for j, rt := range op.Routes {
		rp := fmt.Sprintf("%s.routes[%d].raw_reads", p, j)
		switch {
		case !op.LongRead && len(rt.RawReads) > 0:
			read := op.Kind == KindRead
			ok := read && slices.Contains(rt.RawReads, op.ID) || (read || rt.Method == "GET") && l.allHaveRoute(rt.RawReads, rt)
			if !ok {
				l.add(rp, "op_raw_reads", "raw_reads name the read itself too, or only reads that have the same route (on a write: a GET route)")
			}
			for _, id := range rt.RawReads {
				if !slices.ContainsFunc(l.m.Ops, func(o Op) bool { return o.ID == id && o.Kind == KindRead }) {
					l.add(rp, "op_raw_reads", "%q names no read of this connector", id)
				}
			}
			continue
		case op.LongRead && len(rt.RawReads) == 0:
			l.add(rp, "op_raw_reads", "each route of a long read names the reads whose content it returns")
		}
		for _, id := range rt.RawReads {
			if !coversReach(l.m.Ops, op.ID, id) {
				l.add(rp, "op_raw_reads", "%q isn't a read that this op covers", id)
			}
			named[id] = true
		}
	}
	if !op.LongRead {
		return
	}
	for _, c := range op.Covers {
		if !named[c] && !slices.ContainsFunc(slices.Collect(maps.Keys(named)), func(id string) bool { return coversReach(l.m.Ops, id, c) }) {
			l.add(p+".covers", "op_raw_reads", "no route names %q, or a read that covers it, in raw_reads", c)
		}
	}
}

// allHaveRoute reports whether each op of ids has route rt itself, without raw_reads of its own.
func (l *linter) allHaveRoute(ids []string, rt Route) bool {
	rt.RawReads = nil
	for _, id := range ids {
		if !slices.ContainsFunc(l.m.Ops, func(o Op) bool {
			return o.ID == id && slices.ContainsFunc(o.Routes, func(r Route) bool { return sameRoute(r, rt) })
		}) {
			return false
		}
	}
	return true
}

// coversReach reports whether op id from covers op id to, through any number of steps.
func coversReach(ops []Op, from, to string) bool {
	seen := map[string]bool{from: true}
	for todo := []string{from}; len(todo) > 0; todo = todo[1:] {
		for _, op := range ops {
			if op.ID != todo[0] {
				continue
			}
			for _, c := range op.reaches() {
				if c == to {
					return true
				}
				if !seen[c] {
					seen[c] = true
					todo = append(todo, c)
				}
			}
		}
	}
	return false
}

// coversInputRE is the path of an input field in covers_when.
var coversInputRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}(\.[A-Za-z][A-Za-z0-9_]{0,63}){0,3}$`)

// reaches lists the ops o covers, for every call or for some.
func (o *Op) reaches() []string {
	out := slices.Clone(o.Covers)
	for _, c := range o.CoversWhen {
		out = append(out, c.Op)
	}
	return out
}
