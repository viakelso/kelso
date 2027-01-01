package manifest

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// CheckCompat returns CompatFindings as one error, or nil.
func CheckCompat(prev, next Manifest) error { return findingsErr(CompatFindings(prev, next)) }

// CompatFindings checks that next is a valid successor of prev within one major version (06 Manifest versions):
// a minor version only adds ops or routes, or narrows existing ones. Anything that removes or widens a route, an
// effect or a fence needs a new major. Concretely, against prev:
//
//   - same id and major; version strictly greater whenever anything changed; contract not lower;
//   - fence: no new slot; every template of next equals one of prev or extends a prefix template of prev at a "/"
//     boundary; config fields unchanged;
//   - auth: no new variant; variants keep kind and injection; OAuth keeps its URLs, client auth, PKCE and refresh
//     setting, and its scopes are a subset;
//   - account probe, the server of the first default fence entry (for a fence that takes config) and partitions unchanged; webhooks unchanged;
//   - raw: may be added (the ceiling's raw tier is deny until raised); once present, each base unchanged and
//     every prefix covered by a prefix of prev of that base. GraphQL: may be added; path and base unchanged;
//     sensitive roots a superset. Request and response header allow-lists subsets; limits not raised;
//     decompression not turned on; streams a subset;
//   - every op (id@version) of prev still exists, with the same kind, wire mode and idempotency; risk not lower;
//     effects, flows, bind fields and covers supersets; every route equal to one of prev's routes of that op, or
//     equal but for pinned GraphQL documents that are a non-empty subset of its pins (a narrowing);
//     typed_only not dropped; cache_ttl not raised. New ops (and new versions of ops) may be added;
//   - but with raw on, no read_post route that prev lacked: it would turn raw POSTs to that path from an unknown
//     write into a read (Router.Classify), which widens the raw tier. A new read_post route that pins GraphQL
//     documents is not such a route: a raw request it matches is refused (Class.Pinned, at the gateway and the
//     broker), and the GraphQL path isn't raw HTTP at all (ErrGraphQLPath). Other new routes only add matches,
//     which make raw classification stricter.
func CompatFindings(prev, next Manifest) []Finding {
	l := &linter{m: next}
	pv, perr := ParseSemver(prev.Version)
	nv, nerr := ParseSemver(next.Version)
	switch {
	case next.ID != prev.ID:
		l.add("id", "compat_id", "connector id changed")
	case perr != nil || nerr != nil:
		l.add("version", "compat_version", "versions must be semver")
	case nv.Major != pv.Major:
		l.add("version", "compat_major", "a new major is not a compatible successor; compare within one major")
	case nv.Compare(pv) < 0 || (nv.Compare(pv) == 0 && !reflect.DeepEqual(prev, next)):
		l.add("version", "compat_version_bump", "any change bumps the version")
	}
	if next.Contract < prev.Contract {
		l.add("contract", "compat_contract", "contract version went down")
	}
	l.compatFence(prev)
	l.compatAuth(prev)
	if p := prev.Account; p != nil && p.PerServer != nil && (next.Account == nil || !jsonEqual(p.PerServer, next.Account.PerServer)) {
		l.add("account.per_server", "compat_account", "it tells accounts apart; changing it needs a new major")
	}
	if TakesConfig(prev) && accountServer(prev) != accountServer(next) {
		l.add("fence.default[0]", "compat_account", "this entry names the server of the pinned accounts; changing it needs a new major")
	}
	if !samePin(prev.Account, next.Account) {
		l.add("account", "compat_account", "the identity probe defines the account pin; changing it needs a new major")
	}
	if p, n := prev.Account, next.Account; p != nil && n != nil && (len(p.StableID) > 0 && !slices.Equal(p.StableID, n.StableID) ||
		p.ActsAs != "" && (p.ActsAs != n.ActsAs || p.ActsAsFixed != n.ActsAsFixed)) {
		l.add("account.stable_id", "compat_account", "the pins were made with it; a minor version may add it, changing it, acts_as or acts_as_fixed needs a new major")
	}
	if prev.Browsers != next.Browsers {
		l.add("browsers", "compat_browsers", "it decides who can call the ops; changing it needs a new major")
	}
	if !jsonEqual(prev.Partitions, next.Partitions) {
		l.add("partitions", "compat_partitions", "partitions changed")
	}
	if !jsonEqual(prev.Webhooks, next.Webhooks) {
		l.add("webhooks", "compat_webhooks", "webhook verification changed")
	}
	l.compatTiers(prev)
	l.compatOps(prev)
	l.compatReadPost(prev)
	l.compatFiles(prev) // lint_files.go
	slices.SortStableFunc(l.fs, func(a, b Finding) int { return strings.Compare(a.Path, b.Path) })
	return l.fs
}

func jsonEqual(a, b any) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(x) == string(y)
}

// templateCovers reports whether fence template a covers template b: equal, or a is a prefix template and b
// extends it at its "/" boundary.
func templateCovers(a, b string) bool {
	return a == b || (strings.HasSuffix(a, "/") && strings.HasPrefix(b, a))
}

func (l *linter) compatFence(prev Manifest) {
	for _, slot := range sortedKeys(l.m.Fence) {
		old, ok := prev.Fence[slot]
		if !ok {
			l.add("fence."+slot, "compat_fence_slot", "new fence slot")
			continue
		}
		for i, tpl := range l.m.Fence[slot] {
			if !slices.ContainsFunc(old, func(o string) bool { return templateCovers(o, tpl) }) {
				l.add(fmt.Sprintf("fence.%s[%d]", slot, i), "compat_fence_widened", "fence entry not covered by the previous fence")
			}
		}
	}
	// Well-known host patterns decide who may create a connection, not what one may reach (26 Well-known hosts):
	// a minor may change them. It may also add a setting (a field no fence template uses, with a default or
	// optional): a connection without a value keeps working as before.
	if !jsonEqual(withoutWellKnown(prev.Config), withoutWellKnown(withoutNewSettings(prev, l.m))) {
		l.add("config", "compat_config", "config fields changed")
	}
}

// withoutNewSettings is m's config without the fields prev lacks that no fence template uses and that a connection
// may leave unset (a default, or optional).
func withoutNewSettings(prev, m Manifest) []ConfigField {
	used := fenceConfig(m)
	out := make([]ConfigField, 0, len(m.Config))
	for _, f := range m.Config {
		added := !slices.ContainsFunc(prev.Config, func(o ConfigField) bool { return o.Name == f.Name })
		if added && !slices.Contains(used, f.Name) && (f.Default != "" || f.Optional) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func (l *linter) compatAuth(prev Manifest) {
	for i, v := range l.m.Auth.Variants {
		p := fmt.Sprintf("auth.variants[%d]", i)
		j := slices.IndexFunc(prev.Auth.Variants, func(o AuthVariant) bool { return o.ID == v.ID })
		if j < 0 {
			l.add(p, "compat_auth_variant", "new auth variant")
			continue
		}
		o := prev.Auth.Variants[j]
		if v.Kind != o.Kind || !jsonEqual(v.Header, o.Header) || !jsonEqual(v.Query, o.Query) {
			l.add(p, "compat_auth_injection", "auth kind or injection changed")
		}
		if (v.OAuth == nil) != (o.OAuth == nil) {
			l.add(p+".oauth", "compat_auth_oauth", "oauth block added or removed")
			continue
		}
		if v.OAuth != nil {
			a, b := *v.OAuth, *o.OAuth
			scopesOK := subset(a.Scopes, b.Scopes)
			a.Scopes, b.Scopes = nil, nil
			if !jsonEqual(a, b) {
				l.add(p+".oauth", "compat_auth_oauth", "OAuth endpoints or settings changed")
			}
			if !scopesOK {
				l.add(p+".oauth.scopes", "compat_auth_scopes", "new OAuth scopes")
			}
		}
	}
}

func (l *linter) compatTiers(prev Manifest) {
	n := l.m
	// Adding a raw or GraphQL tier is a minor change: a connection's ceiling denies the raw tiers until its owner
	// raises them (brokerlocal.DefaultCreationCap), so nothing an existing connection runs widens. An existing tier
	// may only narrow: each base kept with prefixes the previous ones of that base cover.
	if n.Raw != nil && prev.Raw != nil {
		pb := prev.Raw.AllBases()
		for i, b := range n.Raw.AllBases() {
			p := "raw"
			if i > 0 {
				p = fmt.Sprintf("raw.bases[%d]", i-1)
			}
			j := slices.IndexFunc(pb, func(o RawBase) bool { return o.Base == b.Base })
			if j < 0 || i == 0 && j != 0 {
				l.add(p+".base", "compat_raw_base", "raw base changed or added")
				continue
			}
			for k, pre := range b.Prefixes {
				if !slices.ContainsFunc(pb[j].Prefixes, func(o string) bool { return rawPrefixCovers(o, pre) }) {
					l.add(fmt.Sprintf("%s.prefixes[%d]", p, k), "compat_raw_prefix", "raw prefix not covered by the previous prefixes")
				}
			}
		}
	}
	if n.GraphQL != nil && prev.GraphQL != nil {
		if n.GraphQL.Path != prev.GraphQL.Path || n.GraphQL.Base != prev.GraphQL.Base {
			l.add("graphql.path", "compat_graphql_path", "GraphQL path changed")
		}
		if !subset(prev.GraphQL.SensitiveRoots, n.GraphQL.SensitiveRoots) {
			l.add("graphql.sensitive_roots", "compat_graphql_roots", "sensitive roots removed")
		}
	}
	var ph, nh Headers
	if prev.Headers != nil {
		ph = *prev.Headers
	}
	if n.Headers != nil {
		nh = *n.Headers
	}
	if !subsetFold(nh.Request, ph.Request) {
		l.add("headers.request", "compat_headers", "request header allow-list widened")
	}
	if !subsetFold(nh.Response, ph.Response) {
		l.add("headers.response", "compat_headers", "response header allow-list widened")
	}
	var pl, nl Limits
	if prev.Limits != nil {
		pl = *prev.Limits
	}
	if n.Limits != nil {
		nl = *n.Limits
	}
	if limitRaised(pl.MaxRequestBytes, nl.MaxRequestBytes) || limitRaised(pl.MaxResponseBytes, nl.MaxResponseBytes) {
		l.add("limits", "compat_limits", "a limit was raised or removed")
	}
	if nl.Decompress && !pl.Decompress {
		l.add("limits.decompress", "compat_limits", "decompression turned on")
	}
	for i, s := range n.Streams {
		if !slices.ContainsFunc(prev.Streams, func(p Stream) bool { return jsonEqual(p, s) }) { // Stream has maps
			l.add(fmt.Sprintf("streams[%d]", i), "compat_stream", "new stream")
		}
	}
}

// rawPrefixCovers reports whether raw prefix a holds everything raw prefix b holds: b itself, and everything
// below b (b+"x" for a plain prefix ending in "/" or ".", b+"/x" otherwise).
func rawPrefixCovers(a, b string) bool {
	below := b + "/x"
	if strings.HasSuffix(b, "/") || strings.HasSuffix(b, ".") {
		below = b + "x"
	}
	return a == b || RawPrefixHolds(a, b) && RawPrefixHolds(a, below)
}

// limitRaised: 0 means "the broker default", so going from a set limit to 0 removes it.
func limitRaised(prev, next int64) bool {
	if prev == 0 {
		return false
	}
	return next == 0 || next > prev
}

func (l *linter) compatOps(prev Manifest) {
	for _, o := range prev.Ops {
		ref := OpRef(o)
		i := slices.IndexFunc(l.m.Ops, func(n Op) bool { return OpRef(n) == ref })
		if i < 0 {
			l.add("ops", "compat_op_removed", "%s was removed", ref)
			continue
		}
		n := l.m.Ops[i]
		p := fmt.Sprintf("ops[%d]", i)
		if n.Kind != o.Kind {
			l.add(p+".kind", "compat_op_kind", "kind changed")
		}
		if n.Risk < o.Risk {
			l.add(p+".risk", "compat_op_risk", "risk lowered")
		}
		if !subset(o.Effects, n.Effects) {
			l.add(p+".effects", "compat_op_effects", "an effect was removed")
		}
		if !subset(o.Flow, n.Flow) {
			l.add(p+".flow", "compat_op_flow", "a flow role was removed")
		}
		if !subset(o.Bind, n.Bind) {
			l.add(p+".bind", "compat_op_bind", "a bound field was removed")
		}
		if !subset(n.Resolve, o.Resolve) {
			l.add(p+".resolve", "compat_op_resolve", "a resolved parameter was added (an approval would bind less)")
		}
		if !subset(o.Covers, n.Covers) {
			l.add(p+".covers", "compat_op_covers", "a covered op was removed")
		}
		if a, b := o.AnswersWith, n.AnswersWith; a != nil && !slices.Contains(n.Covers, a.Op) &&
			(b == nil || b.Op != a.Op || !subset(b.Keep, a.Keep)) {
			l.add(p+".answers_with", "compat_op_answers_with", "the answer keeps more when the read isn't allowed")
		}
		if o.RawAnswersWith != "" && n.RawAnswersWith != o.RawAnswersWith {
			l.add(p+".raw_answers_with", "compat_op_raw_answers_with", "a raw request's answer shows more when the read isn't allowed")
		}
		for _, c := range o.CoversWhen {
			if !slices.Contains(n.Covers, c.Op) && !slices.ContainsFunc(n.CoversWhen, func(w CoversWhen) bool {
				return w.Op == c.Op && w.Input == c.Input && subset(w.Not, c.Not)
			}) {
				l.add(p+".covers_when", "compat_op_covers", "a covered op was removed, or covered for fewer calls")
			}
		}
		if wireOf(n) != wireOf(o) {
			l.add(p+".wire", "compat_op_wire", "wire mode changed")
		}
		if n.Idempotency != o.Idempotency {
			l.add(p+".idempotency", "compat_op_idempotency", "idempotency changed")
		}
		if o.TypedOnly && !n.TypedOnly {
			l.add(p+".typed_only", "compat_op_typed_only", "typed_only dropped")
		}
		if o.Explicit && !n.Explicit {
			l.add(p+".explicit", "compat_op_explicit", "explicit dropped: presets would start to match the op")
		}
		if n.CacheTTL > o.CacheTTL {
			l.add(p+".cache_ttl", "compat_op_cache", "cache_ttl raised")
		}
		for j, r := range n.Routes {
			if !slices.ContainsFunc(o.Routes, func(x Route) bool { return sameRoute(x, r) || narrowsDocuments(x, r) }) {
				l.add(fmt.Sprintf("%s.routes[%d]", p, j), "compat_op_route", "new or changed route of an existing op")
			}
		}
	}
}

// compatReadPost flags read_post routes of next that no read op of prev had and that pin no GraphQL documents (see
// CompatFindings).
func (l *linter) compatReadPost(prev Manifest) {
	if l.m.Raw == nil || prev.Raw == nil { // a raw tier added in this minor widens nothing it had (compatTiers)
		return
	}
	known := func(r Route) bool {
		for _, o := range prev.Ops {
			if o.Kind == KindRead && slices.ContainsFunc(o.Routes, func(x Route) bool { return x.ReadPost && sameRoute(x, r) }) {
				return true
			}
		}
		return false
	}
	for i, o := range l.m.Ops {
		if o.Kind != KindRead {
			continue
		}
		for j, r := range o.Routes {
			if r.ReadPost && len(r.Documents) == 0 && !known(r) {
				l.add(fmt.Sprintf("ops[%d].routes[%d]", i, j), "compat_read_post", "new read_post route reclassifies raw POSTs as reads; needs a new major")
			}
		}
	}
}

func wireOf(op Op) string {
	if op.Wire == "" && op.Kind == KindRead {
		return WireMulti
	}
	return op.Wire
}

// sameTool reports whether two routes name the same tool with the same hints. The fields an op reads may change.
func sameTool(a, b *ToolRoute) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Name == b.Name && maps.Equal(a.Hints, b.Hints)
}

// sameRoute reports whether two routes are the same for compatibility: every field that decides what the route
// reaches or lets through (its base, read_post, the account pin, a DELETE body, the pinned GraphQL documents) and which rules
// hold for a raw request on it (raw_reads).
func sameRoute(a, b Route) bool {
	return a.Method == b.Method && a.Path == b.Path && slotOf(a) == slotOf(b) && a.Base == b.Base && a.ReadPost == b.ReadPost &&
		a.Account == b.Account && a.DeleteBody == b.DeleteBody && sameSet(a.Documents, b.Documents) &&
		a.File == b.File && a.Host == b.Host && a.Query == b.Query && sameSet(a.RawReads, b.RawReads) && sameTool(a.Tool, b.Tool)
}

// narrowsDocuments reports whether next is prev with fewer pinned GraphQL documents: next pins at least one, and
// only documents prev pinned, so the broker accepts less on it. A route without pins accepts any document, so
// dropping every pin widens it.
func narrowsDocuments(prev, next Route) bool {
	if len(prev.Documents) == 0 || len(next.Documents) == 0 || !subset(next.Documents, prev.Documents) {
		return false
	}
	n := next
	n.Documents = prev.Documents
	return sameRoute(prev, n)
}

// sameSet reports whether a and b hold the same elements, in any order.
func sameSet(a, b []string) bool {
	return subset(a, b) && subset(b, a)
}

// subset reports whether every element of a is in b.
func subset(a, b []string) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

func subsetFold(a, b []string) bool {
	for _, x := range a {
		if !slices.ContainsFunc(b, func(y string) bool { return strings.EqualFold(x, y) }) {
			return false
		}
	}
	return true
}

func withoutWellKnown(fs []ConfigField) []ConfigField {
	out := make([]ConfigField, len(fs))
	for i, f := range fs {
		f.WellKnown = nil
		out[i] = f
	}
	return out
}

// samePin reports whether next finds the accounts prev's pins name. With a new stable_id the alternative probe may become
// the only one: prev made pins with it already, by the same id.
func samePin(prev, next *Account) bool {
	if jsonEqual(pinOf(prev), pinOf(next)) {
		return true
	}
	if prev == nil || next == nil || prev.Alt == nil || next.Alt != nil || len(prev.StableID) > 0 || len(next.StableID) == 0 {
		return false
	}
	p := *prev
	p.Probe, p.OK, p.ID, p.Alt = prev.Alt.Probe, prev.Alt.OK, prev.Alt.ID, nil
	return jsonEqual(pinOf(&p), pinOf(next))
}

// pinOf is the part of an identity probe that defines the account pin (the request, its success predicate, the id
// pointers and their case, the alternative probe). The label, kind, context and admin mark only describe the pinned account,
// so a minor version may change them: a connection shows the new ones after its next probe.
func pinOf(a *Account) *Account {
	if a == nil {
		return nil
	}
	c := *a
	c.Label, c.Kind, c.Context, c.Admin, c.PerServer = "", nil, "", nil, nil
	c.StableID, c.ActsAs, c.ActsAsFixed = nil, "", false // compared apart: a minor version may add them
	c.Steady = ""                                        // says something about the pin and doesn't change it
	return &c
}
