package taint

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"sort"
	"strconv"
	"strings"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/eventref"
	"viakelso.com/kelso/pkg/issued"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
	"viakelso.com/kelso/screen/inject"
	"viakelso.com/kelso/screen/markers"
	"viakelso.com/kelso/screen/normalize"
	"viakelso.com/kelso/screen/trust"
)

// ReasonTaintOff is added to a field's injection reasons when its connection's taint switch is off
// (modes.connections.<c>.taint: false): the field is still marked, but no session is raised by it.
const ReasonTaintOff = "taint_off"

// UnscreenedInjection is the screening block's unscreened entry when injection screening couldn't run on a result;
// the tracker counts any unscreened entry as high (10 Levels per field: unscreened is high).
const UnscreenedInjection = "injection"

// Identities returns the item identity of an op (manifest.Op.Identity) for item references; nil when the op
// declares none.
type Identities interface {
	Identity(ctx context.Context, wsp core.WorkspaceID, con screen.Connection, op screen.Op) (*manifest.ItemIdentity, error)
}

// Filter is the injection layer around the content filter (10 Injection screening and taint, rule layer): it runs
// the inner filter (data rules, locks, detectors, markers), then screens every free-text field of the original
// output with screen/inject, judges its author with the connection's trust section, and reports the field's level
// in the screening block's injection entry. In enforce mode a blocked field is withheld (sealed through the
// pipeline's WithheldStore, releasable by approval); in audit mode it is only marked. It also puts each item's
// reference into the screening block (Screening.Items) when the op declares its item identity.
//
// Fields at level none get no entry, so a result whose authors are all trusted and that hits no rule is the inner
// filter's, byte for byte, apart from the pipeline string. Filter never fails: when it can't screen, the result
// says "injection" in unscreened, which the tracker counts as high.
type Filter struct {
	Inner      core.ContentFilter
	Settings   SettingsSource // nil: nobody trusted, audit mode, taint on
	Identities Identities     // nil: no item references
	// Permissions looks up the push access of the authors a collaborators trust rule depends on (permissions.go);
	// nil: no lookup, so collaborators and members other than the owner stay untrusted.
	Permissions Permissions
	// Rand is the source of withheld ids; nil means crypto/rand.
	Rand io.Reader
}

var _ core.ContentFilter = (*Filter)(nil)

// FilterResponse implements core.ContentFilter.
func (f *Filter) FilterResponse(ctx context.Context, conn screen.Connection, op screen.Op, fm screen.FieldMap,
	output []byte) (out screen.FilteredOutput, sc screen.Screening) {
	out, sc = f.Inner.FilterResponse(ctx, conn, op, fm, output)
	if sc.Fields == nil {
		sc.Fields = []screen.FieldScreening{}
	}
	if sc.Unscreened == nil {
		sc.Unscreened = []string{}
	}
	if !strings.Contains(sc.Pipeline, inject.Pipeline) {
		sc.Pipeline = strings.TrimSpace(sc.Pipeline + " " + inject.Pipeline)
	}
	saved := out
	savedSc := cloneScreening(sc)
	// failClosed returns the inner filter's result marked unscreened, which the tracker counts as high.
	failClosed := func() (screen.FilteredOutput, screen.Screening) {
		c := cloneScreening(savedSc)
		c.Unscreened = append(c.Unscreened, UnscreenedInjection)
		return saved, c
	}
	defer func() {
		if recover() != nil {
			out, sc = failClosed()
		}
	}()
	root, err := decode(output)
	if err != nil {
		// The inner filter withheld an undecodable output as a whole; there is no free text left to screen.
		return out, sc
	}
	// Encoded fields (a raw response's raw.encoded, a content map's encoded) are read decoded, as the content filter
	// reads them: an instruction in a base64url mail part is text the agent reads once it decodes the value.
	decoded := filter.DecodeEncoded(root, fm.Encoded)
	wsp := core.ScreeningFrom(ctx)
	var st *Settings
	settingsFailed := false
	if f.Settings != nil {
		if st, err = f.Settings.Settings(ctx, wsp); err != nil {
			st, settingsFailed = nil, true
		}
	}
	mode := st.Mode(conn)
	if settingsFailed {
		mode = inject.ModeEnforce
	}
	matcher := st.Trust(conn)
	opts := inject.Options{KnownHosts: st.KnownHosts(conn)}
	taintOn := st.TaintOn(conn)

	lookup := &pushLookup{f: f, ctx: ctx, conn: conn, op: op}

	var filtered any
	var contexts *filter.Contexts
	filteredOK, changed := false, false
	for _, fl := range freeText(ctx, root, fm) {
		text := fl.text
		if decoded[fl.path] {
			// A decoded value is a body the service sent (a mail part, a raw message), never an id: free text
			// whatever its length. A raw message is read through its MIME as well (base64 and quoted-printable
			// parts), as the content filter's normaliser reads it.
			fl.screenOnly = false
			if normalize.LooksLikeMIME(text) {
				text += "\n" + normalize.DecodeMIME(text).S
			}
		}
		v := inject.Scan(text, opts)
		// Screen-only strings count as trusted text: they get a level from a rule hit alone, and are reported only
		// then.
		trusted := fl.screenOnly
		if !trusted {
			a, container := author(root, fl, conn, fm)
			lookup.settle(matcher, &a, container)
			trusted = matcher.Trusted(a)
		}
		level, withhold := inject.Decide(trusted, v, mode)
		if level == inject.LevelNone && (fl.screenOnly || !v.Hit()) {
			// A trusted author and no hit: nothing to report. A trusted author's hit that doesn't raise the level
			// (permissive mode, a label look-alike) is still reported, at level none.
			continue
		}
		reasons := inject.Reasons(trusted, v)
		if !taintOn {
			reasons = append(reasons, ReasonTaintOff)
		}
		e := entry(&sc, fl.path)
		e.Injection = &screen.Injection{Level: string(level), Reasons: reasons}
		if !withhold {
			continue
		}
		if !filteredOK {
			if filtered, err = decode(out.JSON); err != nil {
				return failClosed()
			}
			// The reading contexts come from the output as the data rules left it, built once: a release screens the
			// field again in place, and a span a data rule withheld inside it stays withheld there (its marker), under
			// its own id and release.
			if contexts, err = filter.NewContexts(conn, op, fm, out.JSON); err != nil {
				return failClosed()
			}
			filteredOK = true
		}
		steps, err := parseConcrete(fl.path)
		if err != nil {
			continue
		}
		cur, set, ok := at(&filtered, steps)
		if s, isStr := cur.(string); !ok || !isStr || markers.IsMarker(s) {
			// Gone already (dropped or withheld by a data rule): nothing left to withhold.
			continue
		}
		id, err := markers.NewWithheldID(f.rand())
		if err != nil {
			return failClosed()
		}
		val, err := json.Marshal(cur)
		if err != nil {
			continue
		}
		mark := markers.Withheld("injection", id)
		set(mark)
		changed = true
		// A value without a context is not kept (content.Put): nothing to release then, the marker stays.
		wc, _ := contexts.For(fl.path, fl.binds)
		out.Withheld = append(out.Withheld, screen.WithheldValue{ID: id, Path: fl.path, Reason: "injection", Value: val,
			Context: wc})
		out.Markers = append(out.Markers, screen.Marker{Path: fl.path, Text: mark, Kind: "injection",
			Action: screen.ActionWithhold, ID: id})
		e = entry(&sc, fl.path)
		e.Action, e.ID, e.Release = screen.ActionWithhold, id, markers.Release(id)
	}
	if changed {
		b, err := encode(filtered)
		if err != nil {
			return failClosed()
		}
		out.JSON = b
		if sc.Note == "" {
			sc.Note = noteMarkers
		}
	}
	if n := lookup.note(); n != "" {
		if sc.Note == "" {
			sc.Note = n
		} else {
			sc.Note += " " + n
		}
	}
	if f.Identities != nil {
		sc.Items = f.items(ctx, wsp, conn, op, root, output, out.JSON)
	}
	return out, sc
}

// noteMarkers is the screening note when the injection layer put a marker in a result that had none.
const noteMarkers = "Values in [kelso:…] markers were removed by the gateway on purpose; do not guess or reconstruct them."

func (f *Filter) rand() io.Reader {
	if f.Rand != nil {
		return f.Rand
	}
	return rand.Reader
}

// items returns the item references of a result, at the JSON pointer of each item. An item without a usable id or type,
// whose id or type screening changed, or whose identity is scoped by an argument the call's partitions don't name, gets none:
// nothing can name it in kelso_taint_from, which fails safe. An item's version comes with it when the op declares one and screening
// left it as the service gave it: a version a data rule touched isn't repeated outside the item.
func (f *Filter) items(ctx context.Context, wsp core.WorkspaceID, conn screen.Connection, op screen.Op, root any,
	output, screened []byte) []screen.ItemRef {
	id, err := f.Identities.Identity(ctx, wsp, conn, op)
	if err != nil || id == nil || id.Type == "" {
		return nil
	}
	scope := ""
	if id.Scope != "" {
		if scope = conn.Partition[id.Scope]; scope == "" {
			return nil
		}
	}
	itemIDs, err := manifest.ItemIDs(output, id.List, id.ID)
	if err != nil {
		return nil
	}
	shown, err := manifest.ItemIDs(screened, id.List, id.ID)
	if err != nil || len(shown) != len(itemIDs) {
		return nil
	}
	types, ok := itemTypes(id, output, screened)
	if !ok {
		return nil
	}
	versions := itemVersions(id, output, screened)
	_, isList := pointerValue(root, id.List).([]any)
	var refs []screen.ItemRef
	for i, raw := range itemIDs {
		if raw == "" || shown[i] != raw {
			continue
		}
		typ := id.Type
		if types != nil {
			if typ = types[i]; typ == "" {
				continue
			}
		}
		ref, err := eventref.ItemRef(eventref.Item{Connection: conn.ID, Type: typ, ID: manifest.ItemKey(scope, raw)})
		if err != nil {
			continue
		}
		ptr := id.List
		if isList {
			ptr += "/" + strconv.Itoa(i)
		}
		it := screen.ItemRef{Path: ptr, Ref: ref}
		if i < len(versions) {
			it.Version = versions[i]
		}
		refs = append(refs, it)
	}
	return refs
}

// itemTypes returns the types of an output's items for an op whose items name their own, "" for one without a usable type
// or whose type the screened output doesn't show unchanged; nil when all have the op's.
func itemTypes(id *manifest.ItemIdentity, output, screened []byte) ([]string, bool) {
	if id.TypeAt == "" {
		return nil, true
	}
	types, err := manifest.ItemIDs(output, id.List, id.TypeAt)
	if err != nil {
		return nil, false
	}
	shown, err := manifest.ItemIDs(screened, id.List, id.TypeAt)
	if err != nil || len(shown) != len(types) {
		return nil, false
	}
	for i, t := range types {
		if t != shown[i] {
			t = ""
		}
		types[i] = id.TypeOf(t)
	}
	return types, true
}

// itemVersions returns the versions of an output's items, "" for one without a version or whose version the
// screened output doesn't show unchanged; nil when the op declares none.
func itemVersions(id *manifest.ItemIdentity, output, screened []byte) []string {
	if id.Version == "" {
		return nil
	}
	versions, err := manifest.ItemIDs(output, id.List, id.Version)
	if err != nil {
		return nil
	}
	shown, err := manifest.ItemIDs(screened, id.List, id.Version)
	if err != nil || len(shown) != len(versions) {
		return nil
	}
	for i, v := range versions {
		if v != shown[i] {
			v = ""
		}
		versions[i] = manifest.ShownVersion(id.VersionOrder, v)
	}
	return versions
}

// textField is one string of the original output the rule layer screens.
type textField struct {
	path   string
	text   string
	binds  []int
	author []seg // the field map's author path, if any
	// screenOnly marks a string that isn't free text by the field map: an author or PII value, or an unmapped
	// string the content filter's length rule doesn't count as free text (filter.LongUnmapped: shorter than 64 runes,
	// or hex only: an id, a state, a name, a label, a digest). It has no author to trust or distrust,
	// so it raises nothing by itself; only a rule hit gives it a level (and wraps it).
	screenOnly bool
}

// freeText returns the strings of an output the rule layer screens: the field map's free-text paths with their
// author paths; every other string the field map doesn't name and filter.LongUnmapped counts as free text by its
// length, as the content filter does, so nesting can't dodge screening (no author: untrusted); and, screen-only, every remaining string, authors and PII values included, so that a short display
// name or label carrying an instruction is caught too (10 Injection screening: rules run on all text the agent
// reads).
//
// The values the gateway issued (pkg/issued: a page's sealed cursor, a file result's handle and digest) are never
// among them: they aren't service text and the caller sends them back byte for byte, so they have no author, no
// level and no delimiters. The arguments of a file reference connector code built in this call (pkg/issued
// FileRefArgs) are the download op's input: screen-only whatever their length, so they carry a level, and the
// delimiters, only on a rule hit.
func freeText(ctx context.Context, root any, fm screen.FieldMap) []textField {
	var out []textField
	gw := issued.Paths(ctx, root)
	refs := issued.FileRefArgs(ctx, root)
	structural := func(path string) bool { return gw[path] }
	free := map[string]bool{}  // free-text locations, screened with their authors
	other := map[string]bool{} // author and PII locations, screened only
	for _, p := range fm.FreeText {
		segs, err := parsePattern(p)
		if err != nil {
			continue
		}
		var asegs []seg
		if ap, ok := fm.Authors[p]; ok {
			asegs, _ = parsePattern(ap)
		}
		for _, h := range resolve(segs, root, nil) {
			if free[h.path] {
				continue
			}
			free[h.path] = true
			collectStrings(h.val, h.path, func(path, s string) {
				if structural(path) {
					return
				}
				out = append(out, textField{path: path, text: s, binds: h.binds, author: asegs})
			})
		}
	}
	mark := func(p string) {
		if segs, err := parsePattern(p); err == nil {
			for _, h := range resolve(segs, root, nil) {
				other[h.path] = true
			}
		}
	}
	for _, p := range fm.Authors {
		mark(p)
	}
	for p := range fm.PII {
		mark(p)
	}
	collectStrings(root, "", func(path, s string) {
		if s == "" || free[path] || coveredBy(path, free) || structural(path) {
			return
		}
		named := other[path] || coveredBy(path, other)
		out = append(out, textField{path: path, text: s,
			screenOnly: named || refs[path] || !filter.LongUnmapped(s)})
	})
	return out
}

// coveredBy reports whether path lies under one of the named locations: it checks each proper ancestor of the
// concrete path.
func coveredBy(path string, named map[string]bool) bool {
	inQuote := false
	for i := 0; i < len(path); i++ {
		switch c := path[i]; {
		case c == '"' && (i == 0 || path[i-1] != '\\'):
			inQuote = !inQuote
		case !inQuote && (c == '.' || c == '[') && i > 0:
			if named[path[:i]] {
				return true
			}
		}
	}
	return false
}

// collectStrings calls fn for every string under v (v itself when it is a string), in key order.
func collectStrings(v any, path string, fn func(path, s string)) {
	switch x := v.(type) {
	case string:
		fn(path, x)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			collectStrings(x[k], childKey(path, k), fn)
		}
	case []any:
		for i, c := range x {
			collectStrings(c, childIndex(path, i), fn)
		}
	}
}

// author resolves a field's author and what the connector reports about it from the author's siblings, and the
// repository ("owner/name") the field's item belongs to: the field map's scope.repo for the item (10 Field maps), else
// the call's "repo" partition. The repository's owner is the author's Owner.
func author(root any, fl textField, conn screen.Connection, fm screen.FieldMap) (trust.Author, string) {
	a := trust.Author{Account: firstNonEmpty(conn.Partition["account"], conn.Partition["mailbox"])}
	repo := itemRepo(root, fl, fm)
	if repo == "" {
		repo = conn.Partition["repo"]
	}
	if repo != "" {
		a.Owner, _, _ = strings.Cut(repo, "/")
	}
	if fl.author == nil {
		return a, repo
	}
	hits := resolve(fl.author, root, fl.binds)
	if len(hits) == 0 {
		return a, repo
	}
	h := hits[0]
	s, ok := scalar(h.val)
	if !ok {
		return a, repo
	}
	a.Value = s
	if len(fl.author) == 0 {
		return a, repo
	}
	parentSegs := fl.author[:len(fl.author)-1]
	last := fl.author[len(fl.author)-1]
	for _, ph := range resolve(parentSegs, root, fl.binds) {
		m, ok := ph.val.(map[string]any)
		if !ok {
			continue
		}
		a.Attrs = authorAttrs(conn.Connector, last.key, m)
		break
	}
	return a, repo
}

// itemRepo resolves the field map's scope.repo for a field's item: "" when the field map names none or it doesn't
// resolve to one string.
func itemRepo(root any, fl textField, fm screen.FieldMap) string {
	segs, err := parsePattern(fm.Scope["repo"])
	if fm.Scope["repo"] == "" || err != nil {
		return ""
	}
	hits := resolve(segs, root, fl.binds)
	if len(hits) == 0 {
		return ""
	}
	s, _ := scalar(hits[0].val)
	return s
}

// authorAttrs reads what a connector reports about an author from the author's siblings in the item. Only the
// connectors whose fields are known to mean it are read; any other connector reports nothing, and its authors can
// satisfy only the value-based predicates (authors, domains, own chats):
//
//   - github: author_association (or <author>_association), the author's relation to the repository;
//   - slack: user_team, the workspace of the message's author (team is the workspace the message was posted in, which
//     in a shared channel isn't the author's, so it is never read). Where a projection doesn't carry it, slack authors
//     don't satisfy orgs.
func authorAttrs(connector, authorKey string, m map[string]any) map[string]string {
	pick := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	attrs := map[string]string{}
	switch connector {
	case "github":
		if v := pick(authorKey+"_association", "author_association"); v != "" {
			attrs[trust.AttrAssociation] = v
		}
	case "slack":
		if v := pick("user_team"); v != "" {
			attrs[trust.AttrTeam] = v
		}
	}
	return attrs
}

// entry returns the screening block's entry for a concrete path, adding one when there is none.
func entry(sc *screen.Screening, path string) *screen.FieldScreening {
	for i := range sc.Fields {
		if sc.Fields[i].Path == path {
			return &sc.Fields[i]
		}
	}
	sc.Fields = append(sc.Fields, screen.FieldScreening{Path: path})
	return &sc.Fields[len(sc.Fields)-1]
}

func cloneScreening(sc screen.Screening) screen.Screening {
	c := sc
	c.Fields = append([]screen.FieldScreening(nil), sc.Fields...)
	c.Unscreened = append([]string{}, sc.Unscreened...)
	c.Items = append([]screen.ItemRef(nil), sc.Items...)
	return c
}

func decode(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errPath
	}
	return v, nil
}

// encode marshals without HTML escaping, as the content filter does, so untouched fields keep their bytes.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// pointerValue resolves a JSON pointer in a decoded document; nil when it doesn't resolve.
func pointerValue(root any, ptr string) any {
	p, ok := pointerPath(root, ptr)
	if !ok {
		return nil
	}
	steps, err := parseConcrete(p)
	if err != nil {
		return nil
	}
	v, _, ok := at(&root, steps)
	if !ok {
		return nil
	}
	return v
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}
