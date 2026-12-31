package filter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/markers"
)

// spanDec is a decision on a byte range of a string field.
type spanDec struct {
	s, e      int
	d         decision
	kind      string
	label     string
	valueRule bool
}

// fieldDec is a decision on a whole field.
type fieldDec struct {
	d           decision
	kind        string
	label       string
	valueRule   bool
	unavailable bool
	why         string // with unavailable: the marker's reason; "" is filter-unavailable
	// partial: the decision comes from a finding inside the field, not the whole field; a mask then shows no hint,
	// which would be computed over text other rules may have removed.
	partial bool
}

type itemDec struct {
	d     decision
	class string
	// unavailable: the item couldn't be classified under an auth_mail lock (item.unclassified); it is withheld
	// whole and nothing of it is stored, as an unavailable field is.
	unavailable bool
}

// unavailableMarker is the marker and kind of a value withheld unscreened, for why ("" is the filter's failure).
func unavailableMarker(why string) (string, string) {
	switch why {
	case "unreadable":
		return markers.Unreadable, why
	case "unclassified":
		return markers.Unclassified, why
	}
	return markers.FilterUnavailable, "filter-unavailable"
}

// stronger reports whether n beats o: a more restrictive action, then a wider unit, then a kind-only marker (which
// shows no partial value), so the order of the rules never decides how much a marker shows.
func stronger(n, o decision) bool {
	if rank(n.action) != rank(o.action) {
		return rank(n.action) > rank(o.action)
	}
	if unitRank(n.unit) != unitRank(o.unit) {
		return unitRank(n.unit) > unitRank(o.unit)
	}
	return n.kindOnly && !o.kindOnly
}

type rendered struct {
	out       screen.FilteredOutput
	screening screen.Screening
}

type builder struct {
	a        *analysis
	sink     string
	itemD    map[*item]itemDec
	itemAt   map[string]*item
	contexts *Contexts // the reading contexts of withheld values (one budget per output)
	fieldD   map[string]fieldDec
	spanD    map[string][]spanDec
	flags    map[string][]spanDec
	withheld []screen.WithheldValue
	markers  []screen.Marker
	reports  map[string]*screen.FieldScreening
	order    []string
	unscr    []string
	escaped  int
}

// ids keeps withheld ids per target across the response and log renderings of one run.
func (a *analysis) id(key string) (string, bool) {
	if a.ids == nil {
		a.ids = map[string]string{}
	}
	if id, ok := a.ids[key]; ok {
		return id, true
	}
	return "", false
}

func (a *analysis) render(sink string) rendered {
	b := &builder{a: a, sink: sink, itemD: map[*item]itemDec{}, itemAt: map[string]*item{}, fieldD: map[string]fieldDec{},
		spanD: map[string][]spanDec{}, flags: map[string][]spanDec{}, reports: map[string]*screen.FieldScreening{}}
	for _, it := range a.items {
		b.itemAt[it.path] = it
	}
	b.decide()
	b.enforceLocks()
	root := b.rebuild(a.root, "")
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		return rendered{out: failClosed(nil).Response, screening: failClosed(nil).Screening}
	}
	sc := screen.Screening{Pipeline: Pipeline, Fields: []screen.FieldScreening{}, Unscreened: []string{}, EscapedMarkers: b.escaped}
	for _, p := range b.order {
		sc.Fields = append(sc.Fields, *b.reports[p])
	}
	sc.Unscreened = append(sc.Unscreened, b.unscr...)
	if len(b.markers) > 0 || b.escaped > 0 {
		sc.Note = Note
	}
	return rendered{
		out:       screen.FilteredOutput{JSON: bytes.TrimSuffix(buf.Bytes(), []byte("\n")), Withheld: b.withheld, Markers: b.markers},
		screening: sc,
	}
}

// ---------------------------------------------------------------------------------------------------------------
// decisions

func (b *builder) setItem(it *item, d decision, class string) {
	if d.action == screen.ActionFlag {
		b.flags[it.path] = append(b.flags[it.path], spanDec{d: d, kind: class})
		return
	}
	if o, ok := b.itemD[it]; ok && (o.unavailable || !stronger(d, o.d)) {
		return
	}
	b.itemD[it] = itemDec{d: d, class: class}
}

func (b *builder) setField(path string, fd fieldDec) {
	if fd.d.action == screen.ActionFlag {
		b.flags[path] = append(b.flags[path], spanDec{d: fd.d, kind: fd.kind, label: fd.label})
		return
	}
	if o, ok := b.fieldD[path]; ok && (o.unavailable || !stronger(fd.d, o.d)) {
		return
	}
	b.fieldD[path] = fd
}

// apply routes a decision to its unit: the whole item, the whole field, or the span [s, e).
func (b *builder) apply(fl *field, d decision, s, e int, kind, label string, valueRule bool) {
	switch {
	case d.unit == screen.UnitItem && fl.item != nil:
		class := fl.item.class
		if class == "" {
			class = kind
		}
		b.setItem(fl.item, d, class)
	case d.unit == screen.UnitItem, d.unit == screen.UnitField, !fl.isText:
		b.setField(fl.path, fieldDec{d: d, kind: kind, label: label, valueRule: valueRule,
			partial: s != 0 || e != len(fl.text)})
	case d.action == screen.ActionFlag:
		b.flags[fl.path] = append(b.flags[fl.path], spanDec{s: s, e: e, d: d, kind: kind, label: label})
	default:
		b.spanD[fl.path] = append(b.spanD[fl.path], spanDec{s: s, e: e, d: d, kind: kind, label: label, valueRule: valueRule})
	}
}

func (b *builder) rulesFor(t *target, pred func(r *rule) bool) []*rule {
	var out []*rule
	for _, r := range b.a.rules {
		if r.inSink(b.sink) && pred(r) && r.matchesTarget(t) {
			out = append(out, r)
		}
	}
	return out
}

func (b *builder) decide() {
	a := b.a
	for _, it := range a.items {
		t := &target{path: it.path, author: it.sender, scope: it.scope, item: it.class, value: it.val}
		if fl, ok := a.fields[it.path]; ok {
			t.pathSet = fl.pathRules
		}
		if it.unclassified && a.locked(screen.ItemAuthMail, it.scope) {
			// An item the auth_mail lock covers but the classifier couldn't read: withheld, never passed.
			b.itemD[it] = itemDec{d: decision{action: screen.ActionWithhold, unit: screen.UnitItem, rule: "lock"},
				unavailable: true}
			continue
		}
		matched := b.rulesFor(t, func(r *rule) bool { return r.Match.Item != "" })
		locked := it.class == screen.ItemAuthMail && a.locked(screen.ItemAuthMail, it.scope)
		if d, ok := resolve(matched, it.class == screen.ItemAuthMail, locked); ok {
			d.unit = screen.UnitItem
			b.setItem(it, d, it.class)
		}
	}
	for _, path := range a.order {
		fl := a.fields[path]
		if fl.opaque || fl.binary && !fl.unscreened {
			// An encoded value that isn't text, or a MIME text with such a part: withheld where a never_pass lock
			// applies, else passed unscreened.
			if a.lockedAny(fl.scope) {
				b.fieldD[path] = fieldDec{unavailable: true, why: "unreadable", d: decision{action: screen.ActionWithhold, unit: screen.UnitField}}
			} else {
				b.unscr = append(b.unscr, path)
			}
			if fl.opaque || b.fieldD[path].unavailable {
				continue
			}
		}
		if fl.unscreened || (a.broken && fl.free) {
			b.fieldD[path] = fieldDec{unavailable: true, d: decision{action: screen.ActionWithhold, unit: screen.UnitField}}
			continue
		}
		class := ""
		if fl.item != nil {
			class = fl.item.class
		}
		base := target{path: path, author: fl.author, scope: fl.scope, value: fl.val, item: class, pathSet: fl.pathRules}
		// path, value, sender and scope rules
		t := base
		var matched []*rule
		valueRules := b.rulesFor(&t, func(r *rule) bool {
			return r.Match.Detector == nil && r.Match.Item == "" && (r.path != nil || fl.free)
		})
		var keeps []*rule
		for _, r := range valueRules {
			if r.Action == screen.ActionKeep {
				keeps = append(keeps, r)
			}
		}
		for _, r := range valueRules {
			// A value rule on spans acts on each match; a keep acts on the field, where it cancels less specific
			// rules (it has nothing of its own to put in a span), the value rules on spans among them: else
			// widening such a rule to its field would let the keep cancel it and show what the spans hid.
			if r.value != nil && r.unit() == screen.UnitSpan && fl.isText && r.Action != screen.ActionKeep {
				if cancelled(r, keeps) {
					continue
				}
				for _, m := range r.value.FindAllStringIndex(fl.text, -1) {
					if m[1] > m[0] {
						b.apply(fl, decision{action: r.Action, unit: screen.UnitSpan, rule: r.Name, kindOnly: r.kindOnly()},
							m[0], m[1], "rule", r.Name, true)
					}
				}
				continue
			}
			matched = append(matched, r)
		}
		for _, d := range resolveAll(matched, false, false) {
			b.apply(fl, d, 0, len(fl.text), "rule", d.rule, true)
		}
		// structured PII fields
		if fl.pii != "" {
			t := base
			t.kind, t.score = fl.pii, 1
			m := b.rulesFor(&t, func(r *rule) bool { return r.Match.Detector != nil && r.custom == nil })
			for _, d := range resolveAll(m, protectedKinds[fl.pii], a.locked(fl.pii, fl.scope)) {
				b.apply(fl, d, 0, len(fl.text), fl.pii, "", false)
			}
		}
		// detector findings
		for _, f := range fl.findings {
			t := base
			t.kind, t.label, t.score = f.kind, f.label, f.score
			m := b.rulesFor(&t, func(r *rule) bool { return r.Match.Detector != nil })
			for _, d := range resolveAll(m, protectedKinds[f.kind], a.locked(f.kind, fl.scope)) {
				b.apply(fl, d, f.s, f.e, f.kind, f.label, false)
			}
		}
	}
}

// enforceLocks makes sure nothing a lock covers is withheld or masked, whichever rule decided the field, item or span
// it sits in (a value rule's withheld field holding a locked code, say): a withheld value could be released by an
// approval, and a mask's hint shows part of the text. Such a decision drops instead (10 Data rules: inside a locked
// scope OTPs and auth links are dropped).
func (b *builder) enforceLocks() {
	a := b.a
	loose := func(d decision) bool { return d.action == screen.ActionWithhold || d.action == screen.ActionMask }
	// An item holds a locked value when it is a locked auth mail (all of it) or one of its fields holds one.
	authLocked := map[*item]bool{}
	for _, it := range a.items {
		if it.class == screen.ItemAuthMail && a.locked(screen.ItemAuthMail, it.scope) {
			authLocked[it] = true
		}
	}
	holds := map[*item]bool{}
	var lockedPaths []string // concrete paths holding a locked value
	for it := range authLocked {
		holds[it] = true
		lockedPaths = append(lockedPaths, it.path)
	}
	for _, path := range a.order {
		fl := a.fields[path]
		whole := (fl.pii != "" && a.locked(fl.pii, fl.scope)) || (fl.item != nil && authLocked[fl.item])
		var spans [][2]int
		for _, f := range fl.findings {
			if a.locked(f.kind, fl.scope) {
				spans = append(spans, [2]int{f.s, f.e})
			}
		}
		if !whole && len(spans) == 0 {
			continue
		}
		if fl.item != nil {
			holds[fl.item] = true
		}
		lockedPaths = append(lockedPaths, path)
		for i := range b.spanD[path] {
			sd := &b.spanD[path][i]
			if !loose(sd.d) {
				continue
			}
			overlaps := whole
			for _, l := range spans {
				overlaps = overlaps || (sd.s < l[1] && l[0] < sd.e)
			}
			if overlaps {
				sd.d.action = screen.ActionDrop
			}
		}
	}
	// A decision on a field or item that is, or contains, a locked value (a path rule on "items" or "items[0]"
	// withholds the whole subtree) drops instead.
	covers := func(anc string) bool {
		for _, p := range lockedPaths {
			if isAncestorPath(anc, p) {
				return true
			}
		}
		return false
	}
	for path, fd := range b.fieldD {
		if !fd.unavailable && loose(fd.d) && covers(path) {
			fd.d.action = screen.ActionDrop
			b.fieldD[path] = fd
		}
	}
	for it, d := range b.itemD {
		if !d.unavailable && loose(d.d) && (holds[it] || covers(it.path)) {
			d.d.action = screen.ActionDrop
			b.itemD[it] = d
		}
	}
}

// isAncestorPath reports whether the concrete path anc is p or one of its ancestors ("" is the whole output).
func isAncestorPath(anc, p string) bool {
	return anc == "" || anc == p || strings.HasPrefix(p, anc+".") || strings.HasPrefix(p, anc+"[")
}

// ---------------------------------------------------------------------------------------------------------------
// rebuild

func (b *builder) report(path string) *screen.FieldScreening {
	if r, ok := b.reports[path]; ok {
		return r
	}
	r := &screen.FieldScreening{Path: path}
	b.reports[path] = r
	b.order = append(b.order, path)
	return r
}

func (b *builder) count(path, kind string, action screen.Action, rule string) {
	r := b.report(path)
	for i := range r.Actions {
		x := &r.Actions[i]
		if x.Kind == kind && x.Action == action && x.Rule == rule {
			x.Count++
			return
		}
	}
	r.Actions = append(r.Actions, screen.ActionReport{Kind: kind, Action: action, Count: 1, Rule: rule})
}

// withhold returns the id for a withheld target and records the value (response only). In the log rendering it
// returns the response's id, or "" when the response didn't withhold this target.
func (b *builder) withhold(key, path, reason, rule string, value []byte, span bool) string {
	if id, ok := b.a.id(key); ok {
		return id
	}
	if b.sink != sinkResponse {
		return ""
	}
	id, err := markers.NewWithheldID(b.a.f.Rand)
	if err != nil {
		return ""
	}
	b.a.ids[key] = id
	b.withheld = append(b.withheld, screen.WithheldValue{ID: id, Path: path, Reason: reason, Value: value,
		TTL: b.ruleTTL(rule), Span: span, Context: b.context(path, value, span)})
	return id
}

// context is the reading context of a value withheld at path (nil when it can't be built: the value is then never
// released): what screening it depends on (Contexts), with the scope its field or item resolved.
func (b *builder) context(path string, value []byte, span bool) *screen.WithheldContext {
	var text *string
	if span {
		t := string(value)
		text = &t
	}
	var scope map[string][]string
	var binds []int
	if fl, ok := b.a.fields[path]; ok {
		scope, binds = fl.scope, fl.binds
	} else if it, ok := b.itemAt[path]; ok {
		scope, binds = it.scope, it.binds
	}
	if b.contexts == nil {
		b.contexts = newContexts(b.a.root, b.a.conn.Partition, b.a.op, b.a.fm)
	}
	c, err := b.contexts.forValue(path, text, binds, scope)
	if err != nil {
		return nil
	}
	return c
}

// ruleTTL is the ttl of the named rule (the shortest, when several rules share the name), zero when it sets none,
// and time.Nanosecond when it can't be parsed: a value is never kept longer than its rule says.
func (b *builder) ruleTTL(name string) time.Duration {
	var out time.Duration
	for _, r := range b.a.rules {
		if name == "" || r.Name != name || r.TTL == "" {
			continue
		}
		d, err := time.ParseDuration(r.TTL)
		if err != nil || d <= 0 {
			d = time.Nanosecond
		}
		if out == 0 || d < out {
			out = d
		}
	}
	return out
}

func (b *builder) mark(path, text, kind string, action screen.Action, id string) {
	b.markers = append(b.markers, screen.Marker{Path: path, Text: text, Kind: kind, Action: action, ID: id})
}

func jsonOf(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func (b *builder) rebuild(v any, path string) any {
	return b.a.encodedOut(path, b.rebuildValue(v, path))
}

func (b *builder) rebuildValue(v any, path string) any {
	if it, ok := b.itemAt[path]; ok {
		if d, ok := b.itemD[it]; ok {
			return b.replaceItem(it, d, v)
		}
		b.reportFlags(path)
	}
	if fd, ok := b.fieldD[path]; ok {
		return b.replaceField(path, fd, v)
	}
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]any, len(x))
		for _, k := range keys {
			ek, n := markers.Escape(k)
			b.escaped += n
			out[ek] = b.rebuild(x[k], childKey(path, k))
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, c := range x {
			out[i] = b.rebuild(c, childIndex(path, i))
		}
		return out
	case string:
		return b.text(path, x)
	}
	return v
}

func (b *builder) reportFlags(path string) {
	for _, f := range b.flags[path] {
		b.count(path, f.kind, screen.ActionFlag, f.d.rule)
	}
}

// itemIDKeys are the top-level item keys a removed item always keeps, so agents can still reference, label and
// archive it: scalar ids carry no content.
var itemIDKeys = []string{"id", "thread_id", "threadId"}

// sparse is a partially kept array: original index → kept value.
type sparse map[int]any

// full wraps a value kept whole (already rebuilt), which wins over any partial copy of the same location.
type full struct{ v any }

// pick returns the parts of v (at concrete path) that segs select, with every kept leaf rebuilt and so screened.
// Maps come back as map[string]any of partial children, arrays as sparse. ok is false when nothing matched.
func (b *builder) pick(v any, segs []seg, path string) (any, bool) {
	if len(segs) == 0 {
		return full{b.rebuild(v, path)}, true
	}
	s := segs[0]
	switch s.kind {
	case segKey:
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		c, ok := m[s.key]
		if !ok {
			return nil, false
		}
		sub, ok := b.pick(c, segs[1:], childKey(path, s.key))
		if !ok {
			return nil, false
		}
		return map[string]any{s.key: sub}, true
	case segIndex:
		a, ok := v.([]any)
		if !ok || s.idx >= len(a) {
			return nil, false
		}
		sub, ok := b.pick(a[s.idx], segs[1:], childIndex(path, s.idx))
		if !ok {
			return nil, false
		}
		return sparse{s.idx: sub}, true
	default: // segAll, segSelect
		a, ok := v.([]any)
		if !ok {
			return nil, false
		}
		out := sparse{}
		for j, c := range a {
			if s.kind == segSelect && !selects(c, s.key, s.selVal) {
				continue
			}
			if sub, ok := b.pick(c, segs[1:], childIndex(path, j)); ok {
				out[j] = sub
			}
		}
		return out, len(out) > 0
	}
}

// mergeKept merges two partial copies of the same location.
func mergeKept(x, y any) any {
	if _, ok := x.(full); ok {
		return x
	}
	if _, ok := y.(full); ok {
		return y
	}
	switch xm := x.(type) {
	case map[string]any:
		if ym, ok := y.(map[string]any); ok {
			for k, v := range ym {
				if o, ok := xm[k]; ok {
					v = mergeKept(o, v)
				}
				xm[k] = v
			}
			return xm
		}
	case sparse:
		if ys, ok := y.(sparse); ok {
			for k, v := range ys {
				if o, ok := xm[k]; ok {
					v = mergeKept(o, v)
				}
				xm[k] = v
			}
			return xm
		}
	}
	return x
}

// finish turns a partial copy into plain JSON values: keys escaped, sparse arrays compacted in index order.
func (b *builder) finish(v any) any {
	switch x := v.(type) {
	case full:
		return x.v
	case map[string]any:
		out := make(map[string]any, len(x))
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ek, n := markers.Escape(k)
			b.escaped += n
			out[ek] = b.finish(x[k])
		}
		return out
	case sparse:
		idx := make([]int, 0, len(x))
		for i := range x {
			idx = append(idx, i)
		}
		sort.Ints(idx)
		out := make([]any, 0, len(idx))
		for _, i := range idx {
			out = append(out, b.finish(x[i]))
		}
		return out
	}
	return v
}

// placeMarker writes text at rel inside the partial copy kept when rel is a chain of keys present in m and the
// location isn't kept; it reports whether it did.
func placeMarker(kept map[string]any, m map[string]any, rel, text string) bool {
	p := parseOrNil(rel)
	if p == nil || len(p.segs) == 0 {
		return false
	}
	var cur any = m
	dst := kept
	for i, s := range p.segs {
		cm, ok := cur.(map[string]any)
		if s.kind != segKey || !ok {
			return false
		}
		c, ok := cm[s.key]
		if !ok {
			return false
		}
		if i == len(p.segs)-1 {
			if _, ok := dst[s.key]; ok {
				return false // kept or already marked
			}
			dst[s.key] = full{text}
			return true
		}
		next, ok := dst[s.key].(map[string]any)
		if !ok {
			if _, taken := dst[s.key]; taken {
				return false
			}
			next = map[string]any{}
			dst[s.key] = next
		}
		cur, dst = c, next
	}
	return false
}

func (b *builder) replaceItem(it *item, d itemDec, v any) any {
	var text, id string
	kind := d.class
	switch {
	case d.unavailable:
		text, kind = unavailableMarker("unclassified")
		b.unscr = append(b.unscr, it.path)
	case d.d.action == screen.ActionWithhold:
		if id = b.withhold("i|"+it.path, it.path, kind, d.d.rule, jsonOf(v), false); id != "" {
			text = markers.Withheld(kind, id)
			break
		}
		fallthrough
	case d.class == screen.ItemAuthMail:
		what := it.res.What
		if it.res.Unsure {
			what = "possible " + what + " read without mail headers"
		}
		text = markers.AuthMail(what, it.res.Domain, d.d.kindOnly)
	case d.d.rule != "" && d.d.rule != "lock":
		text = markers.RemovedRule(d.d.rule)
	default:
		text = markers.Removed(kind, "", true)
	}
	action := d.d.action
	if (action != screen.ActionWithhold || id == "") && !d.unavailable {
		action = screen.ActionDrop
	}
	b.mark(it.path, text, kind, action, id)
	r := b.report(it.path)
	r.Item, r.Action = kind, action
	if d.unavailable {
		r.Item = ""
	}
	if id != "" {
		r.ID, r.Release = id, markers.Release(id)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return text
	}
	kept := map[string]any{}
	var keep []string
	for _, k := range itemIDKeys {
		if c, ok := m[k]; ok {
			if _, scalar := scalarString(c); scalar {
				kept[k] = full{b.rebuild(c, childKey(it.path, k))}
				keep = append(keep, k)
			}
		}
	}
	if im := b.a.fm.Item; im != nil {
		for _, k := range im.Keep {
			p := parseOrNil(k)
			if p == nil || len(p.segs) == 0 || slices.Contains(keep, k) {
				continue
			}
			if sub, ok := b.pick(m, p.segs, it.path); ok {
				mergeKept(kept, sub)
				keep = append(keep, k)
			}
		}
		marked := false
		fields := make([]string, 0, len(im.Fields))
		for _, rel := range im.Fields {
			fields = append(fields, rel)
		}
		sort.Strings(fields)
		for _, rel := range append([]string{im.Subject}, fields...) {
			if rel != "" && placeMarker(kept, m, rel, text) {
				marked = true
			}
		}
		if !marked {
			k := "subject"
			if p := parseOrNil(im.Subject); p != nil && len(p.segs) > 0 && p.segs[0].kind == segKey {
				k = p.segs[0].key
			}
			if _, taken := kept[k]; !taken {
				kept[k] = full{text}
			}
		}
	}
	out, _ := b.finish(kept).(map[string]any)
	r.Kept = keep
	return out
}

func (b *builder) replaceField(path string, fd fieldDec, v any) any {
	if fd.unavailable {
		b.unscr = append(b.unscr, path)
		r := b.report(path)
		r.Action = screen.ActionWithhold
		text, kind := unavailableMarker(fd.why)
		b.mark(path, text, kind, screen.ActionWithhold, "")
		return text
	}
	text, _ := v.(string)
	action := fd.d.action
	var marker, id string
	switch action {
	case screen.ActionMask:
		// No hint when the decision is about a finding inside the field, or when other rules act on spans of it:
		// the hint is computed over the field's text and could show what they remove.
		h := ""
		if !fd.partial && len(b.spanD[path]) == 0 {
			h = hint(fd.kind, text)
		}
		marker = markers.Masked(fd.kind, h, fd.d.kindOnly)
	case screen.ActionWithhold:
		reason := withheldReason(fd.kind, fd.label, fd.d, fd.valueRule)
		if id = b.withhold("f|"+path, path, reason, fd.d.rule, jsonOf(v), false); id != "" {
			marker = markers.Withheld(reason, id)
			break
		}
		fallthrough
	default:
		action = screen.ActionDrop
		if fd.valueRule {
			marker = markers.RemovedRule(fd.d.rule)
		} else {
			marker = markers.Removed(fd.kind, fd.label, fd.d.kindOnly)
		}
	}
	b.mark(path, marker, fd.kind, action, id)
	b.count(path, fd.kind, action, fd.d.rule)
	r := b.report(path)
	r.Action = action
	if id != "" {
		r.ID, r.Release = id, markers.Release(id)
	}
	return marker
}

// region is a merged run of overlapping span decisions.
type region struct {
	s, e int
	win  spanDec
	all  []spanDec
}

func merge(spans []spanDec) []region {
	slices.SortFunc(spans, func(x, y spanDec) int {
		if x.s != y.s {
			return x.s - y.s
		}
		return y.e - x.e
	})
	var out []region
	for _, sp := range spans {
		if n := len(out); n > 0 && sp.s < out[n-1].e {
			r := &out[n-1]
			r.e = max(r.e, sp.e)
			r.all = append(r.all, sp)
			if stronger(sp.d, r.win.d) || (sp.d.action == r.win.d.action && sp.d.kindOnly == r.win.d.kindOnly && sp.e-sp.s > r.win.e-r.win.s) {
				r.win = sp
			}
			continue
		}
		out = append(out, region{s: sp.s, e: sp.e, win: sp, all: []spanDec{sp}})
	}
	return out
}

// text renders one string: forged markers escaped, decided spans replaced by markers.
func (b *builder) text(path, s string) string {
	for _, f := range b.flags[path] {
		b.count(path, f.kind, screen.ActionFlag, f.d.rule)
	}
	forg := markers.Forgeries(s)
	if fl, ok := b.a.fields[path]; ok && len(fl.forgeries) > 0 {
		forg = slices.AppendSeq(forg, maps.Keys(fl.forgeries))
		slices.Sort(forg)
		forg = slices.Compact(forg)
	}
	regions := merge(b.spanD[path])
	if len(forg) == 0 && len(regions) == 0 {
		return s
	}
	var out strings.Builder
	pos, fi := 0, 0
	emit := func(end int) {
		for ; fi < len(forg) && forg[fi] < end; fi++ {
			if forg[fi] < pos {
				continue
			}
			out.WriteString(s[pos:forg[fi]])
			out.WriteString(screen.EscapeBracket)
			b.escaped++
			pos = forg[fi] + 1
		}
		if end > pos {
			out.WriteString(s[pos:end])
			pos = end
		}
	}
	for _, r := range regions {
		emit(r.s)
		out.WriteString(b.spanMarker(path, s, r))
		pos = r.e
	}
	emit(len(s))
	return out.String()
}

func (b *builder) spanMarker(path, s string, r region) string {
	w := r.win
	action := w.d.action
	var marker, id string
	switch action {
	case screen.ActionMask:
		// The hint is the winner's own: when other spans overlap it, the region's text holds them too, and the last
		// digits of the region could be those of a value another rule masked or a lock dropped.
		h := ""
		if r.s == w.s && r.e == w.e && !slices.ContainsFunc(r.all, func(sp spanDec) bool { return sp.s != w.s || sp.e != w.e }) {
			h = hint(w.kind, s[r.s:r.e])
		}
		marker = markers.Masked(w.kind, h, w.d.kindOnly)
	case screen.ActionWithhold:
		reason := withheldReason(w.kind, w.label, w.d, w.valueRule)
		key := fmt.Sprintf("s|%s|%d|%d", path, r.s, r.e)
		if id = b.withhold(key, path, reason, w.d.rule, []byte(s[r.s:r.e]), true); id != "" {
			marker = markers.Withheld(reason, id)
			break
		}
		fallthrough
	default:
		action = screen.ActionDrop
		if w.valueRule {
			marker = markers.RemovedRule(w.d.rule)
		} else {
			marker = markers.Removed(w.kind, w.label, w.d.kindOnly)
		}
	}
	b.mark(path, marker, w.kind, action, id)
	for _, sp := range r.all {
		a := sp.d.action
		if a != screen.ActionMask || action != screen.ActionMask {
			a = action
		}
		b.count(path, sp.kind, a, sp.d.rule)
	}
	return marker
}

// hint is the partial value a full mask marker shows: the last digits of cards, IBANs and phones, the domain of
// an email. Other kinds show none.
func hint(kind, v string) string {
	switch kind {
	case screen.KindCard:
		if d := digits(v); len(d) >= 12 {
			return "****" + d[len(d)-4:]
		}
	case screen.KindIBAN:
		c := strings.ReplaceAll(v, " ", "")
		if len(c) >= 15 {
			return c[:2] + "****" + c[len(c)-4:]
		}
	case screen.KindPhone:
		if d := digits(v); len(d) >= 7 {
			return "****" + d[len(d)-2:]
		}
	case screen.KindEmail:
		if i := strings.LastIndexByte(v, '@'); i >= 0 {
			dom := strings.TrimRight(v[i+1:], ">) ")
			return "***@" + markers.Token(dom)
		}
	}
	return ""
}

func digits(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// withheldReason is the reason a withheld marker names: the rule for a value rule, an admin pattern's name for a
// custom detector (unless the marker shows the kind only), else the finding's kind.
func withheldReason(kind, label string, d decision, valueRule bool) string {
	switch {
	case valueRule:
		return d.rule
	case kind == "custom" && label != "" && !d.kindOnly:
		return label
	}
	return kind
}
