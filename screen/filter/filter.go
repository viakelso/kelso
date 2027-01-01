// Package filter is the rule-based content filter (10 Filters): it applies a connection's data rules and locks to
// an op's projected output, using the connector's field map, the deterministic detectors and the item classes,
// and returns the transformed output with markers, the withheld values for sealed storage and the screening
// block.
//
// Filter implements the gateway's ContentFilter port (gateway/internal/core). The filter never fails: when it
// can't run on some text, that text is withheld with [kelso:withheld filter-unavailable] (fail closed).
//
// Pipeline per call:
//
//  1. Resolve the field map: free-text fields, their authors, structured PII paths, partitions and items. Any
//     other string of at least 64 characters is free text too, so nesting can't dodge screening. Values the gateway
//     issued (pkg/issued: a page's sealed cursor, a file result's handle and digest) are never free text, nor by
//     their length the arguments of a file reference connector code built in the call (pkg/issued FileRefArgs).
//  2. Normalise each free-text field (normalize) and run the detectors its rules need, on its text decoded and as it
//     is; map findings back to the original bytes.
//  3. Classify items (auth_mail) from sender, subject, headers and the code and link detectors.
//  4. Decide per item, field and finding: the most restrictive matching rule wins; keep cancels only less specific
//     rules, and only admin rules may keep secrets, codes, auth links and auth mail; locks force drop.
//  5. Rebuild the output: escape marker look-alikes from the source, insert markers, collect withheld values, and
//     report every action in the screening block. The log rendering applies every restricting rule and only the
//     keep rules that also apply to the response, so it never shows what the response removes.
//
// A removed item keeps its scalar "id", "thread_id" and "threadId" and its field map's keep paths (each path
// exactly, arrays reduced to the matched elements), so agents can still reference, label and archive it; its
// subject, body, snippet, attachments and every other part go.
//
// Withheld values (screen.WithheldValue.Value) are the JSON encoding of the original value for a withheld field
// or item, and the raw original bytes for a withheld span; Path and the marker tell them apart. The filter sets no
// expiry: the gateway's withheld store owns the TTL.
//
// The filter doesn't read screen.Connection.Mode: whether a decision is enforced or only reported is the
// gateway's call. Locks are read from the connection itself; a lock's Connection must be "*" or name this
// connection by id or label, which only guards against a lock copied to the wrong connection.
package filter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/pkg/issued"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/detectors"
	"viakelso.com/kelso/screen/items"
	"viakelso.com/kelso/screen/markers"
	"viakelso.com/kelso/screen/normalize"
)

const (
	sinkResponse = "response"
	sinkLog      = "log"
)

// Limits.
const (
	// MaxOutput is the largest op output filtered; a larger one is withheld whole.
	MaxOutput = 32 << 20
	// DefaultMaxFieldBytes is the largest free-text field screened; a larger one is withheld (fail closed).
	DefaultMaxFieldBytes = 1 << 20
	// MinSecretBytes is the length from which a string that isn't free text still gets the secret detector.
	MinSecretBytes = 16
	// UnmappedMinRunes is the length from which a string the field map doesn't cover counts as free text
	// (LongUnmapped).
	UnmappedMinRunes = 64
)

// Pipeline is the screening block's pipeline string for this version.
var Pipeline = fmt.Sprintf("norm@%d det@%d items@%d rules@1", normalize.Version, detectors.Version, items.Version)

// Note is the explanation put in the screening block whenever the output carries markers.
const Note = "Values in [kelso:…] markers were removed by the gateway on purpose; do not guess or reconstruct them."

// Filter is the content filter. The zero value is ready to use.
type Filter struct {
	// Rand is the source of withheld ids; nil means crypto/rand.
	Rand io.Reader
	// MaxFieldBytes overrides DefaultMaxFieldBytes when positive.
	MaxFieldBytes int
	// Defaults replaces DefaultRules when non-nil.
	Defaults []screen.DataRule
}

// New returns a Filter with the default rules.
func New() *Filter { return &Filter{} }

// Result is the full outcome of one filter run.
type Result struct {
	Response  screen.FilteredOutput
	Screening screen.Screening
	// Log is the output as the audit log may record it: every rule applied (log-only rules too), withheld values
	// shown as markers. It is never more revealing than Response.JSON.
	Log []byte
}

// FilterResponse implements the gateway's ContentFilter port.
func (f *Filter) FilterResponse(ctx context.Context, conn screen.Connection, op screen.Op, fm screen.FieldMap,
	output []byte) (screen.FilteredOutput, screen.Screening) {
	r := f.Run(ctx, conn, op, fm, output)
	return r.Response, r.Screening
}

// Run filters output and returns the response, the screening block and the log rendering.
func (f *Filter) Run(ctx context.Context, conn screen.Connection, op screen.Op, fm screen.FieldMap, output []byte) (res Result) {
	defer func() {
		if recover() != nil {
			res = failClosed(output)
		}
	}()
	if len(output) > MaxOutput {
		return failClosed(output)
	}
	root, err := decodeJSON(output)
	if err != nil {
		return failClosed(output)
	}
	a := &analysis{f: f, ctx: ctx, conn: conn, op: op, fm: fm, root: root, fields: map[string]*field{}}
	if err := a.prepare(); err != nil {
		a.broken = true
	}
	a.decodeEncoded()
	a.collect()
	if !a.broken {
		a.detect()
		a.echoOTPs()
		a.classify()
	}
	resp := a.render(sinkResponse)
	logOut := a.render(sinkLog)
	return Result{Response: resp.out, Screening: resp.screening, Log: logOut.out.JSON}
}

func decodeJSON(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("filter: trailing data after JSON value")
	}
	return v, nil
}

// failClosed withholds every string of the output, or the whole output when it isn't JSON.
func failClosed(output []byte) Result {
	sc := screen.Screening{Pipeline: Pipeline, Fields: []screen.FieldScreening{{Path: "", Action: screen.ActionWithhold}},
		Unscreened: []string{""}, Note: Note}
	var out []byte
	if root, err := decodeJSON(output); err == nil && len(output) <= MaxOutput {
		out, _ = json.Marshal(blank(root))
	}
	if out == nil {
		out, _ = json.Marshal(markers.FilterUnavailable)
	}
	m := []screen.Marker{{Path: "", Text: markers.FilterUnavailable, Kind: "filter-unavailable", Action: screen.ActionWithhold}}
	return Result{Response: screen.FilteredOutput{JSON: out, Markers: m}, Screening: sc, Log: out}
}

func blank(v any) any {
	switch x := v.(type) {
	case string:
		return markers.FilterUnavailable
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, c := range x {
			ek, _ := markers.Escape(k)
			out[ek] = blank(c)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, c := range x {
			out[i] = blank(c)
		}
		return out
	}
	return v
}

// item is one item of the output (a message of a list, or the whole output of a get).
type item struct {
	path   string
	val    any
	binds  []int
	sender string
	scope  map[string][]string
	class  string
	res    items.Result
	// hasSender: the item's sender pointer resolved (its value may be empty). unclassified: the classifier saw no
	// sender or no subject (a Gmail read with format=minimal, a fields selection without the headers, a thread
	// list's snippets) and didn't find auth mail; under an auth_mail lock such an item can't be screened as one and
	// is withheld (decide).
	hasSender    bool
	unclassified bool
}

// field is one location the filter screens or a rule names.
type field struct {
	path       string
	val        any
	text       string
	isText     bool
	free       bool   // free text: detectors run on it
	pii        string // structured PII kind from the field map
	author     string
	binds      []int
	scope      map[string][]string
	item       *item
	pathRules  map[*rule]bool
	findings   []finding
	forgeries  map[int]bool
	unscreened bool
	opaque     bool // an encoded field that doesn't decode to text (encoded.go)
	binary     bool // a MIME text with a binary part, which the detectors read only in part
}

type finding struct {
	s, e  int
	kind  string
	label string
	score float32
	link  int // an auth link's strength (detectors.AuthLink*)
}

type analysis struct {
	f     *Filter
	ctx   context.Context
	conn  screen.Connection
	op    screen.Op
	fm    screen.FieldMap
	root  any
	rules []*rule
	locks []screen.Lock

	broken    bool // rules or field map unusable: free text is withheld
	brokenMap bool // field map unusable: every string counts as free text
	fields    map[string]*field
	order     []string
	items     []*item
	kinds     []string
	ids       map[string]string      // withheld ids per target, shared by the response and log renderings
	decoded   map[string]encodedForm // encoded fields decoded in place (encoded.go)
	opaque    map[string]string      // encoded fields that don't decode to text, by path
}

func (a *analysis) maxField() int {
	if a.f.MaxFieldBytes > 0 {
		return a.f.MaxFieldBytes
	}
	return DefaultMaxFieldBytes
}

// prepare compiles the rules that apply to this op and principal and the locks of this connection.
func (a *analysis) prepare() error {
	defs := a.f.Defaults
	if defs == nil {
		defs = DefaultRules()
		if a.conn.Sensitive == screen.SensitiveMark {
			defs = markRules()
		}
	}
	var errs []error
	all := make([]screen.DataRule, 0, len(defs)+len(a.conn.Rules))
	for _, d := range defs {
		d.AdminOnly = false
		all = append(all, d)
	}
	all = append(all, a.conn.Rules...)
	kinds := map[string]bool{screen.KindKelsoToken: true} // locked everywhere (locked)
	for i, d := range all {
		r, err := compile(d, i)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		r.builtin = i < len(defs)
		if !r.opMatches(a.op) {
			continue
		}
		a.rules = append(a.rules, r)
		if k := r.kind(); k != "" && k != "custom" {
			kinds[k] = true
		}
	}
	for _, l := range a.conn.Locks {
		if l.Connection == "*" || (l.Connection != "" && (l.Connection == a.conn.Label || l.Connection == a.conn.ID)) {
			a.locks = append(a.locks, l)
			for _, c := range l.NeverPass {
				if c != screen.ItemAuthMail {
					kinds[c] = true
				}
			}
		}
	}
	for k := range kinds {
		a.kinds = append(a.kinds, k)
	}
	slices.Sort(a.kinds)
	return errors.Join(errs...)
}

// field returns the field at path, creating it.
func (a *analysis) field(path string, v any, binds []int) *field {
	if fl, ok := a.fields[path]; ok {
		return fl
	}
	fl := &field{path: path, val: v, binds: binds}
	if s, ok := v.(string); ok {
		fl.text, fl.isText = s, true
	}
	a.fields[path] = fl
	a.order = append(a.order, path)
	return fl
}

// leaves calls fn for every string under v (v itself when it is a string).
func leaves(v any, path string, fn func(path string, s string)) {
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
			leaves(x[k], childKey(path, k), fn)
		}
	case []any:
		for i, c := range x {
			leaves(c, childIndex(path, i), fn)
		}
	}
}

func parseOrNil(s string) *Path {
	if s == "" {
		return nil
	}
	p, err := ParsePath(s)
	if err != nil {
		return nil
	}
	return &p
}

// first returns the first scalar a path resolves to.
func first(p *Path, root any, base string, binds []int) (string, bool) {
	if p == nil {
		return "", false
	}
	for _, h := range p.resolve(root, base, binds) {
		if s, ok := scalarString(h.val); ok {
			return s, true
		}
	}
	return "", false
}

// LongUnmapped reports whether a string the field map doesn't cover counts as free text by its length: at least
// UnmappedMinRunes characters, unless it has a SHA-256's shape: exactly 64 hex digits (such as mail.draft.create's
// sha256, which mail.draft.send takes back). A digest spells no words, and its 32 bytes are fewer than a string just
// under UnmappedMinRunes carries already (47 in base64), so it gets no delimiters; it is still screened for secrets
// like any string of its length. Any other hex string, a 128-digit one included (64 bytes, more than a
// short string carries), is free text: a long hex blob can be a payload.
func LongUnmapped(s string) bool {
	if utf8.RuneCountInString(s) < UnmappedMinRunes {
		return false
	}
	if len(s) != 64 {
		return true
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return true
		}
	}
	return false
}

// collect resolves the field map, the unmapped long strings, the rule paths and the items.
func (a *analysis) collect() {
	fm := a.fm
	// Values the gateway issued (a page's sealed cursor, a file result's handle and digest; pkg/issued) are not
	// service text and the caller needs them byte for byte: no field map entry, detector or long-string rule screens
	// them. Path rules still reach them.
	gw := issued.Paths(a.ctx, a.root)
	structural := func(path string) bool { return gw[path] }
	// items
	if fm.Item != nil {
		if p, err := ParsePath(fm.Item.Path); err == nil {
			for _, h := range p.resolve(a.root, "", nil) {
				it := &item{path: h.path, val: h.val, binds: h.binds}
				it.sender, it.hasSender = first(parseOrNil(fm.Item.Sender), h.val, h.path, nil)
				a.items = append(a.items, it)
			}
		}
	}
	// free text with authors
	for _, pat := range fm.FreeText {
		p, err := ParsePath(pat)
		if err != nil {
			a.brokenMap, a.broken = true, true // a field map we can't read: fail closed on every string
			continue
		}
		var authorPath *Path
		if ap, ok := fm.Authors[pat]; ok {
			authorPath = parseOrNil(ap)
		}
		for _, h := range p.resolve(a.root, "", nil) {
			author, _ := first(authorPath, a.root, "", h.binds)
			leaves(h.val, h.path, func(path, text string) {
				if structural(path) {
					return
				}
				fl := a.field(path, text, h.binds)
				fl.free = true
				if fl.author == "" {
					fl.author = author
				}
			})
		}
	}
	// structured PII
	piiPaths := make([]string, 0, len(fm.PII))
	for k := range fm.PII {
		piiPaths = append(piiPaths, k)
	}
	sort.Strings(piiPaths)
	for _, pat := range piiPaths {
		p, err := ParsePath(pat)
		if err != nil {
			continue
		}
		for _, h := range p.resolve(a.root, "", nil) {
			leaves(h.val, h.path, func(path, text string) {
				if structural(path) {
					return
				}
				a.field(path, text, h.binds).pii = fm.PII[pat]
			})
		}
	}
	// strings the map doesn't cover; with a field map we can't read, every string. The arguments of a file
	// reference connector code built in this call are ids, never free text by their length (pkg/issued FileRefArgs).
	refs := issued.FileRefArgs(a.ctx, a.root)
	leaves(a.root, "", func(path, s string) {
		if structural(path) {
			return
		}
		if fl, ok := a.fields[path]; ok {
			fl.free = fl.free || a.brokenMap
			return
		}
		switch {
		case a.brokenMap || LongUnmapped(s) && !refs[path]:
			a.field(path, s, nil).free = true
		case len(s) >= MinSecretBytes || a.fm.AllStrings && s != "":
			a.field(path, s, nil) // secrets only (every detector with AllStrings), see detect
		}
	})
	// encoded fields that don't decode: screened by no detector, decided by the locks (render decide)
	opaque := make([]string, 0, len(a.opaque))
	for path := range a.opaque {
		opaque = append(opaque, path)
	}
	sort.Strings(opaque)
	for _, path := range opaque {
		fl := a.field(path, a.opaque[path], nil)
		fl.opaque, fl.free = true, false
	}
	// rule paths
	for _, r := range a.rules {
		if r.path == nil {
			continue
		}
		for _, h := range r.path.resolve(a.root, "", nil) {
			fl := a.field(h.path, h.val, h.binds)
			if fl.pathRules == nil {
				fl.pathRules = map[*rule]bool{}
			}
			fl.pathRules[r] = true
		}
	}
	// items, authors and scopes
	itemAt := make(map[string]*item, len(a.items))
	for _, it := range a.items {
		itemAt[it.path] = it
	}
	for _, path := range a.order {
		fl := a.fields[path]
		fl.item = itemOf(path, itemAt)
		if fl.author == "" && fl.item != nil {
			fl.author = fl.item.sender
		}
	}
	for _, it := range a.items {
		it.scope = a.scopeOf(it.binds, it)
	}
	for _, path := range a.order {
		fl := a.fields[path]
		fl.scope = a.scopeOf(fl.binds, fl.item)
	}
}

// itemOf returns the innermost item whose path is path or a prefix of it at a segment boundary.
func itemOf(path string, itemAt map[string]*item) *item {
	if len(itemAt) == 0 {
		return nil
	}
	for i := len(path); i >= 0; i-- {
		if i < len(path) && path[i] != '.' && path[i] != '[' {
			continue
		}
		if it, ok := itemAt[path[:i]]; ok {
			return it
		}
	}
	return nil
}

// scopeOf resolves the partition values of a field or item: the connector's scope paths (item-relative first),
// then the call's partitions.
func (a *analysis) scopeOf(binds []int, it *item) map[string][]string {
	out := map[string][]string{}
	for name, pat := range a.fm.Scope {
		p := parseOrNil(pat)
		if p == nil {
			continue
		}
		var hits []hit
		if it != nil {
			hits = p.resolve(it.val, it.path, nil)
		}
		if len(hits) == 0 {
			hits = p.resolve(a.root, "", binds)
		}
		for _, h := range hits {
			switch x := h.val.(type) {
			case []any:
				for _, e := range x {
					if s, ok := scalarString(e); ok {
						out[name] = append(out[name], s)
					}
				}
			default:
				if s, ok := scalarString(x); ok {
					out[name] = append(out[name], s)
				}
			}
			if len(hits) > 1 && it == nil && len(binds) == 0 {
				break // ambiguous without bindings: take the first
			}
		}
	}
	for k, v := range a.conn.Partition {
		if _, ok := out[k]; !ok {
			out[k] = []string{v}
		}
	}
	return out
}

func (a *analysis) customs(fl *field) []*rule {
	var out []*rule
	for _, r := range a.rules {
		if r.custom != nil && (r.path == nil && fl.free || fl.pathRules[r]) {
			out = append(out, r)
		}
	}
	return out
}

// detect runs the detectors on every free-text field and on fields that a detector rule names by path.
func (a *analysis) detect() {
	for _, path := range a.order {
		fl := a.fields[path]
		if !fl.isText {
			continue
		}
		named := false
		for r := range fl.pathRules {
			if r.Match.Detector != nil {
				named = true
			}
		}
		kinds := a.kinds
		if !fl.free && !named && !a.fm.AllStrings {
			// Every other string of secret length still gets the detectors for secrets: a token in an id-like or
			// short field is as live as one in a body.
			if len(fl.text) < MinSecretBytes {
				continue
			}
			kinds = slices.DeleteFunc(slices.Clone(kinds), func(k string) bool { return k != screen.KindSecret && k != screen.KindKelsoToken })
		}
		if a.ctx.Err() != nil || len(fl.text) > a.maxField() {
			fl.unscreened = true
			continue
		}
		for _, c := range normalize.Copies(fl.text) {
			if !a.detectCopy(fl, c, kinds) {
				fl.unscreened = true
				break
			}
		}
	}
}

// detectCopy adds what the detectors find in one copy of a field; false when the copy can't be screened whole.
func (a *analysis) detectCopy(fl *field, nt normalize.Copy, kinds []string) bool {
	if nt.Flags.Truncated || nt.Flags.Undecoded > 0 {
		return false
	}
	fl.binary = fl.binary || nt.Flags.BinaryParts > 0
	kinds = slices.DeleteFunc(slices.Clone(kinds), func(k string) bool { return !reads(nt.Part, k) })
	if len(kinds) == 0 && nt.Part != normalize.Whole {
		return true
	}
	spans, err := detectors.DetectContext(a.ctx, nt.S, kinds, a.conn.Issuer)
	if err != nil {
		return false
	}
	if nt.Part == normalize.Whole {
		for _, r := range a.customs(fl) {
			spans = append(spans, r.custom.Find(nt.S)...)
		}
	}
	if a.ctx.Err() != nil {
		return false
	}
	earlier := cover(fl.findings) // of the copies before this one
	for _, sp := range spans {
		s, e := nt.Span(sp.Start, sp.End)
		if e <= s || e > len(fl.text) {
			continue
		}
		f := finding{s: s, e: e, kind: sp.Kind, label: sp.Label, score: sp.Score}
		if sp.Kind == screen.KindAuthLink {
			f.link = detectors.AuthLinkStrength(nt.S, sp)
		}
		if !earlier.includes(f) {
			fl.findings = append(fl.findings, f)
		}
	}
	// marker look-alikes that hidden characters or confusables split in the source
	for _, p := range markers.Forgeries(nt.S) {
		s, _ := nt.Span(p, p+1)
		if s < len(fl.text) && fl.text[s] == '[' {
			if fl.forgeries == nil {
				fl.forgeries = map[int]bool{}
			}
			fl.forgeries[s] = true
		}
	}
	return true
}

// partKinds are the kinds detected in a part of an HTML document that isn't its text.
var partKinds = map[normalize.Part][]string{
	normalize.Markup: {screen.KindSecret, screen.KindKelsoToken},
	normalize.Tags:   {screen.KindOTP, screen.KindAuthLink},
}

// reads reports whether kind is detected in a copy of part p.
func reads(p normalize.Part, kind string) bool {
	return p == normalize.Whole || slices.Contains(partKinds[p], kind)
}

// coverage answers which bytes findings span without a pass over all of them: a text can hold a finding every few
// bytes. For each class of findings (their fields but s and e) it has their starts in order, and with each the
// furthest end of the ones up to it.
type coverage map[finding][][2]int

func cover(fs []finding) coverage {
	c := coverage{}
	for _, f := range fs {
		s, e := f.s, f.e
		f.s, f.e = 0, 0
		c[f] = append(c[f], [2]int{s, e})
	}
	for _, spans := range c {
		slices.SortFunc(spans, func(x, y [2]int) int { return x[0] - y[0] })
		for i := 1; i < len(spans); i++ {
			spans[i][1] = max(spans[i][1], spans[i-1][1])
		}
	}
	return c
}

// has reports whether a finding of a class that class accepts spans [s, e).
func (c coverage) has(s, e int, class func(o finding) bool) bool {
	for o, spans := range c {
		if !class(o) {
			continue
		}
		i := sort.Search(len(spans), func(i int) bool { return spans[i][0] > s })
		if i > 0 && spans[i-1][1] >= e {
			return true
		}
	}
	return false
}

// includes reports whether every rule that acts on f acts on one of the findings too, over at least the same bytes.
func (c coverage) includes(f finding) bool {
	return c.has(f.s, f.e, func(o finding) bool {
		return o.kind == f.kind && o.label == f.label && o.score >= f.score && o.link >= f.link
	})
}

// covers reports whether a finding of kind already spans [s, e). Only a finding of the same kind makes an echo
// redundant: a card, phone or other finding around an echoed code is decided by its own rules (a flag, a keep, a
// rule for another sender), and skipping the echo there would let those rules decide what a lock on the code drops.
func (c coverage) covers(kind string, s, e int) bool {
	return c.has(s, e, func(o finding) bool { return o.kind == kind })
}

// echoOTPs finds the one-time codes detected in one field of an item again in its other text fields, as they are
// or with their layout flattened: a mail's snippet repeats a body code that stood alone on its line ("sign in:
// QmZtRw Never share"), where the line detector can't see it. It does the same for auth links (echoAuthLinks).
func (a *analysis) echoOTPs() {
	a.echoAuthLinks()
	codes := map[*item][]*regexp.Regexp{}
	seen := map[string]bool{}
	for _, path := range a.order {
		fl := a.fields[path]
		it := a.echoItem(fl)
		if it == nil {
			continue
		}
		for _, f := range fl.findings {
			if f.kind != screen.KindOTP {
				continue
			}
			var chars []string
			for _, r := range normalize.Normalize(fl.text[f.s:f.e], normalize.Options{}).S {
				if unicode.IsLetter(r) || unicode.IsDigit(r) {
					chars = append(chars, regexp.QuoteMeta(string(r)))
				}
			}
			if len(chars) < 4 || len(codes[it]) >= maxEchoCodes {
				continue
			}
			pat := strings.Join(chars, `[\s-]*`)
			if key := fmt.Sprintf("%p %s", it, pat); !seen[key] {
				seen[key] = true
				codes[it] = append(codes[it], regexp.MustCompile(pat))
			}
		}
	}
	if len(codes) == 0 {
		return
	}
	for _, path := range a.order {
		fl := a.fields[path]
		res := codes[a.echoItem(fl)]
		if len(res) == 0 || !fl.isText || fl.unscreened || len(fl.text) > a.maxField() {
			continue
		}
		for _, nt := range normalize.Copies(fl.text) {
			if !reads(nt.Part, screen.KindOTP) {
				continue
			}
			for _, re := range res {
				found := cover(fl.findings) // the matches of one pattern stand apart
				for _, m := range echoMatches(re, nt.S) {
					s, e := nt.Span(m[0], m[1])
					if e <= s || e > len(fl.text) || found.covers(screen.KindOTP, s, e) {
						continue
					}
					fl.findings = append(fl.findings, finding{s: s, e: e, kind: screen.KindOTP, score: 0.8})
				}
			}
		}
	}
}

// echoAuthLinks finds the auth links detected in one field of an item again in its other text fields: a
// link its label marked in the body recurs bare in the snippet, the HTML part's link list or another field, where
// no label stands next to it. A URL that is the link, or a start of it cut off at the end of its field (a snippet
// ends mid-link), is an auth link there too.
func (a *analysis) echoAuthLinks() {
	type echo struct {
		u    string
		link int
	}
	links := map[*item][]echo{}
	for _, path := range a.order {
		fl := a.fields[path]
		it := a.echoItem(fl)
		if it == nil {
			continue
		}
		for _, f := range fl.findings {
			if f.kind == screen.KindAuthLink && len(links[it]) < maxEchoCodes {
				u := normalize.Normalize(fl.text[f.s:f.e], normalize.Options{}).S
				if i := slices.IndexFunc(links[it], func(e echo) bool { return e.u == u }); i >= 0 {
					links[it][i].link = max(links[it][i].link, f.link)
				} else {
					links[it] = append(links[it], echo{u, f.link})
				}
			}
		}
	}
	if len(links) == 0 {
		return
	}
	for _, path := range a.order {
		fl := a.fields[path]
		us := links[a.echoItem(fl)]
		if len(us) == 0 || !fl.isText || fl.unscreened || len(fl.text) > a.maxField() {
			continue
		}
		for _, nt := range normalize.Copies(fl.text) {
			if !reads(nt.Part, screen.KindAuthLink) {
				continue
			}
			found := cover(fl.findings) // the URLs of one copy stand apart
			for _, sp := range detectors.URLs(nt.S) {
				v := nt.S[sp[0]:sp[1]]
				cut := strings.TrimRight(nt.S[sp[1]:], ".…") == "" && strings.Count(v, "/") >= 3
				hit, link := false, 0
				for _, u := range us {
					if v == u.u || (cut && strings.HasPrefix(u.u, v)) {
						hit, link = true, max(link, u.link)
					}
				}
				if !hit {
					continue
				}
				s, e := nt.Span(sp[0], sp[1])
				if e <= s || e > len(fl.text) || found.covers(screen.KindAuthLink, s, e) {
					continue
				}
				fl.findings = append(fl.findings, finding{s: s, e: e, kind: screen.KindAuthLink, score: 0.85, link: link})
			}
		}
	}
}

// echoItem is the item a field belongs to; the output of a get is one item at the root, which itemOf leaves out.
func (a *analysis) echoItem(fl *field) *item {
	if fl.item == nil && len(a.items) == 1 && a.items[0].path == "" {
		return a.items[0]
	}
	return fl.item
}

// maxEchoCodes bounds the codes of one item echoOTPs looks for, so a mail full of code-shaped text costs a few
// passes over its fields, not one per finding.
const maxEchoCodes = 16

// echoMatches returns the matches of a code's pattern in t that stand as a word (codeBoundary). A match that doesn't
// is retried one rune further on, not skipped whole: in "4111 1111" the code 1111 first matches "111 1" inside the
// first group, and a scan that went on after it would never see the second group.
func echoMatches(re *regexp.Regexp, t string) [][2]int {
	var out [][2]int
	for pos := 0; pos < len(t); {
		loc := re.FindStringIndex(t[pos:])
		if loc == nil {
			break
		}
		s, e := pos+loc[0], pos+loc[1]
		if e > s && codeBoundary(t, s, e) {
			out = append(out, [2]int{s, e})
			pos = e
			continue
		}
		_, n := utf8.DecodeRuneInString(t[s:])
		pos = s + max(n, 1)
	}
	return out
}

// codeBoundary reports whether [s, e) of t stands as a word: no letter or digit right before or after it.
func codeBoundary(t string, s, e int) bool {
	if r, _ := utf8.DecodeLastRuneInString(t[:s]); s > 0 && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
		return false
	}
	r, _ := utf8.DecodeRuneInString(t[e:])
	return e == len(t) || (!unicode.IsLetter(r) && !unicode.IsDigit(r))
}

// needsItems reports whether any rule or lock acts on item classes.
func (a *analysis) needsItems() bool {
	for _, r := range a.rules {
		if r.Match.Item != "" {
			return true
		}
	}
	for _, l := range a.locks {
		if slices.Contains(l.NeverPass, screen.ItemAuthMail) {
			return true
		}
	}
	return false
}

// classify runs the auth_mail classifier on every item.
func (a *analysis) classify() {
	if a.fm.Item == nil || !a.needsItems() {
		return
	}
	im := a.fm.Item
	for _, it := range a.items {
		m := items.Mail{Sender: it.sender}
		hasSender := it.hasSender
		var hasSubject bool
		m.Subject, hasSubject = first(parseOrNil(im.Subject), it.val, it.path, nil)
		if hp := parseOrNil(im.Headers); hp != nil {
			for _, h := range hp.resolve(it.val, it.path, nil) {
				list, _ := h.val.([]any)
				for _, e := range list {
					if em, ok := e.(map[string]any); ok {
						n, _ := scalarString(em["name"])
						v, _ := scalarString(em["value"])
						m.Headers = append(m.Headers, items.Header{Name: n, Value: v})
					}
				}
			}
		}
		// Only a plain false says that the headers were read, and only where sign-in mail is held back does it matter.
		if im.NoHeaders != "" && (a.conn.Sensitive != screen.SensitiveMark || a.locked(screen.ItemAuthMail, it.scope)) {
			m.NoHeaders = true
			if p := parseOrNil(im.NoHeaders); p != nil {
				hs := p.resolve(it.val, it.path, nil)
				m.NoHeaders = len(hs) != 1 || hs[0].val != false
			}
		}
		texts := []string{m.Subject}
		names := make([]string, 0, len(im.Fields))
		for k := range im.Fields {
			names = append(names, k)
		}
		sort.Strings(names)
		// What the detectors found in the item's text fields counts as well, so a code or link removed from the
		// item (found by its label, or echoed from another field) is a signal of it too.
		found := func(path string) {
			fl := a.fields[path]
			if fl == nil {
				return
			}
			for _, f := range fl.findings {
				switch f.kind {
				case screen.KindOTP:
					m.HasOTP = true
				case screen.KindAuthLink:
					m.HasAuthLink = m.HasAuthLink || f.link >= detectors.AuthLinkWeak
					m.HasSignInLink = m.HasSignInLink || f.link == detectors.AuthLinkSignIn
				}
			}
		}
		for _, k := range names {
			if p := parseOrNil(im.Fields[k]); p != nil {
				for _, h := range p.resolve(it.val, it.path, nil) {
					leaves(h.val, h.path, func(lp, s string) {
						texts = append(texts, s)
						found(lp)
					})
				}
			}
		}
		// A raw message (Gmail's format=raw) carries its own header block: its sender, subject and headers count
		// where the field map names none.
		for _, t := range texts {
			if len(t) > a.maxField() {
				continue
			}
			for _, h := range normalize.MIMEHeaders(t) {
				switch {
				case strings.EqualFold(h[0], "From") && m.Sender == "":
					m.Sender, hasSender = h[1], true
				case strings.EqualFold(h[0], "Subject") && m.Subject == "":
					m.Subject, hasSubject = h[1], true
					texts = append(texts, h[1])
				}
				m.Headers = append(m.Headers, items.Header{Name: h[0], Value: h[1]})
			}
		}
		prompt, anyURL := false, false
		for _, t := range texts {
			if len(t) > a.maxField() {
				m.HasOTP = true // can't screen it: assume the worst
				continue
			}
			for _, nt := range normalize.Readings(t) {
				if len(detectors.OTPs(nt.S)) > 0 || nt.Flags.Undecoded > 0 {
					m.HasOTP = true
				}
				prompt = prompt || items.SignInPrompt(nt.S)
				anyURL = anyURL || len(detectors.URLs(nt.S)) > 0
				for _, sp := range detectors.AuthLinks(nt.S) {
					switch detectors.AuthLinkStrength(nt.S, sp) {
					case detectors.AuthLinkSignIn:
						m.HasAuthLink, m.HasSignInLink = true, true
					case detectors.AuthLinkWeak:
						m.HasAuthLink = true
					}
				}
			}
		}
		// "Click the button below to log in" and a link anywhere in the item: the link is the button's, whatever
		// tracking redirect it goes through.
		if prompt && anyURL {
			m.HasAuthLink, m.HasSignInLink = true, true
		}
		it.res = items.ClassifyAuthMail(m, a.conn.Senders)
		if it.res.AuthMail {
			it.class = screen.ItemAuthMail
		}
		// Without a sender or a subject the classifier misses the signals that need them (a listed sender, a
		// sign-in subject), so "not auth mail" isn't an answer: the item is unclassifiable (10 Data rules: what
		// can't be screened is withheld under a lock).
		it.unclassified = !it.res.AuthMail && (!hasSender || !hasSubject)
	}
}

// locked reports whether a lock of this connection covers class in scope. Kelso's own tokens are locked on every one.
func (a *analysis) locked(class string, scope map[string][]string) bool {
	if class == screen.KindKelsoToken {
		return true
	}
	for _, l := range a.locks {
		if slices.Contains(l.NeverPass, class) && lockScope(l.Scope, scope) {
			return true
		}
	}
	return false
}

func lockScope(want map[string]string, have map[string][]string) bool {
	for k, g := range want {
		vs := have[k]
		if len(vs) == 0 {
			if g != "*" {
				return false
			}
			continue
		}
		ok := false
		for _, v := range vs {
			if Glob(g, v) {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}
