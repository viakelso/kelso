package policy

// Personal connections (14 Shared and personal connections): a personal connection's policy entry is its owner's, and
// the workspace-wide document can only narrow it.
//
//   - The owner's entry (PersonalEntry, stored in connection_policies) is a shortcut and rules for that connection
//     alone. The effective policy (Policy.WithPersonal) is the workspace-wide document with, on each personal
//     connection whose owner wrote an entry, the owner's shortcut in place of the connection's four permissions and
//     the owner's rules beside the connection's own, under ids prefixed owner. (reserved in the workspace document).
//     Rules combine as everywhere: the most restrictive wins, so a workspace-wide deny or ask still applies. While the
//     admin's permissions.services entry for the connection refuses or asks for anything, an owner's allow by name
//     doesn't set aside the category of an op the call covers (Rule.limited).
//   - A workspace-wide change widens a personal connection when the document as it reaches that connection widens
//     (PersonalWidening): the rules whose connection matchers can match it, its own entry, its four permissions
//     (unless the owner's shortcut sets them), the masking rules and locks, trust and modes that name it or every
//     connection, and the files sections; and when an asking rule that reaches it names approvers other than its
//     owner. Without that owner's confirmation the connection keeps its permission settings, and what can't be kept
//     from it refuses the version (kept.go).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// ownerPrefix prefixes the owner's rule ids in the effective document; it is reserved in the workspace document, so
// an owner's rule never collides with an admin's.
const ownerPrefix = "owner."

// entryLabel stands for the connection an owner's entry is checked under on its own.
const entryLabel = "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"

// PersonalEntry is the owner's entry for a personal connection: a shortcut (empty: the workspace's permission
// settings) and rules, as in a connection's entry of the workspace document. The stored entry keeps the shortcut's word,
// which sets the four permissions alone: how far they reach stands beside it, so an entry that names only full-access
// lets through what it did when it was written.
type PersonalEntry struct {
	Shortcut        string `yaml:"shortcut" json:"shortcut,omitempty"`
	Marked          string `yaml:"marked" json:"marked,omitempty"`
	Unknown         string `yaml:"unknown" json:"unknown,omitempty"`
	ToolDefinitions string `yaml:"tool_definitions" json:"tool_definitions,omitempty"`
	Sensitive       string `yaml:"sensitive" json:"sensitive,omitempty"`
	Rules           []Rule `yaml:"rules" json:"rules,omitempty"`

	svc ServicePermissions // the shortcut, expanded (when set)
}

// PersonalConnection is a personal connection as the effective policy and the widening check see it.
type PersonalConnection struct {
	ID        core.ConnectionID
	Label     string
	Connector string
	Env       string
	Owner     core.UserID
	Entry     *PersonalEntry // nil: the owner wrote none
	// own are the locks its connector suggests. They hold only while its sensitive text is held back (withoutOwnLocks).
	own []Lock
}

// ParsePersonalEntry reads an owner's entry ({shortcut, rules}, JSON or YAML) strictly and checks it as a
// connection's entry of the workspace document would be checked: rule ids, matchers, CEL, approvers, the shortcut.
func ParsePersonalEntry(src []byte) (*PersonalEntry, error) {
	if len(src) > MaxSourceBytes {
		return nil, perr("", "entry larger than %d bytes", MaxSourceBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	dec.KnownFields(true)
	var e PersonalEntry
	if err := decodeEntry(dec, &e); err != nil {
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, perr("", "more than one document")
	}
	if len(e.Rules) > MaxRules {
		return nil, perr("rules", "more than %d rules", MaxRules)
	}
	if e.Shortcut == "" {
		for _, f := range [][2]string{{"marked", e.Marked}, {"unknown", e.Unknown}, {"tool_definitions", e.ToolDefinitions}, {"sensitive", e.Sensitive}} {
			if f[1] != "" {
				return nil, perr(f[0], "goes with a shortcut: without one the workspace's setting holds")
			}
		}
	}
	if e.Unknown != "" {
		if err := checkUnknown("unknown", e.Unknown); err != nil {
			return nil, err
		}
	}
	if err := checkReach("", e.Marked, e.ToolDefinitions, e.Sensitive); err != nil {
		return nil, err
	}
	doc := &Document{Version: 1, Connections: map[string]ConnectionPolicy{
		entryLabel: {Shortcut: e.Shortcut, Rules: e.Rules},
	}}
	if err := doc.normalise(); err != nil {
		return nil, entryError(err)
	}
	if err := noControlChars(doc); err != nil {
		return nil, entryError(err)
	}
	if _, err := Compile(doc); err != nil {
		return nil, entryError(err)
	}
	e.Rules = doc.Connections[entryLabel].Rules
	if e.Shortcut != "" {
		e.svc = doc.Permissions.Services[entryLabel]
		e.svc.Marked, e.svc.Unknown, e.svc.ToolDefinitions = e.Marked, e.Unknown, e.ToolDefinitions // not the word's
		e.svc.Sensitive = e.Sensitive
	}
	return &e, nil
}

func decodeEntry(dec *yaml.Decoder, e *PersonalEntry) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = perr("", "invalid entry")
		}
	}()
	if err := dec.Decode(e); err != nil {
		var te *yaml.TypeError
		if errors.As(err, &te) {
			return perr("", "%s", safeYAMLErrors(te.Errors))
		}
		return perr("", "invalid entry: %s", lineOf(err.Error()))
	}
	return nil
}

// entryError rewrites the error paths of the entry checked under entryLabel to the entry's own.
func entryError(err error) error {
	var pe *ParseError
	if errors.As(err, &pe) {
		c := *pe
		c.Path = strings.TrimPrefix(strings.TrimPrefix(c.Path, "connections."+entryLabel+"."), "permissions.services."+entryLabel+".")
		return &c
	}
	return err
}

// Canonical is the entry's stored form (connection_policies.document): canonical JSON, the rules always there.
func (e *PersonalEntry) Canonical() ([]byte, error) {
	rules := e.Rules
	if rules == nil {
		rules = []Rule{}
	}
	return marshalNoEscape(struct {
		Shortcut        string `json:"shortcut,omitempty"`
		Marked          string `json:"marked,omitempty"`
		Unknown         string `json:"unknown,omitempty"`
		ToolDefinitions string `json:"tool_definitions,omitempty"`
		Sensitive       string `json:"sensitive,omitempty"`
		Rules           []Rule `json:"rules"`
	}{e.Shortcut, e.Marked, e.Unknown, e.ToolDefinitions, e.Sensitive, rules})
}

// mergePersonal is doc with each personal connection's owner entry applied (see the file comment). doc is not
// changed; a connection doc has no entry for keeps none (it stays denied).
func mergePersonal(doc *Document, cons []PersonalConnection) *Document {
	if doc == nil {
		return doc
	}
	if !slices.ContainsFunc(cons, func(c PersonalConnection) bool { return c.Entry != nil }) {
		return setAsideLocks(doc, cons)
	}
	out := *doc
	out.Connections = make(map[string]ConnectionPolicy, len(doc.Connections))
	for l, cp := range doc.Connections {
		out.Connections[l] = cp
	}
	perms := Permissions{}
	if doc.Permissions != nil {
		perms = *doc.Permissions
	} else {
		perms = *defaultPermissions()
	}
	perms.Services = make(map[string]ServicePermissions, len(perms.Services))
	if doc.Permissions != nil {
		for l, s := range doc.Permissions.Services {
			perms.Services[l] = s
		}
	}
	out.Permissions = &perms
	for _, c := range cons {
		cp, ok := out.Connections[c.key()]
		if c.Entry == nil || !ok {
			continue
		}
		rules, limited := slices.Clone(cp.Rules), perms.Services[c.key()].limits()
		for _, r := range c.Entry.Rules {
			r.ID = ownerPrefix + r.ID
			r.limited = limited
			rules = append(rules, r)
		}
		cp.Rules = rules
		out.Connections[c.key()] = cp
		if c.Entry.Shortcut != "" {
			perms.Services[c.key()] = capByAdmin(c.Entry.svc, perms.Services[c.key()])
		}
		if s := perms.Services[c.key()].withKeptReach(c.Entry.Rules); !s.isEmpty() {
			perms.Services[c.key()] = s
		}
	}
	return setAsideLocks(&out, cons)
}

// limits reports whether the entry refuses or asks for a category, or for sending as the person.
func (s ServicePermissions) limits() bool {
	strict := func(o core.Outcome) bool { return o != "" && o != core.OutcomeAllow }
	return strict(s.SendAsYou) || slices.ContainsFunc(manifest.Categories, func(c string) bool { return strict(s.Get(c)) })
}

// capByAdmin is the service entry of a personal connection whose owner set a shortcut: the owner's four permissions
// in place of the workspace's default ones, each capped by what the admin set for this connection in
// permissions.services.<id> (the stricter wins), so an admin narrows a member's connection through the permission
// settings too. How far they reach is capped the same way; what the owner leaves out is the connection's as without them.
// Who confirms keeps only what both allow; the admin's other settings (steering, send as you, ops, patterns, pins) stay,
// send as you capped by what the four imply.
func capByAdmin(owner, admin ServicePermissions) ServicePermissions {
	out := admin
	out.CategoryPermissions, out.owners = owner.CategoryPermissions, nil
	for _, cat := range manifest.Categories {
		o, a := out.ptr(cat), admin.ptr(cat)
		if *a == "" || a.Restrictiveness() < o.Restrictiveness() { // where both hold, the owner alone changes nothing
			out.owners = append(out.owners, cat)
		}
		if *a != "" && a.Restrictiveness() > o.Restrictiveness() {
			*o = *a
		}
	}
	if admin.Marked != MarkedOwnChoice {
		out.Marked = firstSet(owner.Marked, admin.Marked)
	}
	if admin.ToolDefinitions != ToolDefinitionsPinned {
		out.ToolDefinitions = firstSet(owner.ToolDefinitions, admin.ToolDefinitions)
	}
	if admin.Sensitive != SensitiveHold {
		out.Sensitive = firstSet(owner.Sensitive, admin.Sensitive)
	}
	if owner.Unknown != "" && (admin.Unknown == "" || unknownLooseness(owner.Unknown) < unknownLooseness(admin.Unknown)) {
		out.Unknown = owner.Unknown
	}
	out.ConfirmBy = owner.ConfirmBy
	if admin.ConfirmBy != nil && owner.ConfirmBy != nil {
		both := func(x, y List) List {
			var l List
			for _, v := range x {
				if slices.Contains(y, v) {
					l = append(l, v)
				}
			}
			if len(l) == 0 {
				l = List{ConfirmPerson}
			}
			return l
		}
		out.ConfirmBy = &ConfirmBy{Write: both(owner.ConfirmBy.Write, admin.ConfirmBy.Write), Outward: both(owner.ConfirmBy.Outward, admin.ConfirmBy.Outward)}
	} else if admin.ConfirmBy != nil {
		out.ConfirmBy = admin.ConfirmBy
	}
	if implied := sendAsYouOf(out.CategoryPermissions); out.SendAsYou != "" && implied.Restrictiveness() > out.SendAsYou.Restrictiveness() {
		out.SendAsYou = implied
	}
	return out
}

// WithPersonal returns the effective policy: p with the owners' entries of cons applied, compiled with opts. It keeps
// p's hash, so decisions, grants and approvals keep naming the workspace's version. An entry that no longer
// compiles against p (a canonicaliser changed, say) is left out together with its connection's entry, so that
// connection is denied, not opened; each such failure is returned.
func (p *Policy) WithPersonal(cons []PersonalConnection, opts ...Option) (*Policy, []error) {
	if mergePersonal(p.doc, cons) == p.doc {
		return p, nil
	}
	if eff, err := Compile(mergePersonal(p.doc, cons), opts...); err == nil {
		return p.keepVersion(eff), nil
	}
	// Some entry fails: check each on its own, and drop the connection of each one that fails.
	var errs []error
	var keep []PersonalConnection
	doc := p.doc
	for _, c := range cons {
		if c.Entry == nil {
			continue
		}
		if _, err := Compile(mergePersonal(p.doc, []PersonalConnection{c}), opts...); err != nil {
			errs = append(errs, fmt.Errorf("personal connection %s: the owner's entry doesn't compile: %w", c.ID, err))
			doc = withoutConnection(doc, c.ID)
			continue
		}
		keep = append(keep, c)
	}
	eff, err := Compile(mergePersonal(doc, keep), opts...)
	if err != nil {
		// Each entry compiles alone but not together (entries touch different connections, so this isn't
		// expected): no owner's entry applies, and their connections are denied.
		errs = append(errs, err)
		for _, c := range keep {
			doc = withoutConnection(doc, c.ID)
		}
		if eff, err = Compile(doc, opts...); err != nil {
			return p, append(errs, err)
		}
	}
	return p.keepVersion(eff), errs
}

// keepVersion gives eff, compiled from p's document with owners' entries, what names p's version.
func (p *Policy) keepVersion(eff *Policy) *Policy {
	eff.hash, eff.topDirectInert, eff.warnings = p.hash, p.topDirectInert, p.warnings
	return eff
}

// withDoc is p compiled from d (p's document without some connections' entries), naming p's version; p itself
// when d doesn't compile.
func withDoc(p *Policy, d *Document, opts []Option) *Policy {
	q, err := Compile(d, opts...)
	if err != nil {
		return p
	}
	return p.keepVersion(q)
}

// withoutConnection is d without what it says for connection con alone, its entry and its permission settings (a copy):
// calls on con are denied.
func withoutConnection(d *Document, con core.ConnectionID) *Document {
	key := entryKey(core.ConnectionRef{ID: con})
	c := *d
	c.Connections = make(map[string]ConnectionPolicy, len(d.Connections))
	for k, v := range d.Connections {
		if k != key {
			c.Connections[k] = v
		}
	}
	if d.Permissions != nil && d.Permissions.Services != nil {
		perms := *d.Permissions
		perms.Services = make(map[string]ServicePermissions, len(d.Permissions.Services))
		for k, v := range d.Permissions.Services {
			if k != key {
				perms.Services[k] = v
			}
		}
		c.Permissions = &perms
	}
	return &c
}

// withoutNames is a copy of d with nothing that names the connection by any of names (its label, its id): no entry
// or service entry, no rule matching it by name (a name is dropped from a matcher's list; a rule left with none is
// dropped) or whose condition may read a field that names it (its label, id or owner: connectionNameFields), and
// no data rule, lock, trust or mode naming it. What stays is what reaches it as any connection of its connector,
// env and scope: the workspace's.
func withoutNames(d *Document, names ...string) (*Document, error) {
	c, err := cloneDocument(d)
	if err != nil {
		return nil, err
	}
	named := func(n string) bool { return slices.Contains(names, n) }
	keep := func(rules []Rule) []Rule {
		return slices.DeleteFunc(rules, func(r Rule) bool {
			if r.When != "" {
				if reads, err := whenMayRead(r.When, connectionNameFields...); err != nil || reads {
					return true
				}
			}
			if r.Match.Connection == nil || len(r.Match.Connection.ID) == 0 {
				return false
			}
			l := slices.DeleteFunc(slices.Clone(r.Match.Connection.ID), named)
			if len(l) == 0 {
				return true
			}
			r.Match.Connection.ID = l
			return false
		})
	}
	c.Rules = keep(c.Rules)
	for k, cp := range c.Connections {
		if named(k) {
			delete(c.Connections, k)
			continue
		}
		cp.Rules = keep(cp.Rules)
		c.Connections[k] = cp
	}
	if c.Permissions != nil {
		for _, n := range names {
			delete(c.Permissions.Services, n)
		}
	}
	if m := c.Masking; m != nil {
		m.Rules = slices.DeleteFunc(m.Rules, func(r DataRule) bool { return named(r.Match.Connection) })
		m.Locks = slices.DeleteFunc(m.Locks, func(l Lock) bool { return named(l.Connection) })
	}
	for _, n := range names {
		if c.Trust != nil {
			delete(c.Trust.Connections, n)
		}
		if c.Modes != nil {
			delete(c.Modes.Connections, n)
		}
	}
	return c, nil
}

// WithTopDirectInert returns p with every top_direct relaxation inert: the upstream confirmation method, in which
// floor ops always go through ask (ADR-0027 §4).
func (p *Policy) WithTopDirectInert() *Policy {
	if p.topDirectInert {
		return p
	}
	q := *p
	q.topDirectInert = true
	return &q
}

// PersonalWidening lists, per personal connection of cons that next widens against prev, why (reasons name rules,
// sections and labels, never values). Both documents are taken with the owners' entries applied, and ix judges the
// permission overrides as the whole document's classification does. With no active version (prev nil) nothing is
// listed: no personal connection is in use yet.
func PersonalWidening(prev, next *Document, ix OpIndex, cons []PersonalConnection) map[core.ConnectionID][]string {
	out := map[core.ConnectionID][]string{}
	if prev == nil || next == nil {
		return out
	}
	for _, c := range cons {
		// Removing the connection's entry or its permissions.services entry counts as widening: a later version
		// writing an empty one back would lift the admin's rules and caps in it without a single widening step.
		removed := removedEntry(prev, next, c.key())
		// Every other section that reaches the connection is compared too, as if next kept prev's entry. A
		// previous version without the entry (one that never had it) is compared as one with an empty entry: the
		// workspace's settings, no rules of its own.
		base, cur := prev, next
		if _, ok := base.Connections[c.key()]; !ok {
			base = withEntry(base, c.ID, ConnectionPolicy{}, nil)
		}
		if _, ok := cur.Connections[c.key()]; !ok {
			cur = withEntry(cur, c.ID, base.Connections[c.key()], servicesEntry(base, c.key()))
		} else if servicesEntry(cur, c.key()) == nil {
			cur = withEntry(cur, c.ID, cur.Connections[c.key()], servicesEntry(base, c.key()))
		}
		if reasons := append(removed, personalReasons(mergePersonal(base, cons), mergePersonal(cur, cons), ix, c)...); len(reasons) > 0 {
			out[c.ID] = reasons
		}
	}
	return out
}

// servicesEntry is d's permissions.services entry for key, nil when it has none.
func servicesEntry(d *Document, key string) *ServicePermissions {
	if d.Permissions == nil {
		return nil
	}
	if s, ok := d.Permissions.Services[key]; ok {
		return &s
	}
	return nil
}

// removedEntry names the connection entry and the permissions.services entry for key that prev has and next
// doesn't.
func removedEntry(prev, next *Document, key string) []string {
	var out []string
	const fix = ": removed (to stop the connection, disable or remove it)"
	if _, ok := prev.Connections[key]; ok {
		if _, ok := next.Connections[key]; !ok {
			out = append(out, "connections."+key+fix)
		}
	}
	if servicesEntry(prev, key) != nil && servicesEntry(next, key) == nil {
		out = append(out, "permissions.services."+key+fix)
	}
	return out
}

// withEntry is d with the connection entry cp for con, and its permissions.services entry svc (none when nil): a
// copy.
func withEntry(d *Document, con core.ConnectionID, cp ConnectionPolicy, svc *ServicePermissions) *Document {
	key := entryKey(core.ConnectionRef{ID: con})
	c := *withoutConnection(d, con)
	c.Connections[key] = cp
	if svc != nil {
		perms := Permissions{}
		if c.Permissions != nil {
			perms = *c.Permissions
		} else {
			perms = *defaultPermissions()
		}
		services := make(map[string]ServicePermissions, len(perms.Services)+1)
		for k, v := range perms.Services {
			services[k] = v
		}
		services[key] = *svc
		perms.Services = services
		c.Permissions = &perms
	}
	return &c
}

// personalReasons is why next (with the owners' entries) widens prev for c.
func personalReasons(pe, ne *Document, ix OpIndex, c PersonalConnection) []string {
	pp, np := projectOnto(pe, c), projectOnto(ne, c)
	reasons := slices.DeleteFunc(wideningReasons(pp, np, ix), newAsks(pp, np))
	reasons = append(reasons, approverReasons(pp, np)...)
	reasons = append(reasons, limitReasons(pp, np, c)...)
	sort.Strings(reasons)
	return slices.Compact(reasons)
}

// limitReasons names the owner's rules that count as set by name in ne and don't in pe, because the admin's limit went
// (Rule.limited). The categories alone don't show it when the owner's own are as strict.
func limitReasons(pe, ne *Document, c PersonalConnection) []string {
	var out []string
	for _, r := range ne.Connections[c.key()].Rules {
		if r.limited || r.Outcome != core.OutcomeAllow || r.Match.Op == nil || len(r.Match.Op.ID) == 0 {
			continue
		}
		if slices.ContainsFunc(pe.Connections[c.key()].Rules, func(p Rule) bool { return p.limited && p.ID == r.ID }) {
			out = append(out, "rule "+r.ID+" (allow) is no longer under a limit of permissions.services."+c.key())
		}
	}
	return out
}

// ClassifyChange is the classification of activating next in place of prev (the widening reasons over the whole
// documents) with the personal connections of cons that it widens.
func ClassifyChange(prev, next *Document, ix OpIndex, cons []PersonalConnection) Change {
	reasons := wideningReasons(prev, next, ix)
	c := Change{Widening: len(reasons) > 0, Reasons: reasons}
	w := PersonalWidening(prev, next, ix, cons)
	for _, con := range cons {
		if _, ok := w[con.ID]; ok {
			c.PersonalWidening = append(c.PersonalWidening, con.ID)
		}
	}
	return c
}

// reaches reports whether a rule's connection matcher can match c (exact sets, as the engine matches them).
func reaches(m *ConnectionMatch, c PersonalConnection) bool {
	if m == nil {
		return true
	}
	if m.ID != nil && !slices.Contains(m.ID, c.key()) {
		return false
	}
	return (m.Connector == nil || slices.Contains(m.Connector, c.Connector)) &&
		(m.Scope == nil || slices.Contains(m.Scope, "personal")) &&
		(m.Env == nil || slices.Contains(m.Env, c.Env))
}

// names reports whether a content-section key (a label, an id, "*" or empty for every connection) names c.
func names(key string, c PersonalConnection) bool {
	return key == "" || key == "*" || namesConnection(key, c.ref())
}

// projectOnto is the part of d that reaches c: what decides c's calls and screens c's content.
func projectOnto(d *Document, c PersonalConnection) *Document {
	out := &Document{Version: d.Version, Defaults: d.Defaults, Files: d.Files}
	for _, r := range d.Rules {
		if reaches(r.Match.Connection, c) {
			out.Rules = append(out.Rules, r)
		}
	}
	if cp, ok := d.Connections[c.key()]; ok {
		out.Connections = map[string]ConnectionPolicy{c.key(): cp}
	}
	if d.Permissions != nil {
		p := *d.Permissions
		p.Services = nil
		if s, ok := d.Permissions.Services[c.key()]; ok {
			p.Services = map[string]ServicePermissions{c.key(): s}
			// A connection that sets all four permissions doesn't follow the workspace's: compare what applies
			// (its own "Send as you" when set, else what its four imply).
			if s.complete() {
				p.CategoryPermissions, p.SendAsYou = s.CategoryPermissions, s.SendAsYou
				if s.ConfirmBy != nil {
					p.ConfirmBy = s.ConfirmBy
				}
			}
			// So it is for how far they reach, each setting by itself.
			p.Marked, p.Unknown = firstSet(s.Marked, p.Marked), firstSet(s.Unknown, p.Unknown)
			p.ToolDefinitions, p.Sensitive = firstSet(s.ToolDefinitions, p.ToolDefinitions), firstSet(s.Sensitive, p.Sensitive)
		}
		out.Permissions = &p
	}
	if d.Masking != nil {
		m := Masking{Profiles: d.Masking.Profiles, Assign: d.Masking.Assign}
		for _, r := range d.Masking.Rules {
			if names(r.Match.Connection, c) {
				m.Rules = append(m.Rules, r)
			}
		}
		for _, l := range d.Masking.Locks {
			if names(l.Connection, c) {
				m.Locks = append(m.Locks, l)
			}
		}
		out.Masking = &m
	}
	if d.Trust != nil {
		t := Trust{}
		if s, ok := d.Trust.Connectors[c.Connector]; ok {
			s.Shared = nil
			t.Connectors = map[string]TrustSpec{c.Connector: s}
		}
		for k, s := range d.Trust.Connections {
			if namesConnection(k, c.ref()) {
				if t.Connections == nil {
					t.Connections = map[string]TrustSpec{}
				}
				t.Connections[k] = s
			}
		}
		out.Trust = &t
	}
	if d.Modes != nil {
		m := Modes{Default: d.Modes.Default}
		for k, s := range d.Modes.Connections {
			if namesConnection(k, c.ref()) {
				if m.Connections == nil {
					m.Connections = map[string]ModeSpec{}
				}
				m.Connections[k] = s
			}
		}
		out.Modes = &m
	}
	return out
}

// newAsks reports the widening reasons that only name a new asking rule: one whose matchers no rule of prev has.
// The structured diff counts it as widening (it could reopen a call no rule matched, which defaults.unmatched denied),
// but on a personal connection an ask goes to its owner, so a new ask is a narrowing the workspace may make. An ask
// that relaxes a deny with the same matchers is still listed.
func newAsks(prev, next *Document) func(string) bool {
	had := map[string]bool{}
	for _, r := range effectiveRules(prev) {
		had[r.matcherKey] = true
	}
	skip := map[string]bool{}
	for _, r := range effectiveRules(next) {
		if (r.outcome == core.OutcomeAsk || r.outcome == core.OutcomeAskJudge) && !had[r.matcherKey] {
			skip["rule "+r.id+" ("+string(r.outcome)+") is new or less restrictive"] = true
		}
	}
	return func(reason string) bool { return skip[reason] }
}

// approverReasons lists the asking rules of next (projected onto a personal connection) that are new or changed
// against prev and name approvers other than the connection's owner: roles, users, reviewers or more than one
// approver. A rule without approvers takes the default, which the approver resolver gives the owner on a personal
// connection.
func approverReasons(prev, next *Document) []string {
	key := func(r effRule) string {
		b, _ := json.Marshal(r.approvers)
		return r.matcherKey + string(b)
	}
	had := map[string]bool{}
	for _, r := range effectiveRules(prev) {
		had[key(r)] = true
	}
	var out []string
	for _, r := range effectiveRules(next) {
		if r.outcome != core.OutcomeAsk && r.outcome != core.OutcomeAskJudge {
			continue
		}
		a := r.approvers
		if (len(a.Roles) == 0 && len(a.Users) == 0 && !a.Reviewers && a.Min <= 1) || had[key(r)] {
			continue
		}
		out = append(out, "rule "+r.id+" names approvers other than the connection's owner")
	}
	return out
}
