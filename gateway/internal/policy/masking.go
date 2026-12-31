package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/detectors"
	"viakelso.com/kelso/screen/filter"
)

// Limits on the content sections (10 Data rules). Like the rule limits they bound the cost of a save and of every
// screening.
const (
	MaxDataRules    = 1000 // masking.rules
	MaxLocks        = 1000 // masking.locks
	MaxTrustEntries = 1000 // trust.connectors plus trust.connections
	MaxModeEntries  = 1000 // modes.connections, and the scopes of one connection
	maxScopeKeys    = 8    // partitions in one scope
	// MaxDataRuleTTL bounds how long a withheld value is kept for release.
	MaxDataRuleTTL = 90 * 24 * time.Hour
	// DefaultDataRuleTTL is a withheld value's lifetime when the rule names none (10 Data rules: default 30d).
	DefaultDataRuleTTL = 30 * 24 * time.Hour
)

// Partitions are the scope names a data rule, lock, mode scope or content fixture may always use (10 Data rules:
// scope): the documented ones, and those the first-party manifests declare in their field maps (team: linear,
// chat_id: telegram, database: notion). A policy compiled with WithFieldMaps also accepts every partition an
// installed manifest's field map declares (scope), so a connector's own partition works without a change here.
// Parsing checks only a name's shape (partitionRe); Compile checks that it is known (checkPartitions).
var Partitions = []string{"mailbox", "project", "channel", "space", "repo", "labels", "team", "chat_id", "database"}

// partitionRe is the shape of a partition name.
var partitionRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// lockClasses are the classes a lock can name: never_pass lists OTPs, auth links and auth mail; secrets are accepted
// as the filter treats them the same way.
var lockClasses = []string{screen.KindOTP, screen.KindAuthLink, screen.ItemAuthMail, screen.KindSecret}

var (
	connectorIDRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	domainRe      = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))*$`)
	modeScopeRe   = regexp.MustCompile(`^([a-z][a-z0-9_]*):(.+)$`)
	detectorRe    = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
)

// UnmarshalYAML accepts a detector name ("otp") or a mapping {name, regex} for an admin pattern.
func (d *DetectorMatch) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		if n.Tag == "!!null" {
			return fmt.Errorf("line %d: expected a detector name or {name, regex}", n.Line)
		}
		*d = DetectorMatch{Name: n.Value}
		return nil
	}
	type plain DetectorMatch
	var p plain
	if err := decodeStrict(n, &p); err != nil {
		return err
	}
	*d = DetectorMatch(p)
	return nil
}

// isEmpty reports whether the masking section holds nothing, so an empty `masking: {}` and an absent one hash alike.
func (m *Masking) isEmpty() bool {
	return m == nil || (len(m.Rules) == 0 && len(m.Locks) == 0 && len(m.Profiles) == 0 && len(m.Assign) == 0)
}

// normalise checks the masking section and puts its lists in canonical order. Errors name a path, never a value.
func (m *Masking) normalise() error {
	if len(m.Rules) > MaxDataRules {
		return perr("masking.rules", "more than %d rules", MaxDataRules)
	}
	if len(m.Locks) > MaxLocks {
		return perr("masking.locks", "more than %d locks", MaxLocks)
	}
	names := map[string]bool{}
	for i := range m.Rules {
		path := fmt.Sprintf("masking.rules[%d]", i)
		r := &m.Rules[i]
		if err := r.normalise(path); err != nil {
			return err
		}
		if names[r.Name] {
			return perr(path+".name", "duplicate rule name")
		}
		names[r.Name] = true
	}
	for i := range m.Locks {
		if err := m.Locks[i].normalise(fmt.Sprintf("masking.locks[%d]", i)); err != nil {
			return err
		}
	}
	if err := encodable(m.Profiles); err != nil {
		return perr("masking.profiles", "must be a mapping with string keys")
	}
	if err := encodable(m.Assign); err != nil {
		return perr("masking.assign", "must be a list of mappings with string keys")
	}
	return nil
}

func (r *DataRule) normalise(path string) error {
	if !ruleIDRe.MatchString(r.Name) {
		return perr(path+".name", "required; letters, digits, '.', '_', '-', at most 64")
	}
	if err := r.Match.normalise(path + ".match"); err != nil {
		return err
	}
	switch r.Action {
	case ActionDrop, ActionWithhold, ActionMask, ActionFlag, ActionKeep:
	case ActionHash, ActionPseudonymize:
		return perr(path+".action", "hash and pseudonymize are not available")
	default:
		return perr(path+".action", "must be drop, withhold, mask, flag or keep")
	}
	switch screen.Unit(r.Unit) {
	case "", screen.UnitSpan, screen.UnitField, screen.UnitItem:
	default:
		return perr(path+".unit", "must be span, field or item")
	}
	if r.Unit == string(screen.UnitSpan) && r.Match.Item != "" {
		return perr(path+".unit", "an item class rule acts on the item, not a span")
	}
	// A keep has nothing of its own to put in a span: matched by a value, path, scope or sender, it cancels the less
	// specific rules on the whole field it matches (a detector keep acts on its finding).
	if r.Unit == string(screen.UnitSpan) && r.Action == ActionKeep && r.Match.Detector == nil {
		return perr(path+".unit", "a keep rule without a detector acts on the field it matches; leave the unit out")
	}
	switch r.Marker {
	case "", "full", "kind":
	default:
		return perr(path+".marker", "must be full or kind")
	}
	var err error
	if r.Sinks, err = normList(path+".sinks", r.Sinks, []string{"log", "response"}); err != nil {
		return err
	}
	if r.Detokenize != "" {
		return perr(path+".detokenize", "applies to pseudonyms, which are not available")
	}
	if t := time.Duration(r.TTL); t != 0 && (t < time.Minute || t > MaxDataRuleTTL) {
		return perr(path+".ttl", "between 1m and %s", MaxDataRuleTTL)
	}
	if r.TTL != 0 && r.Action != ActionWithhold {
		return perr(path+".ttl", "only for withhold")
	}
	return nil
}

func (m *DataRuleMatch) normalise(path string) error {
	if m.Connection != "" && !labelRe.MatchString(m.Connection) {
		return perr(path+".connection", "must be a connection label or id")
	}
	var err error
	if m.Op, err = normGlobs(path+".op", m.Op, globID); err != nil {
		return err
	}
	if m.Path != "" {
		if len(m.Path) > filter.MaxPathLen || !utf8.ValidString(m.Path) {
			return perr(path+".path", "invalid output path")
		}
		if _, err := filter.ParsePath(m.Path); err != nil {
			return perr(path+".path", "invalid output path")
		}
	}
	if err := normScope(path+".scope", m.Scope); err != nil {
		return err
	}
	if m.From, err = normScreenGlobs(path+".from", m.From); err != nil {
		return err
	}
	if v := m.Value; v != nil {
		n := 0
		if v.Equals != nil {
			n++
			if *v.Equals == "" || len(*v.Equals) > maxStringBytes {
				return perr(path+".value.equals", "1 to %d bytes", maxStringBytes)
			}
		}
		if v.Glob != "" {
			n++
			if !screenGlobOK(v.Glob) {
				return perr(path+".value.glob", "invalid glob")
			}
		}
		if v.Regex != "" {
			n++
			if err := checkRE2(v.Regex); err != nil {
				return perr(path+".value.regex", "%s", err.Error())
			}
		}
		if n != 1 {
			return perr(path+".value", "needs exactly one of equals, glob, regex")
		}
	}
	if m.Item != "" && m.Item != screen.ItemAuthMail {
		return perr(path+".item", "unknown item class (one of %s)", screen.ItemAuthMail)
	}
	if d := m.Detector; d != nil {
		if m.Item != "" {
			return perr(path+".detector", "a rule matches either an item class or a detector")
		}
		if !detectorRe.MatchString(d.Name) {
			return perr(path+".detector.name", "required; lower-case letters, digits, '_' and '-', at most 64")
		}
		if d.Regex == "" {
			if !detectors.Supported(d.Name) {
				return perr(path+".detector.name", "no such detector in this version (one of %s)", strings.Join(detectors.Builtin, ", "))
			}
		} else {
			if detectors.Supported(d.Name) || d.Name == "custom" {
				return perr(path+".detector.name", "a pattern needs a name of its own, not a built-in detector's")
			}
			if err := checkRE2(d.Regex); err != nil {
				return perr(path+".detector.regex", "%s", err.Error())
			}
		}
	}
	if m.MinScore != nil {
		if m.Detector == nil {
			return perr(path+".min_score", "only with a detector")
		}
		if s := *m.MinScore; !(s >= 0 && s <= 1) {
			return perr(path+".min_score", "between 0 and 1")
		}
	}
	if p := m.Principal; p != nil {
		if p.Kinds, err = normList(path+".principal.kinds", p.Kinds, principalKinds()); err != nil {
			return err
		}
		if p.Roles, err = normScreenGlobs(path+".principal.roles", p.Roles); err != nil {
			return err
		}
		if p.Apps, err = normScreenGlobs(path+".principal.apps", p.Apps); err != nil {
			return err
		}
		if len(p.Kinds) == 0 && len(p.Roles) == 0 && len(p.Apps) == 0 {
			m.Principal = nil
		}
	}
	return nil
}

func (l *Lock) normalise(path string) error {
	if l.Connection != "*" && !labelRe.MatchString(l.Connection) {
		return perr(path+".connection", "required: a connection label or id, or *")
	}
	if err := normScope(path+".scope", l.Scope); err != nil {
		return err
	}
	var err error
	if l.NeverPass, err = normList(path+".never_pass", l.NeverPass, lockClasses); err != nil {
		return err
	}
	if len(l.NeverPass) == 0 {
		return perr(path+".never_pass", "required")
	}
	return nil
}

// normScope checks a partition scope: partition names of a name's shape (Compile checks that they are known),
// globs as values.
func normScope(path string, s map[string]string) error {
	if len(s) > maxScopeKeys {
		return perr(path, "more than %d partitions", maxScopeKeys)
	}
	for k, v := range s {
		if !partitionRe.MatchString(k) {
			return perr(path+"."+safeKey(k), "invalid partition name")
		}
		if !screenGlobOK(v) {
			return perr(path+"."+k, "invalid glob")
		}
	}
	return nil
}

// normScreenGlobs checks a list of the content filter's globs ('*' any run, '?' one rune, case-insensitive).
func normScreenGlobs(path string, l List) (List, error) {
	l, err := normList(path, l, nil)
	if err != nil {
		return nil, err
	}
	for i, g := range l {
		if !screenGlobOK(g) {
			return nil, perr(fmt.Sprintf("%s[%d]", path, i), "invalid glob")
		}
	}
	return l, nil
}

func screenGlobOK(g string) bool {
	if g == "" || len(g) > maxPattern || !utf8.ValidString(g) {
		return false
	}
	for _, r := range g {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// checkRE2 compiles an admin pattern without echoing it in the error.
func checkRE2(expr string) error {
	if len(expr) > detectors.MaxCustomPattern || !utf8.ValidString(expr) {
		return fmt.Errorf("an RE2 pattern of at most %d bytes", detectors.MaxCustomPattern)
	}
	if _, err := regexp.Compile(expr); err != nil {
		return errors.New("not a valid RE2 pattern")
	}
	return nil
}

func encodable(v any) error {
	_, err := json.Marshal(v)
	return err
}

// normalise checks the trust section (10 Source trust) and sorts its lists. The taint package gives it its meaning.
func (t *Trust) normalise() error {
	if len(t.Connectors)+len(t.Connections) > MaxTrustEntries {
		return perr("trust", "more than %d entries", MaxTrustEntries)
	}
	for id, s := range t.Connectors {
		path := "trust.connectors." + safeKey(id)
		if !connectorIDRe.MatchString(id) {
			return perr(path, "invalid connector id")
		}
		if s.Shared != nil {
			if s.Shared.Shared != nil {
				return perr(path+".shared.shared", "not nested")
			}
			if err := s.Shared.normalise(path + ".shared"); err != nil {
				return err
			}
		}
		if err := s.normalise(path); err != nil {
			return err
		}
		t.Connectors[id] = s
	}
	for label, s := range t.Connections {
		path := "trust.connections." + safeKey(label)
		if !labelRe.MatchString(label) {
			return perr(path, "invalid connection label")
		}
		if s.Shared != nil {
			return perr(path+".shared", "only under trust.connectors")
		}
		if err := s.normalise(path); err != nil {
			return err
		}
		t.Connections[label] = s
	}
	return nil
}

func (s *TrustSpec) normalise(path string) error {
	for i := range s.Domains {
		s.Domains[i] = strings.ToLower(s.Domains[i])
	}
	var err error
	if s.Domains, err = normList(path+".domains", s.Domains, nil); err != nil {
		return err
	}
	for i, d := range s.Domains {
		if len(d) > 253 || !domainRe.MatchString(d) {
			return perr(fmt.Sprintf("%s.domains[%d]", path, i), "must be a domain name, optionally *.domain")
		}
	}
	if s.Authors, err = normScreenGlobs(path+".authors", s.Authors); err != nil {
		return err
	}
	if s.Orgs, err = normList(path+".orgs", s.Orgs, nil); err != nil {
		return err
	}
	return nil
}

func (t *Trust) isEmpty() bool {
	return t == nil || (len(t.Connectors) == 0 && len(t.Connections) == 0)
}

var validModes = []string{string(ModeEnforce), string(ModeAudit), string(ModePermissive)}

// normalise checks the modes section (10 Modes). The taint package gives it its meaning.
func (m *Modes) normalise() error {
	if m.Default != "" && !slices.Contains(validModes, string(m.Default)) {
		return perr("modes.default", "must be enforce, audit or permissive")
	}
	if len(m.Connections) > MaxModeEntries {
		return perr("modes.connections", "more than %d connections", MaxModeEntries)
	}
	for label, s := range m.Connections {
		path := "modes.connections." + safeKey(label)
		if !labelRe.MatchString(label) {
			return perr(path, "invalid connection label")
		}
		if !slices.Contains(validModes, string(s.Mode)) {
			return perr(path+".mode", "required: enforce, audit or permissive")
		}
		if len(s.Scopes) > MaxModeEntries {
			return perr(path+".scopes", "more than %d scopes", MaxModeEntries)
		}
		for k, v := range s.Scopes {
			sm := modeScopeRe.FindStringSubmatch(k)
			if sm == nil || len(k) > maxStringBytes || !partitionRe.MatchString(sm[1]) || !utf8.ValidString(k) {
				return perr(path+".scopes", "a scope key is <partition>:<value>")
			}
			if !slices.Contains(validModes, string(v)) {
				return perr(path+".scopes", "a scope's mode must be enforce, audit or permissive")
			}
		}
	}
	return nil
}

func (m *Modes) isEmpty() bool { return m == nil || (m.Default == "" && len(m.Connections) == 0) }

// ---------------------------------------------------------------------------------------------------------------
// Compiled content configuration

// contentConfig is the compiled masking section: the screen rules and locks with the connection each applies to.
type contentConfig struct {
	rules []contentRule
	locks []screen.Lock
}

type contentRule struct {
	connection string // label or id; "" for every connection
	rule       screen.DataRule
}

// compileContent converts the masking section to the content filter's rules and checks them as the filter will
// compile them. A rule that names an op holds for the results of the ops that cover it too, at the same paths; a keep,
// which only loosens, stays with the ops it names.
func compileContent(doc *Document, covers *CoverIndex) (*contentConfig, error) {
	cc := &contentConfig{}
	if doc.Masking == nil {
		return cc, nil
	}
	rules := make([]screen.DataRule, 0, len(doc.Masking.Rules))
	for _, r := range doc.Masking.Rules {
		sr := r.screenRule()
		if len(sr.Match.Op) > 0 && sr.Action != screen.ActionKeep {
			gs, err := compileGlobs(r.Match.Op, globID)
			if err != nil {
				return nil, perr("masking", "a rule names an op by an invalid glob")
			}
			sr.Match.Op = append(sr.Match.Op, covers.covering(gs)...)
		}
		rules = append(rules, sr)
		cc.rules = append(cc.rules, contentRule{connection: r.Match.Connection, rule: sr})
	}
	for _, l := range doc.Masking.Locks {
		cc.locks = append(cc.locks, screen.Lock{Connection: l.Connection, Scope: maps.Clone(l.Scope),
			NeverPass: slices.Clone([]string(l.NeverPass))})
	}
	if err := filter.ValidateRules(rules, cc.locks); err != nil {
		// The filter's messages may quote a pattern; the document's own checks above have named the path already, so
		// this only guards a mismatch between the two.
		return nil, perr("masking", "a rule is refused by the content filter")
	}
	return cc, nil
}

// screenRule is the content filter's form of a data rule. Rules in the policy document are written by an admin
// (AdminOnly): only they may keep a secret, code, auth link or auth mail.
func (r DataRule) screenRule() screen.DataRule {
	m := r.Match
	sr := screen.DataRule{
		Name: r.Name, Action: screen.Action(r.Action), Unit: screen.Unit(r.Unit), Marker: r.Marker,
		Sinks: slices.Clone([]string(r.Sinks)), AdminOnly: true,
		Match: screen.Match{Op: slices.Clone([]string(m.Op)), Path: m.Path, Scope: maps.Clone(m.Scope),
			From: slices.Clone([]string(m.From)), Item: m.Item},
	}
	if r.TTL != 0 {
		sr.TTL = time.Duration(r.TTL).String()
	}
	if v := m.Value; v != nil {
		sv := &screen.ValueMatch{Glob: v.Glob, Regex: v.Regex}
		if v.Equals != nil {
			sv.Equals = *v.Equals
		}
		sr.Match.Value = sv
	}
	if d := m.Detector; d != nil {
		if d.Regex != "" {
			sr.Match.Detector = &screen.DetectorMatch{Regex: d.Regex, Name: d.Name}
		} else {
			sr.Match.Detector = &screen.DetectorMatch{Kind: d.Name}
		}
	}
	if m.MinScore != nil {
		sr.Match.MinScore = *m.MinScore
	}
	if p := m.Principal; p != nil {
		sr.Match.Principal = &screen.PrincipalMatch{Kinds: slices.Clone([]string(p.Kinds)),
			Roles: slices.Clone([]string(p.Roles)), Apps: slices.Clone([]string(p.Apps))}
	}
	return sr
}

// FilterConnection returns the content-filter configuration of a connection under this policy (10 Data rules): the
// workspace-wide data rules and those naming the connection by label or id, the locks naming it (or "*"; a
// connector's own locks are the document's like any other: sensitive.go), whether recognised sensitive text is let through,
// and the connection's mode from the modes section ("enforce" when it names none). ok is false when the document
// configures nothing for the connection: the caller then keeps the default (pipeline.DefaultFilterConnection), which
// this would equal. The partitions of the call are the caller's.
func (p *Policy) FilterConnection(con core.ConnectionRef) (c screen.Connection, ok bool) {
	c = screen.Connection{ID: string(con.ID), Label: con.Label, Connector: con.Connector, Mode: string(DefaultMode)}
	for _, r := range p.content.rules {
		if r.connection == "" || namesConnection(r.connection, con) {
			c.Rules = append(c.Rules, r.rule)
			ok = true
		}
	}
	for _, l := range p.content.locks {
		if l.Connection == "*" || namesConnection(l.Connection, con) {
			c.Locks = append(c.Locks, l)
			ok = true
		}
	}
	if p.LetsSensitiveThrough(con) {
		c.Sensitive, ok = screen.SensitiveMark, true
	}
	if m := p.ModeOf(con); m != "" {
		c.Mode = string(m)
		ok = true
	}
	return c, ok
}

// LetsSensitiveThrough reports whether recognised sensitive text reaches the agent, marked, on con. It follows
// a personal connection's owner's entry, so two effective policies of one version (Hash) can differ in it.
func (p *Policy) LetsSensitiveThrough(con core.ConnectionRef) bool {
	return documentPermissions(p.doc).sensitive(entryKey(con)) == SensitiveMark
}

// DefaultMode is the data filter's mode for a connection the modes section gives none (no entry and no modes.default):
// enforce, failing closed (10 Modes). Injection screening starts new connections in audit. An admin who wants the data
// filter in audit writes it, which is a widening (Classify), so a gateway upgrade never relaxes a connection on its
// own.
const DefaultMode = ModeEnforce

// ModeOf returns the mode the modes section gives a connection (its entry by label or id, else modes.default), or ""
// when the section names none. Scopes are the taint package's: they narrow the mode per partition at screening time.
func (p *Policy) ModeOf(con core.ConnectionRef) Mode {
	m := p.doc.Modes
	if m == nil {
		return ""
	}
	for _, n := range connectionNames(con) {
		if s, found := m.Connections[n]; found {
			return s.Mode
		}
	}
	return m.Default
}

// Trust returns the parsed trust section (nil when absent) for the taint package's compiler. Callers must not modify
// it.
func (p *Policy) Trust() *Trust { return p.doc.Trust }

// Modes returns the parsed modes section (nil when absent) for the taint package's compiler. Callers must not modify
// it.
func (p *Policy) Modes() *Modes { return p.doc.Modes }

// DataRules returns the data rules that apply to a connection, in document order, for `kelso policy explain`.
func (p *Policy) DataRules(con core.ConnectionRef) []DataRule {
	var out []DataRule
	if p.doc.Masking == nil {
		return nil
	}
	for _, r := range p.doc.Masking.Rules {
		c := r.Match.Connection
		if c == "" || namesConnection(c, con) {
			out = append(out, r)
		}
	}
	return out
}

// ExplainContent lists the data rules and locks that apply to the results of the call d describes (10 Data rules):
// the rules on its connection whose op globs and principal match, then the locks, the connector preset's included.
// Which of them act depends on the output. It names rules and actions only, never a value a rule matches.
func (p *Policy) ExplainContent(d core.Descriptor) []core.ContentExplanation {
	c, _ := p.FilterConnection(d.Connection)
	op := screen.Op{PrincipalKind: string(d.Principal.Kind), Roles: d.Principal.Roles, App: d.Principal.App}
	if d.Op != nil {
		op.ID, op.Version = d.Op.ID, d.Op.Version
	}
	var out []core.ContentExplanation
	for _, r := range c.Rules {
		if (len(r.Match.Op) > 0 && d.Op == nil) || !filter.Applies(r, op) {
			continue
		}
		out = append(out, core.ContentExplanation{Kind: "rule", Name: r.Name, Action: string(r.Action),
			Unit: string(filter.EffectiveUnit(r))})
	}
	for _, l := range c.Locks {
		out = append(out, core.ContentExplanation{Kind: "lock", Action: string(screen.ActionDrop),
			Classes: slices.Clone(l.NeverPass)})
	}
	return out
}

// renameContent moves the content sections' references to a connection label from one label to another: data rules
// and locks naming it, and its trust and modes entries. A section that already names the new label is a conflict,
// as for policy rules (Store.RenameConnection): it would start applying to the renamed connection unseen.
func (d *Document) renameContent(from, to string) (bool, error) {
	conflict := func(what string) error {
		return kelso.New(problem.Conflict, what+" already names the new label, so the rename would apply it to this connection; change it first")
	}
	changed := false
	if m := d.Masking; m != nil {
		for i := range m.Rules {
			switch m.Rules[i].Match.Connection {
			case to:
				return false, conflict("masking rule " + m.Rules[i].Name)
			case from:
				m.Rules[i].Match.Connection, changed = to, true
			}
		}
		for i := range m.Locks {
			switch m.Locks[i].Connection {
			case to:
				return false, conflict("a masking lock")
			case from:
				m.Locks[i].Connection, changed = to, true
			}
		}
	}
	if t := d.Trust; t != nil {
		if _, ok := t.Connections[to]; ok {
			return false, conflict("trust.connections")
		}
		if s, ok := t.Connections[from]; ok {
			delete(t.Connections, from)
			t.Connections[to], changed = s, true
		}
	}
	if m := d.Modes; m != nil {
		if _, ok := m.Connections[to]; ok {
			return false, conflict("modes.connections")
		}
		if s, ok := m.Connections[from]; ok {
			delete(m.Connections, from)
			m.Connections[to], changed = s, true
		}
	}
	return changed, nil
}

// knownPartitions are the partitions a policy compiled with these field maps accepts: Partitions, and every one an
// installed manifest's field map declares.
func knownPartitions(ix *FieldMapIndex) []string {
	out := slices.Clone(Partitions)
	if ix != nil {
		for _, op := range ix.ops {
			out = append(out, op.partitions...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// unknownPartition returns the first partition of scope (in sorted order) that is not in known, or "".
func unknownPartition(scope map[string]string, known []string) string {
	keys := make([]string, 0, len(scope))
	for k := range scope {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if !slices.Contains(known, k) {
			return k
		}
	}
	return ""
}

// checkPartitions refuses a data rule, lock or mode scope that names a partition neither Partitions nor an
// installed manifest's field map declares. A stored version that fails it (a connector that declared the partition
// was removed) still loads, with a warning, like the field-map checks.
func checkPartitions(o *options, doc *Document) error {
	known := knownPartitions(o.fieldMaps)
	fail := func(path string) error {
		err := perr(path, "unknown partition (one of %s)", strings.Join(known, ", "))
		if o.report != nil {
			o.report(err)
			return nil
		}
		return err
	}
	if m := doc.Masking; m != nil {
		for i, r := range m.Rules {
			if k := unknownPartition(r.Match.Scope, known); k != "" {
				if err := fail(fmt.Sprintf("masking.rules[%d].match.scope.%s", i, safeKey(k))); err != nil {
					return err
				}
			}
		}
		for i, l := range m.Locks {
			if k := unknownPartition(l.Scope, known); k != "" {
				if err := fail(fmt.Sprintf("masking.locks[%d].scope.%s", i, safeKey(k))); err != nil {
					return err
				}
			}
		}
	}
	if md := doc.Modes; md != nil {
		labels := make([]string, 0, len(md.Connections))
		for l := range md.Connections {
			labels = append(labels, l)
		}
		slices.Sort(labels)
		for _, label := range labels {
			scopes := map[string]string{}
			for k := range md.Connections[label].Scopes {
				if sm := modeScopeRe.FindStringSubmatch(k); sm != nil {
					scopes[sm[1]] = ""
				}
			}
			if k := unknownPartition(scopes, known); k != "" {
				if err := fail("modes.connections." + safeKey(label) + ".scopes"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
