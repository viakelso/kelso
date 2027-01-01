package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// Limits on a policy document. A document over a limit is refused at save, so evaluation cost stays bounded (07
// Performance: p99 < 1 ms for 1 000 rules per workspace).
const (
	MaxSourceBytes = 1 << 20 // the YAML source
	MaxRules       = 5000    // workspace-wide plus connection rules
	MaxConnections = 1000
	MaxListItems   = 1000 // items in one matcher list
	MaxWhenBytes   = 4096 // one CEL expression
	maxStringBytes = 512  // one matcher value, label, role, reason
	minExpires     = 5 * time.Minute
	maxExpires     = 30 * 24 * time.Hour
	maxQuorum      = 16
)

// DefaultExpires is the approval expiry of an asking rule without `expires` (08 State machine).
const DefaultExpires = 24 * time.Hour

// Document is one workspace's policy document (07 Rules), as written in YAML and stored as JSON. Its canonical JSON
// (Canonical) is what Hash covers.
type Document struct {
	Version     int                         `yaml:"version" json:"version"`
	Defaults    Defaults                    `yaml:"defaults" json:"defaults"`
	Connections map[string]ConnectionPolicy `yaml:"connections" json:"connections,omitempty"`
	// Permissions is what agents may do, per action category, with overrides per service and per action (30
	// Permission settings; permissions.go). Always written out: a document without it gets the default shortcut's.
	Permissions *Permissions `yaml:"permissions" json:"permissions,omitempty"`
	Rules       []Rule       `yaml:"rules" json:"rules,omitempty"`
	// Audit is the witnesses section (12 Structure). It is stored, not interpreted.
	Audit map[string]any `yaml:"audit" json:"audit,omitempty"`
	// Masking is the masking section (10 Data rules): data rules and locks (masking.go); profiles and assign are stored
	// and not interpreted. An empty section is dropped, so it hashes as an absent one.
	Masking *Masking `yaml:"masking" json:"masking,omitempty"`
	// Trust is the trust section (10 Source trust), parsed and checked here; the taint package gives it its meaning.
	Trust *Trust `yaml:"trust" json:"trust,omitempty"`
	// Modes is the modes section (10 Modes), parsed and checked here; the taint package gives it its meaning.
	Modes *Modes `yaml:"modes" json:"modes,omitempty"`
	// Files is the workspace-wide files section (files.go).
	Files *Files `yaml:"files" json:"files,omitempty"`
}

// Defaults holds document-wide defaults.
type Defaults struct {
	// Unmatched is the outcome when no rule matches: deny (the default) or ask.
	Unmatched core.Outcome `yaml:"unmatched" json:"unmatched"`
}

// ConnectionPolicy is a connection's entry: rules that implicitly match only that connection, and the relaxation
// for top tokens. What agents may do on it is the permissions section's (services.<label>). A connection without an
// entry is refused (hard.no_connection_policy).
type ConnectionPolicy struct {
	// Shortcut is shorthand for permissions.services.<label>.shortcut, for a document written by hand: it is moved
	// there and written out on save, never stored here.
	Shortcut string `yaml:"shortcut" json:"shortcut,omitempty"`
	Rules    []Rule `yaml:"rules" json:"rules,omitempty"`
	// TopDirect lists the exact op ids that a top-level token may call on this connection as allow when the
	// permission settings ask for them as high-risk (07 Floor, the one relaxation). Adding an op here is a widening
	// change and needs step-up.
	TopDirect List `yaml:"top_direct" json:"top_direct,omitempty"`
	// Files overrides the workspace-wide files section for this connection (files.go).
	Files *Files `yaml:"files" json:"files,omitempty"`
}

// Rule is one policy rule.
type Rule struct {
	ID        string       `yaml:"id" json:"id"`
	Match     Match        `yaml:"match" json:"match"`
	When      string       `yaml:"when" json:"when,omitempty"`
	Outcome   core.Outcome `yaml:"outcome" json:"outcome"`
	Approvers *Approvers   `yaml:"approvers" json:"approvers,omitempty"`
	Expires   Duration     `yaml:"expires" json:"expires,omitempty"`
	Reason    string       `yaml:"reason" json:"reason,omitempty"`

	// limited: the rule is the owner's of a personal connection whose permissions the admin limits (mergePersonal), so it
	// doesn't count as one set by name (compiledRule.allowsByName).
	limited bool
}

// Approvers is a rule's approver spec (08 Who may decide). Empty means the default: the workspace owner in solo mode.
type Approvers struct {
	Roles           List `yaml:"roles" json:"roles,omitempty"`
	Users           List `yaml:"users" json:"users,omitempty"`
	ConnectionOwner bool `yaml:"connection_owner" json:"connection_owner,omitempty"`
	Reviewers       bool `yaml:"reviewers" json:"reviewers,omitempty"`
	Min             int  `yaml:"min" json:"min,omitempty"`
	AllowSelf       bool `yaml:"allow_self" json:"allow_self,omitempty"`
	// KelsoPageOnly keeps the approval on kelso's own approval page: a client app's signed decision is refused (35
	// Client approvals, Policy).
	KelsoPageOnly bool `yaml:"kelso_page_only" json:"kelso_page_only,omitempty"`
	// ClientStepUp: a client app's signed decision counts only when its step-up names one of these methods
	// (passkey, totp, password).
	ClientStepUp List `yaml:"client_step_up" json:"client_step_up,omitempty"`
}

// clientStepUpMethods are the step-up methods a rule may require of a client's decision (core.StepUpMethods without
// none, which would require nothing).
var clientStepUpMethods = []string{core.StepUpPasskey, core.StepUpTOTP, core.StepUpPassword}

// Match holds a rule's structured matchers. Present fields AND together; a list means "one of".
type Match struct {
	Connection *ConnectionMatch      `yaml:"connection" json:"connection,omitempty"`
	Tier       List                  `yaml:"tier" json:"tier,omitempty"`
	Action     List                  `yaml:"action" json:"action,omitempty"`
	Op         *OpMatch              `yaml:"op" json:"op,omitempty"`
	HTTP       *HTTPMatch            `yaml:"http" json:"http,omitempty"`
	GraphQL    *GraphQLMatch         `yaml:"graphql" json:"graphql,omitempty"`
	MCP        *MCPMatch             `yaml:"mcp" json:"mcp,omitempty"`
	Principal  *PrincipalMatch       `yaml:"principal" json:"principal,omitempty"`
	Session    *SessionMatch         `yaml:"session" json:"session,omitempty"`
	Targets    map[string]List       `yaml:"targets" json:"targets,omitempty"`
	Args       map[string]Comparison `yaml:"args" json:"args,omitempty"`
	File       *FileMatch            `yaml:"file" json:"file,omitempty"` // files.go
}

// ConnectionMatch matches the connection. In YAML it is either a list of ids or a mapping with any of id, connector, scope
// and env. A person may write names, `connection: [github-org]` or `label:` in the mapping; saving replaces them by ids
// (ResolveNames).
type ConnectionMatch struct {
	ID        List `yaml:"id" json:"id,omitempty"`
	Connector List `yaml:"connector" json:"connector,omitempty"`
	Scope     List `yaml:"scope" json:"scope,omitempty"`
	Env       List `yaml:"env" json:"env,omitempty"`
}

// UnmarshalYAML accepts the list and the mapping form.
func (c *ConnectionMatch) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode || n.Kind == yaml.SequenceNode {
		return n.Decode(&c.ID)
	}
	type plain ConnectionMatch
	var p plain
	if err := decodeStrict(n, &p); err != nil {
		return err
	}
	*c = ConnectionMatch(p)
	return nil
}

// OpMatch matches the op. id takes globs.
type OpMatch struct {
	ID      List    `yaml:"id" json:"id,omitempty"`
	Kind    List    `yaml:"kind" json:"kind,omitempty"`
	Risk    IntList `yaml:"risk" json:"risk,omitempty"`
	Effects List    `yaml:"effects" json:"effects,omitempty"`
	Flow    List    `yaml:"flow" json:"flow,omitempty"`
	// Transfer matches op.transfer: download.
	Transfer List `yaml:"transfer" json:"transfer,omitempty"`
	// Known matches op.known (31): false matches requests kelso doesn't recognise, true known actions.
	Known *bool `yaml:"known" json:"known,omitempty"`
}

// HTTPMatch matches the raw tier and an op's route. path takes globs ('*' within a segment, '**' across).
type HTTPMatch struct {
	Methods List `yaml:"methods" json:"methods,omitempty"`
	Path    List `yaml:"path" json:"path,omitempty"`
}

// GraphQLMatch matches a GraphQL request. roots take globs.
type GraphQLMatch struct {
	Type  List `yaml:"type" json:"type,omitempty"`
	Roots List `yaml:"roots" json:"roots,omitempty"`
}

// MCPMatch matches a tier-2 tool. server and tool take globs.
type MCPMatch struct {
	Server List `yaml:"server" json:"server,omitempty"`
	Tool   List `yaml:"tool" json:"tool,omitempty"`
}

// PrincipalMatch matches the caller.
type PrincipalMatch struct {
	Kind  List `yaml:"kind" json:"kind,omitempty"`
	Level List `yaml:"level" json:"level,omitempty"`
	Roles List `yaml:"roles" json:"roles,omitempty"`
	App   List `yaml:"app" json:"app,omitempty"`
	Of    List `yaml:"of" json:"of,omitempty"` // whose the caller is: person, workspace
}

// SessionMatch matches the work session.
type SessionMatch struct {
	Taint List `yaml:"taint" json:"taint,omitempty"`
}

// Comparison is the matcher of one argument (07 Matchers: args.<field>). Present operators AND together.
type Comparison struct {
	Eq    any    `yaml:"eq" json:"eq,omitempty"`
	Ne    any    `yaml:"ne" json:"ne,omitempty"`
	Lt    any    `yaml:"lt" json:"lt,omitempty"`
	Lte   any    `yaml:"lte" json:"lte,omitempty"`
	Gt    any    `yaml:"gt" json:"gt,omitempty"`
	Gte   any    `yaml:"gte" json:"gte,omitempty"`
	In    []any  `yaml:"in" json:"in,omitempty"`
	NotIn []any  `yaml:"not_in" json:"not_in,omitempty"`
	Glob  string `yaml:"glob" json:"glob,omitempty"`
}

// List is a list of strings; YAML accepts a single scalar for a one-element list.
type List []string

// UnmarshalYAML accepts a scalar or a sequence of scalars.
func (l *List) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Tag == "!!null" {
			*l = nil
			return nil
		}
		*l = List{n.Value}
		return nil
	case yaml.SequenceNode:
		out := make(List, 0, len(n.Content))
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode || c.Tag == "!!null" {
				return fmt.Errorf("line %d: expected a string", c.Line)
			}
			out = append(out, c.Value)
		}
		*l = out
		return nil
	default:
		return fmt.Errorf("line %d: expected a string or a list of strings", n.Line)
	}
}

// IntList is a list of integers; YAML accepts a single integer.
type IntList []int

// UnmarshalYAML accepts an integer or a sequence of integers.
func (l *IntList) UnmarshalYAML(n *yaml.Node) error {
	var nodes []*yaml.Node
	switch n.Kind {
	case yaml.ScalarNode:
		nodes = []*yaml.Node{n}
	case yaml.SequenceNode:
		nodes = n.Content
	default:
		return fmt.Errorf("line %d: expected an integer or a list of integers", n.Line)
	}
	out := make(IntList, 0, len(nodes))
	for _, c := range nodes {
		if c.Kind != yaml.ScalarNode {
			return fmt.Errorf("line %d: expected an integer", c.Line)
		}
		v, err := strconv.Atoi(c.Value)
		if err != nil {
			return fmt.Errorf("line %d: expected an integer", c.Line)
		}
		out = append(out, v)
	}
	*l = out
	return nil
}

// Duration is a Go duration written as a string ("24h", "15m").
type Duration time.Duration

// UnmarshalYAML parses a duration string.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: expected a duration such as 24h", n.Line)
	}
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: expected a duration such as 24h", n.Line)
	}
	*d = Duration(v)
	return nil
}

// MarshalJSON writes the duration as a string, so the canonical JSON reads back through the YAML parser.
func (d Duration) MarshalJSON() ([]byte, error) {
	if d == 0 {
		return []byte(`""`), nil
	}
	return json.Marshal(time.Duration(d).String())
}

// MarshalYAML writes the duration as a string ("24h0m0s").
func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

// IsZero lets omitempty-style checks treat an unset duration as absent.
func (d Duration) IsZero() bool { return d == 0 }

// ParseError is a policy document error: the source is invalid YAML or breaks a rule of the format. Its message
// names a path in the document and never echoes a value from it.
type ParseError struct {
	Path string // e.g. rules[3].when
	Msg  string
}

func (e *ParseError) Error() string {
	if e.Path == "" {
		return "policy: " + e.Msg
	}
	return "policy: " + e.Path + ": " + e.Msg
}

func perr(path, format string, args ...any) error {
	return &ParseError{Path: path, Msg: fmt.Sprintf(format, args...)}
}

// ParseDocument parses a policy document from YAML (JSON is accepted, being YAML), checks every rule of the format,
// type-checks the CEL conditions and returns the normalised document. Unknown fields are errors. Errors are
// *ParseError and name a path; they quote no value from the source (a CEL error names the problem and its column).
func ParseDocument(src []byte, opts ...Option) (*Document, error) {
	doc, _, err := parse(src, opts...)
	return doc, err
}

// parse is ParseDocument returning the compiled policy too.
func parse(src []byte, opts ...Option) (*Document, *Policy, error) {
	doc, err := parseDocument(src)
	if err != nil {
		return nil, nil, err
	}
	p, err := Compile(doc, opts...)
	if err != nil {
		return nil, nil, err
	}
	return doc, p, nil
}

// parseDocument decodes and normalises without compiling.
func parseDocument(src []byte) (*Document, error) {
	if len(src) > MaxSourceBytes {
		return nil, perr("", "document larger than %d bytes", MaxSourceBytes)
	}
	if len(bytes.TrimSpace(src)) == 0 {
		return nil, perr("", "empty document")
	}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	dec.KnownFields(true)
	var doc Document
	if err := decodeDocument(dec, &doc); err != nil {
		return nil, err
	}
	// One document per source: a second YAML document is an error, not silently ignored.
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, perr("", "more than one YAML document")
	}
	if err := doc.normalise(); err != nil {
		return nil, err
	}
	if err := noControlChars(&doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// noControlChars refuses control characters (other than tab and newline, for `when` and reasons) in any key or
// string of the document: a NUL can't be stored in jsonb, and the others only hide what a rule says.
func noControlChars(doc *Document) error {
	b, err := json.Marshal(doc)
	if err != nil {
		return perr("", "document can't be encoded")
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return perr("", "document can't be encoded")
	}
	bad := func(s string) bool {
		for _, r := range s {
			if (r < 0x20 && r != '\t' && r != '\n') || r == 0x7f || (r >= 0x80 && r < 0xa0) {
				return true
			}
		}
		return false
	}
	var walk func(v any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case string:
			return bad(x)
		case []any:
			for _, e := range x {
				if walk(e) {
					return true
				}
			}
		case map[string]any:
			for k, e := range x {
				if bad(k) || walk(e) {
					return true
				}
			}
		}
		return false
	}
	if walk(v) {
		return perr("", "control characters are not allowed in strings")
	}
	return nil
}

// decodeDocument runs the decoder and turns its errors into ParseErrors. yaml's own messages carry line numbers and
// type names; they quote at most short scalars of the source, so they are replaced by a generic message when they
// would echo one.
func decodeDocument(dec *yaml.Decoder, doc *Document) (err error) {
	defer func() {
		// The YAML library must not take the process down on hostile input; treat a panic as a parse error.
		if r := recover(); r != nil {
			err = perr("", "invalid YAML")
		}
	}()
	if err := dec.Decode(doc); err != nil {
		var te *yaml.TypeError
		if errors.As(err, &te) {
			return perr("", "%s", safeYAMLErrors(te.Errors))
		}
		var pe *ParseError
		if errors.As(err, &pe) {
			return pe
		}
		return perr("", "invalid YAML: %s", lineOf(err.Error()))
	}
	return nil
}

var lineRe = regexp.MustCompile(`line \d+`)

// lineOf keeps only the "line N" part of a YAML error.
func lineOf(msg string) string {
	if m := lineRe.FindString(msg); m != "" {
		return m
	}
	return "syntax error"
}

// safeYAMLErrors reduces yaml type errors to "line N: …" without quoted values.
func safeYAMLErrors(errs []string) string {
	out := make([]string, 0, len(errs))
	for _, e := range errs {
		switch {
		case strings.Contains(e, "not found in type"):
			out = append(out, lineOf(e)+": unknown field")
		case strings.Contains(e, "already set"):
			out = append(out, lineOf(e)+": duplicate field")
		default:
			out = append(out, lineOf(e)+": wrong type")
		}
		if len(out) == 5 {
			break
		}
	}
	return strings.Join(out, "; ")
}

func decodeStrict(n *yaml.Node, v any) error {
	// Node.Decode does not inherit KnownFields; re-encode the node and decode it strictly.
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	if err := enc.Encode(n); err != nil {
		return err
	}
	dec := yaml.NewDecoder(&buf)
	dec.KnownFields(true)
	return dec.Decode(v)
}

var (
	ruleIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	labelRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	// Prefixes the engine uses for its own deciding ids (floor, taint gate, hard invariants, defaults, connection
	// rules); a rule id can't take them.
	reservedPrefixes = []string{"floor.", "taint.", "hard.", "defaults.", "connections.", "policy.", "permissions.",
		ownerPrefix} // owner.: an owner's rule on a personal connection (personal.go)
)

var (
	validTiers    = []string{string(core.TierOp), string(core.TierMCP), string(core.TierHTTP), string(core.TierGraphQL)}
	validActions  = []string{string(core.ActionCall), string(core.ActionDetokenize), string(core.ActionRelease)}
	validKinds    = []string{"read", "write"}
	validEffects  = []string{"outward", "money", "cost", "destructive", "security", "irreversible"}
	validFlows    = []string{"untrusted_content", "private_data", "public_sink"}
	validScopes   = []string{"shared", "personal"}
	validLevels   = []string{string(core.LevelStandard), string(core.LevelReviewer), string(core.LevelTop)}
	validTaints   = []string{string(core.TaintNone), string(core.TaintBase), string(core.TaintHigh)}
	validGQLTypes = []string{"query", "mutation"}
	validMethods  = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	validOutcomes = []core.Outcome{core.OutcomeAllow, core.OutcomeAskJudge, core.OutcomeAsk, core.OutcomeDeny}
)

// normalise checks the document and fills defaults (unmatched: deny, the permissions section, methods upper case,
// lists sorted and de-duplicated), so equal policies have equal hashes.
func (d *Document) normalise() error {
	if d.Version != 1 {
		return perr("version", "must be 1")
	}
	switch d.Defaults.Unmatched {
	case "":
		d.Defaults.Unmatched = core.OutcomeDeny
	case core.OutcomeDeny, core.OutcomeAsk:
	default:
		return perr("defaults.unmatched", "must be deny or ask")
	}
	if len(d.Connections) > MaxConnections {
		return perr("connections", "more than %d connections", MaxConnections)
	}
	total := len(d.Rules)
	if err := normaliseRules("rules", d.Rules, false); err != nil {
		return err
	}
	for label, cp := range d.Connections {
		path := "connections." + safeKey(label)
		if !idLike(label) {
			return perr(path, notConnectionID)
		}
		if err := normaliseRules(path+".rules", cp.Rules, true); err != nil {
			return err
		}
		var err error
		if cp.TopDirect, err = normList(path+".top_direct", cp.TopDirect, nil); err != nil {
			return err
		}
		for i, id := range cp.TopDirect {
			if strings.Contains(id, "*") || len(id) > maxStringBytes {
				return perr(fmt.Sprintf("%s.top_direct[%d]", path, i), "must be an exact op id")
			}
		}
		if err := normaliseFiles(path+".files", &cp.Files); err != nil { // files.go
			return err
		}
		total += len(cp.Rules)
		d.Connections[label] = cp
	}
	if total > MaxRules {
		return perr("rules", "more than %d rules", MaxRules)
	}
	if err := d.normalisePermissions(); err != nil {
		return err
	}
	if _, err := json.Marshal(d.Audit); err != nil {
		return perr("audit", "must be a mapping with string keys")
	}
	if d.Masking.isEmpty() {
		d.Masking = nil
	} else if err := d.Masking.normalise(); err != nil {
		return err
	}
	if d.Trust.isEmpty() {
		d.Trust = nil
	} else if err := d.Trust.normalise(); err != nil {
		return err
	}
	if d.Modes.isEmpty() {
		d.Modes = nil
	} else if err := d.Modes.normalise(); err != nil {
		return err
	}
	if err := normaliseFiles("files", &d.Files); err != nil { // files.go
		return err
	}
	return nil
}

// safeKey returns a map key for an error path, or a placeholder when the key itself is not a valid label (it may be
// arbitrary text from the source).
func safeKey(k string) string {
	if labelRe.MatchString(k) {
		return k
	}
	return "<invalid>"
}

func normaliseRules(path string, rules []Rule, scoped bool) error {
	seen := map[string]bool{}
	for i := range rules {
		r := &rules[i]
		rp := fmt.Sprintf("%s[%d]", path, i)
		if !ruleIDRe.MatchString(r.ID) {
			return perr(rp+".id", "required; letters, digits, '.', '_', '-', at most 64")
		}
		for _, p := range reservedPrefixes {
			if strings.HasPrefix(r.ID, p) {
				return perr(rp+".id", "the prefix %q is reserved", p)
			}
		}
		if seen[r.ID] {
			return perr(rp+".id", "duplicate rule id")
		}
		seen[r.ID] = true
		if !slices.Contains(validOutcomes, r.Outcome) {
			return perr(rp+".outcome", "must be allow, ask, ask_judge or deny")
		}
		asks := r.Outcome == core.OutcomeAsk || r.Outcome == core.OutcomeAskJudge
		if r.Approvers != nil {
			if !asks {
				return perr(rp+".approvers", "only for ask and ask_judge")
			}
			if err := r.Approvers.normalise(rp + ".approvers"); err != nil {
				return err
			}
		}
		if r.Expires != 0 {
			if !asks {
				return perr(rp+".expires", "only for ask and ask_judge")
			}
			if e := time.Duration(r.Expires); e < minExpires || e > maxExpires {
				return perr(rp+".expires", "between %s and %s", minExpires, maxExpires)
			}
		}
		if len(r.When) > MaxWhenBytes {
			return perr(rp+".when", "longer than %d bytes", MaxWhenBytes)
		}
		if len(r.Reason) > maxStringBytes {
			return perr(rp+".reason", "longer than %d bytes", maxStringBytes)
		}
		if scoped && r.Match.Connection != nil {
			return perr(rp+".match.connection", "a connection rule matches its connection implicitly")
		}
		if err := r.Match.normalise(rp + ".match"); err != nil {
			return err
		}
	}
	return nil
}

func (a *Approvers) normalise(path string) error {
	var err error
	if a.Roles, err = normList(path+".roles", a.Roles, nil); err != nil {
		return err
	}
	if a.Users, err = normList(path+".users", a.Users, nil); err != nil {
		return err
	}
	for i, u := range a.Users {
		if !strings.HasPrefix(u, "usr_") {
			return perr(fmt.Sprintf("%s.users[%d]", path, i), "must be a user id (usr_…)")
		}
	}
	if a.Min < 0 || a.Min > maxQuorum {
		return perr(path+".min", "between 0 and %d", maxQuorum)
	}
	if a.ClientStepUp, err = normList(path+".client_step_up", a.ClientStepUp, clientStepUpMethods); err != nil {
		return err
	}
	return nil
}

func (m *Match) normalise(path string) error {
	var err error
	if c := m.Connection; c != nil {
		if c.ID, err = normList(path+".connection.id", c.ID, nil); err != nil {
			return err
		}
		for i, id := range c.ID {
			if !idLike(id) {
				return perr(fmt.Sprintf("%s.connection.id[%d]", path, i), notConnectionID)
			}
		}
		if c.Connector, err = normList(path+".connection.connector", c.Connector, nil); err != nil {
			return err
		}
		if c.Scope, err = normList(path+".connection.scope", c.Scope, validScopes); err != nil {
			return err
		}
		if c.Env, err = normList(path+".connection.env", c.Env, nil); err != nil {
			return err
		}
	}
	if m.Tier, err = normList(path+".tier", m.Tier, validTiers); err != nil {
		return err
	}
	if m.Action, err = normList(path+".action", m.Action, validActions); err != nil {
		return err
	}
	if o := m.Op; o != nil {
		if o.ID, err = normGlobs(path+".op.id", o.ID, globID); err != nil {
			return err
		}
		if o.Kind, err = normList(path+".op.kind", o.Kind, validKinds); err != nil {
			return err
		}
		if o.Effects, err = normList(path+".op.effects", o.Effects, validEffects); err != nil {
			return err
		}
		if o.Flow, err = normList(path+".op.flow", o.Flow, validFlows); err != nil {
			return err
		}
		for i, r := range o.Risk {
			if r < 1 || r > 4 {
				return perr(fmt.Sprintf("%s.op.risk[%d]", path, i), "must be 1 to 4")
			}
		}
		slices.Sort(o.Risk)
		o.Risk = slices.Compact(o.Risk)
		if o.Transfer, err = normList(path+".op.transfer", o.Transfer, validTransfers); err != nil { // files.go
			return err
		}
	}
	if err := m.File.normalise(path + ".file"); err != nil { // files.go
		return err
	}
	if h := m.HTTP; h != nil {
		for i := range h.Methods {
			h.Methods[i] = strings.ToUpper(h.Methods[i])
		}
		if h.Methods, err = normList(path+".http.methods", h.Methods, validMethods); err != nil {
			return err
		}
		if h.Path, err = normGlobs(path+".http.path", h.Path, globPath); err != nil {
			return err
		}
		for i, p := range h.Path {
			if !strings.HasPrefix(p, "/") {
				return perr(fmt.Sprintf("%s.http.path[%d]", path, i), "must start with /")
			}
		}
	}
	if g := m.GraphQL; g != nil {
		if g.Type, err = normList(path+".graphql.type", g.Type, validGQLTypes); err != nil {
			return err
		}
		if g.Roots, err = normGlobs(path+".graphql.roots", g.Roots, globID); err != nil {
			return err
		}
	}
	if x := m.MCP; x != nil {
		if x.Server, err = normGlobs(path+".mcp.server", x.Server, globID); err != nil {
			return err
		}
		if x.Tool, err = normGlobs(path+".mcp.tool", x.Tool, globID); err != nil {
			return err
		}
	}
	if p := m.Principal; p != nil {
		if p.Kind, err = normList(path+".principal.kind", p.Kind, principalKinds()); err != nil {
			return err
		}
		if p.Level, err = normList(path+".principal.level", p.Level, validLevels); err != nil {
			return err
		}
		if p.Roles, err = normList(path+".principal.roles", p.Roles, nil); err != nil {
			return err
		}
		if p.App, err = normList(path+".principal.app", p.App, nil); err != nil {
			return err
		}
		if p.Of, err = normList(path+".principal.of", p.Of, principalOwners); err != nil {
			return err
		}
	}
	if s := m.Session; s != nil {
		if s.Taint, err = normList(path+".session.taint", s.Taint, validTaints); err != nil {
			return err
		}
	}
	if len(m.Targets) > MaxListItems {
		return perr(path+".targets", "too many fields")
	}
	for f, vals := range m.Targets {
		fp := path + ".targets." + safeKey(f)
		if !fieldRe.MatchString(f) {
			return perr(fp, "invalid field name")
		}
		if vals, err = normList(fp, vals, nil); err != nil {
			return err
		}
		if len(vals) == 0 {
			return perr(fp, "needs at least one value")
		}
		m.Targets[f] = vals
	}
	if len(m.Args) > MaxListItems {
		return perr(path+".args", "too many fields")
	}
	for f, c := range m.Args {
		fp := path + ".args." + safeKey(f)
		if !fieldRe.MatchString(f) {
			return perr(fp, "invalid field name")
		}
		if err := c.normalise(fp); err != nil {
			return err
		}
		m.Args[f] = c
	}
	return nil
}

// fieldRe is a target or argument field name: an identifier, optionally dotted for nested arguments.
var fieldRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}(\.[A-Za-z_][A-Za-z0-9_]{0,63}){0,7}$`)

// principalOwners are the values of principal.of.
var principalOwners = []string{core.OfPerson, core.OfWorkspace}

func principalKinds() []string {
	return []string{string(ids.KindUser), string(ids.KindDevice), string(ids.KindAgent), string(ids.KindApp), string(ids.KindService)}
}

func (c *Comparison) normalise(path string) error {
	n := 0
	scalar := func(op string, v any) error {
		if v == nil {
			return nil
		}
		n++
		if !isScalar(v) {
			return perr(path+"."+op, "must be a string, number or boolean")
		}
		return nil
	}
	number := func(op string, v any) error {
		if v == nil {
			return nil
		}
		n++
		if _, ok := toFloat(v); !ok {
			return perr(path+"."+op, "must be a number")
		}
		return nil
	}
	list := func(op string, vs []any) error {
		if vs == nil {
			return nil
		}
		n++
		if len(vs) == 0 || len(vs) > MaxListItems {
			return perr(path+"."+op, "needs 1 to %d values", MaxListItems)
		}
		for _, v := range vs {
			if !isScalar(v) {
				return perr(path+"."+op, "values must be strings, numbers or booleans")
			}
		}
		return nil
	}
	for _, f := range []func() error{
		func() error { return scalar("eq", c.Eq) },
		func() error { return scalar("ne", c.Ne) },
		func() error { return number("lt", c.Lt) },
		func() error { return number("lte", c.Lte) },
		func() error { return number("gt", c.Gt) },
		func() error { return number("gte", c.Gte) },
		func() error { return list("in", c.In) },
		func() error { return list("not_in", c.NotIn) },
	} {
		if err := f(); err != nil {
			return err
		}
	}
	if c.Glob != "" {
		n++
		if _, err := compileGlob(c.Glob, globID); err != nil {
			return perr(path+".glob", "invalid glob")
		}
	}
	if n == 0 {
		return perr(path, "needs one of eq, ne, lt, lte, gt, gte, in, not_in, glob")
	}
	return nil
}

func isScalar(v any) bool {
	switch x := v.(type) {
	case string:
		return len(x) <= maxStringBytes
	case bool:
		return true
	default:
		_, ok := toFloat(v)
		return ok
	}
}

// toRat converts a number to an exact rational, so integers beyond 2^53 (amounts in micros) compare exactly with
// each other and with floats. NaN, infinities and non-numbers report false.
func toRat(v any) (*big.Rat, bool) {
	r := new(big.Rat)
	switch x := v.(type) {
	case int:
		return r.SetInt64(int64(x)), true
	case int8:
		return r.SetInt64(int64(x)), true
	case int16:
		return r.SetInt64(int64(x)), true
	case int32:
		return r.SetInt64(int64(x)), true
	case int64:
		return r.SetInt64(x), true
	case uint:
		return r.SetUint64(uint64(x)), true
	case uint8:
		return r.SetUint64(uint64(x)), true
	case uint16:
		return r.SetUint64(uint64(x)), true
	case uint32:
		return r.SetUint64(uint64(x)), true
	case uint64:
		return r.SetUint64(x), true
	case float32, float64, json.Number:
		f, ok := toFloat(x)
		if !ok {
			return nil, false
		}
		if n, isNum := x.(json.Number); isNum {
			// The decimal text is exact; bound its length so a huge exponent can't cost much.
			if len(n) <= 64 && !strings.ContainsAny(string(n), "eE") {
				if _, ok := r.SetString(string(n)); ok {
					return r, true
				}
			}
		}
		return r.SetFloat64(f), true
	}
	return nil, false
}

// toFloat converts the numeric types YAML, JSON and callers produce. NaN and infinities are not numbers here.
func toFloat(v any) (float64, bool) {
	var f float64
	switch x := v.(type) {
	case int:
		f = float64(x)
	case int8:
		f = float64(x)
	case int16:
		f = float64(x)
	case int32:
		f = float64(x)
	case int64:
		f = float64(x)
	case uint:
		f = float64(x)
	case uint8:
		f = float64(x)
	case uint16:
		f = float64(x)
	case uint32:
		f = float64(x)
	case uint64:
		f = float64(x)
	case float32:
		f = float64(x)
	case float64:
		f = x
	case json.Number:
		y, err := x.Float64()
		if err != nil {
			return 0, false
		}
		f = y
	default:
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

// normList checks a list's length and values (against allowed, when given), then sorts and de-duplicates it.
func normList(path string, l List, allowed []string) (List, error) {
	if l == nil {
		return nil, nil
	}
	if len(l) == 0 {
		return nil, perr(path, "empty list")
	}
	if len(l) > MaxListItems {
		return nil, perr(path, "more than %d values", MaxListItems)
	}
	for i, v := range l {
		if v == "" || len(v) > maxStringBytes {
			return nil, perr(fmt.Sprintf("%s[%d]", path, i), "empty or too long")
		}
		if allowed != nil && !slices.Contains(allowed, v) {
			return nil, perr(fmt.Sprintf("%s[%d]", path, i), "unknown value (one of %s)", strings.Join(allowed, ", "))
		}
	}
	out := slices.Clone(l)
	sort.Strings(out)
	return slices.Compact(out), nil
}

func normGlobs(path string, l List, kind globKind) (List, error) {
	l, err := normList(path, l, nil)
	if err != nil {
		return nil, err
	}
	for i, p := range l {
		if _, err := compileGlob(p, kind); err != nil {
			return nil, perr(fmt.Sprintf("%s[%d]", path, i), "invalid glob")
		}
	}
	return l, nil
}

// Canonical returns the document's canonical JSON: fields in a fixed order, map keys sorted, lists normalised by
// ParseDocument. Equal policies give equal bytes.
func (d *Document) Canonical() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Hash is SHA-256 over the canonical JSON: the policy version hash (policy_versions.hash, grant dec.pv).
func (d *Document) Hash() ([32]byte, error) {
	b, err := d.Canonical()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}
