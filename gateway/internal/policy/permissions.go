package policy

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// Permission settings (30 Permission settings): what agents may do, per action category (manifest.Categories),
// each allow, ask or deny, with overrides per service (connection) and per action. They replace the presets and the
// floor's fixed minimum: the high_risk permission is what the floor's ask on critical ops was.

// Shortcut names (30 Shortcuts): named sets of the four permissions, the former presets plus full-access.
const (
	ShortcutReadOnly         = "read-only"
	ShortcutApproveWrites    = "approve-writes"
	ShortcutTrustedWrites    = "trusted-writes"
	ShortcutReviewerAssisted = "reviewer-assisted"
	ShortcutFullAccess       = "full-access"
)

// DefaultShortcut is what a document without a permissions section, and a new workspace, starts at.
const DefaultShortcut = ShortcutTrustedWrites

// Shortcuts lists the shortcut names from the strictest to the loosest.
var Shortcuts = []string{ShortcutReadOnly, ShortcutApproveWrites, ShortcutReviewerAssisted, ShortcutTrustedWrites,
	ShortcutFullAccess}

// High-risk touch values: whether each high-risk request needs its own touch, or may be approved together with
// others of its kind with one touch over the listed requests.
const (
	HighRiskTouchEach  = "each"
	HighRiskTouchGroup = "group"
)

// Steering values: the protection against steering agents through other people's text (30 Protection against
// steering), the taint gate of 07 as a setting. Off (the default) raises nothing; ask applies the gate.
const (
	SteeringOff = "off"
	SteeringAsk = "ask"
)

// Who may confirm under ask, in confirm_by.
const (
	ConfirmPerson   = "person"
	ConfirmReviewer = "reviewer"
)

// maxOpOverrides bounds the per-action overrides of one service.
const maxOpOverrides = 1000

// CategoryPermissions holds one permission per category; an empty one is not set (a service's inherits the
// workspace's).
type CategoryPermissions struct {
	Read     core.Outcome `yaml:"read" json:"read,omitempty"`
	Write    core.Outcome `yaml:"write" json:"write,omitempty"`
	Outward  core.Outcome `yaml:"outward" json:"outward,omitempty"`
	HighRisk core.Outcome `yaml:"high_risk" json:"high_risk,omitempty"`
}

// Get returns the permission of category c ("" when not set or c is unknown).
func (c CategoryPermissions) Get(cat string) core.Outcome {
	switch cat {
	case manifest.CategoryRead:
		return c.Read
	case manifest.CategoryWrite:
		return c.Write
	case manifest.CategoryOutward:
		return c.Outward
	case manifest.CategoryHighRisk:
		return c.HighRisk
	}
	return ""
}

func (c *CategoryPermissions) ptr(cat string) *core.Outcome {
	switch cat {
	case manifest.CategoryRead:
		return &c.Read
	case manifest.CategoryWrite:
		return &c.Write
	case manifest.CategoryOutward:
		return &c.Outward
	case manifest.CategoryHighRisk:
		return &c.HighRisk
	}
	return nil
}

// ConfirmBy says who may decide an ask of the write and outward categories: the person (always) and, when listed,
// a reviewer agent (08 Who may decide). High-risk asks are always decided by a person, so it has no entry.
type ConfirmBy struct {
	Write   List `yaml:"write" json:"write,omitempty"`
	Outward List `yaml:"outward" json:"outward,omitempty"`
}

func (c *ConfirmBy) reviewer(cat string) bool {
	if c == nil {
		return false
	}
	switch cat {
	case manifest.CategoryWrite:
		return slices.Contains(c.Write, ConfirmReviewer)
	case manifest.CategoryOutward:
		return slices.Contains(c.Outward, ConfirmReviewer)
	}
	return false
}

// Permissions is the policy document's permissions section (30 Policy shape).
type Permissions struct {
	// Shortcut sets the four permissions it names that the section doesn't set itself (and, for reviewer-assisted,
	// confirm_by); it is written out on save and never stored.
	Shortcut            string `yaml:"shortcut" json:"shortcut,omitempty"`
	CategoryPermissions `yaml:",inline"`
	ConfirmBy           *ConfirmBy `yaml:"confirm_by" json:"confirm_by,omitempty"`
	// HighRiskTouch is each (the default: one touch per high-risk request) or group (high-risk requests may be
	// approved together, one touch over the listed requests).
	HighRiskTouch string `yaml:"high_risk_touch" json:"high_risk_touch"`
	// Steering is the protection against steering agents through other people's text: off (the default; the taint
	// gate raises nothing) or ask (the gate applies). A service's own value wins over it.
	// Off is left out of the canonical JSON (MarshalJSON), so a version stored before the setting existed keeps its
	// hash.
	Steering string `yaml:"steering" json:"steering,omitempty"`
	// SendAsYou is "Send as you" (30 Send as you): the permission for messages and edits an agent sends as
	// a person, on a connection whose connector tells people from bots (Slack, Mattermost) and whose account isn't a
	// bot. It combines with outward, the strictest winning. Empty: what the four permissions' shortcut sets (allowed
	// for full-access, forbidden for read-only, else ask), so a version stored before the setting keeps its hash;
	// normalising drops a value equal to that.
	SendAsYou core.Outcome `yaml:"send_as_you" json:"send_as_you,omitempty"`
	// Unknown is the setting for requests kelso doesn't recognise (unknown.go): deny (the default, stored empty so a
	// version stored before the setting keeps its hash), reads, reads_ask or allow.
	Unknown string `yaml:"unknown" json:"unknown,omitempty"`
	// Marked and ToolDefinitions: whether marked actions need their own choice, and which definition a service's tool may
	// run on (reach.go). The defaults are stored empty, as Unknown's is.
	Marked          string `yaml:"marked" json:"marked,omitempty"`
	ToolDefinitions string `yaml:"tool_definitions" json:"tool_definitions,omitempty"`
	// Sensitive: whether recognised sign-in codes, links, mail and secrets are taken out (hold, stored empty) or marked.
	Sensitive string                        `yaml:"sensitive" json:"sensitive,omitempty"`
	Services  map[string]ServicePermissions `yaml:"services" json:"services,omitempty"`
}

// MarshalJSON leaves steering out when it is off, the default: the canonical JSON, and so the version hash, of a
// document that doesn't turn the protection on is what it was before the setting existed (a stored version is
// refused when its hash doesn't match). Reading it back normalises the missing value to off again.
func (p Permissions) MarshalJSON() ([]byte, error) {
	type plain Permissions
	q := plain(p)
	if q.Steering == SteeringOff {
		q.Steering = ""
	}
	return marshalNoEscape(q)
}

// ServicePermissions is one connection's entry in the permissions section, keyed by its id: categories set
// differently from the workspace, who confirms, and per-action overrides.
type ServicePermissions struct {
	Shortcut            string `yaml:"shortcut" json:"shortcut,omitempty"`
	CategoryPermissions `yaml:",inline"`
	ConfirmBy           *ConfirmBy `yaml:"confirm_by" json:"confirm_by,omitempty"`
	// Steering, when set, is this connection's protection against steering (off or ask) in place of the
	// workspace's.
	Steering string `yaml:"steering" json:"steering,omitempty"`
	// SendAsYou, when set, is this connection's "Send as you" in place of the workspace's. Empty: what its own four
	// permissions' shortcut sets when it has all four, else the workspace's.
	SendAsYou core.Outcome            `yaml:"send_as_you" json:"send_as_you,omitempty"`
	Ops       map[string]OpPermission `yaml:"ops" json:"ops,omitempty"`
	// Unknown, when set, is this connection's unknown-requests setting in place of the workspace's (unknown.go).
	Unknown string `yaml:"unknown" json:"unknown,omitempty"`
	// Marked, ToolDefinitions and Sensitive, when set, are this connection's in place of the workspace's (reach.go).
	Marked          string `yaml:"marked" json:"marked,omitempty"`
	ToolDefinitions string `yaml:"tool_definitions" json:"tool_definitions,omitempty"`
	Sensitive       string `yaml:"sensitive" json:"sensitive,omitempty"`
	// Patterns are the owner's patterns for this connection, tried in order after the manifest's (unknown.go).
	Patterns []Pattern `yaml:"patterns" json:"patterns,omitempty"`
	// Tools are the vendor MCP tools the owner pinned, by name: the definition hash (manifest.ToolDefinitionHash)
	// the owner reviewed. Only a pinned tool on its pinned definition is known; any other tool is unknown, and a
	// pinned tool whose definition changed is refused until it is pinned again (31 Custom MCP servers; unknown.go).
	// Under tool_definitions: any the pins decide nothing.
	Tools map[string]string `yaml:"tools" json:"tools,omitempty"`

	// owners are the categories whose value a personal connection's owner set and no admin caps (capByAdmin): only in an
	// effective policy.
	owners []string
}

func (s ServicePermissions) isEmpty() bool {
	return s.CategoryPermissions == (CategoryPermissions{}) && s.ConfirmBy == nil && s.Steering == "" && s.SendAsYou == "" &&
		len(s.Ops) == 0 && s.Unknown == "" && s.Marked == "" && s.ToolDefinitions == "" && s.Sensitive == "" && len(s.Patterns) == 0 && len(s.Tools) == 0
}

// ownSendAsYou reports whether the connection's settings decide "Send as you" in place of the workspace's.
func (s ServicePermissions) ownSendAsYou() bool { return s.SendAsYou != "" || s.complete() }

// CategorySendAsYou names "Send as you" where a category's name goes: a rule id, a reason, a loosening.
const CategorySendAsYou = "send_as_you"

// sendAsYouOf is the "Send as you" the four permissions imply: what their shortcut sets (full access means full;
// read-only forbids), else ask.
func sendAsYouOf(cp CategoryPermissions) core.Outcome {
	for _, name := range []string{ShortcutFullAccess, ShortcutReadOnly} {
		if want, _, _ := shortcutPermissions(name); want == cp {
			if name == ShortcutFullAccess {
				return core.OutcomeAllow
			}
			return core.OutcomeDeny
		}
	}
	return core.OutcomeAsk
}

// complete reports whether all four permissions are set.
func (c CategoryPermissions) complete() bool {
	return c.Read != "" && c.Write != "" && c.Outward != "" && c.HighRisk != ""
}

// sendAsYou is "Send as you" on connection label ("" for the workspace's): the connection's own value, else what its
// own four permissions imply when it sets all four, else the workspace's value, else what the workspace's four
// imply.
func (p *Permissions) sendAsYou(label string) core.Outcome {
	if s, ok := p.Services[label]; ok && label != "" {
		if s.SendAsYou != "" {
			return s.SendAsYou
		}
		if s.complete() {
			return sendAsYouOf(s.CategoryPermissions)
		}
	}
	if p.SendAsYou != "" {
		return p.SendAsYou
	}
	return sendAsYouOf(p.CategoryPermissions)
}

// SendsAsPerson reports whether "Send as you" applies to a call: the connection speaks as a person
// (ConnectionRef.AsPerson) and the call is outward: a message or an edit (risk 3), never a reaction, which is a
// risk-2 write (manifest.OpCategories).
func SendsAsPerson(d *core.Descriptor, cats []string) bool {
	return d.Connection.AsPerson && slices.Contains(cats, manifest.CategoryOutward)
}

// OpPermission is a per-action override. It holds for the op as it was when set: Categories records the op's
// categories then, and an override looser than the op's categories stops applying once the op gains a category
// (a later manifest adding destructive to a write), so an upgrade can't carry an old allow onto a more dangerous
// op. Categories is required for allow and ask; a deny holds whatever the op becomes. In YAML a deny may be written
// as the bare word.
type OpPermission struct {
	Permission core.Outcome `yaml:"permission" json:"permission"`
	Categories List         `yaml:"categories" json:"categories,omitempty"`
}

// UnmarshalYAML accepts a mapping or a bare permission word.
func (o *OpPermission) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		o.Permission = core.Outcome(n.Value)
		return nil
	}
	type plain OpPermission
	var p plain
	if err := decodeStrict(n, &p); err != nil {
		return err
	}
	*o = OpPermission(p)
	return nil
}

// shortcutPermissions returns the four permissions a shortcut sets and whether reviewers may confirm write and
// outward asks.
func shortcutPermissions(name string) (CategoryPermissions, bool, bool) {
	allow, ask, deny := core.OutcomeAllow, core.OutcomeAsk, core.OutcomeDeny
	switch name {
	case ShortcutReadOnly:
		return CategoryPermissions{allow, deny, deny, deny}, false, true
	case ShortcutApproveWrites:
		return CategoryPermissions{allow, ask, ask, ask}, false, true
	case ShortcutTrustedWrites:
		return CategoryPermissions{allow, allow, ask, ask}, false, true
	case ShortcutReviewerAssisted:
		return CategoryPermissions{allow, ask, ask, ask}, true, true
	case ShortcutFullAccess:
		return CategoryPermissions{allow, allow, allow, allow}, false, true
	}
	return CategoryPermissions{}, false, false
}

// ShortcutPermissions returns the section a shortcut writes out, for a new workspace or a service.
func ShortcutPermissions(name string) (*Permissions, bool) {
	cp, reviewers, ok := shortcutPermissions(name)
	if !ok {
		return nil, false
	}
	p := &Permissions{CategoryPermissions: cp, HighRiskTouch: HighRiskTouchEach, Steering: SteeringOff}
	if reviewers {
		p.ConfirmBy = reviewerConfirm()
	}
	if name == ShortcutFullAccess {
		fillReach(shortcutReach(name), &p.Marked, &p.Unknown, &p.ToolDefinitions, &p.Sensitive)
	}
	return p, true
}

func reviewerConfirm() *ConfirmBy {
	return &ConfirmBy{Write: List{ConfirmPerson, ConfirmReviewer}, Outward: List{ConfirmPerson, ConfirmReviewer}}
}

// MatchShortcut names the shortcut the four permissions, confirm_by and how far they reach (empty: the default) match, or ""
// (custom). Settings that allow all four are Full access however far they reach: those from before the settings for the
// reach are, and the page names what they hold back. Any other name would promise a reach that isn't there.
func MatchShortcut(cp CategoryPermissions, cb *ConfirmBy, reach core.PermissionReach) string {
	fillReach(shortcutReach(""), &reach.Marked, &reach.Unknown, &reach.ToolDefinitions, &reach.Sensitive)
	for _, name := range Shortcuts {
		want, reviewers, _ := shortcutPermissions(name)
		if want == cp && reviewers == cb.reviewer(manifest.CategoryWrite) && reviewers == cb.reviewer(manifest.CategoryOutward) &&
			(name == ShortcutFullAccess || reach == shortcutReach(name)) {
			return name
		}
	}
	return ""
}

// expandShortcut fills the categories the entry doesn't set from its shortcut, and confirm_by when the entry has
// none: reviewers for reviewer-assisted, and for a service's other shortcuts the person alone, so a service set to
// a shortcut doesn't inherit the workspace's reviewers. The caller fills how far they reach the same way (fillReach) and
// drops the shortcut key.
func expandShortcut(path, name string, cp *CategoryPermissions, cb **ConfirmBy, service bool) error {
	if name == "" {
		return nil
	}
	want, reviewers, ok := shortcutPermissions(name)
	if !ok {
		return perr(path+".shortcut", "unknown shortcut (one of %s)", strings.Join(Shortcuts, ", "))
	}
	for _, c := range manifest.Categories {
		if p := cp.ptr(c); *p == "" {
			*p = want.Get(c)
		}
	}
	switch {
	case *cb != nil:
	case reviewers:
		*cb = reviewerConfirm()
	case service:
		*cb = &ConfirmBy{Write: List{ConfirmPerson}, Outward: List{ConfirmPerson}}
	}
	return nil
}

func checkPermission(path string, o core.Outcome) error {
	switch o {
	case core.OutcomeAllow, core.OutcomeAsk, core.OutcomeDeny:
		return nil
	}
	return perr(path, "must be allow, ask or deny")
}

// normaliseConfirmBy checks confirm_by and sorts it. For the workspace, the person alone is the default and is
// dropped, so equal settings hash equally; a service keeps it, since a service without confirm_by inherits the
// workspace's.
func normaliseConfirmBy(path string, cb **ConfirmBy, service bool) error {
	c := *cb
	if c == nil {
		return nil
	}
	for _, f := range []struct {
		name string
		l    *List
	}{{"write", &c.Write}, {"outward", &c.Outward}} {
		l, err := normList(path+"."+f.name, *f.l, []string{ConfirmPerson, ConfirmReviewer})
		if err != nil {
			return err
		}
		if len(l) > 0 && !slices.Contains(l, ConfirmPerson) {
			return perr(path+"."+f.name, "must list person: the person can always confirm")
		}
		if !service && slices.Equal(l, List{ConfirmPerson}) {
			l = nil
		}
		*f.l = l
	}
	if len(c.Write) == 0 && len(c.Outward) == 0 {
		*cb = nil
	}
	return nil
}

// defaultPermissions is the section of a document that has none: the default shortcut, written out.
func defaultPermissions() *Permissions {
	p, _ := ShortcutPermissions(DefaultShortcut)
	return p
}

// normalisePermissions checks the permissions section and writes it out: a missing section becomes the default
// shortcut's, shortcuts are expanded, the workspace sets all four categories, and every service entry names a
// connection the document has an entry for (a looser entry written ahead for a connection that has none would apply
// to it unseen as soon as it got one).
func (d *Document) normalisePermissions() error {
	if d.Permissions == nil {
		d.Permissions = defaultPermissions()
	}
	p := d.Permissions
	labels := make([]string, 0, len(d.Connections))
	for l := range d.Connections {
		labels = append(labels, l)
	}
	slices.Sort(labels)
	for _, l := range labels {
		cp := d.Connections[l]
		if cp.Shortcut == "" {
			continue
		}
		if _, _, ok := shortcutPermissions(cp.Shortcut); !ok {
			return perr("connections."+safeKey(l)+".shortcut", "unknown shortcut (one of %s)", strings.Join(Shortcuts, ", "))
		}
		s := p.Services[l]
		if s.Shortcut != "" || s.CategoryPermissions != (CategoryPermissions{}) {
			return perr("connections."+safeKey(l)+".shortcut", "the connection is set in permissions.services already")
		}
		s.Shortcut = cp.Shortcut
		if p.Services == nil {
			p.Services = map[string]ServicePermissions{}
		}
		p.Services[l] = s
		cp.Shortcut = ""
		d.Connections[l] = cp
	}
	if err := expandShortcut("permissions", p.Shortcut, &p.CategoryPermissions, &p.ConfirmBy, false); err != nil {
		return err
	}
	if p.Shortcut != "" {
		fillReach(shortcutReach(p.Shortcut), &p.Marked, &p.Unknown, &p.ToolDefinitions, &p.Sensitive)
	}
	p.Shortcut = ""
	for _, c := range manifest.Categories {
		v := p.Get(c)
		if v == "" {
			return perr("permissions."+c, "required: allow, ask or deny (or set a shortcut)")
		}
		if err := checkPermission("permissions."+c, v); err != nil {
			return err
		}
	}
	if err := normaliseConfirmBy("permissions.confirm_by", &p.ConfirmBy, false); err != nil {
		return err
	}
	switch p.HighRiskTouch {
	case "":
		p.HighRiskTouch = HighRiskTouchEach
	case HighRiskTouchEach, HighRiskTouchGroup:
	default:
		return perr("permissions.high_risk_touch", "must be each or group")
	}
	if p.Steering == "" {
		p.Steering = SteeringOff
	}
	if err := checkSteering("permissions.steering", p.Steering); err != nil {
		return err
	}
	if p.SendAsYou != "" {
		if err := checkPermission("permissions.send_as_you", p.SendAsYou); err != nil {
			return err
		}
		if p.SendAsYou == sendAsYouOf(p.CategoryPermissions) {
			p.SendAsYou = "" // what the four imply: equal settings hash equally
		}
	}
	if p.Unknown != "" {
		if err := checkUnknown("permissions.unknown", p.Unknown); err != nil {
			return err
		}
		if p.Unknown == UnknownDeny {
			p.Unknown = "" // the default: equal settings hash equally
		}
	}
	if err := checkReach("permissions", p.Marked, p.ToolDefinitions, p.Sensitive); err != nil {
		return err
	}
	if p.Marked == MarkedOwnChoice {
		p.Marked = ""
	}
	if p.ToolDefinitions == ToolDefinitionsPinned {
		p.ToolDefinitions = ""
	}
	if p.Sensitive == SensitiveHold {
		p.Sensitive = ""
	}
	if len(p.Services) > MaxConnections {
		return perr("permissions.services", "more than %d services", MaxConnections)
	}
	for label, s := range p.Services {
		path := "permissions.services." + safeKey(label)
		if !idLike(label) {
			return perr(path, notConnectionID)
		}
		if _, ok := d.Connections[label]; !ok {
			return perr(path, "no connection entry with this id")
		}
		if err := expandShortcut(path, s.Shortcut, &s.CategoryPermissions, &s.ConfirmBy, true); err != nil {
			return err
		}
		if s.Shortcut != "" {
			fillReach(shortcutReach(s.Shortcut), &s.Marked, &s.Unknown, &s.ToolDefinitions, &s.Sensitive)
		}
		s.Shortcut = ""
		for _, c := range manifest.Categories {
			if v := s.Get(c); v != "" {
				if err := checkPermission(path+"."+c, v); err != nil {
					return err
				}
			}
		}
		if err := normaliseConfirmBy(path+".confirm_by", &s.ConfirmBy, true); err != nil {
			return err
		}
		if s.Steering != "" {
			if err := checkSteering(path+".steering", s.Steering); err != nil {
				return err
			}
		}
		if s.SendAsYou != "" {
			if err := checkPermission(path+".send_as_you", s.SendAsYou); err != nil {
				return err
			}
			if s.complete() && s.SendAsYou == sendAsYouOf(s.CategoryPermissions) {
				s.SendAsYou = "" // what its own four imply
			}
		}
		if s.Unknown != "" {
			if err := checkUnknown(path+".unknown", s.Unknown); err != nil {
				return err
			}
		}
		if err := checkReach(path, s.Marked, s.ToolDefinitions, s.Sensitive); err != nil {
			return err
		}
		if err := checkPatterns(path+".patterns", s.Patterns); err != nil {
			return err
		}
		if len(s.Patterns) == 0 {
			s.Patterns = nil
		}
		if err := checkPins(path+".tools", s.Tools); err != nil {
			return err
		}
		if len(s.Tools) == 0 {
			s.Tools = nil
		}
		if len(s.Ops) > maxOpOverrides {
			return perr(path+".ops", "more than %d actions", maxOpOverrides)
		}
		for id, o := range s.Ops {
			op := path + ".ops." + safeOpKey(id)
			if !opIDRe.MatchString(id) {
				return perr(op, "must be an exact op id")
			}
			if err := checkPermission(op+".permission", o.Permission); err != nil {
				return err
			}
			var err error
			if o.Categories, err = normList(op+".categories", o.Categories, manifest.Categories); err != nil {
				return err
			}
			if len(o.Categories) == 0 && o.Permission != core.OutcomeDeny {
				return perr(op+".categories", "required for allow and ask: the op's categories when it was set")
			}
			sortCategories(o.Categories)
			s.Ops[id] = o
		}
		if len(s.Ops) == 0 {
			s.Ops = nil
		}
		if s.isEmpty() {
			delete(p.Services, label)
			continue
		}
		p.Services[label] = s
	}
	if len(p.Services) == 0 {
		p.Services = nil
	}
	return nil
}

func checkSteering(path, v string) error {
	switch v {
	case SteeringOff, SteeringAsk:
		return nil
	}
	return perr(path, "must be off or ask")
}

var opIDRe = ruleIDRe

// safeOpKey returns an op id for an error path, or a placeholder.
func safeOpKey(k string) string {
	if opIDRe.MatchString(k) {
		return k
	}
	return "<invalid>"
}

// sortCategories orders categories as manifest.Categories does.
func sortCategories(cs List) {
	sort.SliceStable(cs, func(i, j int) bool {
		return slices.Index(manifest.Categories, cs[i]) < slices.Index(manifest.Categories, cs[j])
	})
}

// descriptorCategories returns the call's categories (30 Categories, 31 Decide): the op's for a known action (a
// manifest op, a raw request an op route, a pattern or a pinned document classified, a tool a pattern classified);
// for an unknown request or tool read or every write category.
func descriptorCategories(d *core.Descriptor, norm normalised) []string {
	switch {
	case norm.unmatchedRaw && !norm.write:
		return []string{manifest.CategoryRead}
	case norm.unmatchedRaw:
		return manifest.OpCategories("", 0, nil)
	}
	return d.Op.Categories()
}

// permissionResult is the permission settings' decision on one call, as one generated rule.
type permissionResult struct {
	rule *compiledRule // nil: the settings don't decide (an allow that doesn't reach the call)
	note string        // why an override was set aside, for the explanation
	// named: a per-action setting names the op. set: and it decides, rather than being set aside.
	named, set bool
}

// permissionRule resolves the permission settings for a call: per category, the service's entry or the
// workspace's; the strictest of the call's categories wins; a per-action override wins over both while the op's
// categories are those recorded with it (or it is at least as strict). Releases and detokenisations are decided as
// the op they belong to; the floor then asks for them.
//
// An allow reaches every known action the manifest doesn't mark explicit (31: an op, and a raw request an op route,
// a pattern or a pinned document classified), one it does mark under marked: follow, an unknown request the
// unknown-requests setting admits, and an op a per-action override allows. Opening a browser is
// explicit, and allowed where everything is (openBrowser). ask and deny reach
// every call, an override's included on a raw request matched to the op's route or the pattern.
func (p *Policy) permissionRule(d *core.Descriptor, norm normalised, cats []string) permissionResult {
	if p.perms == nil {
		return permissionResult{}
	}
	label := entryKey(d.Connection)
	if _, ok := p.doc.Connections[label]; !ok {
		return permissionResult{} // refused anyway (hard.no_connection_policy)
	}
	ws := p.perms
	svc, hasSvc := ws.Services[label]
	outcome, id, decidingCat, owners := core.Outcome(""), "", "", false
	for _, c := range cats {
		v, vid := svc.Get(c), "permissions.services."+label+"."+c
		if !hasSvc || v == "" {
			v, vid = ws.Get(c), "permissions."+c
		}
		if outcome == "" || v.Restrictiveness() > outcome.Restrictiveness() {
			outcome, id, decidingCat, owners = v, vid, c, slices.Contains(svc.owners, c)
		}
	}
	asPerson := SendsAsPerson(d, cats)
	if asPerson {
		v, vid := ws.sendAsYou(label), "permissions."+CategorySendAsYou
		if hasSvc && (svc.SendAsYou != "" || svc.complete()) {
			vid = "permissions.services." + label + "." + CategorySendAsYou
		}
		if v.Restrictiveness() > outcome.Restrictiveness() {
			outcome, id, decidingCat, owners = v, vid, CategorySendAsYou, false
		}
	}
	reason := "permission settings: " + categoryName(decidingCat) + " is " + permissionName(outcome)
	// Raw requests and tool calls (31): their known classes are actions the categories reach.
	raw := d.Tier == core.TierHTTP || d.Tier == core.TierGraphQL || d.Tier == core.TierMCP
	// The unknown-requests setting gates unknown requests before this (unknownRule): one that reaches here is
	// admitted, and its categories decide.
	reaches := (d.Tier == core.TierOp || raw) && (!d.Op.Explicit || ws.marked(label) == MarkedFollow)
	if d.Op.ID == core.OpBrowserOpen().ID && outcome == core.OutcomeAllow {
		reaches = true
		if outcome = ws.openBrowser(label); outcome != core.OutcomeAllow {
			reason = "permission settings: opening a browser asks unless every action is allowed"
		}
	}
	var note string
	var named, set bool
	// An override names an op or a pattern, so it applies to a call of that op and to a raw request matched to its
	// route or the pattern, so a forbidden action stays forbidden whichever door it comes through.
	routed := d.Tier == core.TierOp || (raw && !norm.unmatchedRaw)
	if ov, ok := svc.Ops[d.Op.ID]; ok && hasSvc && routed {
		named = true
		holds := ov.Permission == core.OutcomeDeny || ov.Permission.Restrictiveness() >= outcome.Restrictiveness() ||
			subsetOf(cats, ov.Categories)
		if holds {
			outcome, owners, id = ov.Permission, false, "permissions.services."+label+".ops."+d.Op.ID
			reason = "permission settings: this action is " + permissionName(outcome)
			reaches, set = true, true
		} else {
			note = "the action's override was set when it was in " + strings.Join(ov.Categories, ", ") +
				"; it is now in " + strings.Join(cats, ", ") + ", so it follows its categories until set again"
		}
	}
	if outcome == core.OutcomeAllow && !reaches {
		return permissionResult{note: note, named: named}
	}
	r := &compiledRule{
		id: id, src: &Rule{ID: id, Outcome: outcome, Reason: reason}, outcome: outcome,
		restrictive: outcome != core.OutcomeAllow, scope: label, generated: true, owners: owners, expires: DefaultExpires,
	}
	if outcome == core.OutcomeAsk {
		r.approvers = p.permissionApprovers(svc, hasSvc, cats)
		if asPerson {
			r.approvers.Reviewers = false // a message sent as a person is that person's to confirm
		}
	}
	return permissionResult{rule: r, note: note, named: named, set: set}
}

// permissionApprovers is who may decide a generated ask: reviewers only when every category of the call lets them
// (write and outward with a reviewer in confirm_by; never high_risk). Whether a high-risk ask is one touch each is
// set by the engine for any asking rule (ApproverSpec.OneTouch).
func (p *Policy) permissionApprovers(svc ServicePermissions, hasSvc bool, cats []string) core.ApproverSpec {
	reviewers := true
	for _, c := range cats {
		cb := p.perms.ConfirmBy
		if hasSvc && svc.ConfirmBy != nil {
			cb = svc.ConfirmBy
		}
		if !cb.reviewer(c) {
			reviewers = false
		}
	}
	return core.ApproverSpec{Reviewers: reviewers}
}

func subsetOf(a []string, b List) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

// categoryName is a category as the UI shows it in English.
func categoryName(c string) string {
	switch c {
	case manifest.CategoryRead:
		return "Read"
	case manifest.CategoryWrite:
		return "Write"
	case manifest.CategoryOutward:
		return "Outward"
	case manifest.CategoryHighRisk:
		return "Risky actions"
	case CategorySendAsYou:
		return "Send as you"
	}
	return c
}

// permissionName is a permission as the UI shows it in English.
func permissionName(o core.Outcome) string {
	switch o {
	case core.OutcomeAllow:
		return "Allowed"
	case core.OutcomeAsk:
		return "Ask me"
	case core.OutcomeDeny:
		return "Forbidden"
	}
	return string(o)
}

// effective returns the permission of category c on connection label (the service's, or the workspace's).
func (p *Permissions) effective(label, c string) core.Outcome {
	if s, ok := p.Services[label]; ok {
		if v := s.Get(c); v != "" {
			return v
		}
	}
	return p.Get(c)
}

// openBrowser is what the settings say about opening the browser profile label, without an override. Whoever may open one
// may do everything its signed-in accounts can do, so high-risk actions being allowed isn't enough: everything has to be.
// Anything less asks, except a denial.
func (p *Permissions) openBrowser(label string) core.Outcome {
	out := p.effective(label, manifest.CategoryHighRisk)
	if out != core.OutcomeAllow {
		return out
	}
	for _, c := range manifest.Categories {
		if p.effective(label, c) != core.OutcomeAllow {
			return core.OutcomeAsk
		}
	}
	if p.sendAsYou(label) != core.OutcomeAllow {
		return core.OutcomeAsk
	}
	return core.OutcomeAllow
}

// steering returns the protection against steering on connection label: the service's value, or the workspace's.
// Anything but off counts as ask, so a value that slipped past normalising fails closed.
func (p *Permissions) steering(label string) string {
	v := p.Steering
	if s, ok := p.Services[label]; ok && s.Steering != "" {
		v = s.Steering
	}
	if v == SteeringOff {
		return SteeringOff
	}
	return SteeringAsk
}

func (p *Permissions) confirmBy(label string) *ConfirmBy {
	if s, ok := p.Services[label]; ok && s.ConfirmBy != nil {
		return s.ConfirmBy
	}
	return p.ConfirmBy
}

// ownStep ends the reason of a connection that loosens in its own way where the workspace loosens the same setting: it
// has its own value, or goes from or to another one than the workspace. The page names every other connection in the
// workspace's line (LocaliseLoosening), which would say the wrong distance for this one.
func ownStep[T ~string](own bool, from, to, wsFrom, wsTo T, restrictiveness func(T) int) string {
	if restrictiveness(wsTo) >= restrictiveness(wsFrom) || !own && from == wsFrom && to == wsTo {
		return ""
	}
	return fmt.Sprintf(", from %s to %s", from, to)
}

// permissionsWideningReasons lists what next's permission settings allow that prev's did not (30 Rules 6:
// loosening needs a fresh touch): a category moved toward allow, for the workspace or a connection; an override
// added, loosened or recorded for more categories, or a restricting one removed; a reviewer added to who confirms;
// high-risk requests allowed in a group. A connection prev had no entry for counts as all deny before.
func permissionsWideningReasons(prev, next *Document) []string {
	pp, np := prev.Permissions, next.Permissions
	if pp == nil {
		pp = defaultPermissions()
	}
	if np == nil {
		np = defaultPermissions()
	}
	var out []string
	for _, c := range manifest.Categories {
		if np.Get(c).Restrictiveness() < pp.Get(c).Restrictiveness() {
			out = append(out, fmt.Sprintf("permissions.%s is looser", c))
		}
		if np.ConfirmBy.reviewer(c) && !pp.ConfirmBy.reviewer(c) {
			out = append(out, fmt.Sprintf("permissions.confirm_by.%s adds reviewers", c))
		}
	}
	if np.HighRiskTouch == HighRiskTouchGroup && pp.HighRiskTouch != HighRiskTouchGroup {
		out = append(out, "permissions.high_risk_touch allows high-risk requests in a group")
	}
	if np.steering("") == SteeringOff && pp.steering("") != SteeringOff { // "" is no connection's label: the workspace's
		out = append(out, "permissions.steering turns the protection against steering off")
	}
	if np.sendAsYou("").Restrictiveness() < pp.sendAsYou("").Restrictiveness() {
		out = append(out, "permissions.send_as_you is looser")
	}
	labels := make([]string, 0, len(next.Connections))
	for l := range next.Connections {
		labels = append(labels, l)
	}
	slices.Sort(labels)
	out = append(out, unknownWideningReasons(pp, np, prev, next, labels)...)
	out = append(out, reachWideningReasons(pp, np, prev, labels)...)
	for _, l := range labels {
		_, existed := prev.Connections[l]
		for _, c := range manifest.Categories {
			was := core.OutcomeDeny
			if existed {
				was = pp.effective(l, c)
			}
			if np.effective(l, c).Restrictiveness() < was.Restrictiveness() {
				own := pp.Services[l].Get(c) != "" || np.Services[l].Get(c) != ""
				out = append(out, fmt.Sprintf("permissions for %s: %s is looser", l, c)+
					ownStep(own, was, np.effective(l, c), pp.Get(c), np.Get(c), core.Outcome.Restrictiveness))
			}
			if np.confirmBy(l).reviewer(c) && !pp.confirmBy(l).reviewer(c) {
				out = append(out, fmt.Sprintf("permissions for %s: reviewers may confirm %s", l, c))
			}
		}
		// A connection prev had no entry for counts as protected before, as its categories count as deny.
		if np.steering(l) == SteeringOff && (!existed || pp.steering(l) != SteeringOff) {
			out = append(out, fmt.Sprintf("permissions for %s: the protection against steering is off", l))
		}
		wasAs := core.OutcomeDeny
		if existed {
			wasAs = pp.sendAsYou(l)
		}
		if np.sendAsYou(l).Restrictiveness() < wasAs.Restrictiveness() {
			own := pp.Services[l].ownSendAsYou() || np.Services[l].ownSendAsYou()
			out = append(out, fmt.Sprintf("permissions for %s: send_as_you is looser", l)+
				ownStep(own, wasAs, np.sendAsYou(l), pp.sendAsYou(""), np.sendAsYou(""), core.Outcome.Restrictiveness))
		}
		pops, nops := pp.Services[l].Ops, np.Services[l].Ops
		ids := make([]string, 0, len(nops)+len(pops))
		for id := range nops {
			ids = append(ids, id)
		}
		for id := range pops {
			if _, ok := nops[id]; !ok {
				ids = append(ids, id)
			}
		}
		slices.Sort(ids)
		for _, id := range ids {
			o, had := pops[id]
			n, has := nops[id]
			switch {
			case !has:
				// A removed override falls back to the categories, which may be looser.
				if had && o.Permission != core.OutcomeAllow {
					out = append(out, fmt.Sprintf("permissions for %s: the override of %s was removed", l, id))
				}
			case n.Permission == core.OutcomeDeny:
			case had && existed && n.Permission.Restrictiveness() >= o.Permission.Restrictiveness() &&
				(o.Permission == core.OutcomeDeny || subsetOf(n.Categories, o.Categories)):
			case n.Permission == core.OutcomeAllow:
				// An allow override also reaches explicit ops, which no category's allow did.
				out = append(out, fmt.Sprintf("permissions for %s: %s is allowed", l, id))
			default:
				// An ask: looser than the override it replaces (a deny held whatever the op was), or than the
				// strictest category it records, taking a category's allow as deny unless marked actions followed it
				// (else it didn't reach an explicit op, which then fell to defaults.unmatched).
				was := core.OutcomeAsk
				if had && existed && o.Permission.Restrictiveness() > was.Restrictiveness() {
					was = o.Permission
				}
				for _, c := range n.Categories {
					v := core.OutcomeDeny
					if existed {
						v = pp.effective(l, c)
					}
					switch {
					case v != core.OutcomeAllow:
					case pp.marked(l) == MarkedFollow:
					case id == core.OpBrowserOpen().ID:
						v = pp.openBrowser(l)
					default:
						v = core.OutcomeDeny
					}
					if v.Restrictiveness() > was.Restrictiveness() {
						was = v
					}
				}
				if n.Permission.Restrictiveness() < was.Restrictiveness() {
					out = append(out, fmt.Sprintf("permissions for %s: the override of %s is looser", l, id))
				}
			}
		}
	}
	return out
}
