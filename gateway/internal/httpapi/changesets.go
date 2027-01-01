package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/changeset"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/policy"
)

// Agent-driven setup (30 Agent-driven setup). An agent with admin:propose proposes a
// change set; the owner confirms it with one touch bound to its digest, and the gateway applies each item through
// this API's own handlers, as the owner, with that touch as each item's step-up. Setup mode lets one named agent
// make the same admin changes directly for a short time (setupmode.go). Optional port: without
// Config.ChangeSets the routes answer internal ("not available in this build").

// ChangeSetPolicy is what a change set's diff needs from the policy store beyond core.PolicyStore.
type ChangeSetPolicy interface {
	// DraftWidening says what storing and activating source would loosen.
	DraftWidening(ctx context.Context, wsp core.WorkspaceID, source string) ([]string, error)
	// ActivationWidening says what activating version would loosen.
	ActivationWidening(ctx context.Context, wsp core.WorkspaceID, version int) ([]string, error)
	// DraftSettings is the permission settings document storing source would make active, as
	// core.PermissionSettings.Permissions would show them.
	DraftSettings(ctx context.Context, wsp core.WorkspaceID, source string) (json.RawMessage, error)
	// VersionSettings is the permission settings document of a stored version, as activating it would show them.
	VersionSettings(ctx context.Context, wsp core.WorkspaceID, version int) (json.RawMessage, error)
	// DefaultSource is the policy a workspace without a version behaves as.
	DefaultSource() (string, error)
}

func (s *Server) changeSets() (*changeset.Service, error) {
	if s.cfg.ChangeSets == nil {
		return nil, unavailable("change sets")
	}
	return s.cfg.ChangeSets, nil
}

// isAdmin reports a caller holding an admin scope other than admin:propose: they see every set.
func isAdmin(p core.Principal) bool {
	return slices.ContainsFunc(p.Scopes, func(sc string) bool {
		return strings.HasPrefix(sc, "admin:") && sc != core.ScopeAdminPropose
	})
}

// ownSession reports the person's own credentials: their web session, or their own CLI family (a device's, or a
// top-level one). Agents, apps and other delegated tokens are not: they never confirm, deny, narrow or undo a set,
// and never open or extend setup mode (30 Never in setup).
func ownSession(p core.Principal) bool {
	root := p.Root()
	if root.Kind() != ids.KindUser || p.App != "" { // an app acts with the person's own principal
		return false
	}
	switch {
	case p.WebSession != "" && p.ID == root && len(p.Chain.IDs) == 1:
		return true
	case p.Family != "" && p.ID.Kind() == ids.KindDevice && len(p.Chain.IDs) == 2:
		return true
	case p.Family != "" && p.ID == root && len(p.Chain.IDs) == 1:
		return true
	}
	return false
}

// personAdmin is the caller when it is a person acting with their own credentials and an admin scope.
func personAdmin(ctx context.Context) (core.Principal, error) {
	p, err := principal(ctx)
	if err != nil {
		return p, err
	}
	if _, el := elevatedFrom(ctx); el || !ownSession(p) {
		return p, kelso.New(problem.InsufficientScope, "only the person, from their own session, decides a change set or setup mode")
	}
	if !isAdmin(p) {
		return p, kelso.New(problem.InsufficientScope, core.ScopeAdminPolicy)
	}
	return p, nil
}

// sees reports whether p may read set v: an admin reads every set, a proposer the sets proposed by its chain.
func sees(p core.Principal, v changeset.View) bool {
	return isAdmin(p) || (v.Root == string(p.Root()) && p.Chain.Contains(core.PrincipalID(v.ProposedBy.Principal)))
}

// genChangeSet is v for a person to read: its lines name the connections, those that the set is to create included. The
// stored set, which the digest covers, keeps their ids.
func (s *Server) genChangeSet(ctx context.Context, v changeset.View) (gen.ChangeSet, error) {
	ctx = core.WithNewConnections(ctx, newConnections(v.Items))
	v.Summary = s.showNames(ctx, []string{v.Summary})[0]
	v.Items = slices.Clone(v.Items)
	for i := range v.Items {
		it := &v.Items[i]
		d := &it.Diff
		d.Summary = s.showNames(ctx, []string{d.Summary})[0]
		d.Reasons = s.showNames(ctx, d.Reasons)
		d.Lines = s.showLines(ctx, d.Lines)
		texts := make([]string, 0, 2*len(d.Fields))
		for _, f := range d.Fields {
			texts = append(texts, f.Name, f.Value)
		}
		texts = s.showNames(ctx, texts)
		d.Fields = slices.Clone(d.Fields)
		for k := range d.Fields {
			d.Fields[k].Name, d.Fields[k].Value = texts[2*k], texts[2*k+1]
		}
	}
	v.PolicyByOthers = slices.Clone(v.PolicyByOthers)
	for i := range v.PolicyByOthers {
		v.PolicyByOthers[i].Lines = s.showLines(ctx, v.PolicyByOthers[i].Lines)
	}
	return into[gen.ChangeSet](v)
}

// showLines is lines of a policy diff for a person to read.
func (s *Server) showLines(ctx context.Context, lines []changeset.Line) []changeset.Line {
	texts := make([]string, len(lines))
	for i, l := range lines {
		texts[i] = l.Text
	}
	out := slices.Clone(lines)
	for i, t := range s.showNames(ctx, texts) {
		out[i].Text = t
	}
	return out
}

// createRoute makes a connection; an item for it carries the connection's id in its stored body, under createdID.
const (
	createRoute = "POST /v1/admin/connections"
	createdID   = "connection_id"
)

// newConnections are the connections that items create.
func newConnections(items []changeset.Item) []core.NewConnection {
	var out []core.NewConnection
	for _, it := range items {
		if it.Route != createRoute {
			continue
		}
		if n, ok := newConnection(it.Body); ok && n.ID != "" {
			out = append(out, n)
		}
	}
	return out
}

func newConnection(body json.RawMessage) (core.NewConnection, bool) {
	var b map[string]json.RawMessage
	if json.Unmarshal(body, &b) != nil {
		return core.NewConnection{}, false
	}
	text := func(key string) (v string) { _ = json.Unmarshal(b[key], &v); return v }
	return core.NewConnection{ID: core.ConnectionID(text(createdID)), Label: text("label"), Connector: text("connector")}, true
}

// SentBody is the body that an item's route gets, and the id for the connection that it creates, if any: the route itself
// takes no id.
func SentBody(it changeset.Item) (json.RawMessage, core.ConnectionID, error) {
	if it.Route != createRoute {
		return it.Body, "", nil
	}
	n, ok := newConnection(it.Body)
	if !ok || n.ID == "" {
		return it.Body, "", nil
	}
	body, err := withCreatedID(it.Body, "")
	return body, n.ID, err
}

// withCreatedID returns a create's body with the connection's id in it, or without it when id is "".
func withCreatedID(body json.RawMessage, id core.ConnectionID) (json.RawMessage, error) {
	var b map[string]json.RawMessage
	if err := json.Unmarshal(body, &b); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	delete(b, createdID)
	if id != "" {
		b[createdID] = json.RawMessage(strconv.Quote(string(id)))
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return changeset.Canonical(raw)
}

// ListChangeSets lists the sets the caller may see.
func (s *Server) ListChangeSets(ctx context.Context, req gen.ListChangeSetsRequestObject) (gen.ListChangeSetsResponseObject, error) {
	cs, err := s.changeSets()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	root, status := "", ""
	if !isAdmin(p) {
		root = string(p.Root())
	}
	if req.Params.Status != nil {
		status = string(*req.Params.Status)
	}
	limit := 0
	if req.Params.Limit != nil {
		limit = *req.Params.Limit
	}
	vs, next, err := cs.List(ctx, s.cfg.Workspace, root, status, limit, str(req.Params.Cursor))
	if err != nil {
		return nil, err
	}
	out := gen.ChangeSetList{ChangeSets: []gen.ChangeSet{}}
	out.Next, out.Complete = nextOf(next)
	for _, v := range vs {
		if !sees(p, v) {
			continue
		}
		g, err := s.genChangeSet(ctx, v)
		if err != nil {
			return nil, err
		}
		out.ChangeSets = append(out.ChangeSets, g)
	}
	return gen.ListChangeSets200JSONResponse(out), nil
}

// GetChangeSet answers one set the caller may see (not_found otherwise).
func (s *Server) GetChangeSet(ctx context.Context, req gen.GetChangeSetRequestObject) (gen.GetChangeSetResponseObject, error) {
	v, err := s.visibleSet(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	if p, err := principal(ctx); err == nil && isAdmin(p) {
		s.showOthersPolicy(ctx, v.PolicyByOthers)
	}
	g, err := s.genChangeSet(ctx, v)
	return gen.GetChangeSet200JSONResponse(g), err
}

// showOthersPolicy fills in what each change did to the policy. One that can't be worked out in time stays without: who
// made it, when and which version are there all the same.
func (s *Server) showOthersPolicy(ctx context.Context, changes []changeset.PolicyChange) {
	ctx, cancel := context.WithTimeout(ctx, s.diffTimeout())
	defer cancel()
	for i, c := range changes {
		var before json.RawMessage
		if c.Previous > 0 {
			v, err := s.cfg.PolicyStore.Get(ctx, s.cfg.Workspace, c.Previous)
			if err != nil {
				continue
			}
			before = v.Document
		}
		after, err := s.cfg.PolicyStore.Get(ctx, s.cfg.Workspace, c.Version)
		if err != nil {
			continue
		}
		if lines, err := policyDiff(ctx, before, after.Document); err == nil {
			changes[i].Lines = lines
		}
	}
}

// othersPolicy says to p who changed the policy outside a setup mode, for the refusal of an undo that would undo it too.
func othersPolicy(changes []changeset.PolicyChange, p core.Principal) string {
	const most = 5
	var said []string
	for i, c := range changes {
		if i == most {
			said = append(said, strconv.Itoa(len(changes)-most)+" more")
			break
		}
		who := c.By
		if c.By == string(p.ID) || c.By == string(p.Root()) {
			who = "you"
		} else if c.Name != "" {
			who = strconv.Quote(c.Name) + " (" + c.By + ")"
		}
		said = append(said, who+" activated version "+strconv.Itoa(c.Version)+" at "+c.At.Format(time.RFC3339))
	}
	return strings.Join(said, "; ")
}

func (s *Server) visibleSet(ctx context.Context, id string) (changeset.View, error) {
	cs, err := s.changeSets()
	if err != nil {
		return changeset.View{}, err
	}
	p, err := principal(ctx)
	if err != nil {
		return changeset.View{}, err
	}
	v, err := cs.Get(ctx, s.cfg.Workspace, id)
	if err != nil {
		return changeset.View{}, err
	}
	if !sees(p, v) {
		return changeset.View{}, kelso.New(problem.NotFound, "change set")
	}
	return v, nil
}

// proposalBody is ChangeSetProposal as read from the raw body (unknown fields refused).
type proposalBody struct {
	Title string  `json:"title"`
	Notes string  `json:"notes"`
	Base  *string `json:"base"`
	Items []struct {
		Method string          `json:"method"`
		Path   string          `json:"path"`
		Body   json.RawMessage `json:"body"`
	} `json:"items"`
}

// ProposeChangeSet validates and stores a proposal. Nothing is applied.
func (s *Server) ProposeChangeSet(ctx context.Context, _ gen.ProposeChangeSetRequestObject) (gen.ProposeChangeSetResponseObject, error) {
	cs, err := s.changeSets()
	if err != nil {
		return nil, err
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if _, el := elevatedFrom(ctx); el {
		return nil, kelso.New(problem.ChangeSetNotAllowed, "a change set is not proposed in setup mode")
	}
	var b proposalBody
	d := json.NewDecoder(bytes.NewReader(info(ctx).body))
	d.DisallowUnknownFields()
	if err := d.Decode(&b); err != nil {
		return nil, kelso.New(problem.InvalidInput, "body: a change set proposal")
	}
	b.Title = strings.TrimSpace(b.Title)
	switch {
	case b.Title == "" || len(b.Title) > 200:
		return nil, kelso.New(problem.InvalidInput, "title: 1 to 200 characters")
	case len(b.Notes) > 4000:
		return nil, kelso.New(problem.InvalidInput, "notes: at most 4000 characters")
	case len(b.Items) == 0:
		return nil, kelso.New(problem.InvalidInput, "items: at least one")
	}
	active, err := s.activeETag(ctx)
	if err != nil {
		return nil, err
	}
	base := active
	if b.Base != nil {
		// The settings' ETag names no version as "none", the policy's as nothing: the same base.
		if *b.Base != active && (active != "" || *b.Base != core.NoPolicyETag) {
			return nil, kelso.New(problem.ChangeSetStale, "base is not the active policy version")
		}
	}
	pr := changeset.Proposal{Title: b.Title, Notes: b.Notes, Base: base}
	prev := ""  // the kind of the set's earlier item that sets the policy, if any
	wrote := -1 // the set's earlier item that writes the policy as a side effect (a connection's), if any
	var policyAt changeset.Item
	// The connections the set creates have their ids before any item is worked out: its policy comes before them.
	created := map[int]core.ConnectionID{}
	var planned []core.NewConnection
	for i, it := range b.Items {
		if it.Method+" "+it.Path != createRoute {
			continue
		}
		if n, ok := newConnection(it.Body); ok {
			n.ID = core.ConnectionID(ids.New(ids.PrefixConnection))
			created[i], planned = n.ID, append(planned, n)
		}
	}
	ctx = core.WithNewConnections(ctx, planned)
	for i, it := range b.Items {
		item, err := s.proposedItem(ctx, p, i, it.Method, it.Path, it.Body, created[i])
		if err != nil {
			return nil, err
		}
		if setsPolicy(item.Kind) {
			if err := afterPolicyItem(i, item, prev, wrote); err != nil {
				return nil, err
			}
			if item.Kind == changeset.KindPermissions && prev != "" {
				if err := s.settingsKept(ctx, i, item, policyAt); err != nil {
					return nil, err
				}
			}
			prev, policyAt = item.Kind, item
		}
		if writesPolicy(item) && wrote < 0 {
			wrote = i
		}
		pr.Items = append(pr.Items, item)
	}
	pr.Summary, pr.Loosens = setSummary(pr.Items)
	name := ""
	if p.ID.Kind() == ids.KindAgent {
		name = s.agentName(ctx, p)
	}
	v, err := cs.Propose(ctx, s.cfg.Workspace, p, name, pr)
	if err != nil {
		return nil, err
	}
	g, err := s.genChangeSet(ctx, v)
	return gen.ProposeChangeSet201JSONResponse(g), err
}

// setsPolicy reports an item that replaces the policy document or its permissions section as a whole: a version, an
// activation, the permission settings.
func setsPolicy(kind string) bool {
	return kind == changeset.KindPolicy || kind == changeset.KindPolicyActivate || kind == changeset.KindPermissions
}

// writesPolicy reports an item that writes the policy as a side effect: a connection's creation or adoption (its
// entry, its default locks, its shortcut).
func writesPolicy(it changeset.Item) bool { return it.Kind == changeset.KindConnectionCreate }

// afterPolicyItem refuses item i, which sets the policy, after an earlier item of the set that does (of kind prev):
// its diff is worked out against the active policy, but it would be applied over the earlier item's result and
// undo that change, a widening included, without showing it. The permission settings after a version or an
// activation are let through, as they replace only the permissions section (settingsKept checks the version leaves
// the settings as they are). Item i after an item that writes the policy as a side effect (item wrote, a
// connection's) is refused as well: shown against the policy before that write, it would always fail when applied
// (applySet checks what it changes is what was shown), so the person would confirm a set that can't apply; set the
// policy first, then the connection.
func afterPolicyItem(i int, item changeset.Item, prev string, wrote int) error {
	if wrote >= 0 {
		return kelso.New(problem.ChangeSetNotAllowed, fmt.Sprintf("item %d (%s %s): item %d writes the policy itself "+
			"(a connection's entry), and this item is shown against the policy before that write, so it "+
			"can't be applied after it; put this item before item %d", i+1, item.Method, item.Path, wrote+1, wrote+1))
	}
	if prev == "" || (item.Kind == changeset.KindPermissions && prev != changeset.KindPermissions) {
		return nil
	}
	return kelso.New(problem.ChangeSetNotAllowed, fmt.Sprintf("item %d (%s %s): it replaces what an earlier item of the set "+
		"sets, from the policy as it is now, so it would undo that change without showing it; give both changes in one "+
		"item (one permissions document, or one policy version with the permission settings in it)", i+1, item.Method, item.Path))
}

// settingsKept refuses permissions item i after the set's version or activation (prev) when that one makes other
// permission settings active: item i is shown against the active settings and replaces them as a whole, so it would
// undo the version's settings unseen, and applySet refuses to write it (stillAsShown): the set could never apply.
// Without ChangeSetPolicy the check is left to applySet.
func (s *Server) settingsKept(ctx context.Context, i int, item, prev changeset.Item) error {
	if s.cfg.ChangeSetPolicy == nil {
		return nil
	}
	var after json.RawMessage
	switch prev.Kind {
	case changeset.KindPolicy:
		var src struct {
			Source string `json:"source"`
		}
		if err := json.Unmarshal(prev.Body, &src); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		v, err := s.cfg.ChangeSetPolicy.DraftSettings(ctx, s.cfg.Workspace, src.Source)
		if err != nil {
			return err
		}
		after = v
	case changeset.KindPolicyActivate:
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(prev.Path, "/v1/admin/policies/"), "/activate"))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		v, err := s.cfg.ChangeSetPolicy.VersionSettings(ctx, s.cfg.Workspace, n)
		if err != nil {
			return err
		}
		after = v
	default:
		return nil
	}
	now, err := s.settingsNow(ctx)
	if err != nil {
		return err
	}
	if sameJSON(now, after) {
		return nil
	}
	return kelso.New(problem.ChangeSetNotAllowed, fmt.Sprintf("item %d (%s %s): the policy version of an earlier item "+
		"makes other permission settings active, and this item, shown against the active settings, would replace them "+
		"unseen; put the permission settings in that version, or leave them out of it as they are now",
		i+1, item.Method, item.Path))
}

// stillAsShown checks, before an item that sets the policy is written, that what it changes over the policy the set's
// earlier items left is what the person confirmed. A version's lines are worked out again over the active source,
// with no loosening that wasn't shown. The permission settings were shown against the settings at the set's base
// (baseSettings, read before its first item), and the item replaces the whole document: it runs only over those
// same settings, so an earlier item (a version with another permissions section) is never undone unseen. An
// activation replaces the whole policy, so it runs only over the set's base, with its lines worked out again as a
// version's are. A policy changed beside the set fails the write itself (If-Match).
func (s *Server) stillAsShown(ctx context.Context, p core.Principal, e changeset.Entry, params map[string]string,
	it changeset.Item, expect, base string, baseSettings json.RawMessage) error {
	changed := kelso.New(problem.Conflict, "what this change would make, over the set's earlier changes, isn't what "+
		"was confirmed: it would undo or add a change the set doesn't show; propose it again")
	switch e.Kind {
	case changeset.KindPolicyActivate:
		if expect != base {
			return changed
		}
		// Its lines were worked out against the policy active then, which the set's base needn't be (another
		// version activated between the two reads at propose, then the base again): they are worked out again
		// over the policy it replaces now.
		now, err := s.itemDiff(ctx, p, e, params, it.Body, nil)
		if err != nil {
			return err
		}
		if !slices.Equal(now.Lines, it.Diff.Lines) || (now.Loosens && !it.Diff.Loosens) {
			return changed
		}
	case changeset.KindPermissions:
		now, err := s.settingsNow(ctx)
		if err != nil {
			return err
		}
		if !sameJSON(now, baseSettings) {
			return changed
		}
	case changeset.KindPolicy:
		now, err := s.itemDiff(ctx, p, e, params, it.Body, nil)
		if err != nil {
			return err
		}
		if !slices.Equal(now.Lines, it.Diff.Lines) || (now.Loosens && !it.Diff.Loosens) {
			return changed
		}
	}
	return nil
}

// settingsNow is the active permission settings document; nil when the gateway has no permission settings.
func (s *Server) settingsNow(ctx context.Context) (json.RawMessage, error) {
	if s.cfg.Permissions == nil {
		return nil, nil
	}
	v, err := s.cfg.Permissions.Permissions(ctx, s.cfg.Workspace, nil, "en")
	if err != nil {
		return nil, err
	}
	return v.Settings, nil
}

// sameJSON reports two JSON documents equal whatever their key order.
func sameJSON(a, b json.RawMessage) bool {
	ca, err := changeset.Canonical(a)
	if err != nil {
		return false
	}
	cb, err := changeset.Canonical(b)
	return err == nil && bytes.Equal(ca, cb)
}

// agentName is the caller agent's name, for the review page ("" when it can't be read).
func (s *Server) agentName(ctx context.Context, p core.Principal) string {
	if s.cfg.ChangeSetAgentName == nil {
		return ""
	}
	return s.cfg.ChangeSetAgentName(ctx, p.Workspace, p.ID)
}

// setSummary is the gateway's one line over a set: what loosens, or what the items do.
func setSummary(items []changeset.Item) (string, bool) {
	var reasons, sums []string
	for _, it := range items {
		if it.Diff.Loosens {
			if len(it.Diff.Reasons) == 0 {
				reasons = append(reasons, it.Diff.Summary)
			}
			reasons = append(reasons, it.Diff.Reasons...)
		}
		sums = append(sums, it.Diff.Summary)
	}
	if len(reasons) > 0 {
		return "Widens: " + strings.Join(slices.Compact(reasons), "; "), true
	}
	return "Doesn't widen what agents may do: " + strings.Join(sums, "; "), false
}

// routeOf matches a method and concrete path under /v1 to the route the API's router serves it under.
func (s *Server) routeOf(method, path string) (string, map[string]string, bool) {
	if !strings.HasPrefix(path, "/v1/") {
		return "", nil, false
	}
	return s.anyRouteOf(method, path)
}

// anyRouteOf is routeOf for every route, also those of the authorization server and the discovery documents.
func (s *Server) anyRouteOf(method, path string) (string, map[string]string, bool) {
	if s.mux == nil || strings.ContainsAny(path, "?#") {
		return "", nil, false
	}
	u, err := url.Parse(path)
	if err != nil || u.Path != path {
		return "", nil, false
	}
	r, err := http.NewRequestWithContext(context.Background(), method, path, nil) // #nosec G704 -- only matched against the router, never sent
	if err != nil {
		return "", nil, false
	}
	pattern := s.mux.Pattern(r)
	if pattern == "" {
		return "", nil, false
	}
	// Recover the path values the pattern names, by matching segments.
	_, tmpl, _ := strings.Cut(pattern, " ")
	params := map[string]string{}
	ts, ps := strings.Split(tmpl, "/"), strings.Split(path, "/")
	if len(ts) != len(ps) {
		return "", nil, false
	}
	for i, t := range ts {
		if strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
			params[t[1:len(t)-1]] = ps[i]
		}
	}
	return pattern, params, true
}

// proposedItem checks one item against the allowlist and gives it the gateway's diff.
func (s *Server) proposedItem(ctx context.Context, p core.Principal, i int, method, path string, body json.RawMessage,
	created core.ConnectionID) (changeset.Item, error) {
	refuse := func(why string) (changeset.Item, error) {
		return changeset.Item{}, kelso.New(problem.ChangeSetNotAllowed, fmt.Sprintf("item %d (%s %s): %s", i+1, method, path, why))
	}
	route, params, ok := s.routeOf(method, path)
	if !ok {
		return refuse("not an admin route of this API")
	}
	e, ok := changeset.Allowed(route)
	if !ok {
		return refuse("not on the allowlist: it is made by the person on its own page (30 Never in setup)")
	}
	canon, err := changeset.Canonical(body)
	if err != nil {
		return changeset.Item{}, kelso.New(problem.InvalidInput, fmt.Sprintf("item %d: the body is a JSON object", i+1))
	}
	var fields map[string]json.RawMessage
	if len(canon) > 0 {
		_ = json.Unmarshal(canon, &fields)
	}
	for _, f := range e.Refused {
		if _, has := fields[f]; has {
			return refuse(f + " is given by the person in their own browser, a follow-up of the set")
		}
	}
	if _, has := fields[createdID]; has && route == createRoute {
		return refuse(createdID + " is given by the gateway")
	}
	// Its keys are spelled exactly as its route names them: the diff reads them so, and the route's decoder would take
	// a folded spelling ("Ceiling", "ſcope") as the property.
	_, tmpl, _ := strings.Cut(route, " ")
	if err := authn.ExactBody(method, tmpl, canon); err != nil {
		var ke *kelso.Error
		if errors.As(err, &ke) {
			return changeset.Item{}, kelso.New(ke.Code, fmt.Sprintf("item %d: %s", i+1, ke.Detail))
		}
		return changeset.Item{}, err
	}
	if err := heldIDs(route, params, canon); err != nil {
		var ke *kelso.Error
		if errors.As(err, &ke) {
			return changeset.Item{}, kelso.New(ke.Code, fmt.Sprintf("item %d: %s", i+1, ke.Detail))
		}
		return changeset.Item{}, err
	}
	if e.Kind == changeset.KindConnectionCreate {
		if canon, fields, _, err = s.withScope(ctx, p, canon, fields); err != nil {
			return changeset.Item{}, err
		}
	}
	// The diff is worked out within the diff timeout: past it the proposal is refused as transient, whatever the
	// diff came to, so a proposer can't hold the gateway on one diff for as long as it keeps its connection open.
	tmo := s.diffTimeout()
	dctx, cancel := context.WithTimeout(ctx, tmo)
	diff, err := s.itemDiff(dctx, p, e, params, canon, fields)
	over := dctx.Err() != nil && ctx.Err() == nil
	cancel()
	if over {
		return changeset.Item{}, &kelso.Error{Code: problem.Transient, RetryAfter: tmo,
			Detail: fmt.Sprintf("item %d (%s %s): working out its diff took longer than %s; send the proposal again", i+1, method, path, tmo)}
	}
	if err != nil {
		var ke *kelso.Error
		if errors.As(err, &ke) && ke.Code != problem.Internal {
			return changeset.Item{}, kelso.New(ke.Code, fmt.Sprintf("item %d: %s", i+1, ke.Detail))
		}
		return changeset.Item{}, err
	}
	// What is kept until the person confirms holds ids: a name may lead to another connection by then.
	if e.Kind == changeset.KindPolicy && s.cfg.Names != nil {
		canon, err = s.policyWithIDs(ctx, canon)
	} else if created != "" {
		canon, err = withCreatedID(canon, created)
	}
	if err != nil {
		return changeset.Item{}, err
	}
	return changeset.Item{Method: method, Path: path, Route: route, Kind: e.Kind, Body: canon, Diff: diff, Undo: e.Undo}, nil
}

// policyWithIDs returns the body of a policy item with ids in its source.
func (s *Server) policyWithIDs(ctx context.Context, body json.RawMessage) (json.RawMessage, error) {
	var b map[string]json.RawMessage
	var source string
	if err := errors.Join(json.Unmarshal(body, &b), json.Unmarshal(b["source"], &source)); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	source, err := s.cfg.Names.SourceWithIDs(ctx, s.cfg.Workspace, source)
	if err != nil {
		return nil, err
	}
	if b["source"], err = json.Marshal(source); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return changeset.Canonical(raw)
}

// withScope writes the default scope into the body of a create that names neither a scope nor an owner, and returns it
// ("" when the body stays as it is): the person sees who may use the connection, and what they confirm is what is made
// even when somebody joins before.
func (s *Server) withScope(ctx context.Context, p core.Principal, body json.RawMessage, fields map[string]json.RawMessage) (json.RawMessage, map[string]json.RawMessage, string, error) {
	named := func(k string) bool { v, has := fields[k]; return has && string(v) != "null" }
	if named("scope") || named("owner") || len(fields) == 0 || s.cfg.Admin == nil {
		return body, fields, "", nil
	}
	scope, err := s.cfg.Admin.NewConnectionScope(ctx, p)
	if err != nil {
		return nil, nil, "", err
	}
	fields = maps.Clone(fields)
	if fields["scope"], err = json.Marshal(scope); err != nil {
		return nil, nil, "", kelso.Wrap(problem.Internal, err, "")
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return nil, nil, "", kelso.Wrap(problem.Internal, err, "")
	}
	if body, err = changeset.Canonical(raw); err != nil {
		return nil, nil, "", kelso.Wrap(problem.Internal, err, "")
	}
	return body, fields, scope, nil
}

// settingsNamer names a permissions item's fields as the settings page does, with the actions' labels of the
// connections before and after the change: an override the change removes is named as well as one it adds.
func settingsNamer(cur core.PermissionsView, pv core.PermissionsPreview) policy.SettingsNamer {
	n := policy.SettingsNamer{Locale: "en", Actions: map[string]map[string]string{}, Connections: map[string]string{}}
	name := func(id, connector, label string) {
		if connector != "" {
			n.Connections[id] = connector + "@" + label
		}
	}
	add := func(con, op, label string) {
		if label == "" {
			return
		}
		if n.Actions[con] == nil {
			n.Actions[con] = map[string]string{}
		}
		n.Actions[con][op] = label
	}
	for _, svc := range cur.Services {
		name(svc.ConnectionID, svc.Connector, svc.Connection)
		for _, o := range svc.Overrides {
			add(svc.ConnectionID, o.Op, o.Label)
		}
	}
	for _, svc := range pv.Services {
		name(svc.ConnectionID, svc.Connector, svc.Connection)
		for _, c := range svc.Categories {
			for _, a := range c.Actions {
				for _, op := range a.Ops {
					add(svc.ConnectionID, op, a.Label)
				}
			}
		}
	}
	return n
}

// itemDiff renders what an item changes from the gateway's own data: a policy item as a line diff with what it
// loosens, a permissions item as the preview's summary and loosening, a connection to create with its fields, any
// other item as its route and fields. Each item is judged against the state now.
func (s *Server) itemDiff(ctx context.Context, p core.Principal, e changeset.Entry, params map[string]string, body json.RawMessage,
	fields map[string]json.RawMessage) (changeset.Diff, error) {
	d := changeset.Diff{Summary: changeset.Describe(e.Route, params, fields), Fields: shownFields(fields)}
	switch e.Kind {
	case changeset.KindPolicy:
		var src struct {
			Source string `json:"source"`
		}
		if err := json.Unmarshal(body, &src); err != nil || src.Source == "" {
			return d, kelso.New(problem.InvalidInput, "source: the policy document")
		}
		chk, err := s.cfg.PolicyStore.Check(ctx, s.cfg.Workspace, src.Source, "")
		if err != nil {
			return d, err
		}
		if !chk.Valid {
			why := "the policy document doesn't parse"
			if chk.Error != nil {
				why += ": " + chk.Error.Message
			}
			return d, kelso.New(problem.InvalidInput, why)
		}
		act, err := s.activePolicy(ctx)
		if err != nil {
			return d, err
		}
		if d.Lines, err = policyDiff(ctx, act.Document, chk.Document); err != nil {
			return d, err
		}
		d.Fields = nil
		if s.cfg.ChangeSetPolicy != nil {
			r, err := s.cfg.ChangeSetPolicy.DraftWidening(ctx, s.cfg.Workspace, src.Source)
			if err != nil {
				return d, err
			}
			d.Reasons, d.Loosens = r, len(r) > 0
			after, err := s.cfg.ChangeSetPolicy.DraftSettings(ctx, s.cfg.Workspace, src.Source)
			if err != nil {
				return d, err
			}
			if d.Fields, err = s.settingsChange(ctx, p, after); err != nil {
				return d, err
			}
		}
		d.Summary = d.Summary + ": " + linesChanged(d.Lines) + settingsWords(d.Fields)
	case changeset.KindPolicyActivate:
		n, err := strconv.Atoi(params["version"])
		if err != nil || n < 1 {
			return d, kelso.New(problem.InvalidInput, "version")
		}
		// The version replaces the whole active policy: the person sees what it changes against the active one,
		// line by line and, for the permission settings, in the settings page's words, as for a policy item.
		next, err := s.cfg.PolicyStore.Get(ctx, s.cfg.Workspace, n)
		if err != nil {
			return d, err
		}
		act, err := s.activePolicy(ctx)
		if err != nil {
			return d, err
		}
		if d.Lines, err = policyDiff(ctx, act.Document, next.Document); err != nil {
			return d, err
		}
		d.Fields = nil
		if s.cfg.ChangeSetPolicy != nil {
			r, err := s.cfg.ChangeSetPolicy.ActivationWidening(ctx, s.cfg.Workspace, n)
			if err != nil {
				return d, err
			}
			d.Reasons, d.Loosens = r, len(r) > 0
			after, err := s.cfg.ChangeSetPolicy.VersionSettings(ctx, s.cfg.Workspace, n)
			if err != nil {
				return d, err
			}
			if d.Fields, err = s.settingsChange(ctx, p, after); err != nil {
				return d, err
			}
		}
		if act.Version > 0 {
			d.Summary += " (replaces version " + strconv.Itoa(act.Version) + ")"
		}
		d.Summary += ": " + linesChanged(d.Lines) + settingsWords(d.Fields)
	case changeset.KindPermissions:
		if s.cfg.Permissions == nil {
			return d, unavailable("permission settings")
		}
		defs, err := s.cfg.Catalog.Ops(ctx, p)
		if err != nil {
			return d, err
		}
		cons := permissionConnections(defs)
		pv, err := s.cfg.Permissions.PreviewPermissions(ctx, s.cfg.Workspace, body, cons, "en")
		if err != nil {
			return d, err
		}
		// The request sends the whole document; the person confirms what it changes against the active settings,
		// the base the set is built on (a set whose base moved is refused as stale).
		cur, err := s.cfg.Permissions.Permissions(ctx, s.cfg.Workspace, cons, "en")
		if err != nil {
			return d, err
		}
		if d.Fields, err = changeset.FieldDiff(cur.Settings, pv.Settings, settingsNamer(cur, pv)); err != nil {
			return d, kelso.Wrap(problem.Internal, err, "")
		}
		d.Summary = "Permission settings: no change"
		if len(d.Fields) > 0 {
			d.Summary = strings.TrimPrefix(settingsWords(d.Fields), "; ")
		}
		d.Reasons = slices.Clone(pv.WideningReasons)
		for _, r := range pv.PersonalReasons {
			if !slices.Contains(d.Reasons, r) {
				d.Reasons = append(d.Reasons, r)
			}
		}
		d.Loosens = len(d.Reasons) > 0
	case changeset.KindConnectionCreate:
		// A new connection gives agents a new account to act on.
		d.Loosens = true
		d.Reasons = []string{d.Summary}
	case changeset.KindWorkspaceSettings:
		// A shared connection that may hold a person's token reads their direct messages and posts as them.
		if string(fields["shared_person_accounts"]) == "true" {
			d.Loosens = true
			d.Reasons = []string{"shared connections may hold a person's token"}
		}
	case changeset.KindBrokerGroup:
		// Below platform attestation, a broker's word about its host is all the group asks for.
		var a string
		if raw, has := fields["required_assurance"]; has && json.Unmarshal(raw, &a) == nil && a != "platform-attested" {
			d.Loosens = true
			d.Reasons = []string{d.Summary + ": brokers may join with assurance " + strconv.Quote(a)}
		}
	}
	d.Reasons = policy.WithPersonalNote(d.Reasons)
	return d, nil
}

// activePolicy is the active policy version; the zero version, with no source, before the first.
func (s *Server) activePolicy(ctx context.Context) (core.PolicyVersion, error) {
	act, err := s.cfg.PolicyStore.Active(ctx, s.cfg.Workspace)
	if kelso.CodeOf(err) == problem.NotFound {
		return core.PolicyVersion{}, nil
	}
	return act, err
}

// policyDiff is the line diff between two policy documents as the review page and the passkey dialog show it and the
// touch signs it: each document as changeset.PolicyText writes it, one field per line in one key order, so a change
// shows as the lines it changes whatever the author's layout (a policy written as one long line of JSON included)
// and whichever way the document was stored. No document (no active policy) is no lines. A request that ends stops
// the diff with its context's error.
func policyDiff(ctx context.Context, before, after json.RawMessage) ([]changeset.Line, error) {
	a, err := changeset.PolicyText(before)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	b, err := changeset.PolicyText(after)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return changeset.LineDiff(ctx, a, b)
}

// settingsChange is what making the permission settings after active changes against the active ones, field by
// field in the settings page's words (as a permissions item shows it); none without permission settings.
func (s *Server) settingsChange(ctx context.Context, p core.Principal, after json.RawMessage) ([]changeset.Field, error) {
	if s.cfg.Permissions == nil || after == nil {
		return nil, nil
	}
	var cons []core.PermissionConnection
	if s.cfg.Catalog != nil {
		defs, err := s.cfg.Catalog.Ops(ctx, p)
		if err != nil {
			return nil, err
		}
		cons = permissionConnections(defs)
	}
	cur, err := s.cfg.Permissions.Permissions(ctx, s.cfg.Workspace, cons, "en")
	if err != nil {
		return nil, err
	}
	f, err := changeset.FieldDiff(cur.Settings, after, settingsNamer(cur, core.PermissionsPreview{}))
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return f, nil
}

// settingsWords is "; Permission settings: " and each changed setting, or "" when none changes.
func settingsWords(fields []changeset.Field) string {
	if len(fields) == 0 {
		return ""
	}
	shown := make([]string, len(fields))
	for i, f := range fields {
		shown[i] = f.Name + ": " + f.Value
	}
	return "; Permission settings: " + strings.Join(shown, "; ")
}

// linesChanged counts a line diff's changes in words: "2 lines added, 1 removed".
func linesChanged(lines []changeset.Line) string {
	add, del := 0, 0
	for _, l := range lines {
		switch l.Op {
		case "+":
			add++
		case "-":
			del++
		}
	}
	count := func(k int) string {
		if k == 1 {
			return "1 line"
		}
		return strconv.Itoa(k) + " lines"
	}
	switch {
	case add > 0 && del > 0:
		return count(add) + " added, " + strconv.Itoa(del) + " removed"
	case add > 0:
		return count(add) + " added"
	case del > 0:
		return count(del) + " removed"
	}
	return "no line changes"
}

// shownFields renders an item's top-level fields, sorted by name, each as compact JSON.
func shownFields(fields map[string]json.RawMessage) []changeset.Field {
	names := make([]string, 0, len(fields))
	for k := range fields {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]changeset.Field, 0, len(names))
	for _, k := range names {
		v := string(fields[k])
		var str string
		if json.Unmarshal(fields[k], &str) == nil {
			v = str
		}
		out = append(out, changeset.Field{Name: k, Value: v})
	}
	return out
}

// activeETag is the active policy version's ETag ("" before the first version).
func (s *Server) activeETag(ctx context.Context) (string, error) {
	_, etag, err := s.activeNow(ctx)
	return etag, err
}

// activeVersion is the active policy version's number as text ("" before the first version).
func (s *Server) activeVersion(ctx context.Context) (string, error) {
	v, _, err := s.activeNow(ctx)
	return v, err
}

// activeNow is the active policy version's number and ETag, of one read (both "" before the first version).
func (s *Server) activeNow(ctx context.Context) (version, etag string, err error) {
	v, err := s.cfg.PolicyStore.Active(ctx, s.cfg.Workspace)
	if kelso.CodeOf(err) == problem.NotFound {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	return strconv.Itoa(v.Version), v.ETag, nil
}

// policyMoved reports whether another policy version than e is active (never when e is nil).
func (s *Server) policyMoved(ctx context.Context, e *core.PolicyExpected) (bool, error) {
	if e == nil {
		return false, nil
	}
	now, err := s.activeETag(ctx)
	return err == nil && now != e.ETag, err
}

// ConfirmChangeSet applies a set with the owner's one touch over its digest.
func (s *Server) ConfirmChangeSet(ctx context.Context, req gen.ConfirmChangeSetRequestObject) (gen.ConfirmChangeSetResponseObject, error) {
	cs, err := s.changeSets()
	if err != nil {
		return nil, err
	}
	p, err := personAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "digest")
	}
	v, err := s.visibleSet(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	// Checked before the touch is spent: a stale or changed set needs no passkey to refuse.
	if err := changeset.Claimable(v, req.Body.Digest, s.now()); err != nil {
		return nil, err
	}
	if active, err := s.activeETag(ctx); err != nil {
		return nil, err
	} else if active != v.Base {
		return nil, kelso.New(problem.ChangeSetStale, "the policy changed since the set was proposed; propose it again")
	}
	// The whole set, not only the item: a later one refused while the set is applied would leave the earlier ones made.
	for _, it := range v.Items {
		if route, params, ok := s.routeOf(it.Method, it.Path); ok && heldIDs(route, params, it.Body) != nil {
			return nil, kelso.New(problem.Conflict, fmt.Sprintf("item %d %s; nothing was changed", it.Index+1, heldName))
		}
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	before, err := s.activeVersion(ctx)
	if err != nil {
		return nil, err
	}
	if v, err = cs.Claim(ctx, s.cfg.Workspace, req.Id, req.Body.Digest, p.ID, before); err != nil {
		return nil, err
	}
	// The set is applied to its end once claimed, whether or not the confirmer stays connected: a dropped request
	// would otherwise fail a later item's recheck after earlier items were applied. No item starts after the apply
	// timeout; the last one gets a little longer to end.
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cs.ApplyTimeout()+audit.DetachedTimeout)
	defer cancel()
	out, err := s.applySet(actx, cs, p, v)
	if err != nil {
		return nil, err
	}
	return gen.ConfirmChangeSet200JSONResponse(out), nil
}

// applySet applies a claimed set's items in order as p, stopping at the first that fails.
func (s *Server) applySet(ctx context.Context, cs *changeset.Service, p core.Principal, v changeset.View) (gen.ChangeSetApplied, error) {
	var out gen.ChangeSetApplied
	before, err := s.activeVersion(ctx)
	if err != nil {
		return out, err
	}
	// Each policy write is made over the version the set was reviewed on (its base), then over the one the set's own
	// previous item left: a policy changed beside the set, after the confirm's check, fails the item (conflict)
	// instead of being overwritten by a diff the person reviewed against another version.
	expected := &core.PolicyExpected{ETag: v.Base}
	actx := core.WithAdminVia(ctx, core.AdminVia{ChangeSet: v.ID, Agent: core.PrincipalID(v.ProposedBy.Principal)})
	actx = core.WithNewConnections(actx, newConnections(v.Items))
	var follow []changeset.FollowUp
	var joins []joinToken
	status := changeset.StatusApplied
	failedAt := -1
	// The permission settings as the set's permissions item was shown against them: read before any item runs, at
	// the base the confirm checked.
	baseSettings, err := s.settingsNow(ctx)
	if err != nil {
		return out, err
	}
	// No item starts once the apply timeout has passed since the set was confirmed: past it, the sweep reports a set
	// still confirmed as interrupted, and applying never goes on behind that report.
	deadline := s.now().Add(cs.ApplyTimeout())
	if v.DecidedAt != nil {
		deadline = v.DecidedAt.Add(cs.ApplyTimeout())
	}
	// The items' work (each recheck and request) is bounded by the same timeout; the set's own records are written
	// after it on ctx, so a set past it is still finished, never left confirmed.
	ictx, cancel := context.WithTimeout(core.WithPolicyExpected(actx, expected), deadline.Sub(cs.Now()))
	defer cancel()
	skip := changeset.ItemResult{Status: changeset.ItemSkipped}
	for _, it := range v.Items {
		if failedAt < 0 && !cs.Now().Before(deadline) {
			status, failedAt = changeset.StatusFailed, it.Index
			skip.Detail = "not applied: the set reached its apply timeout before this change; propose it again"
		}
		if failedAt >= 0 {
			if err := cs.SetApplyingItem(ctx, s.cfg.Workspace, v.ID, it.Index, skip); errors.Is(err, changeset.ErrApplyEnded) {
				return s.appliedSet(ctx, cs, v.ID, joins)
			} else if err != nil {
				return out, err
			}
			continue
		}
		res, extra := s.applyItem(ictx, p, it, expected.ETag, v.Base, baseSettings)
		if extra.token != "" {
			g := extra.group
			joins = append(joins, joinToken{Group: &g, Index: it.Index, Token: extra.token})
		}
		if err := cs.SetApplyingItem(ctx, s.cfg.Workspace, v.ID, it.Index, res); errors.Is(err, changeset.ErrApplyEnded) {
			// The sweep reported the set interrupted while this item ran: its report (this item failed as maybe made,
			// the rest skipped, one audit entry) stands; this item's result is only logged.
			s.cfg.Log.ErrorContext(ctx, "change set: an item ended after the set was reported interrupted", "change_set", v.ID,
				"index", it.Index, "status", res.Status, "problem", res.Problem, "ref", res.Ref)
			return s.appliedSet(ctx, cs, v.ID, joins)
		} else if err != nil {
			return out, err
		}
		if res.Status != changeset.ItemApplied {
			status, failedAt = changeset.StatusFailed, it.Index
			continue
		}
		if extra.follow != nil {
			follow = append(follow, *extra.follow)
		}
	}
	// The version the set itself left (the one it found, when it changed none), not the active one: the undo rolls back from
	// this one only, so a change made beside the set or after it stays.
	after := before
	if expected.Version > 0 {
		after = strconv.Itoa(expected.Version)
	}
	if follow == nil {
		follow = []changeset.FollowUp{}
	}
	// A set the sweep reported interrupted meanwhile keeps the sweep's report and its one audit entry.
	if err := cs.Finish(ctx, s.cfg.Workspace, v.ID, status, p.ID, before, after, follow, "change_set.applied",
		map[string]any{"failed_at": failedAt}); err != nil && !errors.Is(err, changeset.ErrApplyEnded) {
		return out, err
	}
	return s.appliedSet(ctx, cs, v.ID, joins)
}

// joinToken is a join token an applied item made, shown once in the confirm's answer.
type joinToken struct {
	Group *string `json:"group,omitempty"`
	Index int     `json:"index"`
	Token string  `json:"token"`
}

// appliedSet answers the confirm: the set as it ended, and the join tokens its items made.
func (s *Server) appliedSet(ctx context.Context, cs *changeset.Service, id string, joins []joinToken) (gen.ChangeSetApplied, error) {
	var out gen.ChangeSetApplied
	nv, err := cs.Get(ctx, s.cfg.Workspace, id)
	if err != nil {
		return out, err
	}
	if out.ChangeSet, err = s.genChangeSet(ctx, nv); err != nil {
		return out, err
	}
	if len(joins) > 0 {
		b, _ := json.Marshal(joins)
		if err := json.Unmarshal(b, &out.JoinTokens); err != nil {
			return out, kelso.Wrap(problem.Internal, err, "")
		}
	}
	return out, nil
}

// diffTimeout is how long working out one item's diff may take (changeset.Config.DiffTimeout).
func (s *Server) diffTimeout() time.Duration {
	if s.cfg.ChangeSets != nil {
		return s.cfg.ChangeSets.DiffTimeout()
	}
	return changeset.DefaultDiffTimeout
}

// itemExtra is what applying an item hands back beyond its result: a follow-up, a join token shown once.
type itemExtra struct {
	follow *changeset.FollowUp
	token  string
	group  string
}

// applyItem replays one item through the API's handlers as p. A policy item stores the version and then activates
// it (an agent can't know the number a version will get). Routes are matched again: an item off the allowlist
// never runs, whatever was stored.
func (s *Server) applyItem(ctx context.Context, p core.Principal, it changeset.Item, expect, base string,
	baseSettings json.RawMessage) (changeset.ItemResult, itemExtra) {
	var extra itemExtra
	fail := func(status int, body []byte) changeset.ItemResult {
		c, d := replayProblem(status, body)
		return changeset.ItemResult{Status: changeset.ItemFailed, Problem: string(c), Detail: d}
	}
	route, params, ok := s.routeOf(it.Method, it.Path)
	e, allowed := changeset.Allowed(route)
	if !ok || !allowed || route != it.Route {
		return changeset.ItemResult{Status: changeset.ItemFailed, Problem: string(problem.ChangeSetNotAllowed),
			Detail: "not on the allowlist"}, extra
	}
	if err := heldIDs(route, params, it.Body); err != nil { // kept by a gateway that still took names
		return changeset.ItemResult{Status: changeset.ItemFailed, Problem: string(kelso.CodeOf(err)),
			Detail: "it " + heldName}, extra
	}
	if err := s.stillAsShown(ctx, p, e, params, it, expect, base, baseSettings); err != nil {
		c, d := kelso.CodeOf(err), err.Error()
		var ke *kelso.Error
		if errors.As(err, &ke) {
			d = ke.Detail
		}
		return changeset.ItemResult{Status: changeset.ItemFailed, Problem: string(c), Detail: d}, extra
	}
	ifMatch := ""
	if e.IfMatch {
		if ifMatch = expect; ifMatch == "" && e.Kind == changeset.KindPermissions {
			ifMatch = core.NoPolicyETag // the settings were shown against the defaults: they apply only while those hold
		}
	}
	prior := ""
	if e.Undo == changeset.UndoRenameBack {
		var err error
		if prior, err = s.connectionLabel(ctx, p, params["connection"]); err != nil {
			c, d := kelso.CodeOf(err), err.Error()
			return changeset.ItemResult{Status: changeset.ItemFailed, Problem: string(c), Detail: d}, extra
		}
	}
	// The one touch over the set covers what it listed, for the person's own personal connections too.
	ctx = core.WithOwnerTouch(ctx, it.Diff.Reasons)
	send, created, err := SentBody(it)
	if err != nil {
		return changeset.ItemResult{Status: changeset.ItemFailed, Problem: string(problem.Internal)}, extra
	}
	ctx = core.WithCreatedID(ctx, created)
	status, body := s.replayItem(ctx, p, it.Method, it.Path, send, ifMatch)
	if status == http.StatusAccepted {
		return heldItem(body, ""), extra
	}
	if status >= 300 {
		return fail(status, body), extra
	}
	ref := refOf(e.Kind, body)
	switch e.Kind {
	case changeset.KindPolicy:
		st, b := s.replayItem(ctx, p, http.MethodPost, "/v1/admin/policies/"+ref+"/activate", nil, expect)
		if st == http.StatusAccepted {
			return heldItem(b, ref), extra
		}
		if st >= 300 {
			return fail(st, b), extra
		}
	case changeset.KindConnectionCreate:
		var c struct {
			Label string `json:"label"`
		}
		_ = json.Unmarshal(body, &c)
		extra.follow = &changeset.FollowUp{Kind: "connect", Summary: "Finish connecting " + c.Label +
			": sign in or enter its credential in your browser", Connection: ref}
	case changeset.KindJoinToken:
		var j struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(body, &j)
		extra.token, extra.group = j.Token, params["group"]
		extra.follow = &changeset.FollowUp{Kind: "broker_host", Summary: "Run the join command on the broker's host, then approve the broker",
			Group: params["group"]}
	}
	return changeset.ItemResult{Status: changeset.ItemApplied, Ref: ref, Prior: prior}, extra
}

// heldItem is the result of an item whose replay answered 202: held for a second owner or admin under the two-person
// rule, so not applied. It is recorded as failed, naming the approval, and the set stops there as after any failed item
// (the items after it build on the policy it would leave); approved, the change runs then, as the approval's own.
func heldItem(body []byte, ref string) changeset.ItemResult {
	return changeset.ItemResult{Status: changeset.ItemFailed, Problem: string(problem.Conflict), Ref: ref,
		Detail: changeset.HeldPrefix + heldID(body) + ": a second owner or admin decides it, and it is made once " +
			"approved; the set stops here"}
}

// heldApprovalID is the approval that body, a 2xx answer of an allowlisted route, asks for: the two-person rule held the change.
// "" for a change that was made: none of them makes an approval.
func heldApprovalID(body []byte) string {
	if id := heldID(body); strings.HasPrefix(id, string(ids.PrefixApproval)) {
		return id
	}
	return ""
}

// heldID is the approval id of a 202 answer's body (an Approval).
func heldID(body []byte) string {
	var a struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(body, &a)
	return a.ID
}

// connectionLabel reads a connection's label as p, through the API's own router: what a rename replaces, for its
// undo.
func (s *Server) connectionLabel(ctx context.Context, p core.Principal, ref string) (string, error) {
	st, b := s.replayItem(ctx, p, http.MethodGet, "/v1/connections/"+url.PathEscape(ref), nil, "")
	if st >= 300 {
		c, d := replayProblem(st, b)
		return "", kelso.New(c, "reading the connection before its rename: "+d)
	}
	var c struct {
		Label string `json:"label"`
	}
	if json.Unmarshal(b, &c) != nil || c.Label == "" {
		return "", kelso.New(problem.Internal, "reading the connection before its rename")
	}
	return c.Label, nil
}

// refOf is what an item made or changed, from its response: a policy version's number, a connection's or a join
// token's id.
func refOf(kind string, body []byte) string {
	var r struct {
		ID      string `json:"id"`
		Version int    `json:"version"`
	}
	_ = json.Unmarshal(body, &r)
	switch kind {
	case changeset.KindPolicy, changeset.KindPolicyActivate, changeset.KindPermissions:
		if r.Version > 0 {
			return strconv.Itoa(r.Version)
		}
		return ""
	}
	return r.ID
}

// replayProblem reads a problem response's code and detail.
func replayProblem(status int, body []byte) (problem.Code, string) {
	var pr struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
	}
	if json.Unmarshal(body, &pr) != nil || pr.Code == "" {
		return problem.Internal, http.StatusText(status)
	}
	return problem.Code(pr.Code), pr.Detail
}

// replayItem serves one request through the API's own router as p, elevated: authentication is p, and the step-up a
// handler asks for is the one the owner already gave (the touch over the set, or over the mode). It answers the
// status and body.
func (s *Server) replayItem(ctx context.Context, p core.Principal, method, path string, body json.RawMessage, ifMatch string) (int, []byte) {
	var rd *bytes.Reader
	if len(body) > 0 {
		rd = bytes.NewReader(body)
	} else {
		rd = bytes.NewReader(nil)
	}
	r, err := http.NewRequestWithContext(withElevated(ctx, p), method, s.cfg.PublicOrigin+path, rd) // #nosec G704 -- served by the API's own router in process, never sent
	if err != nil {
		return http.StatusInternalServerError, nil
	}
	r.RemoteAddr = "127.0.0.1:0"
	if len(body) > 0 {
		r.Header.Set("Content-Type", "application/json")
	}
	if ifMatch != "" {
		r.Header.Set("If-Match", ifMatch)
	}
	w := &recorder{header: http.Header{}}
	s.capture(s.mux).ServeHTTP(w, r)
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.status, w.body.Bytes()
}

// recorder is the response writer of a replayed request.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *recorder) Header() http.Header { return w.header }
func (w *recorder) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}
func (w *recorder) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(b)
}

// policyBefore is what an undo's policy rollback goes back to: the version before the set, or, when the set wrote the
// workspace's first one, the source of the defaults the workspace had until then. Zero when there is nothing to roll back.
type policyBefore struct{ version, defaults string }

func (b policyBefore) name() string {
	if b.defaults != "" {
		return "the default settings"
	}
	return "version " + b.version
}

// policyBeforeSet is the rollback of v's policy items, now being the active version.
func (s *Server) policyBeforeSet(v changeset.View, now string) (policyBefore, error) {
	if v.PolicyBefore != "" || now == "" {
		return policyBefore{version: v.PolicyBefore}, nil
	}
	if v.PolicyAfter == "" { // which version the set left wasn't recorded: the active one may be somebody else's
		return policyBefore{}, kelso.New(problem.ChangeSetStale, "it isn't recorded which policy the set left; change it by hand")
	}
	if s.cfg.ChangeSetPolicy == nil {
		return policyBefore{}, kelso.New(problem.Conflict, "the set wrote the workspace's first policy, and this gateway can't "+
			"write the defaults back: nothing was undone; change the permission settings by hand")
	}
	src, err := s.cfg.ChangeSetPolicy.DefaultSource()
	return policyBefore{defaults: src}, err
}

// rollbackNotHeld refuses an undo whose policy rollback (activating version before again) the two-person rule would
// hold, before anything is undone: the rollback runs last, after the other undos, so a held one left the set partly
// undone. The undo is all or nothing; such a set is rolled back by hand, the policy's activation approved by a second
// owner or admin. A rollback held all the same (the rule turned on since this check) still answers conflict below, with
// the earlier items undone.
func (s *Server) rollbackNotHeld(ctx context.Context, before policyBefore) error {
	if s.cfg.TwoPerson == nil || s.cfg.ChangeSetPolicy == nil {
		return nil
	}
	t, err := s.cfg.TwoPerson.Settings(ctx, s.cfg.Workspace)
	if err != nil || !t.Holding() {
		return err
	}
	var reasons []string
	if before.defaults != "" {
		reasons, err = s.cfg.ChangeSetPolicy.DraftWidening(ctx, s.cfg.Workspace, before.defaults)
	} else {
		n, aerr := strconv.Atoi(before.version)
		if aerr != nil {
			return kelso.Wrap(problem.Internal, aerr, "the policy version before the set")
		}
		reasons, err = s.cfg.ChangeSetPolicy.ActivationWidening(ctx, s.cfg.Workspace, n)
	}
	if err != nil || len(reasons) == 0 {
		return err
	}
	return kelso.New(problem.Conflict, "rolling the policy back to "+before.name()+" loosens it, so the two-person rule "+
		"would hold it for a second owner or admin: nothing was undone; roll the set back by hand")
}

// withPolicyItems widens a choice of items to undo with every applied policy item of v when it holds one of them: a
// policy undo activates the version before the set again, which undoes every policy item, so each is undone with it and
// shown so. An empty choice (every item) stays empty.
func withPolicyItems(v changeset.View, only []int) []int {
	if len(only) == 0 {
		return only
	}
	policy := slices.ContainsFunc(only, func(k int) bool {
		return k >= 0 && k < len(v.Items) && v.Items[k].MovesPolicy()
	})
	if !policy {
		return only
	}
	out := slices.Clone(only)
	for _, it := range v.Items {
		if it.MovesPolicy() && it.Status == changeset.ItemApplied && !slices.Contains(out, it.Index) {
			out = append(out, it.Index)
		}
	}
	return out
}

// DenyChangeSet denies a proposed set (no touch, as denying an approval).
func (s *Server) DenyChangeSet(ctx context.Context, req gen.DenyChangeSetRequestObject) (gen.DenyChangeSetResponseObject, error) {
	cs, err := s.changeSets()
	if err != nil {
		return nil, err
	}
	p, err := personAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := s.visibleSet(ctx, req.Id); err != nil {
		return nil, err
	}
	v, err := cs.Deny(ctx, s.cfg.Workspace, req.Id, p.ID)
	if err != nil {
		return nil, err
	}
	g, err := s.genChangeSet(ctx, v)
	return gen.DenyChangeSet200JSONResponse(g), err
}

// NarrowChangeSet keeps some items of a proposed set as a new set to confirm.
func (s *Server) NarrowChangeSet(ctx context.Context, req gen.NarrowChangeSetRequestObject) (gen.NarrowChangeSetResponseObject, error) {
	cs, err := s.changeSets()
	if err != nil {
		return nil, err
	}
	p, err := personAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "keep")
	}
	if _, err := s.visibleSet(ctx, req.Id); err != nil {
		return nil, err
	}
	v, err := cs.Narrow(ctx, s.cfg.Workspace, req.Id, req.Body.Keep, p.ID, setSummary)
	if err != nil {
		return nil, err
	}
	g, err := s.genChangeSet(ctx, v)
	return gen.NarrowChangeSet201JSONResponse(g), err
}

// wayBack says how to undo v by hand where Undo all can't go back over the policy.
func wayBack(v changeset.View) string {
	set := "the set"
	if v.Kind == changeset.KindSetupMode {
		set = "setup mode"
	}
	policy := "Before " + set + " the default settings applied: choose Balanced on the Permissions page or with " +
		"kelso permissions set --shortcut trusted-writes, and remove the rules and connection settings that " + set + " added"
	if n := v.PolicyBefore; n != "" {
		policy = "Before " + set + " policy version " + n + " was active: activate it on the Policy page or with kelso policy activate " + n +
			", which also takes back what was changed in the policy since"
	}
	return policy + ". The other changes can be undone one by one: kelso admin change-sets undo " + v.ID + " --item N, as numbered on the page"
}

// UndoChangeSet undoes the applied items of a set, or of an ended setup mode, with a touch.
func (s *Server) UndoChangeSet(ctx context.Context, req gen.UndoChangeSetRequestObject) (gen.UndoChangeSetResponseObject, error) {
	cs, err := s.changeSets()
	if err != nil {
		return nil, err
	}
	p, err := personAdmin(ctx)
	if err != nil {
		return nil, err
	}
	v, err := s.visibleSet(ctx, req.Id)
	if err != nil {
		return nil, err
	}
	switch v.Status {
	case changeset.StatusApplied, changeset.StatusFailed, changeset.StatusEnded:
	case changeset.StatusOpen:
		return nil, kelso.New(problem.Conflict, "end the setup mode first")
	default:
		return nil, kelso.New(problem.Conflict, "the change set is "+v.Status+": nothing to undo")
	}
	var only []int
	if req.Body != nil && req.Body.Items != nil {
		only = *req.Body.Items
	}
	only = withPolicyItems(v, only)
	items, err := changeset.Reversed(v, only)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, kelso.New(problem.Conflict, "nothing to undo: Undo all covers none of these changes. The text of each one says how it stands")
	}
	policy := v.MovedPolicy() && slices.ContainsFunc(items, changeset.Item.MovesPolicy)
	var before policyBefore
	var expected *core.PolicyExpected
	if policy {
		now, etag, err := s.activeNow(ctx)
		if err != nil {
			return nil, err
		}
		expected = &core.PolicyExpected{ETag: etag}
		if v.PolicyAfter != "" && now != v.PolicyAfter {
			return nil, kelso.New(problem.ChangeSetStale, "nothing was undone: the policy changed since. "+wayBack(v))
		}
		if v.PolicyGap { // nobody could say yes to it by name
			return nil, kelso.New(problem.ChangeSetStale, "nothing was undone: the record of the policy changes has a gap, so it "+
				"can't be said what else the undo would take back. "+wayBack(v))
		}
		if len(v.PolicyByOthers) > 0 && (req.Body == nil || req.Body.UndoOthers == nil || !*req.Body.UndoOthers) {
			return nil, kelso.New(problem.ChangeSetStale, "nothing was undone: the policy was also changed outside setup mode, and the "+
				"undo goes back to the policy from before it: "+othersPolicy(v.PolicyByOthers, p)+". To undo that too, ask for it (undo_others)")
		}
		if before, err = s.policyBeforeSet(v, now); err != nil {
			return nil, err
		}
	}
	for _, it := range items {
		if it.Undo == changeset.UndoRenameBack && it.Prior == "" {
			return nil, kelso.New(problem.Conflict, "item "+strconv.Itoa(it.Index+1)+": its label before the rename is not known; rename it back by hand")
		}
	}
	if before != (policyBefore{}) {
		if err := s.rollbackNotHeld(ctx, before); err != nil {
			return nil, err
		}
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	// Checked again now, as the touch takes its time, so that nothing is undone when the policy has changed meanwhile. A
	// change that comes later still is refused by the step that would write over it.
	if moved, err := s.policyMoved(ctx, expected); err != nil {
		return nil, err
	} else if moved {
		return nil, kelso.New(problem.ChangeSetStale, "the policy changed while the undo was being confirmed: nothing was undone; look at it again")
	}
	// The undo is the person's own act: its audit entries name the set it undoes, never the agent that proposed it.
	uctx := core.WithOwnerUndo(core.WithAdminVia(ctx, core.AdminVia{ChangeSet: v.ID}))
	if expected != nil {
		uctx = core.WithPolicyExpected(uctx, expected)
	}
	// failed is a step's refusal: when the policy is no longer the one the undo builds on, that is what the person is told.
	failed := func(st int, b []byte, what string) error {
		if moved, err := s.policyMoved(ctx, expected); err == nil && moved {
			return kelso.New(problem.ChangeSetStale, "the policy changed while the set was being undone, so the undo stopped and "+
				"kept that change: only what is marked undone was undone; undo the rest by hand")
		}
		c, d := replayProblem(st, b)
		return kelso.New(c, what+": "+d)
	}
	var undone []int
	mark := func(it changeset.Item) error {
		if err := cs.SetItem(ctx, s.cfg.Workspace, v.ID, it.Index, changeset.ItemResult{Status: changeset.ItemUndone, Ref: it.Ref}); err != nil {
			return err
		}
		undone = append(undone, it.Index)
		return nil
	}
	// Newest first, every undo but the policy's; then the policy rollback, last. Each undo only
	// narrows or restores what was there before the set: a failure stops here, with the rollback not made.
	var policyItems []changeset.Item
	for _, it := range items {
		switch it.Undo {
		case changeset.UndoPolicy:
			policyItems = append(policyItems, it)
			continue
		case changeset.UndoRenameBack:
			if it.Ref == "" {
				continue // never recorded as made (a setup mode's pending change): left for the person
			}
			st, b := s.replayItem(uctx, p, http.MethodPost, "/v1/admin/connections/"+url.PathEscape(it.Ref)+"/rename",
				json.RawMessage(`{"label":`+strconv.Quote(it.Prior)+`}`), "")
			if st >= 300 {
				return nil, failed(st, b, "renaming "+it.Ref+" back to "+strconv.Quote(it.Prior))
			}
		case changeset.UndoDisableConnection:
			if it.Ref == "" {
				continue
			}
			st, b := s.replayItem(uctx, p, http.MethodPost, "/v1/admin/connections/"+url.PathEscape(it.Ref)+"/disable", nil, "")
			if st >= 300 {
				c, d := replayProblem(st, b)
				return nil, kelso.New(c, "disabling "+it.Ref+": "+d)
			}
		case changeset.UndoRevokeJoinToken:
			if it.Ref == "" {
				continue
			}
			if err := cs.RevokeJoinToken(uctx, s.cfg.Workspace, it.Ref); err != nil {
				return nil, err
			}
		default:
			continue // manual: listed for the person, left as it is
		}
		if err := mark(it); err != nil {
			return nil, err
		}
	}
	if len(policyItems) > 0 {
		if before.defaults != "" {
			dv, err := s.cfg.PolicyStore.Create(uctx, s.cfg.Workspace, p.ID, before.defaults)
			if err != nil {
				return nil, err
			}
			before.version = strconv.Itoa(dv.Version)
		}
		if before.version != "" {
			st, b := s.replayItem(uctx, p, http.MethodPost, "/v1/admin/policies/"+before.version+"/activate", nil, expected.ETag)
			if st == http.StatusAccepted {
				// A rollback that widens, held under the two-person rule: nothing is rolled back yet, so the policy
				// items stay applied; approved, the rollback runs as the approval's own.
				return nil, kelso.New(problem.Conflict, "rolling the policy back is held for approval "+heldID(b)+
					": a second owner or admin decides it; the set's policy items stay applied until then")
			}
			if st >= 300 {
				return nil, failed(st, b, "rolling the policy back")
			}
		}
		for _, it := range policyItems {
			if err := mark(it); err != nil {
				return nil, err
			}
		}
	}
	if err := cs.FinishUndo(ctx, s.cfg.Workspace, v.ID, p.ID, undone); err != nil {
		return nil, err
	}
	nv, err := cs.Get(ctx, s.cfg.Workspace, v.ID)
	if err != nil {
		return nil, err
	}
	g, err := s.genChangeSet(ctx, nv)
	return gen.UndoChangeSet200JSONResponse(g), err
}
