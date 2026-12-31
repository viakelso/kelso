package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// The permission settings' admin API (30 API): read them resolved per connection, replace them as a new active
// version (a loosening needs a step-up), and preview a draft. The settings are the policy document's permissions
// section; everything else in the document is kept as the active version has it.

var _ core.PermissionSettings = (*Store)(nil)

// ShortcutCustom is what the view says for settings that match no shortcut.
const ShortcutCustom = "custom"

// maxPermissionsBody bounds a settings document (the overrides of every connection).
const maxPermissionsBody = 1 << 20

// decodePermissions reads a permissions section sent as JSON, strictly.
func decodePermissions(b json.RawMessage) (*Permissions, error) {
	if len(b) == 0 || len(b) > maxPermissionsBody {
		return nil, kelso.New(problem.InvalidInput, "settings: a permissions object")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p Permissions
	if err := dec.Decode(&p); err != nil {
		return nil, kelso.Wrap(problem.InvalidInput, err, "settings: "+jsonErr(err))
	}
	if dec.More() {
		return nil, kelso.New(problem.InvalidInput, "settings: one JSON object")
	}
	return &p, nil
}

// jsonErr is a decoding error without echoing the input.
func jsonErr(err error) string {
	var ute *json.UnmarshalTypeError
	switch {
	case errors.As(err, &ute):
		return "wrong type at " + ute.Field
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		return strings.TrimPrefix(err.Error(), "json: ")
	}
	return "invalid JSON"
}

// opCategoriesOf indexes the current categories of each connection's ops (label, op id).
func opCategoriesOf(cons []core.PermissionConnection) OpIndex {
	out := OpIndex{}
	for _, c := range cons {
		m := map[string]OpCategories{}
		for _, d := range c.Ops {
			m[d.Op.ID] = OpCategories{Own: d.Op.Categories()}
		}
		out[entryKey(c.Connection)] = m
	}
	return out
}

// fillOverrideCategories records the op's current categories on an allow or ask override sent without them: the
// override holds for the op as it is now (30 Advanced settings). An op the connection's connector doesn't have
// stays without, and the document check refuses it.
func fillOverrideCategories(p *Permissions, cats OpIndex) {
	for label, s := range p.Services {
		for id, o := range s.Ops {
			if len(o.Categories) > 0 || o.Permission == core.OutcomeDeny {
				continue
			}
			if c, ok := cats[label][id]; ok {
				o.Categories = slices.Clone(c.Own)
				s.Ops[id] = o
			}
		}
	}
}

// withPermissions returns the active document with its permissions section replaced by settings, written out.
// ix is the ops' categories now (opIndex with the caller's connections), own the connectors' own locks (ownLocksOf).
func (s *Store) withPermissions(wsp core.WorkspaceID, prev *Document, settings json.RawMessage,
	ix OpIndex, own []connectorLocks) (*Document, *Policy, []byte, error) {
	perms, err := decodePermissions(settings)
	if err != nil {
		return nil, nil, nil, err
	}
	fillOverrideCategories(perms, ix)
	doc, err := cloneDocument(prev)
	if err != nil {
		return nil, nil, nil, err
	}
	doc.Permissions = perms
	ndoc, p, src, err := regenerate(doc, s.loading(wsp, 0)...)
	if err != nil {
		return nil, nil, nil, invalid(err)
	}
	if prev != nil && len(own) > 0 { // by the settings written out, so that a shortcut's word counts
		followSensitive(prev, ndoc, own)
		if ndoc, p, src, err = regenerate(ndoc, s.loading(wsp, 0)...); err != nil {
			return nil, nil, nil, invalid(err)
		}
	}
	return ndoc, p, src, nil
}

// activeState reads the active version and its document in one transaction, so the ETag and the settings shown are
// the same version's. Before the first version (a fresh workspace: the first settings or the first connection writes it)
// it gives version 0, core.NoPolicyETag and an empty document, whose settings are the defaults.
func (s *Store) activeState(ctx context.Context, wsp core.WorkspaceID) (core.PolicyVersion, *Document, error) {
	var v core.PolicyVersion
	var doc *Document
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		row, found, err := activeRow(ctx, q, wsp)
		if err != nil || !found {
			return err
		}
		p, err := s.compiled(row)
		if err != nil {
			return err
		}
		doc = p.Document()
		v, err = s.view(row, &row, nil) // the active version: no widening to judge
		return err
	})
	if err != nil {
		return core.PolicyVersion{}, nil, err
	}
	if doc == nil {
		if doc, err = cloneDocument(nil); err != nil {
			return core.PolicyVersion{}, nil, err
		}
		v.ETag = core.NoPolicyETag
	}
	return v, doc, nil
}

// documentPermissions is doc's permissions section, the defaults when it has none.
func documentPermissions(doc *Document) *Permissions {
	if doc.Permissions == nil {
		return defaultPermissions()
	}
	return doc.Permissions
}

// DefaultSource is the policy a workspace without a version behaves as, written out: the default settings, and no
// connection. Undoing the change set that wrote the first version activates it, as there is no version to go back to.
func (s *Store) DefaultSource() (string, error) {
	doc, err := cloneDocument(nil)
	if err != nil {
		return "", err
	}
	doc.Permissions = defaultPermissions()
	_, _, src, err := regenerate(doc, s.opts...)
	if err != nil {
		return "", kelso.Wrap(problem.Internal, err, "")
	}
	return string(src), nil
}

// DraftSettings is the permission settings document storing and activating source would make active, as Permissions
// shows them (for a change set: a permissions item after a version replaces that version's settings). A draft that
// doesn't parse is invalid_input.
func (s *Store) DraftSettings(ctx context.Context, wsp core.WorkspaceID, source string) (json.RawMessage, error) {
	_, doc, _, err := s.parseSource(ctx, wsp, source)
	if err != nil {
		return nil, invalid(err)
	}
	return settingsJSON(doc)
}

// VersionSettings is the permission settings document of stored version, as Permissions shows them once it is active.
func (s *Store) VersionSettings(ctx context.Context, wsp core.WorkspaceID, version int) (json.RawMessage, error) {
	var doc *Document
	if err := s.tx(ctx, wsp, func(q *store.Queries) error {
		row, err := byNumber(ctx, q, wsp, version)
		if err != nil {
			return err
		}
		p, err := s.compiled(row)
		if err != nil {
			return err
		}
		doc = p.Document()
		return nil
	}); err != nil {
		return nil, err
	}
	return settingsJSON(doc)
}

func settingsJSON(doc *Document) (json.RawMessage, error) {
	raw, err := json.Marshal(documentPermissions(doc))
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return raw, nil
}

// Permissions implements core.PermissionSettings.
func (s *Store) Permissions(ctx context.Context, wsp core.WorkspaceID, cons []core.PermissionConnection, locale string) (core.PermissionsView, error) {
	v, doc, err := s.activeState(ctx, wsp)
	if err != nil {
		return core.PermissionsView{}, err
	}
	return permissionsView(v, doc, cons, locale)
}

// PutPermissions implements core.PermissionSettings.
func (s *Store) PutPermissions(ctx context.Context, wsp core.WorkspaceID, by core.PrincipalID, settings json.RawMessage,
	cons []core.PermissionConnection, ifMatch string, stepUp bool, locale string) (core.PermissionsView, error) {
	if ifMatch == "" {
		return core.PermissionsView{}, kelso.New(problem.InvalidInput, "If-Match: the ETag of the active policy version the settings were read from")
	}
	// The ops as the gateway knows them, with those the caller sees (cons).
	ix, err := s.opIndex(ctx, wsp)
	if err != nil {
		return core.PermissionsView{}, err
	}
	ix = ix.with(s.withCovered(opCategoriesOf(cons)))
	own, err := s.ownLocksOf(ctx, wsp)
	if err != nil {
		return core.PermissionsView{}, err
	}
	var ndoc *Document
	var reasons []string
	var changed bool
	var before, after json.RawMessage
	v, err := s.insertWith(ctx, wsp, by, true, "policy.created", insertOpts{
		ifMatch:      ifMatch,
		fromDefaults: true,
		within: func(q *store.Queries, v core.PolicyVersion) error {
			if !changed {
				return nil
			}
			return s.appendAudit(ctx, q, wsp, "permissions.changed", by, map[string]any{
				"version": v.Version, "old": before, "new": after, "widening": len(reasons) > 0,
				"widening_reasons": reasons, "step_up": stepUp,
			})
		},
	}, func(prev *Document) (*Document, *Policy, string, bool, error) {
		d, p, src, err := s.withPermissions(wsp, prev, settings, ix, own)
		if err != nil {
			return nil, nil, "", false, err
		}
		reasons = wideningReasons(prev, d, ix)
		if len(reasons) > 0 && !stepUp {
			return nil, nil, "", false, kelso.New(problem.StepUpRequired,
				"loosening the permission settings needs a passkey step-up over this request: "+strings.Join(reasons, "; "))
		}
		if before, err = json.Marshal(documentPermissions(prev)); err != nil {
			return nil, nil, "", false, kelso.Wrap(problem.Internal, err, "")
		}
		if after, err = json.Marshal(d.Permissions); err != nil {
			return nil, nil, "", false, kelso.Wrap(problem.Internal, err, "")
		}
		// The first version is written even when it holds the defaults: from then on they are the workspace's choice.
		changed = ifMatch == core.NoPolicyETag || !bytes.Equal(before, after)
		ndoc = d
		return d, p, string(src), !changed, nil
	})
	if err != nil {
		return core.PermissionsView{}, err
	}
	if !changed {
		reasons = nil // nothing changed: the active version stays (skip)
	}
	out, err := permissionsView(v, ndoc, cons, locale)
	if err != nil {
		return out, err
	}
	widening := len(reasons) > 0
	out.Changed, out.Widening, out.WideningReasons, out.KeepsSettings = &changed, &widening, reasons, v.KeepsSettings
	return out, nil
}

// PreviewPermissions implements core.PermissionSettings.
func (s *Store) PreviewPermissions(ctx context.Context, wsp core.WorkspaceID, settings json.RawMessage,
	cons []core.PermissionConnection, locale string) (core.PermissionsPreview, error) {
	ix, err := s.opIndex(ctx, wsp)
	if err != nil {
		return core.PermissionsPreview{}, err
	}
	ix = ix.with(s.withCovered(opCategoriesOf(cons)))
	own, err := s.ownLocksOf(ctx, wsp)
	if err != nil {
		return core.PermissionsPreview{}, err
	}
	_, prev, err := s.activeState(ctx, wsp)
	if err != nil {
		return core.PermissionsPreview{}, err
	}
	doc, p, _, err := s.withPermissions(wsp, prev, settings, ix, own)
	if err != nil {
		return core.PermissionsPreview{}, err
	}
	out, err := permissionsPreview(prev, doc, p, cons, ix, locale)
	if err != nil {
		return out, err
	}
	var extra personalEffect
	if err := s.tx(ctx, wsp, func(q *store.Queries) error {
		extra, err = s.personalEffect(ctx, q, wsp, prev, doc, ix)
		return err
	}); err != nil {
		return out, err
	}
	out.PersonalReasons, out.KeepsSettings = extra.lines, extra.keeps
	out.WideningReasons = extra.reasonsFor(out.WideningReasons)
	out.Widening = len(out.WideningReasons) > 0
	return out, nil
}

// permissionsView builds the view of doc's settings.
func permissionsView(v core.PolicyVersion, doc *Document, cons []core.PermissionConnection, locale string) (core.PermissionsView, error) {
	locale = Locale(locale)
	perms := documentPermissions(doc)
	raw, err := json.Marshal(perms)
	if err != nil {
		return core.PermissionsView{}, kelso.Wrap(problem.Internal, err, "")
	}
	out := core.PermissionsView{Version: v.Version, ETag: v.ETag, Settings: raw,
		Shortcut: shortcutOrCustom(perms.CategoryPermissions, perms.ConfirmBy, perms.reach(""), perms.sendAsYou("")), Steering: perms.steering(""),
		SendAsYou: perms.sendAsYou(""), PermissionReach: perms.reach(""), Services: []core.PermissionService{}, Rules: documentRules(doc)}
	byLabel := consByLabel(cons)
	cats := opCategoriesOf(cons)
	for _, label := range sortedLabels(doc) {
		svc, own := perms.Services[label]
		ps := core.PermissionService{Connection: label, ConnectionID: label, Own: own, Steering: perms.steering(label), SendAsYou: perms.sendAsYou(label),
			PermissionReach: perms.reach(label), Permissions: map[string]core.Outcome{},
			ConfirmBy: confirmByMap(perms.confirmBy(label)), Overrides: []core.PermissionOverride{}}
		if c, ok := byLabel[label]; ok {
			ps.Connection, ps.Connector = c.Connection.Label, c.Connection.Connector
		}
		ps.SensitiveHeldByRule = heldByRule(doc, core.ConnectionRef{ID: core.ConnectionID(ps.ConnectionID), Label: label})
		var eff CategoryPermissions
		for _, c := range manifest.Categories {
			*eff.ptr(c) = perms.effective(label, c)
			ps.Permissions[c] = eff.Get(c)
		}
		ps.Shortcut = shortcutOrCustom(eff, perms.confirmBy(label), perms.reach(label), perms.sendAsYou(label))
		ids := make([]string, 0, len(svc.Ops))
		for id := range svc.Ops {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for _, id := range ids {
			o := svc.Ops[id]
			ov := core.PermissionOverride{Op: id, Permission: o.Permission, Categories: slices.Clone(o.Categories)}
			if c, ok := cats[label][id]; ok {
				cur := c.Own
				ov.Current = cur
				ov.ChangedSince = o.Permission != core.OutcomeDeny && !subsetOf(cur, o.Categories) &&
					o.Permission.Restrictiveness() < strictestOf(perms, label, cur).Restrictiveness()
			}
			if c, ok := byLabel[label]; ok {
				for _, d := range c.Ops {
					if d.Op.ID == id {
						ov.Label = d.Label(locale).Label
					}
				}
			}
			ps.Overrides = append(ps.Overrides, ov)
		}
		out.Services = append(out.Services, ps)
	}
	return out, nil
}

// strictestOf is the strictest permission among categories cats on connection label.
func strictestOf(p *Permissions, label string, cats []string) core.Outcome {
	var out core.Outcome
	for _, c := range cats {
		if v := p.effective(label, c); out == "" || v.Restrictiveness() > out.Restrictiveness() {
			out = v
		}
	}
	return out
}

// shortcutOrCustom names the shortcut the four permissions, confirm_by, their reach and "Send as you" match, or custom.
func shortcutOrCustom(cp CategoryPermissions, cb *ConfirmBy, reach core.PermissionReach, sendAsYou core.Outcome) string {
	if s := MatchShortcut(cp, cb, reach); s != "" && sendAsYou == sendAsYouOf(cp) {
		return s
	}
	return ShortcutCustom
}

func confirmByMap(cb *ConfirmBy) map[string][]string {
	out := map[string][]string{}
	for _, c := range []string{manifest.CategoryWrite, manifest.CategoryOutward} {
		if cb.reviewer(c) {
			out[c] = []string{ConfirmPerson, ConfirmReviewer}
		} else {
			out[c] = []string{ConfirmPerson}
		}
	}
	out[manifest.CategoryHighRisk] = []string{ConfirmPerson}
	return out
}

func consByLabel(cons []core.PermissionConnection) map[string]core.PermissionConnection {
	out := map[string]core.PermissionConnection{}
	for _, c := range cons {
		out[entryKey(c.Connection)] = c
	}
	return out
}

func sortedLabels(doc *Document) []string {
	out := make([]string, 0, len(doc.Connections))
	for l := range doc.Connections {
		out = append(out, l)
	}
	slices.Sort(out)
	return out
}

// documentRules lists the document's own rules: the workspace's, then each connection's.
func documentRules(doc *Document) []core.PermissionRule {
	out := []core.PermissionRule{}
	add := func(r Rule, scope []string) {
		if scope == nil && r.Match.Connection != nil && len(r.Match.Connection.ID) > 0 {
			scope = slices.Clone(r.Match.Connection.ID)
		}
		out = append(out, core.PermissionRule{ID: r.ID, Outcome: r.Outcome, Connections: scope, Reason: r.Reason})
	}
	for _, r := range doc.Rules {
		add(r, nil)
	}
	for _, l := range sortedLabels(doc) {
		for _, r := range doc.Connections[l].Rules {
			add(r, []string{l})
		}
	}
	return out
}

// permissionsPreview says what doc's settings (compiled as p) do, against prev's.
func permissionsPreview(prev, doc *Document, p *Policy, cons []core.PermissionConnection, ix OpIndex, locale string) (core.PermissionsPreview, error) {
	locale = Locale(locale)
	perms := doc.Permissions
	raw, err := json.Marshal(perms)
	if err != nil {
		return core.PermissionsPreview{}, kelso.Wrap(problem.Internal, err, "")
	}
	reasons := wideningReasons(prev, doc, ix)
	if reasons == nil {
		reasons = []string{}
	}
	own := 0
	for range perms.Services {
		own++
	}
	out := core.PermissionsPreview{
		Summary:  permissionsSummary(locale, perms.CategoryPermissions, own),
		Shortcut: shortcutOrCustom(perms.CategoryPermissions, perms.ConfirmBy, perms.reach(""), perms.sendAsYou("")), Steering: perms.steering(""),
		SendAsYou: categoryEntry(locale, CategorySendAsYou, perms.sendAsYou("")), Widening: len(reasons) > 0,
		WideningReasons: reasons, Settings: raw, Services: []core.PermissionServicePreview{},
	}
	for _, c := range manifest.Categories {
		out.Categories = append(out.Categories, categoryEntry(locale, c, perms.Get(c)))
	}
	byLabel := consByLabel(cons)
	for _, label := range sortedLabels(doc) {
		_, isOwn := perms.Services[label]
		var eff CategoryPermissions
		for _, c := range manifest.Categories {
			*eff.ptr(c) = perms.effective(label, c)
		}
		sp := core.PermissionServicePreview{Connection: label, ConnectionID: label, Own: isOwn,
			Shortcut: shortcutOrCustom(eff, perms.confirmBy(label), perms.reach(label), perms.sendAsYou(label)), Steering: perms.steering(label),
			SendAsYou: perms.sendAsYou(label)}
		con, known := byLabel[label]
		if known {
			sp.Connection, sp.Connector = con.Connection.Label, con.Connection.Connector
		}
		idx := map[string]int{}
		for _, c := range manifest.Categories {
			idx[c] = len(sp.Categories)
			sp.Categories = append(sp.Categories, categoryEntry(locale, c, eff.Get(c)))
		}
		if known {
			for _, a := range connectionActions(p, con.Connection, con.Ops, locale) {
				i := idx[a.Categories[len(a.Categories)-1]] // listed under its strictest category, which decides
				sp.Categories[i].Actions = append(sp.Categories[i].Actions, a)
			}
		}
		out.Services = append(out.Services, sp)
	}
	return out, nil
}

// connectionActions lists a connection's ops as actions under policy p: ops that share a label and act alike, and
// that the settings and rules treat alike, are one action.
func connectionActions(p *Policy, con core.ConnectionRef, ops []core.OpDef, locale string) []core.PermissionAction {
	var out []core.PermissionAction
	index := map[string]int{}
	for _, d := range ops {
		op := d.Op
		desc := core.Descriptor{Connection: con, Tier: core.TierOp, Action: core.ActionCall, Op: &op}
		norm, ok := normaliseDescriptor(&desc)
		if !ok {
			continue
		}
		cats := descriptorCategories(&desc, norm)
		pr := p.permissionRule(&desc, norm, cats)
		msg := d.Label(locale)
		a := core.PermissionAction{Label: msg.Label, Description: msg.Description, Ops: []string{op.ID},
			Categories: cats, Explicit: op.Explicit, DecidedBy: "rules", ChangedSinceSet: pr.note != ""}
		if a.Label == "" {
			a.Label = op.ID
		}
		if pr.rule != nil {
			a.Permission, a.DecidedBy = pr.rule.outcome, "category"
			if strings.Contains(pr.rule.id, ".ops.") {
				a.DecidedBy = "override"
			}
		}
		set, _ := p.coverage(con, op, coverOwn).setByName(op.ID)
		for _, c := range p.covers.Covered(op.ID) { // decided as what it covers too (Evaluate)
			if len(c.when) > 0 {
				continue // only some calls reach it: the coverage below says conditional
			}
			desc := core.Descriptor{Connection: con, Tier: core.TierOp, Action: core.ActionCall, Op: &c.OpRef}
			norm, ok := normaliseDescriptor(&desc)
			if !ok {
				continue
			}
			as := p.permissionRule(&desc, norm, descriptorCategories(&desc, norm))
			if set && !as.named {
				continue // set by name, the action keeps that against a mere category
			}
			if as.rule == nil || a.Permission == "" || as.rule.outcome.Restrictiveness() <= a.Permission.Restrictiveness() {
				continue
			}
			switch {
			case a.Effective == "" || as.rule.outcome.Restrictiveness() > a.Effective.Restrictiveness():
				a.Effective, a.DecidedAs = as.rule.outcome, []string{c.ID}
			case as.rule.outcome == a.Effective && !slices.Contains(a.DecidedAs, c.ID):
				a.DecidedAs = append(a.DecidedAs, c.ID)
			}
		}
		cov := p.Coverage(con, op)
		a.Coverage = cov.Status
		var ruleIDs []string
		for _, r := range cov.Rules {
			if r.Preset || r.ID == unmatchedRuleID {
				continue
			}
			a.Rules = append(a.Rules, core.PermissionRule{ID: r.ID, Outcome: r.Outcome})
			ruleIDs = append(ruleIDs, r.ID+"="+string(r.Outcome))
		}
		key := strings.ToLower(a.Label) + "\x00" + strings.Join(cats, ",") + fmt.Sprintf("\x00%v\x00%s\x00%s\x00%v\x00%s\x00",
			a.Explicit, a.Permission, a.DecidedBy, a.ChangedSinceSet, a.Coverage) + strings.Join(ruleIDs, ",") + "\x00" + string(a.Effective) + strings.Join(a.DecidedAs, ",")
		if i, ok := index[key]; ok {
			if !slices.Contains(out[i].Ops, op.ID) {
				out[i].Ops = append(out[i].Ops, op.ID)
			}
			continue
		}
		index[key] = len(out)
		out = append(out, a)
	}
	return out
}
