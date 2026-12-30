package apps

import (
	"context"
	"slices"
	"strconv"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// This file changes a consent without a new one (27 Connection grant rules for apps): the user adds or removes one
// connection or one rule, and a connection they add joins the consents whose rules name its connector.

// What an app.consent_changed entry says changed.
const (
	changeConnectionAdded   = "connection_added"
	changeConnectionRemoved = "connection_removed"
	changeRuleAdded         = "rule_added"
	changeRuleRemoved       = "rule_removed"
)

// SystemConnectionGranted is the system event that tells an app one more connection joined its grant (13 Events):
// data names the connection, its label and its connector.
const SystemConnectionGranted = "connection.granted"

// ChangeConsent implements core.AppRegistry.
func (r *Registry) ChangeConsent(ctx context.Context, p core.Principal, app core.AppID, c core.ConsentChange) (core.AppConsent, error) {
	user, err := ownUser(p)
	if err != nil {
		return core.AppConsent{}, err
	}
	var out core.AppConsent
	var granted core.ConnectionRef // the connection added, if one was
	err = r.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		name, prev, err := consentTo(ctx, q, p.Workspace, user, app)
		if err != nil {
			return err
		}
		next, change, added, err := r.changed(ctx, q, p.Workspace, user, prev, c)
		if err != nil {
			return err
		}
		out, granted = consentView(name, next), added
		if change == "" {
			return nil
		}
		var removed []string
		if change == changeConnectionRemoved {
			removed = []string{string(c.Connection)}
		}
		if err := r.saveConsent(ctx, q, p.Workspace, next, removed); err != nil {
			return err
		}
		return r.auditChange(ctx, q, p.Workspace, user, app, change, string(c.Connection), c.Rule, "user")
	})
	if err != nil {
		return core.AppConsent{}, err
	}
	if granted.ID != "" {
		r.announce(ctx, p.Workspace, user, []core.AppRef{{App: app}}, granted)
	}
	return out, nil
}

// consentTo reads the user's consent to an active app for a change; not_found without one.
func consentTo(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user core.UserID, app core.AppID) (string, store.AppConsent, error) {
	if ids.Check(ids.PrefixApp, string(app)) != nil {
		return "", store.AppConsent{}, notFound()
	}
	a, err := get(ctx, q, wsp, app, lockNone)
	if err != nil {
		return "", store.AppConsent{}, err
	}
	if a.App.Status != StatusActive {
		return "", store.AppConsent{}, notFound()
	}
	c, err := q.AppGetConsentForUpdate(ctx, string(wsp), string(user), string(app))
	switch {
	case store.IsNotFound(err):
		return "", store.AppConsent{}, notFound()
	case err != nil:
		return "", store.AppConsent{}, kelso.Wrap(problem.Internal, err, "")
	}
	return a.App.Name, c, nil
}

// changed applies c to a consent, names the change ("" when the consent is that way already) and returns the
// connection it added, if any.
func (r *Registry) changed(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user core.UserID, prev store.AppConsent, c core.ConsentChange) (next store.AppConsent, change string, added core.ConnectionRef, err error) {
	next = prev
	switch {
	case (c.Connection == "") == (c.Rule == ""):
		return prev, "", added, invalid("one connection or one rule")
	case c.Connection != "":
		if slices.Contains(prev.Connections, string(c.Connection)) != c.Remove {
			return prev, "", added, nil
		}
		if c.Remove {
			next.Connections = without(prev.Connections, string(c.Connection))
			return next, changeConnectionRemoved, added, nil
		}
		if added, err = offeredOne(ctx, q, wsp, user, c.Connection); err != nil {
			return prev, "", added, err
		}
		next.Connections = with(prev.Connections, string(c.Connection))
		return next, changeConnectionAdded, added, nil
	default:
		if slices.Contains(prev.Rules, c.Rule) != c.Remove {
			return prev, "", added, nil
		}
		if c.Remove {
			next.Rules = without(prev.Rules, c.Rule)
			return next, changeRuleRemoved, added, nil
		}
		if next.Rules, err = r.checkRules(with(prev.Rules, c.Rule), prev.Rules); err != nil {
			return prev, "", added, err
		}
		return next, changeRuleAdded, added, nil
	}
}

// offeredOne returns the connection id if the user may let an app use it; not_found otherwise, since the caller
// named one connection in the path.
func offeredOne(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user core.UserID, id core.ConnectionID) (core.ConnectionRef, error) {
	cons, err := offered(ctx, q, wsp, user, []core.ConnectionID{id})
	switch {
	case err != nil && kelso.CodeOf(err) == problem.InvalidInput:
		return core.ConnectionRef{}, kelso.New(problem.NotFound, "connection")
	case err != nil:
		return core.ConnectionRef{}, err
	}
	return core.ConnectionRef{ID: id, Label: cons[0].Label, Connector: cons[0].Service}, nil
}

func with(list []string, x string) []string {
	out := append(slices.Clone(list), x)
	slices.Sort(out)
	return slices.Compact(out)
}

func without(list []string, x string) []string {
	return slices.DeleteFunc(append([]string{}, list...), func(s string) bool { return s == x })
}

// saveConsent stores a consent's connections and rules and puts them in force.
func (r *Registry) saveConsent(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, c store.AppConsent, removed []string) error {
	if err := q.AppSetConsentChoice(ctx, store.AppSetConsentChoiceParams{Connections: c.Connections, Rules: c.Rules,
		WorkspaceID: string(wsp), UserID: c.UserID, AppID: c.AppID}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return r.applied(ctx, q, wsp, core.UserID(c.UserID), core.AppID(c.AppID), removed)
}

func (r *Registry) auditChange(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user core.UserID, app core.AppID,
	change, connection, connector, by string) error {
	f := map[string]any{"user": string(user), "app": string(app), "change": change, "by": by}
	if connection != "" {
		f["connection"] = connection
	}
	if connector != "" {
		f["connector"] = connector
	}
	return r.audit(ctx, q, wsp, core.AuditAuth, core.EventAppConsentChanged, f)
}

// RuleApps returns the apps a new connection of connector joins when p adds it, in app order: those whose consent
// holds a rule for the connector. None unless p is the user themselves, through kelso and by their own request: an
// app or an agent adds nothing to a grant, nor does an agent's change set or setup mode (30 Never in setup), and a
// personal connection counts only for its owner.
func (r *Registry) RuleApps(ctx context.Context, q *store.Queries, p core.Principal, con core.ConnectionRef) ([]core.AppRef, error) {
	user, err := ownUser(p)
	if err != nil {
		return nil, nil //nolint:nilerr // not the user themselves: no rule of theirs applies
	}
	if _, via := core.AdminViaFrom(ctx); via || con.Scope == "personal" && con.Owner != user {
		return nil, nil
	}
	rows, err := q.AppRuleConsents(ctx, string(p.Workspace), string(user), con.Connector)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	out := make([]core.AppRef, len(rows))
	for i, a := range rows {
		out[i] = core.AppRef{App: core.AppID(a.AppID), Name: a.Name}
	}
	return out, nil
}

// ConnectionAdded puts a connection p just added into the consents whose rules match it (RuleApps), in the
// transaction that adds it, and returns those apps for Announce after the commit.
func (r *Registry) ConnectionAdded(ctx context.Context, q *store.Queries, p core.Principal, con core.ConnectionRef) ([]core.AppRef, error) {
	apps, err := r.RuleApps(ctx, q, p, con)
	if err != nil {
		return nil, err
	}
	user := core.UserID(p.Root())
	joined := apps[:0]
	for _, a := range apps {
		c, err := q.AppGetConsentForUpdate(ctx, string(p.Workspace), string(user), string(a.App))
		if err != nil && !store.IsNotFound(err) {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		// Read again under the lock: the user may have removed the rule or revoked the app meanwhile.
		if err != nil || !slices.Contains(c.Rules, con.Connector) || slices.Contains(c.Connections, string(con.ID)) {
			continue
		}
		c.Connections = with(c.Connections, string(con.ID))
		if err := r.saveConsent(ctx, q, p.Workspace, c, nil); err != nil {
			return nil, err
		}
		if err := r.auditChange(ctx, q, p.Workspace, user, a.App, changeConnectionAdded, string(con.ID), con.Connector, "rule"); err != nil {
			return nil, err
		}
		joined = append(joined, a)
	}
	return joined, nil
}

// Announce tells the apps a connection joined by a rule (ConnectionAdded) about it, after the commit.
func (r *Registry) Announce(ctx context.Context, p core.Principal, apps []core.AppRef, con core.ConnectionRef) {
	r.announce(ctx, p.Workspace, core.UserID(p.Root()), apps, con)
}

// announce sends connection.granted to each app's own subscriptions for the user. Best effort (core.EventSink): an
// app that misses it finds the connection in GET /v1/connections.
func (r *Registry) announce(ctx context.Context, wsp core.WorkspaceID, user core.UserID, apps []core.AppRef, con core.ConnectionRef) {
	if r.cfg.Events == nil {
		return
	}
	for _, a := range apps {
		owner := core.OwnerKey{Root: core.PrincipalID(user), Client: string(a.App)}
		ctx, cancel := audit.Outlive(ctx)
		_ = r.cfg.Events.System(ctx, wsp, core.Audience{Root: owner.Root, Owner: &owner},
			SystemConnectionGranted, string(con.ID), map[string]any{"connection": string(con.ID), "label": con.Label,
				"connector": con.Connector})
		cancel()
	}
}

// ConsentStepUpDetails is what a passkey signs, beyond the summary, for adding a connection or a rule to p's consent
// to an app: the app and the connection by name, and what the app may do with it.
func (r *Registry) ConsentStepUpDetails(ctx context.Context, p core.Principal, app core.AppID, c core.ConsentChange) ([]string, error) {
	user, err := ownUser(p)
	if err != nil {
		return nil, err
	}
	var out []string
	err = r.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		name, cur, err := consentTo(ctx, q, p.Workspace, user, app)
		if err != nil {
			return err
		}
		what := "every " + c.Rule + " connection you add later, without asking again"
		if c.Connection != "" {
			con, err := offeredOne(ctx, q, p.Workspace, user, c.Connection)
			if err != nil {
				return err
			}
			what = "the " + con.Connector + " connection " + strconv.Quote(con.Label)
		} else if _, err := r.checkRules([]string{c.Rule}, cur.Rules); err != nil {
			return err
		}
		out = []string{"App " + strconv.QuoteToGraphic(name) + " may use " + what + "."}
		for _, s := range cur.Scopes {
			out = append(out, "With the access it has: "+s)
		}
		return nil
	})
	return out, err
}
