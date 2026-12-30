package apps

import (
	"context"
	"errors"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// Consent implements core.AppRegistry, in the consent decision's transaction. c.Scopes are what the user approved;
// only those inside the app's ceiling are kept. c.Connections are the ones the user left ticked: each must be one
// the consent page offered (tokens.ConsentConnections). An app's consent must name them: nil (a client that showed
// no choice) is refused, and an empty list grants no connection, so redemption fails (fail closed).
//
// A later consent adds its scopes to the earlier ones: an app that asks for fewer scopes the second time
// (incremental authorization) doesn't break the families it already holds, which keep their own scopes. The user
// narrows scopes only by revoking the app (DELETE /v1/me/apps/{app}). Connections and rules are the user's choice on
// each consent page and replace the earlier ones, for the families the app already holds too; unticking a connection
// pauses the app's watches on it for the user.
func (r *Registry) Consent(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user core.UserID, app core.AppID, c core.ConsentChoice) error {
	a, err := get(ctx, q, wsp, app, lockNone)
	if err != nil {
		return err
	}
	if a.App.Status != StatusActive {
		return invalid("the app is disabled")
	}
	if c.Connections == nil {
		return invalid("connections: an app's consent names the connections the user left ticked")
	}
	prev, err := q.AppGetConsentForUpdate(ctx, string(wsp), string(user), string(app))
	switch {
	case store.IsNotFound(err):
		prev = store.AppConsent{}
	case err != nil:
		return kelso.Wrap(problem.Internal, err, "")
	}
	inCeiling := func(s string) bool { return slices.Contains(a.Client.Scopes, s) && slices.Contains(appScopes, s) }
	kept := make([]string, 0, len(c.Scopes)+len(prev.Scopes))
	for _, s := range append(slices.Clone(c.Scopes), prev.Scopes...) {
		if inCeiling(s) && !slices.Contains(kept, s) {
			kept = append(kept, s)
		}
	}
	kept = sorted(kept)
	may, err := offered(ctx, q, wsp, user, c.Connections)
	if err != nil {
		return err
	}
	ticked := make([]string, len(may))
	for i, con := range may {
		ticked[i] = string(con.ID)
	}
	slices.Sort(ticked)
	rules := prev.Rules
	if c.Rules != nil {
		if rules, err = r.checkRules(c.Rules, prev.Rules); err != nil {
			return err
		}
	}
	if rules == nil {
		rules = []string{}
	}
	removed := slices.DeleteFunc(slices.Clone(prev.Connections), func(id string) bool { return slices.Contains(ticked, id) })
	if err := q.AppUpsertConsent(ctx, store.AppUpsertConsentParams{WorkspaceID: string(wsp), UserID: string(user),
		AppID: string(app), Scopes: kept, Connections: ticked, Rules: rules, ConsentedAt: r.now()}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if err := r.applied(ctx, q, wsp, user, app, removed); err != nil {
		return err
	}
	return r.audit(ctx, q, wsp, core.AuditAuth, core.EventAppConsented, map[string]any{
		"user": string(user), "app": string(app), "scopes": kept, "connections": ticked, "rules": rules, "narrowed": len(removed) > 0,
	})
}

// offered returns the connections named by cons, without repeats, each of which must be one the user may let an app
// use (tokens.ConsentConnections); invalid_input otherwise.
func offered(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user core.UserID, cons []core.ConnectionID) ([]core.ConsentConnection, error) {
	may, err := tokens.ConsentConnections(ctx, q, wsp, user)
	if err != nil {
		return nil, err
	}
	for _, id := range cons {
		if !slices.ContainsFunc(may, func(c core.ConsentConnection) bool { return c.ID == id }) {
			return nil, invalid("connections: only the connections the consent page offered")
		}
	}
	return slices.DeleteFunc(may, func(c core.ConsentConnection) bool { return !slices.Contains(cons, c.ID) }), nil
}

// checkRules returns rules sorted and without repeats. A rule names a connector the gateway knows, by its id and
// nothing else; one already held stays even if the gateway no longer knows its connector.
func (r *Registry) checkRules(rules, held []string) ([]string, error) {
	out := slices.Clone(rules)
	slices.Sort(out)
	out = slices.Compact(out)
	for _, id := range out {
		if !slices.Contains(held, id) && (r.cfg.Connector == nil || !r.cfg.Connector(id)) {
			return nil, invalid("rules: ids of connectors this gateway knows")
		}
	}
	return out, nil
}

// applied puts a changed consent in force in its transaction: the app's families for the user hold exactly its
// connections (every verification reads them), and the app's watches for the user on the removed ones pause with it.
func (r *Registry) applied(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user core.UserID, app core.AppID, removed []string) error {
	if err := q.AppSyncFamilies(ctx, string(wsp), string(user), string(app)); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if len(removed) == 0 || r.cfg.Watches == nil {
		return nil
	}
	cons := make([]core.ConnectionID, len(removed))
	for i, id := range removed {
		cons[i] = core.ConnectionID(id)
	}
	if _, err := r.cfg.Watches.PauseForChain(store.Join(ctx, q), wsp, core.PrincipalID(user), string(app), cons, core.PauseConsent); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}

// ownUser checks that p is a user acting for themselves through kelso's own surfaces: a web session or a token of
// kelso's own clients, with no app in the chain and no agent (an app never lists or revokes the user's apps).
func ownUser(p core.Principal) (core.UserID, error) {
	if ids.Check(ids.PrefixWorkspace, string(p.Workspace)) != nil || p.ID == "" {
		return "", kelso.New(problem.Unauthenticated, "")
	}
	if p.App != "" || (p.Kind != ids.KindUser && p.Kind != ids.KindDevice) {
		return "", kelso.New(problem.InsufficientScope, "only the user, through kelso, manages their apps")
	}
	root := p.Root()
	if ids.Check(ids.PrefixUser, string(root)) != nil {
		return "", kelso.New(problem.InsufficientScope, "")
	}
	return core.UserID(root), nil
}

// consentView is a stored consent as the port shows it.
func consentView(name string, c store.AppConsent) core.AppConsent {
	cons := make([]core.ConnectionID, len(c.Connections))
	for i, id := range c.Connections {
		cons[i] = core.ConnectionID(id)
	}
	return core.AppConsent{App: core.AppID(c.AppID), Name: name, Scopes: c.Scopes, Connections: cons, Rules: c.Rules,
		ConsentedAt: c.ConsentedAt}
}

// Consents implements core.AppRegistry: the caller's consents to active apps.
func (r *Registry) Consents(ctx context.Context, p core.Principal) ([]core.AppConsent, error) {
	user, err := ownUser(p)
	if err != nil {
		return nil, err
	}
	var out []core.AppConsent
	err = r.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		rows, err := q.AppListUserConsents(ctx, string(p.Workspace), string(user))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		out = make([]core.AppConsent, len(rows))
		for i, c := range rows {
			out[i] = consentView(c.Name, store.AppConsent{AppID: c.AppID, Scopes: c.Scopes, Connections: c.Connections,
				Rules: c.Rules, ConsentedAt: c.ConsentedAt})
		}
		return nil
	})
	return out, err
}

// ConsentOf implements core.AppRegistry: user's consent to the active app.
func (r *Registry) ConsentOf(ctx context.Context, wsp core.WorkspaceID, user core.UserID, app core.AppID) (core.AppConsent, error) {
	if ids.Check(ids.PrefixApp, string(app)) != nil || ids.Check(ids.PrefixUser, string(user)) != nil {
		return core.AppConsent{}, notFound()
	}
	var out core.AppConsent
	err := r.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		a, err := get(ctx, q, wsp, app, lockNone)
		if err != nil {
			return err
		}
		if a.App.Status != StatusActive {
			return notFound()
		}
		c, err := q.AppGetConsent(ctx, string(wsp), string(user), string(app))
		switch {
		case store.IsNotFound(err):
			return notFound()
		case err != nil:
			return kelso.Wrap(problem.Internal, err, "")
		}
		out = consentView(a.App.Name, c)
		return nil
	})
	return out, err
}

// Revoke implements core.AppRegistry: the caller's consent to the app goes and every family of the app for the
// caller ends at once, with the agents it minted (their work sessions close); then the app's watches for the caller
// pause and its subscriptions are deleted with their keys and the watches feeding them. It is idempotent for a user the app was ever issued to,
// so a retry after a failure in the second step repeats it; not_found when the user never connected the app.
func (r *Registry) Revoke(ctx context.Context, p core.Principal, app core.AppID) error {
	user, err := ownUser(p)
	if err != nil {
		return err
	}
	if ids.Check(ids.PrefixApp, string(app)) != nil {
		return notFound()
	}
	found := false
	err = r.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
		if _, err := get(ctx, q, p.Workspace, app, lockNone); err != nil {
			return err
		}
		n, err := q.AppDeleteConsent(ctx, string(p.Workspace), string(user), string(app))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		revoked, err := r.revokeFamilies(ctx, q, p.Workspace, app, &user, "app revoked by the user")
		if err != nil {
			return err
		}
		issued, err := q.AppIssuedTo(ctx, string(p.Workspace), (*string)(&app), (*string)(&user))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		found = n > 0 || len(revoked) > 0 || issued
		if !found {
			return nil
		}
		return r.audit(ctx, q, p.Workspace, core.AuditAuth, core.EventAppRevoked, map[string]any{
			"user": string(user), "app": string(app), "families": revoked, "by": "user",
		})
	})
	if err != nil {
		return err
	}
	if !found {
		return notFound()
	}
	return r.endChains(ctx, p.Workspace, app, []core.PrincipalID{core.PrincipalID(user)}, core.PauseConsent)
}

// endApp ends an app for everyone in q's transaction: its consents go and its families end. It returns every user
// whose chains with the app must end too (endChains, after the commit).
func (r *Registry) endApp(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, app core.AppID, reason string) ([]core.PrincipalID, error) {
	users, err := q.AppDeleteConsents(ctx, string(wsp), string(app))
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	revoked, err := r.revokeFamilies(ctx, q, wsp, app, nil, reason)
	if err != nil {
		return nil, err
	}
	roots, err := q.AppFamilyRoots(ctx, string(wsp), (*string)(&app))
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	var out []core.PrincipalID
	for _, u := range users {
		out = append(out, core.PrincipalID(u))
	}
	for _, rt := range roots {
		if rt != nil {
			out = append(out, core.PrincipalID(*rt))
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(revoked) > 0 || len(users) > 0 {
		if err := r.audit(ctx, q, wsp, core.AuditAuth, core.EventAppRevoked, map[string]any{
			"app": string(app), "families": revoked, "users": len(out), "by": "admin",
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// revokeFamilies ends the app's families (of one user, or of everyone) with their descendants, closes the work
// sessions they created and records token.family_revoked, as the token service does.
func (r *Registry) revokeFamilies(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, app core.AppID, user *core.UserID, reason string) ([]string, error) {
	now := r.now()
	var root *string
	if user != nil {
		s := string(*user)
		root = &s
	}
	revoked, err := q.AppRevokeFamilies(ctx, store.AppRevokeFamiliesParams{WorkspaceID: string(wsp), AppID: (*string)(&app),
		Root: root, RevokedAt: &now, Reason: &reason})
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if len(revoked) == 0 {
		return []string{}, nil
	}
	return revoked, audit.FamiliesRevoked(ctx, q, r.cfg.Audit, wsp, now, revoked, reason)
}

// endChains pauses the app's watches and deletes its subscriptions (with their keys and the watches feeding
// them) for each user: the chains (user, app). The pause stops the watches also when a delete fails. Every user is tried; the errors are joined.
func (r *Registry) endChains(ctx context.Context, wsp core.WorkspaceID, app core.AppID, users []core.PrincipalID, reason core.WatchPauseReason) error {
	var errs []error
	for _, u := range users {
		if r.cfg.Watches != nil {
			if _, err := r.cfg.Watches.PauseForChain(ctx, wsp, u, string(app), nil, reason); err != nil {
				errs = append(errs, err)
			}
		}
		if r.cfg.Subscriptions != nil {
			if _, err := r.cfg.Subscriptions.DeleteForChain(ctx, wsp, u, string(app)); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}
