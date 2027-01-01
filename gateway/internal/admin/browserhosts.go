package admin

import (
	"context"
	"errors"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
)

// BrowserHosts enrols and changes browser hosts (tunnelhub.Hub; 38 Enrolment). Each change writes its own audit entry.
type BrowserHosts interface {
	NewHostToken(ctx context.Context, wsp core.WorkspaceID, by core.PrincipalID, t tunnelhub.HostToken, ttl time.Duration) (tunnelhub.IssuedJoinToken, error)
	ApproveHost(ctx context.Context, wsp core.WorkspaceID, id, code string, by core.PrincipalID) (store.BrowserHost, error)
	PauseHost(ctx context.Context, wsp core.WorkspaceID, id string, pause bool, by core.PrincipalID) (store.BrowserHost, error)
	WithdrawHost(ctx context.Context, wsp core.WorkspaceID, id string, by core.PrincipalID) (store.BrowserHost, error)
	GiveUpHost(ctx context.Context, wsp core.WorkspaceID, id string, by core.PrincipalID, shown func(*store.Queries) error) (store.BrowserHost, error)
}

// mayManageHost checks that p may manage a host of this scope and owner (38 Enrolment): an owner or an admin
// (admin:brokers) any host, a member only their own personal one, as with a personal provider.
func mayManageHost(p core.Principal, scope string, owner *string) bool {
	return p.HasScope(core.ScopeAdminBrokers) || scope == "personal" && owner != nil && *owner == string(p.Root()) &&
		(p.HasScope(core.ScopeAdminPersonalConnections) || p.HasScope(core.ScopeAdminConnections))
}

func (a *Admin) hosts() (BrowserHosts, error) {
	if a.cfg.Hosts == nil {
		return nil, kelso.Wrap(problem.Internal, errors.New("admin: browser hosts are not available in this build"), "")
	}
	return a.cfg.Hosts, nil
}

// CreateBrowserHostToken makes a join token for a browser host (step-up, checked by the caller). A token that names a
// host there is lets that host register anew, so only whoever may manage that host makes it.
func (a *Admin) CreateBrowserHostToken(ctx context.Context, req gen.CreateBrowserHostTokenRequestObject) (gen.CreateBrowserHostTokenResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	hs, err := a.hosts()
	if err != nil {
		return nil, err
	}
	if req.Body == nil || !req.Body.Scope.Valid() {
		return nil, kelso.New(problem.InvalidInput, "name and scope")
	}
	t := tunnelhub.HostToken{Name: req.Body.Name}
	if req.Body.Machine != nil {
		t.Local = *req.Body.Machine
	}
	if req.Body.Key != nil {
		t.Key = core.BrokerID(*req.Body.Key)
	}
	var owner *string
	if req.Body.Scope == gen.BrowserHostTokenRequestScopePersonal {
		t.Owner, owner = core.UserID(p.Root()), ptr(string(p.Root()))
	}
	if !mayManageHost(p, string(req.Body.Scope), owner) {
		return nil, kelso.New(problem.LevelRequired, "an owner or admin enrols a shared browser host; a member only their own personal one")
	}
	if err := a.tx(ctx, func(q *store.Queries) error {
		there, err := q.BrowserHostByName(ctx, string(a.cfg.Workspace), t.Name)
		if err != nil {
			return internal(err)
		}
		if len(there) == 1 && !mayManageHost(p, there[0].Scope, there[0].OwnerUserID) {
			return kelso.New(problem.Conflict, "a browser host with this name is enrolled already")
		}
		return nil
	}); err != nil {
		return nil, err
	}
	tok, err := hs.NewHostToken(ctx, a.cfg.Workspace, p.Root(), t, 0)
	if err != nil {
		return nil, err
	}
	if err := a.tx(ctx, func(q *store.Queries) error {
		return a.audit(ctx, q, "browser.host_token_created", p.ID, map[string]any{"join_token": tok.ID, "name": t.Name,
			"scope": string(req.Body.Scope), "machine": t.Local, "expires_at": tok.ExpiresAt.UTC().Format(time.RFC3339)})
	}); err != nil {
		return nil, err
	}
	gw := a.cfg.Origin
	if a.cfg.TunnelOrigin != "" {
		gw = a.cfg.TunnelOrigin
	}
	return gen.CreateBrowserHostToken201JSONResponse{Id: tok.ID, Token: tok.Token, ExpiresAt: tok.ExpiresAt.UTC(), GatewayUrl: gw,
		GatewayIdentity: b64.EncodeToString(a.cfg.GID), TrustBundleHash: b64.EncodeToString(tok.TrustBundleHash), Local: t.Local != ""}, nil
}

// maxHostsListed bounds the list of hosts. There is no paging yet: the answer says when it was cut.
const maxHostsListed = 1000

// ListBrowserHosts lists the hosts that the caller may manage. The database leaves out the others before it cuts the list.
func (a *Admin) ListBrowserHosts(ctx context.Context, req gen.ListBrowserHostsRequestObject) (gen.ListBrowserHostsResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	removed := req.Params.IncludeRemoved != nil && *req.Params.IncludeRemoved
	rows, err := a.browserHosts(ctx, p, nil, removed, maxHostsListed+1)
	if err != nil {
		return nil, err
	}
	out := gen.ListBrowserHosts200JSONResponse{Items: []gen.BrowserHost{}, Complete: len(rows) <= maxHostsListed}
	for _, r := range rows[:min(len(rows), maxHostsListed)] {
		if mayManageHost(p, r.BrowserHost.Scope, r.BrowserHost.OwnerUserID) {
			out.Items = append(out.Items, hostView(r))
		}
	}
	return out, nil
}

// GetBrowserHost returns one host that the caller may manage.
func (a *Admin) GetBrowserHost(ctx context.Context, req gen.GetBrowserHostRequestObject) (gen.GetBrowserHostResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	h, err := a.managedHost(ctx, p, req.Host)
	if err != nil {
		return nil, err
	}
	return gen.GetBrowserHost200JSONResponse(h), nil
}

// ApproveBrowserHost approves a waiting host with the code that it shows (step-up, checked by the caller).
func (a *Admin) ApproveBrowserHost(ctx context.Context, req gen.ApproveBrowserHostRequestObject) (gen.ApproveBrowserHostResponseObject, error) {
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "code")
	}
	h, _, err := a.changeHost(ctx, req.Host, func(hs BrowserHosts, p core.Principal) (store.BrowserHost, error) {
		return hs.ApproveHost(ctx, a.cfg.Workspace, req.Host, req.Body.Code, p.Root())
	})
	if err != nil {
		return nil, err
	}
	return gen.ApproveBrowserHost200JSONResponse(h), nil
}

// PauseBrowserHost pauses a host and cuts its connection on every gateway process (step-up, checked by the caller).
func (a *Admin) PauseBrowserHost(ctx context.Context, req gen.PauseBrowserHostRequestObject) (gen.PauseBrowserHostResponseObject, error) {
	h, number, err := a.changeHost(ctx, req.Host, func(hs BrowserHosts, p core.Principal) (store.BrowserHost, error) {
		return hs.PauseHost(ctx, a.cfg.Workspace, req.Host, true, p.ID)
	})
	if err != nil {
		return nil, err
	}
	return gen.PauseBrowserHost200JSONResponse(a.cut(ctx, h, number)), nil
}

// ResumeBrowserHost lets a paused host in again (step-up, checked by the caller).
func (a *Admin) ResumeBrowserHost(ctx context.Context, req gen.ResumeBrowserHostRequestObject) (gen.ResumeBrowserHostResponseObject, error) {
	h, _, err := a.changeHost(ctx, req.Host, func(hs BrowserHosts, p core.Principal) (store.BrowserHost, error) {
		return hs.PauseHost(ctx, a.cfg.Workspace, req.Host, false, p.ID)
	})
	if err != nil {
		return nil, err
	}
	return gen.ResumeBrowserHost200JSONResponse(h), nil
}

// WithdrawBrowserHost withdraws a host and cuts its connection on every gateway process (step-up, checked by the
// caller). The record comes first: from its commit on, the host is let in nowhere and nothing its connection says
// counts, so a process that misses the cut ends the connection at its next check.
func (a *Admin) WithdrawBrowserHost(ctx context.Context, req gen.WithdrawBrowserHostRequestObject) (gen.WithdrawBrowserHostResponseObject, error) {
	h, number, err := a.changeHost(ctx, req.Host, func(hs BrowserHosts, p core.Principal) (store.BrowserHost, error) {
		return hs.WithdrawHost(ctx, a.cfg.Workspace, req.Host, p.ID)
	})
	if err != nil {
		return nil, err
	}
	return gen.WithdrawBrowserHost200JSONResponse(a.cut(ctx, h, number)), nil
}

// GiveUpBrowserHost records that a host doesn't come back, and cuts its connection on every gateway process (step-up,
// checked by the caller, over GiveUpStepUpDetails). It is final. The profiles of other people that the step-up showed are
// compared under the host's lock: a list that has changed since is refused, to be confirmed again.
func (a *Admin) GiveUpBrowserHost(ctx context.Context, req gen.GiveUpBrowserHostRequestObject) (gen.GiveUpBrowserHostResponseObject, error) {
	h, number, err := a.changeHost(ctx, req.Host, func(hs BrowserHosts, p core.Principal) (store.BrowserHost, error) {
		return hs.GiveUpHost(ctx, a.cfg.Workspace, req.Host, p.ID, func(q *store.Queries) error {
			lines, err := a.othersProfiles(ctx, q, p, req.Host)
			if err != nil {
				return err
			}
			// Other people's profiles are named to the person before this final change, in a step-up of its own: one
			// the request carries over a change set or setup mode showed them nothing.
			if _, shown := core.ShownLines(ctx); !shown && len(lines) > 0 {
				return kelso.New(problem.StepUpRequired, "the host holds other people's profiles; confirm them in a step-up of its own")
			}
			return core.ShownMatches(ctx, lines)
		})
	})
	if err != nil {
		return nil, err
	}
	return gen.GiveUpBrowserHost200JSONResponse(a.cut(ctx, h, number)), nil
}

// GiveUpStepUpDetails is what a person signs, beyond the summary, when they say that a host doesn't come back: every
// personal profile of another person on it, whose data may stay on that machine (38 "This worker doesn't come back").
// The step-up is refused, as the change would be, for a host the caller may not manage.
func (a *Admin) GiveUpStepUpDetails(ctx context.Context, p core.Principal, host string) ([]string, error) {
	if _, err := a.managedHost(ctx, p, host); err != nil {
		return nil, err
	}
	var lines []string
	err := a.tx(ctx, func(q *store.Queries) (err error) {
		lines, err = a.othersProfiles(ctx, q, p, host)
		return err
	})
	return lines, err
}

// othersProfiles names every personal profile on a host that isn't removed and isn't p's own, with its owner.
func (a *Admin) othersProfiles(ctx context.Context, q *store.Queries, p core.Principal, host string) ([]string, error) {
	rows, err := q.BrowserHostPersonalProfiles(ctx, string(a.cfg.Workspace), host)
	if err != nil {
		return nil, internal(err)
	}
	var lines []string
	for _, r := range rows {
		if r.OwnerUserID == nil || *r.OwnerUserID == string(p.Root()) {
			continue
		}
		owner := *r.OwnerUserID
		if u, err := q.GetUser(ctx, string(a.cfg.Workspace), owner); err == nil && (u.DisplayName != "" || u.Handle != "") {
			owner = u.DisplayName
			if owner == "" {
				owner = u.Handle
			}
		} else if err != nil && !store.IsNotFound(err) {
			return nil, internal(err)
		}
		lines = append(lines, "The personal profile "+r.ID+" of "+owner+" is on it; its data may stay on that machine.")
	}
	return lines, nil
}

// cut ends the host's connections numbered below number on every gateway process: those of before the change, which
// raised the number to number.
func (a *Admin) cut(ctx context.Context, h gen.BrowserHost, number int64) gen.BrowserHostCut {
	out := gen.BrowserHostCut{Host: h, Unreached: []string{}}
	if a.cfg.Cut != nil {
		if u := a.cfg.Cut(ctx, h.Id, number); u != nil {
			out.Unreached = u
		}
	}
	return out
}

// changeHost applies change to a host that the caller may manage, and returns it as it is then, with the number of its
// connection as the change left it.
func (a *Admin) changeHost(ctx context.Context, id string, change func(BrowserHosts, core.Principal) (store.BrowserHost, error)) (gen.BrowserHost, int64, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return gen.BrowserHost{}, 0, err
	}
	hs, err := a.hosts()
	if err != nil {
		return gen.BrowserHost{}, 0, err
	}
	if _, err := a.managedHost(ctx, p, id); err != nil {
		return gen.BrowserHost{}, 0, err
	}
	row, err := change(hs, p)
	if err != nil {
		return gen.BrowserHost{}, 0, err
	}
	h, err := a.managedHost(ctx, p, id)
	return h, row.Connection, err
}

// managedHost returns a host that p may manage. Any other is not found, so that a member learns nothing of others' hosts.
func (a *Admin) managedHost(ctx context.Context, p core.Principal, id string) (gen.BrowserHost, error) {
	rows, err := a.browserHosts(ctx, p, &id, true, 1)
	if err != nil {
		return gen.BrowserHost{}, err
	}
	if len(rows) != 1 || !mayManageHost(p, rows[0].BrowserHost.Scope, rows[0].BrowserHost.OwnerUserID) {
		return gen.BrowserHost{}, kelso.New(problem.NotFound, "browser host")
	}
	return hostView(rows[0]), nil
}

// browserHosts reads hosts, at most max: for a caller who may not manage every host, only their own personal ones.
func (a *Admin) browserHosts(ctx context.Context, p core.Principal, id *string, removed bool, max int32) (rows []store.BrowserHostListRow, err error) {
	var owner *string
	if !p.HasScope(core.ScopeAdminBrokers) {
		o := string(p.Root())
		owner = &o
	}
	err = a.tx(ctx, func(q *store.Queries) error {
		rows, err = q.BrowserHostList(ctx, store.BrowserHostListParams{WorkspaceID: string(a.cfg.Workspace), Pick: id,
			Owner: owner, Removed: removed, Max: max})
		return internal(err)
	})
	return rows, err
}

// hostView is a host for the API. The code it shows is left out: a person types it from the host.
func hostView(r store.BrowserHostListRow) gen.BrowserHost {
	h := r.BrowserHost
	v := gen.BrowserHost{Id: h.ID, Name: h.Name, Status: gen.BrowserHostStatus(h.Status), Scope: gen.BrowserHostScope(h.Scope),
		LastConnection: h.LastConnection, PersonSignIns: &r.PersonSignIns,
		Owner: h.OwnerUserID, Machine: r.LocalMachine, CreatedAt: h.CreatedAt.UTC(), ApprovedAt: h.ApprovedAt, ApprovedBy: h.ApprovedBy,
		WithdrawnAt: h.WithdrawnAt, WithdrawnBy: h.WithdrawnBy, CertificateExpiresAt: h.CertNotAfter}
	if h.Version != "" {
		v.Version = &h.Version
	}
	if h.RegisteredFrom != "" {
		v.RegisteredFrom = &h.RegisteredFrom
	}
	return v
}
