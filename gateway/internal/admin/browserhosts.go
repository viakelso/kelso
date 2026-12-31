package admin

import (
	"context"
	"errors"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
)

// BrowserHosts enrols and changes browser hosts (tunnelhub.Hub; 38 Enrolment). Each change writes its own audit entry.
type BrowserHosts interface {
	PauseHost(ctx context.Context, wsp core.WorkspaceID, id string, pause bool, by core.PrincipalID) (store.BrowserHost, error)
	WithdrawHost(ctx context.Context, wsp core.WorkspaceID, id string, by core.PrincipalID) (store.BrowserHost, error)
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

// ListBrowserHosts lists the hosts that the caller may manage.
func (a *Admin) ListBrowserHosts(ctx context.Context, _ gen.ListBrowserHostsRequestObject) (gen.ListBrowserHostsResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := a.browserHosts(ctx, nil)
	if err != nil {
		return nil, err
	}
	out := gen.ListBrowserHosts200JSONResponse{Items: []gen.BrowserHost{}, Complete: true}
	for _, r := range rows {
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

// PauseBrowserHost pauses a host and cuts its connection on every gateway process (step-up, checked by the caller).
func (a *Admin) PauseBrowserHost(ctx context.Context, req gen.PauseBrowserHostRequestObject) (gen.PauseBrowserHostResponseObject, error) {
	h, err := a.changeHost(ctx, req.Host, func(hs BrowserHosts, p core.Principal) (store.BrowserHost, error) {
		return hs.PauseHost(ctx, a.cfg.Workspace, req.Host, true, p.ID)
	})
	if err != nil {
		return nil, err
	}
	return gen.PauseBrowserHost200JSONResponse(a.cut(ctx, h)), nil
}

// ResumeBrowserHost lets a paused host in again (step-up, checked by the caller).
func (a *Admin) ResumeBrowserHost(ctx context.Context, req gen.ResumeBrowserHostRequestObject) (gen.ResumeBrowserHostResponseObject, error) {
	h, err := a.changeHost(ctx, req.Host, func(hs BrowserHosts, p core.Principal) (store.BrowserHost, error) {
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
	h, err := a.changeHost(ctx, req.Host, func(hs BrowserHosts, p core.Principal) (store.BrowserHost, error) {
		return hs.WithdrawHost(ctx, a.cfg.Workspace, req.Host, p.ID)
	})
	if err != nil {
		return nil, err
	}
	return gen.WithdrawBrowserHost200JSONResponse(a.cut(ctx, h)), nil
}

// cut ends the host's connection on every gateway process.
func (a *Admin) cut(ctx context.Context, h gen.BrowserHost) gen.BrowserHostCut {
	out := gen.BrowserHostCut{Host: h, Unreached: []string{}}
	if a.cfg.Cut != nil {
		if u := a.cfg.Cut(ctx, h.Id); u != nil {
			out.Unreached = u
		}
	}
	return out
}

// changeHost applies change to a host that the caller may manage, and returns it as it is then.
func (a *Admin) changeHost(ctx context.Context, id string, change func(BrowserHosts, core.Principal) (store.BrowserHost, error)) (gen.BrowserHost, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return gen.BrowserHost{}, err
	}
	hs, err := a.hosts()
	if err != nil {
		return gen.BrowserHost{}, err
	}
	if _, err := a.managedHost(ctx, p, id); err != nil {
		return gen.BrowserHost{}, err
	}
	if _, err := change(hs, p); err != nil {
		return gen.BrowserHost{}, err
	}
	return a.managedHost(ctx, p, id)
}

// managedHost returns a host that p may manage. Any other is not found, so that a member learns nothing of others' hosts.
func (a *Admin) managedHost(ctx context.Context, p core.Principal, id string) (gen.BrowserHost, error) {
	rows, err := a.browserHosts(ctx, &id)
	if err != nil {
		return gen.BrowserHost{}, err
	}
	if len(rows) != 1 || !mayManageHost(p, rows[0].BrowserHost.Scope, rows[0].BrowserHost.OwnerUserID) {
		return gen.BrowserHost{}, kelso.New(problem.NotFound, "browser host")
	}
	return hostView(rows[0]), nil
}

func (a *Admin) browserHosts(ctx context.Context, id *string) (rows []store.BrowserHostListRow, err error) {
	err = a.tx(ctx, func(q *store.Queries) error {
		rows, err = q.BrowserHostList(ctx, string(a.cfg.Workspace), id)
		return internal(err)
	})
	return rows, err
}

// hostView is a host for the API. The code it shows is left out: a person types it from the host.
func hostView(r store.BrowserHostListRow) gen.BrowserHost {
	h := r.BrowserHost
	v := gen.BrowserHost{Id: h.ID, Name: h.Name, Status: gen.BrowserHostStatus(h.Status), Scope: gen.BrowserHostScope(h.Scope),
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
