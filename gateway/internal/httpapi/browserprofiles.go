package httpapi

import (
	"context"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/browsers"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// BrowserProfiles manages profile metadata; browser content never passes through these routes.
type BrowserProfiles interface {
	BeginSignIn(context.Context, core.Principal, string, time.Duration, bool) (browsers.PersonSession, error)
	SignInSession(context.Context, core.Principal, string) (browsers.PersonSession, error)
	OpenSignInViewer(context.Context, core.Principal, string) (browsers.ViewerGrant, error)
	EndSignIn(context.Context, core.Principal, string) (browsers.PersonSession, error)
	Profiles(context.Context, core.Principal) ([]browsers.ProfileView, error)
	ProfileWorkers(context.Context, core.Principal) ([]browsers.ProfileWorker, error)
	GetProfile(context.Context, core.Principal, string) (browsers.ProfileView, error)
	MakeProfile(context.Context, core.Principal, browsers.Profile) (core.ConnectionID, error)
	UpdateProfile(context.Context, core.Principal, string, browsers.ProfileSettings) error
	DeleteProfile(context.Context, core.Principal, string) error
	Free(context.Context, core.Principal, string, string) error
	Uncertain(context.Context, core.Principal, string) ([]browsers.Uncertain, error)
}

func (s *Server) browserProfiles(ctx context.Context, change bool, header *string) (context.Context, BrowserProfiles, core.Principal, error) {
	p, err := principal(ctx)
	if err != nil {
		return ctx, nil, p, err
	}
	if p.ID.Kind() != ids.KindUser || p.Root() != p.ID {
		return ctx, nil, p, kelso.New(problem.PolicyDenied, "only a person manages browser profiles")
	}
	if change {
		if err = profileChangeScope(p); err != nil {
			return ctx, nil, p, err
		}
		if ctx, err = s.steppedUp(ctx, p, header); err != nil {
			return ctx, nil, p, err
		}
	}
	if s.cfg.Profiles == nil {
		return ctx, nil, p, unavailable("browser profiles")
	}
	return ctx, s.cfg.Profiles, p, nil
}

func (s *Server) ListBrowserProfiles(ctx context.Context, _ gen.ListBrowserProfilesRequestObject) (gen.ListBrowserProfilesResponseObject, error) {
	ctx, b, p, err := s.browserProfiles(ctx, false, nil)
	if err != nil {
		return nil, err
	}
	items, err := b.Profiles(ctx, p)
	if err != nil {
		return nil, err
	}
	workers, err := b.ProfileWorkers(ctx, p)
	if err != nil {
		return nil, err
	}
	out := gen.BrowserProfilePage{Items: []gen.BrowserProfile{}, Workers: []gen.BrowserProfileWorker{}}
	for _, v := range items {
		out.Items = append(out.Items, genBrowserProfile(v))
	}
	for _, h := range workers {
		out.Workers = append(out.Workers, gen.BrowserProfileWorker{Id: h.ID, Name: h.Name, Scope: h.Scope, Operator: h.Operator})
	}
	return gen.ListBrowserProfiles200JSONResponse(out), nil
}
func (s *Server) GetBrowserProfile(ctx context.Context, r gen.GetBrowserProfileRequestObject) (gen.GetBrowserProfileResponseObject, error) {
	ctx, b, p, err := s.browserProfiles(ctx, false, nil)
	if err != nil {
		return nil, err
	}
	v, err := b.GetProfile(ctx, p, r.Profile)
	if err != nil {
		return nil, err
	}
	return gen.GetBrowserProfile200JSONResponse(genBrowserProfile(v)), nil
}
func (s *Server) CreateBrowserProfile(ctx context.Context, r gen.CreateBrowserProfileRequestObject) (gen.CreateBrowserProfileResponseObject, error) {
	ctx, b, p, err := s.browserProfiles(ctx, true, r.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	in := browsers.Profile{Label: r.Body.Label, Personal: r.Body.Shared == nil || !*r.Body.Shared}
	if !in.Personal && !p.HasScope(core.ScopeAdminConnections) {
		return nil, kelso.New(problem.InsufficientScope, "shared connection management")
	}
	if r.Body.Worker != nil {
		in.Host = *r.Body.Worker
	}
	if r.Body.Hosts != nil {
		in.Hosts = *r.Body.Hosts
	}
	id, err := b.MakeProfile(ctx, p, in)
	if err != nil {
		return nil, err
	}
	v, err := b.GetProfile(ctx, p, string(id))
	if err != nil {
		return nil, err
	}
	return gen.CreateBrowserProfile201JSONResponse(genBrowserProfile(v)), nil
}
func (s *Server) UpdateBrowserProfile(ctx context.Context, r gen.UpdateBrowserProfileRequestObject) (gen.UpdateBrowserProfileResponseObject, error) {
	ctx, b, p, err := s.browserProfiles(ctx, false, nil)
	if err != nil {
		return nil, err
	}
	if err = profileChangeScope(p); err != nil {
		return nil, err
	}
	ctx, _, err = s.stepUpGiven(ctx, p, r.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	id, err := profileSharedScope(ctx, b, p, r.Profile)
	if err != nil {
		return nil, err
	}
	if err = b.UpdateProfile(ctx, p, id, browsers.ProfileSettings{Hosts: r.Body.Hosts, Paused: r.Body.Paused, Label: r.Body.Label, Dismiss: r.Body.Dismiss}); err != nil {
		return nil, err
	}
	v, err := b.GetProfile(ctx, p, id)
	if err != nil {
		return nil, err
	}
	return gen.UpdateBrowserProfile200JSONResponse(genBrowserProfile(v)), nil
}
func (s *Server) DeleteBrowserProfile(ctx context.Context, r gen.DeleteBrowserProfileRequestObject) (gen.DeleteBrowserProfileResponseObject, error) {
	ctx, b, p, err := s.browserProfiles(ctx, true, r.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	id, err := profileSharedScope(ctx, b, p, r.Profile)
	if err != nil {
		return nil, err
	}
	if err = b.DeleteProfile(ctx, p, id); err != nil {
		return nil, err
	}
	v, err := b.GetProfile(ctx, p, id)
	if err != nil {
		return nil, err
	}
	return gen.DeleteBrowserProfile200JSONResponse(genBrowserProfile(v)), nil
}
func (s *Server) GetBrowserProfileUncertain(ctx context.Context, r gen.GetBrowserProfileUncertainRequestObject) (gen.GetBrowserProfileUncertainResponseObject, error) {
	ctx, b, p, err := s.browserProfiles(ctx, false, nil)
	if err != nil {
		return nil, err
	}
	runs, err := b.Uncertain(ctx, p, r.Profile)
	if err != nil {
		return nil, err
	}
	return gen.GetBrowserProfileUncertain200JSONResponse(genProfileReleaseReview(runs)), nil
}

func (s *Server) ReleaseBrowserProfile(ctx context.Context, r gen.ReleaseBrowserProfileRequestObject) (gen.ReleaseBrowserProfileResponseObject, error) {
	ctx, b, p, err := s.browserProfiles(ctx, true, r.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	id := r.Profile
	if !p.HasScope(core.ScopeAdminConnections) {
		id, err = profileSharedScope(ctx, b, p, r.Profile)
		if err != nil {
			return nil, err
		}
	}
	if !r.Body.AcceptRisk {
		return nil, kelso.New(problem.InvalidInput, browsers.FreeRisk)
	}
	if err = b.Free(ctx, p, id, r.Body.Run); err != nil {
		return nil, err
	}
	runs, err := b.Uncertain(ctx, p, id)
	if err != nil {
		return nil, err
	}
	return gen.ReleaseBrowserProfile200JSONResponse(genProfileReleaseReview(runs)), nil
}

func genProfileReleaseReview(runs []browsers.Uncertain) gen.BrowserProfileReleaseReview {
	out := gen.BrowserProfileReleaseReview{Uncertain: []gen.BrowserProfileUncertain{}}
	for _, u := range runs {
		out.Uncertain = append(out.Uncertain, gen.BrowserProfileUncertain{Run: u.Run, ReleasedBy: nonEmpty(string(u.ReleasedBy)), Since: u.Since, Reason: u.Reason, Until: u.Until})
	}
	return out
}

func genBrowserProfile(v browsers.ProfileView) gen.BrowserProfile {
	out := gen.BrowserProfile{Id: v.ID, Label: v.Label, Scope: v.Scope, Owner: v.Owner, Worker: v.Worker, WorkerName: v.WorkerName, Operator: v.Operator, Status: v.Status, Hosts: v.Hosts,
		CanManage: v.CanManage, CanRelease: v.CanRelease, Uncertain: []gen.BrowserProfileUncertain{}, DeletionRequestedAt: v.DeletionRequestedAt, DeletedAt: v.DeletedAt, DeletionFailed: v.DeletionFailed, DismissedAt: v.DismissedAt}
	if v.WorkerStatus != "" {
		status := gen.BrowserHostStatus(v.WorkerStatus)
		out.WorkerStatus = &status
	}
	for _, u := range v.Uncertain {
		out.Uncertain = append(out.Uncertain, gen.BrowserProfileUncertain{Run: u.Run, ReleasedBy: nonEmpty(string(u.ReleasedBy)), Since: u.Since, Reason: u.Reason, Until: u.Until})
	}
	return out
}

func profileChangeScope(p core.Principal) error {
	if !p.HasScope(core.ScopeAdminConnections) && !p.HasScope(core.ScopeAdminPersonalConnections) {
		return kelso.New(problem.InsufficientScope, "connection management")
	}
	return nil
}
func profileSharedScope(ctx context.Context, b BrowserProfiles, p core.Principal, ref string) (string, error) {
	v, err := b.GetProfile(ctx, p, ref)
	if err != nil {
		return "", err
	}
	if (v.Scope == "shared" || v.Owner != nil && *v.Owner != string(p.ID)) && !p.HasScope(core.ScopeAdminConnections) {
		return "", kelso.New(problem.InsufficientScope, "shared connection management")
	}
	return v.ID, nil
}

func genPersonSession(v browsers.PersonSession) gen.BrowserPersonSession {
	out := gen.BrowserPersonSession{Profile: v.Profile, Session: nonEmpty(v.Session), State: nonEmpty(v.State), Saved: v.Saved, Busy: v.Busy, Used: &v.Used}
	if !v.EndsAt.IsZero() {
		out.EndsAt = &v.EndsAt
	}
	return out
}

func (s *Server) GetBrowserProfileSignIn(ctx context.Context, r gen.GetBrowserProfileSignInRequestObject) (gen.GetBrowserProfileSignInResponseObject, error) {
	ctx, b, p, err := s.browserProfiles(ctx, false, nil)
	if err != nil {
		return nil, err
	}
	v, err := b.SignInSession(ctx, p, r.Profile)
	if err != nil {
		return nil, err
	}
	return gen.GetBrowserProfileSignIn200JSONResponse(genPersonSession(v)), nil
}
func (s *Server) BeginBrowserProfileSignIn(ctx context.Context, r gen.BeginBrowserProfileSignInRequestObject) (gen.BeginBrowserProfileSignInResponseObject, error) {
	ctx, b, p, err := s.browserProfiles(ctx, true, r.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	id, err := profileSharedScope(ctx, b, p, r.Profile)
	if err != nil {
		return nil, err
	}
	var length time.Duration
	if r.Body.LengthS != nil {
		length = time.Duration(*r.Body.LengthS) * time.Second
	}
	if r.Body.Clean == nil {
		now, err := b.SignInSession(ctx, p, id)
		if err != nil {
			return nil, err
		}
		if now.Used && (now.State == "" || now.State == "ended") {
			return nil, kelso.New(problem.InvalidInput, "clean: a browser has run on this profile; say whether to start empty or to keep what is there")
		}
	}
	v, err := b.BeginSignIn(ctx, p, id, length, r.Body.Clean == nil || *r.Body.Clean)
	if err != nil {
		return nil, err
	}
	return gen.BeginBrowserProfileSignIn200JSONResponse(genPersonSession(v)), nil
}
func (s *Server) OpenBrowserProfileViewer(ctx context.Context, r gen.OpenBrowserProfileViewerRequestObject) (gen.OpenBrowserProfileViewerResponseObject, error) {
	ctx, b, p, err := s.browserProfiles(ctx, false, nil)
	if err != nil {
		return nil, err
	}
	if err := profileChangeScope(p); err != nil {
		return nil, err
	}
	id, err := profileSharedScope(ctx, b, p, r.Profile)
	if err != nil {
		return nil, err
	}
	v, err := b.OpenSignInViewer(ctx, p, id)
	if err != nil {
		return nil, err
	}
	return gen.OpenBrowserProfileViewer200JSONResponse{Viewer: v.Viewer, Address: v.Address, ExpiresAt: v.ExpiresAt}, nil
}
func (s *Server) EndBrowserProfileSignIn(ctx context.Context, r gen.EndBrowserProfileSignInRequestObject) (gen.EndBrowserProfileSignInResponseObject, error) {
	ctx, b, p, err := s.browserProfiles(ctx, false, nil)
	if err != nil {
		return nil, err
	}
	v, err := b.EndSignIn(ctx, p, r.Profile)
	if err != nil {
		return nil, err
	}
	return gen.EndBrowserProfileSignIn200JSONResponse(genPersonSession(v)), nil
}
