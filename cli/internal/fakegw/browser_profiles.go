package fakegw

import (
	"context"
	"fmt"
	"slices"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	kelso "viakelso.com/kelso/sdk/go"
)

func (g *Gateway) profile(ref string) *gen.BrowserProfile {
	for i := range g.Profiles {
		if g.Profiles[i].Id == ref || g.Profiles[i].Label == ref {
			return &g.Profiles[i]
		}
	}
	return nil
}

func (g *Gateway) ListBrowserProfiles(context.Context, gen.ListBrowserProfilesRequestObject) (gen.ListBrowserProfilesResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	items := []gen.BrowserProfile{}
	for _, v := range g.Profiles {
		if v.DeletedAt == nil && v.DismissedAt == nil {
			items = append(items, v)
		}
	}
	return gen.ListBrowserProfiles200JSONResponse{Items: items, Workers: append([]gen.BrowserProfileWorker{}, g.ProfileWorkers...)}, nil
}
func (g *Gateway) GetBrowserProfile(_ context.Context, r gen.GetBrowserProfileRequestObject) (gen.GetBrowserProfileResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if v := g.profile(r.Profile); v != nil {
		return gen.GetBrowserProfile200JSONResponse(*v), nil
	}
	return gen.GetBrowserProfiledefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, "browser profile"), StatusCode: 404}, nil
}
func (g *Gateway) CreateBrowserProfile(_ context.Context, r gen.CreateBrowserProfileRequestObject) (gen.CreateBrowserProfileResponseObject, error) {
	if !g.checkStepUp(r.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/browser-profiles", Body: r.Body}) {
		return gen.CreateBrowserProfiledefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.profile(r.Body.Label) != nil {
		return gen.CreateBrowserProfiledefaultApplicationProblemPlusJSONResponse{Body: Prob("conflict", 409, "label"), StatusCode: 409}, nil
	}
	var worker *gen.BrowserProfileWorker
	for i := range g.ProfileWorkers {
		h := &g.ProfileWorkers[i]
		if r.Body.Worker != nil && *r.Body.Worker != h.Id && *r.Body.Worker != h.Name {
			continue
		}
		if r.Body.Shared != nil && *r.Body.Shared && h.Scope != "shared" {
			continue
		}
		if worker != nil {
			return gen.CreateBrowserProfiledefaultApplicationProblemPlusJSONResponse{Body: Prob("invalid_input", 400, "choose a worker"), StatusCode: 400}, nil
		}
		worker = h
	}
	if worker == nil {
		return gen.CreateBrowserProfiledefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, "browser worker"), StatusCode: 404}, nil
	}
	hosts := []string{"*"}
	if r.Body.Hosts != nil {
		hosts = *r.Body.Hosts
	}
	v := gen.BrowserProfile{Id: fmt.Sprintf("con_%026d", len(g.Profiles)+1), Label: r.Body.Label, Scope: "personal", Worker: worker.Id, WorkerName: worker.Name, Operator: worker.Operator, Status: "active", Hosts: hosts, CanManage: true, CanRelease: true, Uncertain: []gen.BrowserProfileUncertain{}}
	if r.Body.Shared != nil && *r.Body.Shared {
		v.Scope = "shared"
	}
	g.Profiles = append(g.Profiles, v)
	return gen.CreateBrowserProfile201JSONResponse(v), nil
}
func (g *Gateway) UpdateBrowserProfile(_ context.Context, r gen.UpdateBrowserProfileRequestObject) (gen.UpdateBrowserProfileResponseObject, error) {
	g.mu.Lock()
	v := g.profile(r.Profile)
	if v == nil {
		g.mu.Unlock()
		return gen.UpdateBrowserProfiledefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, "browser profile"), StatusCode: 404}, nil
	}
	loose := r.Body.Paused != nil && !*r.Body.Paused && v.Status != "active"
	if r.Body.Hosts != nil {
		for _, host := range *r.Body.Hosts {
			loose = loose || !slices.Contains(v.Hosts, host)
		}
	}
	g.mu.Unlock()
	if loose && !g.checkStepUp(r.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/browser-profiles/{profile}/settings", Params: map[string]string{"profile": r.Profile}, Body: r.Body}) {
		return gen.UpdateBrowserProfiledefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	v = g.profile(r.Profile)
	if r.Body.Dismiss != nil && *r.Body.Dismiss {
		v.DismissedAt = new(g.now())
	}
	if r.Body.Label != nil {
		v.Label = *r.Body.Label
	}
	if r.Body.Hosts != nil {
		v.Hosts = *r.Body.Hosts
	}
	if r.Body.Paused != nil {
		v.Status = "active"
		if *r.Body.Paused {
			v.Status = "disabled"
		}
	}
	return gen.UpdateBrowserProfile200JSONResponse(*v), nil
}
func (g *Gateway) DeleteBrowserProfile(_ context.Context, r gen.DeleteBrowserProfileRequestObject) (gen.DeleteBrowserProfileResponseObject, error) {
	if !g.checkStepUp(r.Params.KelsoStepUp, kelso.StepUpRequest{Method: "DELETE", Route: "/v1/browser-profiles/{profile}", Params: map[string]string{"profile": r.Profile}}) {
		return gen.DeleteBrowserProfiledefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if v := g.profile(r.Profile); v != nil {
		v.Status = "removed"
		if v.Worker != "" && v.DeletionRequestedAt == nil {
			v.DeletionRequestedAt = new(g.now())
		}
		return gen.DeleteBrowserProfile200JSONResponse(*v), nil
	}
	return gen.DeleteBrowserProfiledefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, "browser profile"), StatusCode: 404}, nil
}
func (g *Gateway) ReleaseBrowserProfile(_ context.Context, r gen.ReleaseBrowserProfileRequestObject) (gen.ReleaseBrowserProfileResponseObject, error) {
	if !g.checkStepUp(r.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/browser-profiles/{profile}/release", Params: map[string]string{"profile": r.Profile}, Body: r.Body}) {
		return gen.ReleaseBrowserProfiledefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if v := g.profile(r.Profile); v != nil {
		for i := range v.Uncertain {
			if r.Body.AcceptRisk && v.Uncertain[i].Run == r.Body.Run {
				v.Uncertain[i].ReleasedBy = new("usr_ownerownerownerownerowner")
				return gen.ReleaseBrowserProfile200JSONResponse{Uncertain: append([]gen.BrowserProfileUncertain{}, v.Uncertain...)}, nil
			}
		}
	}
	return gen.ReleaseBrowserProfiledefaultApplicationProblemPlusJSONResponse{Body: Prob("conflict", 409, "uncertain browser changed"), StatusCode: 409}, nil
}

func (g *Gateway) GetBrowserProfileUncertain(_ context.Context, r gen.GetBrowserProfileUncertainRequestObject) (gen.GetBrowserProfileUncertainResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if v := g.profile(r.Profile); v != nil {
		return gen.GetBrowserProfileUncertain200JSONResponse{Uncertain: append([]gen.BrowserProfileUncertain{}, v.Uncertain...)}, nil
	}
	return gen.GetBrowserProfileUncertaindefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, "browser profile"), StatusCode: 404}, nil
}

func (g *Gateway) GetBrowserProfileSignIn(_ context.Context, r gen.GetBrowserProfileSignInRequestObject) (gen.GetBrowserProfileSignInResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if v := g.profile(r.Profile); v != nil {
		session := g.PersonSignIns[v.Id]
		if session.Profile = v.Id; session.Used == nil {
			session.Used = new(false)
		}
		return gen.GetBrowserProfileSignIn200JSONResponse(session), nil
	}
	return gen.GetBrowserProfileSignIndefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, "browser profile"), StatusCode: 404}, nil
}
func (g *Gateway) BeginBrowserProfileSignIn(_ context.Context, r gen.BeginBrowserProfileSignInRequestObject) (gen.BeginBrowserProfileSignInResponseObject, error) {
	if !g.checkStepUp(r.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/browser-profiles/{profile}/sign-in", Params: map[string]string{"profile": r.Profile}, Body: r.Body}) {
		return gen.BeginBrowserProfileSignIndefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if v := g.profile(r.Profile); v != nil {
		if g.PersonSignIns == nil {
			g.PersonSignIns = map[string]gen.BrowserPersonSession{}
		}
		refuse := func(code string, status int, detail string) (gen.BeginBrowserProfileSignInResponseObject, error) {
			return gen.BeginBrowserProfileSignIndefaultApplicationProblemPlusJSONResponse{Body: Prob(code, status, detail), StatusCode: status}, nil
		}
		now := g.PersonSignIns[v.Id]
		if now.State != nil && *now.State != "ended" {
			if *now.State == "ending" || r.Body.Clean != nil && *r.Body.Clean == g.PersonSignInKeeps ||
				r.Body.LengthS != nil && (now.EndsAt == nil || !now.EndsAt.Equal(g.now().Add(time.Duration(*r.Body.LengthS)*time.Second))) {
				return refuse("conflict", 409, "finish the running sign-in first before changing its clean start or length")
			}
			now.Profile = v.Id
			return gen.BeginBrowserProfileSignIn200JSONResponse(now), nil
		}
		if r.Body.Clean == nil && now.Used != nil && *now.Used {
			return refuse("invalid_input", 400, "clean: a browser has run on this profile")
		}
		g.PersonSignInKeeps = r.Body.Clean != nil && !*r.Body.Clean
		length := 900
		if r.Body.LengthS != nil {
			length = *r.Body.LengthS
		}
		session := gen.BrowserPersonSession{Profile: v.Id, Used: new(true), Session: new("brs_person"), State: new("person"), EndsAt: new(g.now().Add(time.Duration(length) * time.Second))}
		g.PersonSignIns[v.Id] = session
		return gen.BeginBrowserProfileSignIn200JSONResponse(session), nil
	}
	return gen.BeginBrowserProfileSignIndefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, "browser profile"), StatusCode: 404}, nil
}
func (g *Gateway) EndBrowserProfileSignIn(_ context.Context, r gen.EndBrowserProfileSignInRequestObject) (gen.EndBrowserProfileSignInResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if v := g.profile(r.Profile); v != nil {
		session := g.PersonSignIns[v.Id]
		session.Profile = v.Id
		if session.Session != nil {
			session.State = new("ending")
			g.PersonSignIns[v.Id] = session
		}
		return gen.EndBrowserProfileSignIn200JSONResponse(session), nil
	}
	return gen.EndBrowserProfileSignIndefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, "browser profile"), StatusCode: 404}, nil
}
