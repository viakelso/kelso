package tokenstest

import (
	"context"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// Service is what Follow needs of the token service.
type Service interface {
	core.Bundles
	CreateAgent(ctx context.Context, p core.Principal, name, jkt string, bundles ...string) (core.AgentRecord, error)
	CreateAgentLogin(ctx context.Context, p core.Principal, agent core.AgentID, req core.AgentLoginRequest) (core.AgentLogin, error)
	ListFamilies(ctx context.Context, p core.Principal, pg core.TokenPage) ([]core.TokenFamily, string, error)
	Standing(ctx context.Context, wsp core.WorkspaceID, family core.FamilyID) (core.Principal, error)
}

// Following is an agent's login that follows an access bundle.
type Following struct {
	core.Principal // as the login stood when it was made
	Bundle         core.Bundle
	t              testing.TB
	svc            Service
	web            core.Principal
}

// Follow makes a bundle of these connections for the person whose web session web is, and an agent with these scopes that
// follows it.
func Follow(t testing.TB, svc Service, web core.Principal, scopes []string, connections ...string) *Following {
	t.Helper()
	f := &Following{t: t, svc: svc, web: web}
	b, err := svc.CreateBundle(t.Context(), web, core.BundleWrite{Name: "followed", Connections: connections})
	if err != nil {
		t.Fatal(err)
	}
	f.Bundle = b
	a, err := svc.CreateAgent(t.Context(), web, "follower", NewES256().JKT())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateAgentLogin(t.Context(), web, a.ID, core.AgentLoginRequest{Scopes: scopes, Resources: []string{"api"}, // one login, not another one for /mcp
		Follow: []core.FollowBundle{{Bundle: b.ID, Version: b.Version}}}); err != nil {
		t.Fatal(err)
	}
	fams, _, err := svc.ListFamilies(t.Context(), web, core.TokenPage{})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range fams {
		if x.Principal != core.PrincipalID(a.ID) {
			continue
		}
		if f.Principal, err = svc.Standing(t.Context(), web.Workspace, x.ID); err != nil {
			t.Fatal(err)
		}
		return f
	}
	t.Fatal("the agent has no login")
	return nil
}

// Set gives the bundle these connections, as its person does, with a passkey where that is asked for.
func (f *Following) Set(connections ...string) {
	f.t.Helper()
	w := core.BundleWrite{Name: f.Bundle.Name, Connections: connections, Version: f.Bundle.Version}
	lines, err := f.svc.BundleStepUpDetails(f.t.Context(), f.web, f.Bundle.ID, w)
	if err != nil {
		f.t.Fatal(err)
	}
	ctx, _ := core.WithStepUpShown(core.WithStepUp(f.t.Context()))
	core.VerifiedStepUpShown(ctx, lines)
	b, err := f.svc.UpdateBundle(ctx, f.web, f.Bundle.ID, w)
	if err != nil {
		f.t.Fatal(err)
	}
	f.Bundle = b
}
