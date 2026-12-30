package httpapi

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"viakelso.com/kelso/gateway/internal/changeset"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// The mode is the configured workspace's: for a caller of another one, on a route of the allowlist that is open to them,
// it isn't even looked up. Without that check only the ids in the chain would keep them from running as its opener.
func TestSetupElevationIsNotForAnotherWorkspace(t *testing.T) {
	read := errors.New("the mode was looked up")
	home := core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	s := &Server{cfg: Config{Workspace: home, ChangeSets: changeset.New(changeset.Config{
		Tx: func(context.Context, core.WorkspaceID, func(*store.Queries) error) error { return read }})}}
	user, agent := core.PrincipalID(ids.New(ids.PrefixUser)), core.PrincipalID(ids.New(ids.PrefixAgent))
	p := core.Principal{Workspace: home, ID: agent, Kind: ids.KindAgent, Chain: core.Chain{IDs: []core.PrincipalID{user, agent}}}
	r := httptest.NewRequest("POST", "/v1/watches", nil)
	r.Pattern = "POST /v1/watches"
	if _, err := s.setupElevation(t.Context(), r, p); !errors.Is(err, read) {
		t.Fatalf("an agent of the configured workspace: %v", err)
	}
	p.Workspace = core.WorkspaceID(ids.New(ids.PrefixWorkspace))
	if m, err := s.setupElevation(t.Context(), r, p); m != nil || err != nil {
		t.Fatalf("an agent of another workspace: %v %v", m, err)
	}
}
