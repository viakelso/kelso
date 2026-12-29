package app

import (
	"context"
	"net/http"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Token families (05 Tokens, 13 Tokens): the caller's own families and the ones delegated under them. Revoking is
// narrowing, so the login itself suffices; a revoked family takes every family under it along.

var tokenColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "PRINCIPAL", Path: "principal"}, {Header: "PARENT", Path: "parent"},
	{Header: "LEVEL", Path: "level"}, {Header: "CLIENT", Path: "client_id"}, {Header: "CREATED", Path: "created_at"},
	{Header: "EXPIRES", Path: "expires_at"}, {Header: "REVOKED", Path: "revoked_at"},
}

func init() {
	register(&command{
		name:     "tokens list",
		summary:  "List the token families you can see: your own and the ones delegated under them",
		examples: []string{"kelso tokens list", "kelso tokens list --json --fields id,principal,revoked_at"},
		run:      runTokensList,
	})
	register(&command{
		name:     "tokens revoke",
		summary:  "Revoke a token family and every family under it; their tokens stop working at once",
		examples: []string{"kelso tokens revoke fam_…", "kelso tokens revoke fam_… --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "family", Required: true}}},
		run:      runTokensRevoke,
	})
}

func runTokensList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	params := &api.ListTokenFamiliesParams{}
	all := []api.TokenFamily{}
	for {
		r, err := s.api().ListTokenFamiliesWithResponse(ctx, params)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		all = append(all, r.JSON200.Items...)
		if r.JSON200.Complete || r.JSON200.Next == nil || len(all) > maxListed {
			break
		}
		params.Cursor = r.JSON200.Next
	}
	return inv.print(all, tokenColumns)
}

func runTokensRevoke(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	fam := inv.str("family")
	r, err := s.api().RevokeTokenFamilyWithResponse(ctx, fam)
	if err := check(r, err, http.StatusNoContent); err != nil {
		return err
	}
	inv.note("Revoked %s and every token family under it.", fam)
	return inv.print(map[string]any{"revoked": fam}, nil)
}
