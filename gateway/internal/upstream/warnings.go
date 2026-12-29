package upstream

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// A removed link ends what it admitted (endAdmitted). A token family doesn't record how its user signed in, so every
// family rooted at the user is revoked: these warnings say so before a person confirms the change.

// UnlinkWarning is shown before a user removes one of their links.
const UnlinkWarning = "Unlinking signs you out of the CLI, agents and app grants in this workspace: every token " +
	"family of yours is revoked, and you sign in again where you used them."

// RemovalWarning says what removing provider id, or changing its issuer, does to its linked users: "" when it has
// none.
func (s *Service) RemovalWarning(ctx context.Context, id core.IdentityProviderID, change string) (string, error) {
	var users []string
	err := s.tx(ctx, func(q *store.Queries) error {
		var err error
		users, err = s.linkedUsers(ctx, q, id)
		return err
	})
	if err != nil || len(users) == 0 {
		return "", err
	}
	left, err := s.stranded(ctx, users)
	if err != nil {
		return "", err
	}
	w := fmt.Sprintf("%s removes the links of %s and signs out their CLI, agents and app grants in this workspace: "+
		"every token family of theirs is revoked, and they sign in again.", change, count(len(users)))
	if len(left) > 0 {
		w += fmt.Sprintf(" For %s (%s) the link is the only way in (no account passkey; idp passkeys follow the "+
			"link): they can't sign in until the host gives each an enrol code (kelso-gateway admin enrol-code --account HANDLE).",
			count(len(left)), strings.Join(left, ", "))
	}
	return w, nil
}

func count(n int) string {
	if n == 1 {
		return "1 user"
	}
	return fmt.Sprintf("%d users", n)
}

// StepUpDetails gives the warnings of the step-ups that remove links (authn.Config.StepUpDetails): unlinking, a new
// issuer and removing the provider. Other requests have none. Only a caller who may change the provider gets its
// count of linked users; the route itself refuses anyone else.
func (s *Service) StepUpDetails(ctx context.Context, p core.Principal, req core.StepUpRequest) ([]string, error) {
	var line string
	var err error
	route := req.Method + " " + req.Route
	if req.Route == "/v1/admin/identity-providers/{idp}" && !p.HasScope(core.ScopeAdminUsers) {
		return nil, kelso.New(problem.InsufficientScope, core.ScopeAdminUsers)
	}
	switch route {
	case "DELETE /v1/me/identities/{identity}":
		line = UnlinkWarning
	case "DELETE /v1/admin/identity-providers/{idp}":
		line, err = s.RemovalWarning(ctx, core.IdentityProviderID(req.Params["idp"]), "Removing the provider")
	case "PUT /v1/admin/identity-providers/{idp}":
		var b struct {
			Issuer string `json:"issuer"`
		}
		id := core.IdentityProviderID(req.Params["idp"])
		if json.Unmarshal(req.Body, &b) != nil || b.Issuer == "" {
			return nil, nil
		}
		cur, err := s.provider(ctx, id)
		if err != nil || cur.Issuer == b.Issuer {
			return nil, nil //nolint:nilerr // the update itself answers an unknown provider
		}
		line, err = s.RemovalWarning(ctx, id, "The new issuer")
		if err != nil {
			return nil, err
		}
	}
	if err != nil || line == "" {
		return nil, err
	}
	return []string{line}, nil
}
