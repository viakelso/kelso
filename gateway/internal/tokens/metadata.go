package tokens

import (
	"context"
	"encoding/json"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// Metadata implements core.AuthorizationServer: the RFC 8414 document. It lists only what kelso implements.
func (s *Service) Metadata(_ context.Context, _ core.WorkspaceID) (map[string]any, error) {
	grants := []string{GrantAuthorizationCode, GrantRefreshToken, GrantDeviceCode, GrantTokenExchange}
	methods := []string{"none"}
	scopes := AllScopes
	if s.apps != nil || s.managing != nil {
		methods = append(methods, "private_key_jwt")
	}
	if s.managing != nil {
		grants = append(grants, GrantClientCredentials)
		scopes = append(append([]string{}, AllScopes...), core.ScopeWorkspacesManage)
	}
	if _, ok := s.managing.(AssertingApps); ok {
		grants = append(grants, GrantUserAssertion)
	}
	return map[string]any{
		"issuer":                                         s.issuer,
		"authorization_endpoint":                         s.issuer + "/oauth2/authorize",
		"token_endpoint":                                 s.tokenEndpoint(),
		"device_authorization_endpoint":                  s.issuer + "/oauth2/device_authorization",
		"revocation_endpoint":                            s.issuer + "/oauth2/revoke",
		"jwks_uri":                                       s.issuer + "/oauth2/jwks",
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          grants,
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          methods,
		"revocation_endpoint_auth_methods_supported":     []string{"none"},
		"dpop_signing_alg_values_supported":              []string{AlgES256, AlgEdDSA},
		"scopes_supported":                               scopes,
		"authorization_response_iss_parameter_supported": true,
		"resource_indicators_supported":                  true,
	}, nil
}

// ProtectedResourceMetadata implements core.AuthorizationServer: the RFC 9728 document of "v1" or "mcp".
func (s *Service) ProtectedResourceMetadata(_ context.Context, _ core.WorkspaceID, resource string) (map[string]any, error) {
	aud, ok := s.audience("/" + resource)
	if !ok {
		return nil, kelso.New(problem.NotFound, "resource")
	}
	// Each resource lists the scopes it serves: /mcp only the MCP surface's, so a client that asks for every
	// scope listed isn't sent to request admin scopes it can never use there.
	scopes := AllScopes
	if resource == "mcp" {
		scopes = core.MCPScopes
	}
	return map[string]any{
		"resource":                          aud,
		"authorization_servers":             []string{s.issuer},
		"jwks_uri":                          s.issuer + "/oauth2/jwks",
		"bearer_methods_supported":          []string{"header"},
		"scopes_supported":                  scopes,
		"dpop_signing_alg_values_supported": []string{AlgES256, AlgEdDSA},
		// Bearer stays possible for clients configured for it (05 DPoP), so DPoP isn't required for every token.
		"dpop_bound_access_tokens_required": false,
	}, nil
}

// JWKS implements core.AuthorizationServer: the token-signing keys a verifier may meet now (the staged key, the
// active key and retiring keys inside their overlap), so a rotation never strands a token in flight.
func (s *Service) JWKS(ctx context.Context, wsp core.WorkspaceID) (json.RawMessage, error) {
	list, err := s.keys.Verifiers(ctx, wsp, keywrap.PurposeTokenSign)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	keys := []map[string]string{}
	for _, k := range list {
		m, err := publicJWK(k.PublicKey)
		if err != nil {
			continue
		}
		alg, _ := algFor(k.PublicKey)
		m["kid"], m["alg"], m["use"] = k.ID, alg, "sig"
		keys = append(keys, m)
	}
	out, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return out, nil
}

// DPoPNonce implements core.AuthorizationServer.
func (s *Service) DPoPNonce(ctx context.Context, wsp core.WorkspaceID) (string, error) {
	if !s.cfg.DPoPNonces {
		return "", nil
	}
	n, err := s.nonces.current(ctx, wsp, s.now())
	if err != nil {
		return "", s.fault(ctx, wsp, kelso.Wrap(problem.Internal, err, ""))
	}
	return n, nil
}

// Revoke implements core.AuthorizationServer (RFC 7009): a refresh token or an access token revokes its family and
// the family's subtree. Possession of the token is the authority, as for public clients. Unknown, malformed or
// expired tokens succeed silently (RFC 7009 §2.2), so the endpoint tells nothing about a token.
func (s *Service) Revoke(ctx context.Context, home core.WorkspaceID, token, _ string) error {
	if ids.Check(ids.PrefixWorkspace, string(home)) != nil {
		return nil
	}
	wsp := home
	var fam string
	byRefresh := strings.HasPrefix(token, "kelso_rt_")
	switch {
	case byRefresh:
		id, secret, err := ParseSecret(KindRefresh, token)
		if err != nil {
			return nil
		}
		if wsp, err = s.refreshWorkspace(ctx, home, id); err != nil {
			return oauthInternal(err)
		}
		err = s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			rt, err := q.GetRefreshToken(ctx, string(wsp), id)
			if err != nil {
				if store.IsNotFound(err) {
					return nil
				}
				return err
			}
			if SecretMatches(secret, rt.SecretHash) {
				fam = rt.FamilyID
			}
			return nil
		})
		if err != nil {
			return oauthInternal(err)
		}
	default:
		c, err := s.parseAccess(ctx, token)
		if err != nil {
			return nil
		}
		wsp, fam = ids.WorkspaceID(c.Kelso.Wsp), c.Kelso.Fam
	}
	if fam == "" {
		return nil
	}
	// A device's own sign-in family signs the device out with it (signOutDevice), and an agent's last live family,
	// revoked by its refresh token (the agent's kelso logout), removes the agent (signOutAgent): neither lists as
	// active any more. An access token proves only possession of one; its revocation ends the family alone.
	const reason = "revoked by holder"
	err := s.stop(ctx, wsp, func(q *store.Queries) error {
		if _, err := s.revokeTree(ctx, q, wsp, fam, reason); err != nil {
			return err
		}
		if err := s.signOutDevice(ctx, q, wsp, fam, reason); err != nil {
			return err
		}
		if !byRefresh {
			return nil
		}
		return s.signOutAgent(ctx, q, wsp, fam)
	})
	if err != nil {
		return oauthInternal(err)
	}
	return nil
}
