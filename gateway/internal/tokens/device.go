package tokens

import (
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// The device flow (RFC 8628; 05 grants: device_code). `kelso login` asks for a device code and shows the user code;
// the user confirms it in the web UI with a step-up in the workspace's confirmation method (a passkey, or a fresh
// sign-in at the upstream provider); the CLI polls and gets one token family, once.
//
// User codes without vowels, 10-minute codes, limits on open requests and on starts per minute, decisions that count
// once (a second concurrent approval is refused), the device code single-use, and neither the device code nor any token
// in logs or audit entries. The device principal and its family are created when the approved code is redeemed, in the
// same transaction, so an approval that is never collected leaves nothing to revoke.

// DeviceAuthorization implements core.AuthorizationServer: POST /oauth2/device_authorization.
func (s *Service) DeviceAuthorization(ctx context.Context, wsp core.WorkspaceID, req core.DeviceAuthorizationRequest) (core.DeviceAuthorizationGrant, error) {
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return core.DeviceAuthorizationGrant{}, oauthInternal(errors.New("tokens: malformed workspace"))
	}
	c, err := s.client(ctx, wsp, req.ClientID, GrantDeviceCode)
	if err != nil {
		return core.DeviceAuthorizationGrant{}, err
	}
	scopes, ok := parseScope(req.Scope)
	if !ok {
		return core.DeviceAuthorizationGrant{}, oauthErr("invalid_scope", "")
	}
	if scopes == nil {
		scopes = DefaultScopes
	}
	// Admin areas and deciding approvals are for a passkey-backed web session (05 Scopes): a device never holds
	// them. They are dropped, not refused (RFC 6749 §3.3), and the token response names the scopes granted.
	scopes = withoutSessionOnly(scopes)
	if len(scopes) == 0 {
		return core.DeviceAuthorizationGrant{}, oauthErr("invalid_scope", "")
	}
	var jkt *string
	var startProof *proof
	if req.DPoP != "" {
		pr, err := s.verifyProof(ctx, proofInput{wsp: wsp, proof: req.DPoP, method: req.Method, url: req.URL})
		if err != nil {
			return core.DeviceAuthorizationGrant{}, s.dpopOAuthErr(ctx, wsp, err)
		}
		jkt, startProof = &pr.jkt, &pr
	} else if !c.AllowBearer {
		// kelso's own clients bind the device's key from the start (RFC 9449 §10, device flow).
		return core.DeviceAuthorizationGrant{}, oauthErr("invalid_dpop_proof", "a DPoP proof is required")
	}
	pairing, err := startPairing(req, c, jkt)
	if err != nil {
		return core.DeviceAuthorizationGrant{}, err
	}
	var b [32]byte
	_, _ = rand.Read(b[:])
	deviceCode := b64.EncodeToString(b[:])
	now := s.now()
	interval := int32(s.cfg.DeviceInterval / time.Second) //nolint:gosec // New clamps the interval to 1–60 s
	var userCode string
	err = s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		if err := q.PurgeDeviceAuthorizations(ctx, string(wsp), now.Add(-time.Hour)); err != nil {
			return oauthInternal(err)
		}
		n, err := q.CountDeviceAuthorizations(ctx, store.CountDeviceAuthorizationsParams{WorkspaceID: string(wsp), Now: now,
			Since: now.Add(-time.Minute), Jkt: jkt, ClientAddress: req.ClientAddr})
		if err != nil {
			return oauthInternal(err)
		}
		wait, why := time.Duration(0), "too many sign-ins were started here" // wait: until one that counts no longer does
		if int(n.KeyOpen) >= s.cfg.DeviceMaxOpen {
			wait, why = n.KeyOpenUntil.Sub(now), why+" and not finished"
		}
		if int(n.KeyRecent) >= s.cfg.DeviceStarts {
			wait = max(wait, n.KeyRecentSince.Add(time.Minute).Sub(now))
		}
		if wait > 0 {
			full := oauthErr("slow_down", why)
			full.RetryAfter = wait
			return full
		}
		if err := s.spendOAuth(startProof); err != nil {
			return err
		}
		if err := s.makeRoom(ctx, q, wsp, int(n.Open)-s.cfg.DeviceRequests+1, now); err != nil {
			return err
		}
		userCode = NormalizeUserCode(NewUserCode())
		_, err = q.InsertDeviceAuthorization(ctx, store.InsertDeviceAuthorizationParams{
			WorkspaceID: string(wsp), ID: ids.New(ids.PrefixDeviceAuth), DeviceCodeHash: HashSecret(deviceCode),
			UserCode: userCode, ClientID: c.ID, Scopes: scopes, DpopJkt: jkt, PollInterval: interval,
			ExpiresAt: now.Add(s.cfg.DeviceCodeTTL), CreatedAt: now, ClientAddress: req.ClientAddr, AgentPairing: pairing,
		})
		if store.IsUniqueViolation(err) {
			// A user code collision (about 1 in 2^34 per open code): the client simply asks again.
			return oauthErr("slow_down", "try again")
		}
		if err != nil {
			return oauthInternal(err)
		}
		return nil
	})
	if err != nil {
		return core.DeviceAuthorizationGrant{}, asOAuth(err)
	}
	// No verification_uri_complete: the user types the code shown on the device (RFC 8628 §5.4).
	return core.DeviceAuthorizationGrant{
		AgentPairing: req.Pairing != nil, DeviceCode: deviceCode, UserCode: displayUserCode(userCode), VerificationURI: s.issuer + s.cfg.VerificationPath + pairingQuery(req.Pairing != nil),
		ExpiresIn: int(s.cfg.DeviceCodeTTL / time.Second), Interval: int(interval),
	}, nil
}

// makeRoom deletes n undecided device requests, each the oldest one of the busiest client network
// (core.Crowd), so that one more stays within Config.DeviceRequests. An approved request is someone's sign-in about to finish and stays.
func (s *Service) makeRoom(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, n int, now time.Time) error {
	if n <= 0 {
		return nil
	}
	if s.deviceFull.Allow(now, time.Minute) {
		s.log.Warn("the workspace's device sign-in requests are at their limit; new ones replace the oldest of the busiest client network",
			"workspace", string(wsp), "limit", s.cfg.DeviceRequests)
	}
	open, err := q.ListPendingDeviceAuthorizations(ctx, string(wsp), now) // oldest first
	if err != nil {
		return oauthInternal(err)
	}
	if n > len(open) {
		return oauthErr("slow_down", "too many device requests; try again later")
	}
	var crowd core.Crowd[string]
	for _, da := range open {
		a, _ := netip.ParseAddr(da.ClientAddress) // the zero Addr when it isn't known
		crowd.Add(a, da.ID)
	}
	drop := make([]string, 0, n)
	for range n {
		e := crowd.Next()
		crowd.Remove(e)
		drop = append(drop, e.Value)
	}
	if err := q.DeleteDeviceAuthorizations(ctx, string(wsp), drop); err != nil {
		return oauthInternal(err)
	}
	return nil
}

// grantDeviceCode is the poll (RFC 8628 §3.4, §3.5): authorization_pending until decided, slow_down when polled
// faster than the interval (which then grows by 5 s), access_denied, expired_token, and on approval one family for
// a new device principal, exactly once.
func (s *Service) grantDeviceCode(ctx context.Context, wsp ids.WorkspaceID, req core.TokenRequest) (core.TokenResult, error) {
	if len(req.DeviceCode) != 43 {
		return core.TokenResult{}, oauthErr("invalid_grant", "")
	}
	c, err := s.client(ctx, wsp, req.ClientID, GrantDeviceCode)
	if err != nil {
		return core.TokenResult{}, err
	}
	pr, err := s.tokenProof(ctx, wsp, req)
	if err != nil {
		return core.TokenResult{}, err
	}
	var m minted
	var pollErr error // returned after a commit that records the poll
	err = s.withRefreshIDs(ctx, wsp, func(q *store.Queries, fresh *refreshIDs) error {
		da, err := q.GetDeviceAuthorizationByCode(ctx, string(wsp), HashSecret(req.DeviceCode))
		if err != nil {
			if store.IsNotFound(err) {
				return oauthErr("expired_token", "")
			}
			return oauthInternal(err)
		}
		if da.ClientID != c.ID {
			return oauthErr("invalid_grant", "")
		}
		now := s.now()
		if !now.Before(da.ExpiresAt) || da.Status == "consumed" || da.Status == "expired" {
			return oauthErr("expired_token", "")
		}
		// A removal locks the person before their devices. Take that lock before recording a poll or minting either login.
		if da.UserID != nil {
			active, err := lockActive(ctx, q, wsp, *da.UserID)
			if err != nil {
				return oauthInternal(err)
			}
			if !active {
				return oauthErr("access_denied", "the approving person is not an active member")
			}
		}
		// Rate: a poll inside the interval gets slow_down and a longer interval (RFC 8628 §3.5).
		interval := da.PollInterval
		if da.LastPolledAt != nil && now.Before(da.LastPolledAt.Add(time.Duration(interval)*time.Second)) {
			interval += 5
			pollErr = oauthErr("slow_down", "")
		}
		if err := q.PollDeviceAuthorization(ctx, &now, interval, string(wsp), da.ID); err != nil {
			return oauthInternal(err)
		}
		if pollErr != nil {
			return nil
		}
		switch da.Status {
		case "pending":
			pollErr = oauthErr("authorization_pending", "")
			return nil
		case "denied":
			pollErr = oauthErr("access_denied", "")
			return nil
		case "approved":
		default:
			return oauthErr("expired_token", "")
		}
		// Approved: the proof key must be the one bound at the start, if one was.
		jkt := ""
		switch {
		case pr != nil:
			jkt = pr.jkt
		case !c.AllowBearer:
			return oauthErr("invalid_dpop_proof", "a DPoP proof is required")
		}
		if da.DpopJkt != nil && !hmacEqual(*da.DpopJkt, jkt) {
			return oauthErr("invalid_dpop_proof", "key mismatch")
		}
		if err := s.spendOAuth(pr); err != nil {
			return err
		}
		if da.UserID == nil {
			return oauthInternal(errors.New("tokens: approved device authorization without user"))
		}
		if len(da.AgentPairing) > 0 {
			m, err = s.collectAgentPairing(ctx, q, fresh, wsp, da)
			return err
		}
		user := core.UserID(*da.UserID)
		// The device gets what it asked for within what the approving user's roles allow (05 rule 1).
		_, bound, err := userBound(ctx, q, wsp, string(user))
		if err != nil {
			return err
		}
		scopes := intersectScopes(da.Scopes, bound)
		if len(scopes) == 0 {
			return oauthErr("invalid_scope", "the approving user's roles allow none of the requested scopes")
		}
		devID := ids.New(ids.PrefixDevice)
		famID := ids.New(ids.PrefixFamily)
		if _, err := q.ConsumeDeviceAuthorization(ctx, store.ConsumeDeviceAuthorizationParams{
			FamilyID: &famID, DeviceID: &devID, WorkspaceID: string(wsp), ID: da.ID, Now: now,
		}); err != nil {
			if store.IsNotFound(err) {
				return oauthErr("expired_token", "") // a concurrent poll redeemed it
			}
			return oauthInternal(err)
		}
		if _, err := q.InsertDevice(ctx, store.InsertDeviceParams{
			WorkspaceID: string(wsp), ID: devID, UserID: string(user), Name: da.DeviceName, DpopJkt: strPtr(jkt),
		}); err != nil {
			return oauthInternal(err)
		}
		addr := req.ClientAddr
		if addr == "" {
			addr = da.ClientAddress
		}
		if err := s.touch(ctx, q, wsp, devID, addr); err != nil {
			return err
		}
		m, err = s.createFamily(ctx, q, fresh, familySpec{
			wsp: wsp, id: famID, principal: core.PrincipalID(devID), root: core.PrincipalID(user), level: core.LevelStandard,
			scopes: scopes, jkt: jkt, clientID: c.ID, aud: s.issuer + "/v1", refreshable: true, grant: "device_code",
		})
		return err
	})
	if err != nil {
		return core.TokenResult{}, asOAuth(err)
	}
	if pollErr != nil {
		return core.TokenResult{}, pollErr
	}
	return s.finish(ctx, m, "")
}

// deviceView is the confirm page's view.
func (s *Service) deviceView(da store.DeviceAuthorization, now time.Time) core.DeviceAuthorization {
	st := da.Status
	if (st == "pending" || st == "approved") && !now.Before(da.ExpiresAt) {
		st = "expired"
	}
	out := core.DeviceAuthorization{
		UserCode: displayUserCode(da.UserCode), ClientID: da.ClientID, ClientName: s.clients[da.ClientID].Name,
		Scopes: da.Scopes, Status: st, CreatedAt: da.CreatedAt, ExpiresAt: da.ExpiresAt, ClientAddress: da.ClientAddress,
	}
	if a, err := readPairing(da.AgentPairing); err == nil && a != nil {
		out.Pairing = &a.AgentPairing
	}
	return out
}

// withinRolesView shows the scopes the device will hold: what it asked for, bounded by the confirming user's roles
// (the token is minted within them, 05 rule 1), so the page never lists a scope the user can't give.
func (s *Service) withinRolesView(ctx context.Context, q *store.Queries, p core.Principal, v *core.DeviceAuthorization) error {
	_, bound, err := userBound(ctx, q, p.Workspace, string(p.ID))
	if err != nil {
		return err
	}
	v.Scopes = intersectScopes(v.Scopes, bound)
	if v.Pairing != nil {
		v.Scopes = intersectScopes(v.Scopes, agentDefaultScopes)
	}
	return nil
}

// webUser checks that p is a user with a web session: the only principal that may confirm a device.
func webUser(p core.Principal) error {
	if p.Kind != ids.KindUser || p.WebSession == "" || p.Family != "" || ids.Check(ids.PrefixUser, string(p.ID)) != nil {
		return kelso.New(problem.InsufficientScope, "a signed-in user must confirm devices")
	}
	return nil
}

// GetDeviceAuthorization implements core.AuthorizationServer: the confirm page's lookup. Unknown, decided and
// expired codes are all not_found, so the page can't be used to learn about other requests.
func (s *Service) GetDeviceAuthorization(ctx context.Context, p core.Principal, userCode string) (core.DeviceAuthorization, error) {
	if err := webUser(p); err != nil {
		return core.DeviceAuthorization{}, err
	}
	code := NormalizeUserCode(userCode)
	if code == "" {
		return core.DeviceAuthorization{}, kelso.New(problem.NotFound, "device authorization")
	}
	var out core.DeviceAuthorization
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		da, err := q.GetDeviceAuthorizationByUserCode(ctx, string(p.Workspace), code)
		if err != nil {
			if store.IsNotFound(err) {
				return kelso.New(problem.NotFound, "device authorization")
			}
			return kelso.Wrap(problem.Internal, err, "")
		}
		out = s.deviceView(da, s.now())
		if out.Status != "pending" {
			return kelso.New(problem.NotFound, "device authorization")
		}
		return s.withinRolesView(ctx, q, p, &out)
	})
	return out, asKelso(err)
}

// DecideDeviceAuthorization implements core.AuthorizationServer. Approval widens access, so it needs a step-up bound
// to the decision (05 Step-up) in the workspace's confirmation method (05 Confirmations): a passkey assertion, or an
// upstream confirmation that VerifyStepUp spends through the Confirmer. Either way the hash is DeviceDecisionHash,
// computed here from the user code, verdict, name and scopes, so a confirmation made for one decision decides no
// other. Denial narrows and needs only the session. The decision is a compare-and-set on the pending row: of two
// concurrent decisions only one counts, the other gets approval_closed.
func (s *Service) DecideDeviceAuthorization(ctx context.Context, p core.Principal, userCode string, d core.DeviceDecision) (core.DeviceAuthorization, error) {
	if err := webUser(p); err != nil {
		return core.DeviceAuthorization{}, err
	}
	var paired bool
	if err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		da, err := q.GetDeviceAuthorizationByUserCode(ctx, string(p.Workspace), NormalizeUserCode(userCode))
		if store.IsNotFound(err) {
			return errNotFound("device authorization")
		}
		if err != nil {
			return err
		}
		paired = len(da.AgentPairing) > 0
		return nil
	}); err != nil {
		return core.DeviceAuthorization{}, asKelso(err)
	}
	if paired {
		return s.decideAgentPairing(ctx, p, userCode, d)
	}
	if d.Pairing != nil {
		return core.DeviceAuthorization{}, kelso.New(problem.InvalidInput, "not an agent pairing")
	}
	code := NormalizeUserCode(userCode)
	if code == "" {
		return core.DeviceAuthorization{}, kelso.New(problem.NotFound, "device authorization")
	}
	name := d.DeviceName
	if len(name) > 100 || !printable(name) {
		return core.DeviceAuthorization{}, kelso.New(problem.InvalidInput, "device_name")
	}
	var status string
	switch d.Verdict {
	case "approve":
		status = "approved"
		if s.stepUp == nil || d.StepUp == nil {
			return core.DeviceAuthorization{}, kelso.New(problem.StepUpRequired, "")
		}
		h, err := DeviceDecisionHash(string(p.Workspace), userCode, d.Verdict, name, d.Scopes...)
		if err != nil {
			return core.DeviceAuthorization{}, kelso.Wrap(problem.Internal, err, "")
		}
		if err := s.stepUp.VerifyStepUp(ctx, p, h, *d.StepUp); err != nil {
			return core.DeviceAuthorization{}, err
		}
	case "deny":
		status = "denied"
		if d.Scopes != nil {
			return core.DeviceAuthorization{}, kelso.New(problem.InvalidInput, "scopes: only with approve")
		}
	default:
		return core.DeviceAuthorization{}, kelso.New(problem.InvalidInput, "verdict")
	}
	if d.Scopes != nil && (len(d.Scopes) == 0 || len(d.Scopes) > 32) {
		return core.DeviceAuthorization{}, kelso.New(problem.InvalidInput, "scopes")
	}
	var out core.DeviceAuthorization
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		now := s.now()
		uid := string(p.ID)
		// The approver may narrow what the device asked for (22 Device confirm): the granted scopes must be a
		// subset of the request's as the page showed them, within the approver's roles.
		var granted []string
		if d.Scopes != nil {
			prev, err := q.GetDeviceAuthorizationByUserCode(ctx, string(p.Workspace), code)
			if err != nil {
				if store.IsNotFound(err) {
					return kelso.New(problem.NotFound, "device authorization")
				}
				return kelso.Wrap(problem.Internal, err, "")
			}
			view := s.deviceView(prev, now)
			if err := s.withinRolesView(ctx, q, p, &view); err != nil {
				return err
			}
			if !subsetScopes(d.Scopes, view.Scopes) || len(slices.Compact(slices.Sorted(slices.Values(d.Scopes)))) != len(d.Scopes) {
				return kelso.New(problem.InvalidInput, "scopes: only scopes the device asked for, once each")
			}
			granted = d.Scopes
		}
		da, err := q.DecideDeviceAuthorization(ctx, store.DecideDeviceAuthorizationParams{
			Status: status, UserID: &uid, DeviceName: name, WorkspaceID: string(p.Workspace), UserCode: code, Now: now,
			Scopes: granted,
		})
		if err != nil {
			if store.IsNotFound(err) {
				// Unknown, already decided, consumed or expired: tell apart only "it was there".
				if prev, gerr := q.GetDeviceAuthorizationByUserCode(ctx, string(p.Workspace), code); gerr == nil {
					return kelso.New(problem.ApprovalClosed, s.deviceView(prev, now).Status)
				}
				return kelso.New(problem.NotFound, "device authorization")
			}
			return kelso.Wrap(problem.Internal, err, "")
		}
		out = s.deviceView(da, now)
		if err := s.withinRolesView(ctx, q, p, &out); err != nil {
			return err
		}
		return s.appendAudit(ctx, q, p.Workspace, "device."+status, map[string]any{
			"device_authorization": da.ID, "user": uid, "client_id": da.ClientID, "scopes": da.Scopes,
			"narrowed": granted != nil,
		})
	})
	return out, asKelso(err)
}

func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return false
		}
	}
	return true
}
