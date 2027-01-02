package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/screen"
)

// b64 is the API's byte encoding: base64url without padding.
var b64 = base64.RawURLEncoding

func b64s(b []byte) string { return b64.EncodeToString(b) }

func unb64(field, s string) ([]byte, error) {
	b, err := b64.DecodeString(s)
	if err != nil {
		return nil, kelso.New(problem.InvalidInput, field)
	}
	return b, nil
}

func jsonObject(raw json.RawMessage) (gen.JSONObject, error) {
	var o gen.JSONObject
	if len(raw) == 0 {
		return gen.JSONObject{}, nil
	}
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return o, nil
}

func rawObject(o gen.JSONObject) (json.RawMessage, error) {
	if o == nil {
		return nil, nil
	}
	b, err := json.Marshal(o)
	if err != nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	return b, nil
}

func required[T any](b *T) (*T, error) {
	if b == nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	return b, nil
}

func webAuthnRequest(o core.WebAuthnOptions) (gen.WebAuthnRequest, error) {
	pk, err := jsonObject(o.PublicKey)
	return gen.WebAuthnRequest{ChallengeId: o.ChallengeID, PublicKey: pk}, err
}

func webAuthnCreation(o core.WebAuthnOptions) (gen.WebAuthnCreation, error) {
	pk, err := jsonObject(o.PublicKey)
	return gen.WebAuthnCreation{ChallengeId: o.ChallengeID, PublicKey: pk}, err
}

func meOf(p core.Principal) gen.Me {
	chain := make([]string, len(p.Chain.IDs))
	for i, id := range p.Chain.IDs {
		chain[i] = string(id)
	}
	roles := p.Roles
	if roles == nil || p.App != "" { // an app doesn't learn what its user is here
		roles = []string{}
	}
	scopes := p.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	me := gen.Me{Principal: string(p.ID), Workspace: string(p.Workspace), Kind: gen.MeKind(p.Kind), Level: gen.Level(p.Level),
		Roles: roles, Scopes: scopes, Chain: &chain, Use: gen.Use(p.Use())}
	me.Session = nonEmpty(string(p.Session))
	me.AuthorizationExpiresAt = timeOrNil(p.AccessEnds)
	if !p.WebSessionExpiresAt.IsZero() {
		t := p.WebSessionExpiresAt
		me.SessionExpiresAt = &t
	}
	if !p.WebSessionIdleExpiresAt.IsZero() {
		t := p.WebSessionIdleExpiresAt
		me.SessionIdleExpiresAt = &t
	}
	if p.WebSessionIdle > 0 {
		idle := int(p.WebSessionIdle / time.Second)
		me.SessionIdleTimeout = &idle
	}
	return me
}

// timeOrNil is t, nil when it is zero.
func timeOrNil(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func signedInMe(s core.SignedIn) gen.Me {
	me := meOf(s.Principal)
	me.Handle, me.DisplayName = nonEmpty(s.Handle), nonEmpty(s.DisplayName)
	if !s.ExpiresAt.IsZero() {
		t := s.ExpiresAt
		me.SessionExpiresAt = &t
	}
	return me
}

// EnrolOptions starts passkey enrolment with an enrolment code.
func (s *Server) EnrolOptions(ctx context.Context, req gen.EnrolOptionsRequestObject) (gen.EnrolOptionsResponseObject, error) {
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	er := core.EnrolRequest{Code: b.EnrolCode}
	if b.DisplayName != nil {
		er.DisplayName = *b.DisplayName
	}
	o, err := s.cfg.Passkeys.EnrolOptions(ctx, er, clientInfo(ctx))
	if err != nil {
		return nil, err
	}
	c, err := webAuthnCreation(o)
	return gen.EnrolOptions200JSONResponse(c), err
}

// EnrolComplete registers the passkey and signs the user in (a session cookie).
func (s *Server) EnrolComplete(ctx context.Context, req gen.EnrolCompleteRequestObject) (gen.EnrolCompleteResponseObject, error) {
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	resp, err := attestation(*b)
	if err != nil {
		return nil, err
	}
	si, err := s.cfg.Passkeys.EnrolComplete(ctx, resp, clientInfo(ctx))
	if err != nil {
		return nil, err
	}
	cookie := authn.SessionCookie(si).String()
	return gen.EnrolComplete200JSONResponse{Body: signedInMe(si),
		Headers: gen.EnrolComplete200ResponseHeaders{SetCookie: &cookie}}, nil
}

func attestation(b gen.WebAuthnAttestation) (core.WebAuthnResponse, error) {
	cred, err := rawObject(b.Credential)
	if err != nil {
		return core.WebAuthnResponse{}, err
	}
	r := core.WebAuthnResponse{ChallengeID: b.ChallengeId, Credential: cred}
	if b.Name != nil {
		r.Name = *b.Name
	}
	return r, nil
}

// SignInOptions starts a sign-in with a discoverable passkey.
func (s *Server) SignInOptions(ctx context.Context, _ gen.SignInOptionsRequestObject) (gen.SignInOptionsResponseObject, error) {
	o, err := s.cfg.Passkeys.SignInOptions(ctx, clientInfo(ctx))
	if err != nil {
		return nil, err
	}
	r, err := webAuthnRequest(o)
	return gen.SignInOptions200JSONResponse(r), err
}

// SignIn verifies the assertion and sets the session cookie.
func (s *Server) SignIn(ctx context.Context, req gen.SignInRequestObject) (gen.SignInResponseObject, error) {
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	cred, err := rawObject(b.Credential)
	if err != nil {
		return nil, err
	}
	si, err := s.cfg.Passkeys.SignIn(ctx, core.WebAuthnResponse{ChallengeID: b.ChallengeId, Credential: cred}, clientInfo(ctx))
	if err != nil {
		return nil, err
	}
	cookie := authn.SessionCookie(si).String()
	return gen.SignIn200JSONResponse{Body: signedInMe(si), Headers: gen.SignIn200ResponseHeaders{SetCookie: &cookie}}, nil
}

// SignOut ends the web session (or every session of the user) and clears the cookie; for a session the upstream
// provider admitted, it answers where the browser ends the provider's session.
func (s *Server) SignOut(ctx context.Context, req gen.SignOutRequestObject) (gen.SignOutResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	every := req.Body != nil && req.Body.Everywhere != nil && *req.Body.Everywhere
	if err := s.cfg.Passkeys.SignOut(ctx, p, every); err != nil {
		return nil, err
	}
	info(ctx).header.Add("Set-Cookie", authn.ClearSessionCookie().String())
	// A session the workspace's provider admitted ends there too (RP-initiated logout, ADR-0026 §7).
	if s.cfg.Upstream != nil && p.WebSession != "" {
		if u, err := s.cfg.Upstream.EndSessionURL(ctx, p.WebSession); err == nil && u != "" {
			return gen.SignOut200JSONResponse{EndSessionUrl: u}, nil
		}
	}
	return gen.SignOut204Response{}, nil
}

// GetMe describes the caller.
func (s *Server) GetMe(ctx context.Context, _ gen.GetMeRequestObject) (gen.GetMeResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	me := meOf(p)
	if p.WebSession != "" && p.App == "" {
		private := s.cfg.PrivateCA != nil && s.cfg.PrivateCA()
		me.Install = &gen.GatewayInstall{Compose: s.cfg.Compose, PrivateCa: private}
		if s.cfg.CLI != "" {
			me.Install.Cli = &s.cfg.CLI
		}
	}
	if s.cfg.Team != nil {
		// The person's own name, as the team list shows it (a name that can't be read leaves it out, like the
		// settings below).
		if h, n, err := s.cfg.Team.Self(ctx, p); err != nil {
			s.cfg.Log.Warn("me: the user's name can't be read", "err", err)
		} else {
			me.Handle, me.DisplayName = nonEmpty(h), nonEmpty(n)
		}
		if p.App == "" && (p.Kind == ids.KindUser || p.Kind == ids.KindDevice) { // an agent has no use for it
			if others, err := s.cfg.Team.WithOthers(ctx, p); err != nil {
				s.cfg.Log.Warn("me: whether the workspace has other members can't be read", "err", err)
			} else {
				me.WithOthers = trueOrNil(others)
			}
		}
	}
	if s.cfg.ConfirmSettings != nil && p.App == "" && p.Workspace == s.cfg.Workspace { // they are the home workspace's
		// The method a page names before it asks for a confirmation, and when it last changed. Settings that can't be
		// read leave them out rather than fail the session's own description: the page then asks in passkey, and every
		// confirmation still fails closed at the gateway, which reads them again. Under per_person the method is the
		// caller's own: a person whose provider sign-in proves acr_any/amr_any confirms there, anyone else with a
		// passkey, which a person without one is asked to add.
		st, err := s.cfg.ConfirmSettings.Settings(ctx)
		var m core.ConfirmMethod
		var needed bool
		if err == nil && p.Root().Kind() == ids.KindUser {
			m, needed, err = s.cfg.ConfirmSettings.Person(ctx, core.UserID(p.Root()))
		} else if err == nil {
			m = st.Method
			if m == core.ConfirmPerPerson {
				m = core.ConfirmPasskey
			}
		}
		if err != nil {
			s.cfg.Log.Warn("me: the confirmation settings can't be read", "err", err)
		} else {
			gm := gen.ConfirmMethod(m)
			me.ConfirmationMethod = &gm
			me.ConfirmationMethodChangedAt = st.MethodChangedAt
			if needed {
				me.PasskeyNeeded = &needed
			}
		}
	}
	if p.Level == core.LevelTop && p.WebSession == "" && p.Constraints.TTL > 0 {
		// A top-level session (kelso login --admin) ends at its family's ceiling, the length chosen at the consent.
		t := s.now().Add(p.Constraints.TTL).UTC().Truncate(time.Second)
		me.SessionExpiresAt = &t
	}
	if s.cfg.Devices != nil {
		// What can't be read here is left out, as the settings above are.
		if own, err := s.cfg.Devices.OwnAccess(ctx, p); err != nil {
			s.cfg.Log.Warn("me: the end of the caller's access can't be read", "err", err)
		} else if own != nil {
			end, page := accessEnd(*own), s.cfg.PublicOrigin+"/devices"
			switch {
			case p.App != "":
				page = s.cfg.PublicOrigin + "/apps"
			case p.Of() == core.OfWorkspace: // its owners and admins look after it
				page = s.cfg.PublicOrigin + "/team/agents"
			}
			me.Access = &end
			if p.ActingUser == nil { // a managed user signs in at the product and can open no page here
				me.AccessPage = &page
			}
		}
		soon, err := s.cfg.Devices.EndingSoon(ctx, p)
		if err != nil {
			s.cfg.Log.Warn("me: the accesses that end soon can't be read", "err", err)
		}
		if len(soon) > 0 {
			list := make([]gen.EndingAccess, len(soon))
			for i, a := range soon {
				list[i] = gen.EndingAccess{Holder: a.Holder, Name: displayLine(a.Name), Access: accessEnd(a.End), OfWorkspace: trueOrNil(a.OfWorkspace)}
			}
			me.EndingSoon = &list
		}
		asked, err := s.cfg.Devices.AskedAbout(ctx, p)
		if err != nil {
			s.cfg.Log.Warn("me: the agents that the caller is asked about can't be read", "err", err)
		} else if len(asked) > 0 {
			list := make([]gen.AskedAbout, len(asked))
			for i, a := range asked {
				list[i] = gen.AskedAbout{Agent: string(a.Agent), Name: displayLine(a.Name), Instead: nonEmpty(displayLine(a.Instead))}
				if !a.ChangedAt.IsZero() {
					list[i].ChangedAt = &a.ChangedAt
				}
			}
			me.AskedAbout = &list
		}
		ended, err := s.cfg.Devices.Ended(ctx, p)
		if err != nil {
			s.cfg.Log.Warn("me: the accesses that ended can't be read", "err", err)
		}
		if len(ended) > 0 {
			list := make([]gen.EndedAccess, len(ended))
			for i, a := range ended {
				list[i] = gen.EndedAccess{Holder: a.Holder, Name: displayLine(a.Name), EndedAt: a.At, Reason: gen.EndedAccessReason(a.Reason),
					OfWorkspace: trueOrNil(a.OfWorkspace)}
			}
			me.Ended = &list
		}
	}
	return gen.GetMe200JSONResponse(me), nil
}

// coreStepUpRequest converts the API's step-up request to the port's.
func coreStepUpRequest(r gen.StepUpRequest) (core.StepUpRequest, error) {
	out := core.StepUpRequest{Workspace: r.Workspace, Method: string(r.Method), Route: r.Route, Params: map[string]string{},
		ExpectedVersion: r.ExpectedVersion}
	if r.Params != nil {
		out.Params = *r.Params
	}
	if r.Body != nil {
		b, err := json.Marshal(r.Body)
		if err != nil {
			return core.StepUpRequest{}, kelso.New(problem.InvalidInput, "request.body")
		}
		out.Body = b
	}
	// Refused before the person touches their passkey, not after.
	if err := heldIDs(out.Method+" "+out.Route, out.Params, out.Body); err != nil {
		return core.StepUpRequest{}, err
	}
	return out, nil
}

func genStepUpRequest(r core.StepUpRequest) gen.StepUpRequest {
	out := gen.StepUpRequest{Workspace: string(r.Workspace), Method: gen.StepUpRequestMethod(r.Method), Route: r.Route,
		ExpectedVersion: r.ExpectedVersion}
	if len(r.Params) > 0 {
		p := r.Params
		out.Params = &p
	}
	if len(r.Body) > 0 {
		out.Body = r.Body
	}
	return out
}

// StepUpOptions opens a step-up for a request the caller is about to send. The request hash the client computed must
// be the gateway's own hash of the request; the summary shown on the authenticator page is derived from the request
// by the passkey service, never taken from the client.
func (s *Server) StepUpOptions(ctx context.Context, req gen.StepUpOptionsRequestObject) (gen.StepUpOptionsResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	sr, err := coreStepUpRequest(b.Request)
	if err != nil {
		return nil, err
	}
	h, err := authn.StepUpRequestHash(sr)
	if err != nil {
		return nil, kelso.Wrap(problem.InvalidInput, err, "request")
	}
	sent, err := unb64("request_hash", b.RequestHash)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(sent, h[:]) != 1 {
		return nil, kelso.New(problem.InvalidInput, "request_hash does not match the request")
	}
	o, err := s.cfg.Passkeys.StepUpOptions(ctx, p, sr, h)
	if err != nil {
		return nil, err
	}
	r, err := webAuthnRequest(o)
	if len(o.Details) > 0 {
		d := o.Details
		if s.cfg.LocaliseStepUpDetails != nil {
			d = s.cfg.LocaliseStepUpDetails(requestLocale(ctx, req.Params.Locale), d)
		}
		if s.cfg.ChangeSets != nil && sr.Route == "/v1/admin/change-sets/{id}/confirm" {
			if v, err := s.cfg.ChangeSets.Get(ctx, p.Workspace, sr.Params["id"]); err == nil {
				ctx = core.WithNewConnections(ctx, newConnections(v.Items))
			}
		}
		d = s.showNames(ctx, d) // the challenge keeps the ids: they are what the request is compared with
		r.Details = &d
	}
	return gen.StepUpOptions200JSONResponse(r), err
}

func genStepUpAssertion(a core.StepUpAssertion) gen.StepUpAssertion {
	return gen.StepUpAssertion{ChallengeId: a.ChallengeID, CredentialId: b64s(a.CredentialID),
		AuthenticatorData: b64s(a.AuthenticatorData), ClientDataJson: b64s(a.ClientDataJSON), Signature: b64s(a.Signature)}
}

func coreStepUpAssertion(a gen.StepUpAssertion) (core.StepUpAssertion, error) {
	out := core.StepUpAssertion{ChallengeID: a.ChallengeId}
	var err error
	for _, f := range []struct {
		name string
		src  string
		dst  *[]byte
	}{
		{"credential_id", a.CredentialId, &out.CredentialID}, {"authenticator_data", a.AuthenticatorData, &out.AuthenticatorData},
		{"client_data_json", a.ClientDataJson, &out.ClientDataJSON}, {"signature", a.Signature, &out.Signature},
	} {
		if *f.dst, err = unb64(f.name, f.src); err != nil {
			return core.StepUpAssertion{}, err
		}
	}
	return out, nil
}

// GetStepUp polls a step-up the caller opened (the CLI waiting for a hand-off to the browser).
func (s *Server) GetStepUp(ctx context.Context, req gen.GetStepUpRequestObject) (gen.GetStepUpResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	st, err := s.cfg.Passkeys.StepUpStatus(ctx, p, req.ChallengeId)
	if err != nil {
		return nil, err
	}
	out := gen.StepUpStatus{ChallengeId: st.ChallengeID, Status: gen.StepUpStatusStatus(st.Status), Summary: s.showNames(ctx, []string{st.Summary})[0],
		ExpiresAt: st.ExpiresAt}
	if st.Assertion != nil {
		a := genStepUpAssertion(*st.Assertion)
		out.Assertion = &a
	}
	return gen.GetStepUp200JSONResponse(out), nil
}

// GetStepUpHandOff shows a step-up opened elsewhere (the CLI) to the user's browser.
func (s *Server) GetStepUpHandOff(ctx context.Context, req gen.GetStepUpHandOffRequestObject) (gen.GetStepUpHandOffResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	h, err := s.cfg.Passkeys.StepUpHandOff(ctx, p, req.ChallengeId)
	if err != nil {
		return nil, err
	}
	opts, err := webAuthnRequest(h.Options)
	if err != nil {
		return nil, err
	}
	if h.Method != "" {
		m := gen.ConfirmMethod(h.Method)
		opts.Method = &m
	}
	out := gen.StepUpHandOff{ChallengeId: h.ChallengeID, Summary: s.showNames(ctx, []string{h.Summary})[0],
		RequestHash: b64s(h.RequestHash[:]), Request: genStepUpRequest(h.Request), ExpiresAt: h.ExpiresAt, Options: opts,
		RequestedBy: gen.StepUpRequester{Principal: string(h.RequestedBy.Principal),
			Kind: gen.StepUpRequesterKind(h.RequestedBy.Kind), Via: gen.StepUpRequesterVia(h.RequestedBy.Via)}}
	if h.Floor {
		floor := true
		out.Floor = &floor
	}
	return gen.GetStepUpHandOff200JSONResponse(out), nil
}

// CompleteStepUpHandOff hands the browser's assertion to the waiting CLI.
func (s *Server) CompleteStepUpHandOff(ctx context.Context, req gen.CompleteStepUpHandOffRequestObject) (gen.CompleteStepUpHandOffResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	a, err := coreStepUpAssertion(*b)
	if err != nil {
		return nil, err
	}
	if a.ChallengeID != req.ChallengeId {
		return nil, kelso.New(problem.InvalidInput, "challenge_id")
	}
	if err := s.cfg.Passkeys.CompleteStepUpHandOff(ctx, p, a, clientInfo(ctx)); err != nil {
		return nil, err
	}
	return gen.CompleteStepUpHandOff204Response{}, nil
}

// DenyStepUpHandOff ends a step-up the user didn't ask for; the waiting CLI's poll answers step_up_denied.
func (s *Server) DenyStepUpHandOff(ctx context.Context, req gen.DenyStepUpHandOffRequestObject) (gen.DenyStepUpHandOffResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.cfg.Passkeys.DenyStepUpHandOff(ctx, p, req.ChallengeId, clientInfo(ctx)); err != nil {
		return nil, err
	}
	return gen.DenyStepUpHandOff204Response{}, nil
}

// ListPasskeys lists the caller's passkeys.
func (s *Server) ListPasskeys(ctx context.Context, _ gen.ListPasskeysRequestObject) (gen.ListPasskeysResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	list, err := s.cfg.Passkeys.ListPasskeys(ctx, p)
	if err != nil {
		return nil, err
	}
	out := gen.PasskeyPage{Complete: true, Items: make([]gen.Passkey, 0, len(list))}
	for _, k := range list {
		v := genPasskey(k)
		if s.cfg.PinnedBy != nil && len(k.CredentialID) > 0 {
			by := s.cfg.PinnedBy(k.CredentialID)
			if by == nil {
				by = []string{}
			}
			v.PinnedBy = &by // removing it here doesn't unpin it there (26 Pinned approvers)
		}
		out.Items = append(out.Items, v)
	}
	return gen.ListPasskeys200JSONResponse(out), nil
}

func genPasskey(k core.Passkey) gen.Passkey {
	out := gen.Passkey{Id: string(k.ID), Name: k.Name, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt}
	if len(k.Transports) > 0 {
		t := k.Transports
		out.Transports = &t
	}
	return out
}

// AddPasskeyOptions starts registering another passkey.
func (s *Server) AddPasskeyOptions(ctx context.Context, _ gen.AddPasskeyOptionsRequestObject) (gen.AddPasskeyOptionsResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	o, err := s.cfg.Passkeys.AddPasskeyOptions(ctx, p)
	if a, ok := heldApproval(err); ok {
		// A first passkey under floor_passkey, held for a second owner or admin.
		return gen.AddPasskeyOptions202JSONResponse(genApproval(a, nil)), nil
	}
	if err != nil {
		return nil, err
	}
	c, err := webAuthnCreation(o)
	return gen.AddPasskeyOptions200JSONResponse(c), err
}

// AddPasskey registers another passkey (step-up; a first one right after a sign-in at the provider needs none).
func (s *Server) AddPasskey(ctx context.Context, req gen.AddPasskeyRequestObject) (gen.AddPasskeyResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	// Without a step-up the passkey service decides: a first passkey right after a sign-in at the provider needs
	// none (ADR-0027 §1), any other registration answers step_up_required.
	var su core.StepUp
	if h := req.Params.KelsoStepUp; h != nil && *h != "" {
		if su, err = stepUp(ctx, h); err != nil {
			return nil, err
		}
	}
	resp, err := attestation(*b)
	if err != nil {
		return nil, err
	}
	k, err := s.cfg.Passkeys.AddPasskey(ctx, p, resp, su)
	if err != nil {
		return nil, err
	}
	return gen.AddPasskey201JSONResponse(genPasskey(k)), nil
}

// RemovePasskey removes one of the caller's passkeys (step-up).
func (s *Server) RemovePasskey(ctx context.Context, req gen.RemovePasskeyRequestObject) (gen.RemovePasskeyResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	su, err := stepUp(ctx, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	if err := s.cfg.Passkeys.RemovePasskey(ctx, p, core.PasskeyID(req.Passkey), su); err != nil {
		return nil, err
	}
	return gen.RemovePasskey204Response{}, nil
}

// GetDeviceAuthorization shows a pending device authorization to the signed-in user (the confirm page).
func (s *Server) GetDeviceAuthorization(ctx context.Context, req gen.GetDeviceAuthorizationRequestObject) (gen.GetDeviceAuthorizationResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	d, err := s.cfg.AS.GetDeviceAuthorization(ctx, p, req.UserCode)
	if err != nil {
		return nil, err
	}
	return gen.GetDeviceAuthorization200JSONResponse(genDevice(d)), nil
}

// DecideDeviceAuthorization approves (with step-up) or denies a device authorization.
func (s *Server) DecideDeviceAuthorization(ctx context.Context, req gen.DecideDeviceAuthorizationRequestObject) (gen.DecideDeviceAuthorizationResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	d := core.DeviceDecision{Verdict: string(b.Verdict)}
	if b.DeviceName != nil {
		d.DeviceName = *b.DeviceName
	}
	if b.Scopes != nil {
		d.Scopes = *b.Scopes
	}
	if b.Pairing != nil {
		d.Pairing = &core.AgentPairingChoice{Reach: string(b.Pairing.Reach)}
		if b.Pairing.UntilEnded != nil {
			d.Pairing.UntilEnded = b.Pairing.UntilEnded
		}
	}
	if req.Params.KelsoStepUp != nil && *req.Params.KelsoStepUp != "" {
		a, err := authn.ParseStepUpHeader(*req.Params.KelsoStepUp)
		if err != nil {
			return nil, err
		}
		d.StepUp = &a
	}
	out, err := s.cfg.AS.DecideDeviceAuthorization(ctx, p, req.UserCode, d)
	if err != nil {
		return nil, err
	}
	return gen.DecideDeviceAuthorization200JSONResponse(genDevice(out)), nil
}

func genDevice(d core.DeviceAuthorization) gen.DeviceAuthorization {
	scopes := d.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	// client_name and client_address are display-escaped, as the API declares: the client registered the name and
	// the address comes from the request.
	out := gen.DeviceAuthorization{UserCode: d.UserCode, ClientId: d.ClientID, ClientName: nonEmpty(displayLine(d.ClientName)),
		ClientAddress: nonEmpty(displayLine(d.ClientAddress)), Scopes: scopes, Status: gen.DeviceAuthorizationStatus(d.Status),
		ExpiresAt: d.ExpiresAt}
	if d.Pairing != nil {
		a := d.Pairing
		out.Pairing = &gen.AgentPairing{Id: a.ID, Name: displayLine(a.Name), Machine: displayLine(a.Machine), Jkt: a.JKT, Connection: nonEmpty(a.Connection)}
	}
	if !d.CreatedAt.IsZero() {
		t := d.CreatedAt
		out.CreatedAt = &t
	}
	return out
}

// displayLine display-escapes a single-line field (screen.EscapeLine, the shared display vectors).
func displayLine(s string) string {
	out, _ := screen.EscapeLine(s)
	return out
}

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// GetConnectionConfirmation shows an owner confirmation the CLI handed off (28) to the owner's browser.
func (s *Server) GetConnectionConfirmation(ctx context.Context, req gen.GetConnectionConfirmationRequestObject) (gen.GetConnectionConfirmationResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if s.cfg.HandOffs == nil {
		return nil, kelso.New(problem.NotFound, "hand-off")
	}
	h, err := s.cfg.HandOffs.ConnectionHandOff(ctx, p, req.ChallengeId)
	if err != nil {
		return nil, err
	}
	pk, err := jsonObject(h.Options)
	if err != nil {
		return nil, err
	}
	return gen.GetConnectionConfirmation200JSONResponse(gen.ConfirmationHandOff{ChallengeId: h.ChallengeID,
		Statement: b64s(h.Statement), PublicKey: pk, ExpiresAt: h.ExpiresAt,
		RequestedBy: gen.StepUpRequester{Principal: string(h.RequestedBy.Principal),
			Kind: gen.StepUpRequesterKind(h.RequestedBy.Kind), Via: gen.StepUpRequesterVia(h.RequestedBy.Via)}}), nil
}

// CompleteConnectionConfirmation hands the owner's assertion to the waiting CLI.
func (s *Server) CompleteConnectionConfirmation(ctx context.Context, req gen.CompleteConnectionConfirmationRequestObject) (gen.CompleteConnectionConfirmationResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	if s.cfg.HandOffs == nil {
		return nil, kelso.New(problem.NotFound, "hand-off")
	}
	raw, err := json.Marshal(b.Credential)
	if err != nil || b.Credential == nil {
		return nil, kelso.New(problem.InvalidInput, "credential")
	}
	if err := s.cfg.HandOffs.CompleteConnectionHandOff(ctx, p, req.ChallengeId, raw, clientInfo(ctx)); err != nil {
		return nil, err
	}
	return gen.CompleteConnectionConfirmation204Response{}, nil
}
