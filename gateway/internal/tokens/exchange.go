package tokens

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// ActorTyp is the typ of an actor token: the agent's self-signed JWT that proves it holds the key registered for it
// (05 Agent identity, step 3). A distinct typ keeps DPoP proofs and actor tokens from standing in for each other.
const ActorTyp = "kelso-actor+jwt"

type actorClaims struct {
	Iss string    `json:"iss,omitempty"`
	Sub string    `json:"sub"`
	Aud string    `json:"aud"`
	Iat int64     `json:"iat"`
	Exp int64     `json:"exp"`
	Jti string    `json:"jti"`
	Cnf *cnfClaim `json:"cnf"`
}

// verifiedActor is a checked actor token.
type verifiedActor struct {
	agent   ids.AgentID
	jkt     string
	jti     string // spent once the agent is known to hold the key (spendActor)
	expires time.Time
}

// verifyActor checks an actor token's shape, signature by its embedded key, audience and lifetime (≤ 60 s), and
// that cnf.jkt is the key's thumbprint. Whether the agent exists and holds that key is checked by the caller, which
// then spends the jti.
func (s *Service) verifyActor(token string) (verifiedActor, error) {
	bad := oauthErr("invalid_request", "actor_token")
	j, err := parseJWS(token)
	if err != nil || j.header.Typ != ActorTyp || j.header.JWK == nil || j.header.Kid != "" {
		return verifiedActor{}, bad
	}
	key, err := ParseJWK(j.header.JWK)
	if err != nil || j.verify(key) != nil {
		return verifiedActor{}, bad
	}
	var c actorClaims
	if err := strictJSON(j.payload, &c); err != nil {
		return verifiedActor{}, bad
	}
	jkt, err := Thumbprint(key)
	if err != nil || c.Cnf == nil || c.Cnf.JKT != jkt {
		return verifiedActor{}, bad
	}
	if ids.Check(ids.PrefixAgent, c.Sub) != nil || c.Aud != s.tokenEndpoint() || c.Jti == "" || len(c.Jti) > maxJTILen {
		return verifiedActor{}, bad
	}
	now := s.now()
	exp, iat := time.Unix(c.Exp, 0), time.Unix(c.Iat, 0)
	if !exp.After(now) || exp.Sub(now) > actorTokenMaxTT || exp.Sub(iat) > actorTokenMaxTT || iat.After(now.Add(proofFutureMax)) {
		return verifiedActor{}, bad
	}
	return verifiedActor{agent: ids.AgentID(c.Sub), jkt: jkt, jti: c.Jti, expires: exp}, nil
}

// actorKeep is how long the jti of an expired actor token is kept, in case the database's clock is set back.
const actorKeep = time.Minute

// spendActor records an actor token's jti in the exchange's transaction: the token buys one exchange, whichever process
// serves it, and an exchange that is rolled back spends nothing.
//
// The clocks of gateways may differ by any amount, so the database's time decides both whether the token has expired and
// which rows go. It is read after the insert: had another process just deleted the token's row as expired, this time is
// later still, and the token is refused. verifyActor's check by this process's clock only spares the transaction.
func (s *Service) spendActor(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, a verifiedActor) error {
	h := sha256.Sum256([]byte(a.jti))
	now, err := q.SpendActorJTI(ctx, string(wsp), string(a.agent), h[:], a.expires)
	if store.IsNotFound(err) {
		return oauthErr("invalid_request", "actor_token")
	}
	if err != nil {
		return oauthInternal(err)
	}
	if !a.expires.After(now) {
		// Unless the token ran out in between, by this clock too, only the clocks explain it. The gate goes by the
		// database's time, so a clock that is set back doesn't keep it shut.
		if own := s.now(); a.expires.After(own) && s.clockBehind.Allow(now, time.Minute) {
			s.log.Warn("this gateway's clock is behind the database's, so an agent's token exchange was refused; check the time of both hosts",
				"behind", now.Sub(own).Round(time.Millisecond).String())
		}
		return oauthErr("invalid_request", "actor_token")
	}
	if err := q.PruneActorJTIs(ctx, string(wsp), now.Add(-actorKeep)); err != nil {
		return oauthInternal(err)
	}
	return nil
}

// grantExchange mints a child family for an agent from a subject access token (RFC 8693; 05 Act chains):
//
//   - the subject is a valid kelso access token; its family chain must still be valid and must not be top (top is
//     for a human acting directly and never delegates);
//   - the actor token proves the agent's registered key and the agent's parent is in the subject's chain; the new
//     tokens are bound to the agent's key;
//   - the request's DPoP proof is by the subject token's key (with ath over the subject token), so a stolen
//     DPoP-bound token can't be exchanged; for an unbound subject it is by the agent's key;
//   - scopes, connections, ops, IP prefixes and the expiry may only narrow (refused otherwise), agents get no
//     admin or deciding scopes today, and the chain stays within MaxChainLen;
//   - the subject's work session is open, whatever session is asked for (checkExchangeSession);
//   - the work session follows the rules of 05 Work sessions (resolveSession).
func (s *Service) grantExchange(ctx context.Context, wsp ids.WorkspaceID, req core.TokenRequest) (core.TokenResult, error) {
	if req.SubjectTokenType != TokenTypeAccess || req.SubjectToken == "" {
		return core.TokenResult{}, oauthErr("invalid_request", "subject_token")
	}
	if req.ActorTokenType == "" && req.ActorToken == "" {
		return s.grantResourceExchange(ctx, wsp, req)
	}
	if req.ActorTokenType != TokenTypeJWT || req.ActorToken == "" {
		return core.TokenResult{}, oauthErr("invalid_request", "actor_token required")
	}
	aud, ok := s.resourceAudience(req.Resource)
	if !ok {
		return core.TokenResult{}, oauthErr("invalid_target", "")
	}
	if req.ClientID != "" {
		// An app's own family is checked with its lineage (appClient); an agent the app minted names the app's
		// client without its assertion.
		if _, err := s.clientAuth(ctx, wsp, req.ClientID, GrantTokenExchange, false); err != nil {
			return core.TokenResult{}, err
		}
	}
	reqScopes, ok := parseScope(req.Scope)
	if !ok {
		return core.TokenResult{}, oauthErr("invalid_scope", "")
	}
	cons, err := ParseConstraintRequest(req.KelsoConstraints)
	if err != nil {
		return core.TokenResult{}, constraintsErr(err)
	}
	subj, err := s.parseAccess(ctx, req.SubjectToken)
	if err != nil && !errors.Is(err, errAccess) {
		return core.TokenResult{}, asOAuth(err)
	}
	if err != nil {
		return core.TokenResult{}, oauthErr("invalid_grant", "subject_token")
	}
	if err := s.checkLive(subj); err != nil || ids.WorkspaceID(subj.Kelso.Wsp) != wsp {
		return core.TokenResult{}, oauthErr("invalid_grant", "subject_token")
	}
	actor, err := s.verifyActor(req.ActorToken)
	if err != nil {
		return core.TokenResult{}, err
	}
	// Proof of possession. A DPoP-bound subject token is useless without its key, and exchanging it must not change
	// that: the DPoP proof is by the subject token's key, over the token endpoint, with ath = hash(subject_token).
	// The actor token separately proves the agent's key, which the new family is bound to. An unbound (bearer)
	// subject has no key to prove, so the proof is by the agent's key.
	var pr *proof
	if req.DPoP == "" {
		return core.TokenResult{}, oauthErr("invalid_dpop_proof", "a DPoP proof is required")
	}
	if subj.Cnf != nil {
		p, err := s.verifyProof(ctx, proofInput{wsp: wsp, proof: req.DPoP, method: req.Method, url: req.URL, accessToken: req.SubjectToken})
		if err != nil {
			return core.TokenResult{}, s.dpopOAuthErr(ctx, wsp, err)
		}
		if p.jkt != subj.Cnf.JKT {
			return core.TokenResult{}, oauthErr("invalid_dpop_proof", "the proof must be signed with the subject token's key")
		}
		pr = &p
	} else {
		if pr, err = s.tokenProof(ctx, wsp, req); err != nil {
			return core.TokenResult{}, err
		}
		if pr.jkt != actor.jkt {
			return core.TokenResult{}, oauthErr("invalid_dpop_proof", "the proof must be signed with the agent's key")
		}
	}
	var m minted
	st, err := s.withLiveRefreshIDs(ctx, wsp, func(q *store.Queries, st core.Standing, fresh *refreshIDs) error {
		l, err := s.loadLineage(ctx, q, wsp, subj.Kelso.Fam, st)
		refused := late(err) // answered below, once the caller has proven who it is
		if err != nil && refused == nil {
			return asOAuth(err)
		}
		if refused != nil && subj.Cnf == nil { // a bearer token proves nobody: no other fault may tell this from a revoked one
			return asOAuth(refused.unproven())
		}
		if err := l.withinRoles(ctx, q); err != nil {
			return asOAuth(err)
		}
		leaf := l.leaf()
		ws, err := s.enterSession(ctx, q, l)
		if err != nil {
			return asOAuth(err)
		}
		if ok, err := tokenMatchesFamily(ctx, q, subj, l); err != nil {
			return asOAuth(err)
		} else if !ok {
			return oauthErr("invalid_grant", "subject_token")
		}
		if core.Level(leaf.Level) != core.LevelStandard {
			return oauthErr("invalid_grant", "only standard tokens delegate")
		}
		// An app mints agents only as its authenticated client and with agents:mint (ADR-0031).
		if err := appClient(ctx, l); err != nil {
			return err
		}
		if l.app() != "" && !slices.Contains(l.scopes, core.ScopeAgentsMint) {
			return oauthErr("invalid_scope", "agents:mint required")
		}
		agent, err := q.GetAgent(ctx, string(wsp), string(actor.agent))
		if err != nil {
			if store.IsNotFound(err) {
				return oauthErr("invalid_request", "actor_token")
			}
			return oauthInternal(err)
		}
		if agent.Status != "active" || !hmacEqual(agent.Jkt, actor.jkt) || !belongsTo(agent, l.root) ||
			!slices.Contains(l.chain, core.PrincipalID(agent.ParentID)) || slices.Contains(l.chain, core.PrincipalID(agent.ID)) {
			return oauthErr("invalid_request", "actor_token")
		}
		// Both credentials checked: now the proof's and the actor token's jti are spent.
		if err := s.spendOAuth(pr); err != nil {
			return err
		}
		if refused != nil {
			return asOAuth(refused)
		}
		if err := s.checkExchangeSession(ctx, l, ws); err != nil {
			return err
		}
		if err := s.spendActor(ctx, q, wsp, actor); err != nil {
			return err
		}
		if len(l.chain)+1 > MaxChainLen {
			return oauthErr("invalid_request", "delegation too deep")
		}
		// Scopes: narrower only; today no agent holds admin or deciding scopes.
		scopes := reqScopes
		if scopes == nil {
			for _, sc := range l.scopes {
				if !agentForbidden(sc) {
					scopes = append(scopes, sc)
				}
			}
		} else {
			if err := withinCeiling(st, scopes); err != nil {
				return err
			}
			if !subsetScopes(scopes, l.scopes) {
				// Name what the caller's own login lacks: the scopes are the caller's to know.
				return oauthErr("invalid_scope", "your login has no "+strings.Join(missingScopes(scopes, l.scopes), " "))
			}
			if slices.ContainsFunc(scopes, agentForbidden) {
				return oauthErr("invalid_scope", "not for agents")
			}
		}
		if len(scopes) == 0 {
			return oauthErr("invalid_scope", "")
		}
		child, follows, err := childOf(ctx, q, l, cons)
		if err != nil {
			return err
		}
		notAfter := l.notAfter
		if cons.TTL > 0 {
			t := l.now.Add(cons.TTL)
			if notAfter != nil && t.After(*notAfter) {
				return oauthErr("invalid_request", "kelso_constraints: ttl")
			}
			notAfter = &t
		}
		famID := ids.New(ids.PrefixFamily)
		wsid, err := s.resolveSession(ctx, q, sessionReq{
			wsp: wsp, subject: l, newFamily: famID, root: l.root, session: req.KelsoSession, taint: req.KelsoSessionTaint,
			taintFrom: req.KelsoTaintFrom, forAgent: true,
		})
		if err != nil {
			return err
		}
		if err := s.touch(ctx, q, wsp, agent.ID, req.ClientAddr); err != nil {
			return err
		}
		m, err = s.createFamily(ctx, q, fresh, familySpec{
			wsp: wsp, id: famID, principal: core.PrincipalID(agent.ID), parent: l, root: l.root, level: core.LevelStandard,
			scopes: scopes, cons: child, follows: follows, wsid: wsid, jkt: actor.jkt, clientID: deref(leaf.ClientID), aud: aud,
			notAfter: notAfter, refreshable: true, grant: "token-exchange",
		})
		return err
	})
	if err != nil {
		return core.TokenResult{}, faultOAuth(st, err, subj.Cnf != nil)
	}
	return s.finish(ctx, m, TokenTypeAccess)
}

// resourceScopes are the scopes a resource serves: a family exchanged for it gets no more by default.
func resourceScopes(aud, issuer string) []string {
	if aud == issuer+"/mcp" {
		return core.MCPScopes
	}
	return AllScopes
}

// grantResourceExchange mints a family for another resource from a subject access token without an actor (05 Act
// chains, Resource exchange): `kelso mcp` gets its /mcp token from the CLI's /v1 login this way. The new family is a
// child of the subject's, for the same principal, so revoking the login revokes it too:
//
//   - the subject is a valid, DPoP-bound access token of a standard family (top never delegates); a bearer subject
//     has no key to prove and is refused (it needs an actor token);
//   - the request's DPoP proof is by the subject token's key, with ath over the subject token, and the new tokens
//     are bound to the same key;
//   - resource names the audience; scopes default to the subject's that the resource serves and may only narrow,
//     constraints and expiry may only narrow, and the work session is inherited (or joined within the lineage;
//     an app's token stays in its own).
func (s *Service) grantResourceExchange(ctx context.Context, wsp ids.WorkspaceID, req core.TokenRequest) (core.TokenResult, error) {
	aud, ok := s.resourceAudience(req.Resource)
	if !ok || req.Resource == "" {
		return core.TokenResult{}, oauthErr("invalid_target", "")
	}
	if req.ClientID != "" {
		// An app's own family is checked with its lineage (appClient); an agent the app minted names the app's
		// client without its assertion.
		if _, err := s.clientAuth(ctx, wsp, req.ClientID, GrantTokenExchange, false); err != nil {
			return core.TokenResult{}, err
		}
	}
	reqScopes, ok := parseScope(req.Scope)
	if !ok {
		return core.TokenResult{}, oauthErr("invalid_scope", "")
	}
	cons, err := ParseConstraintRequest(req.KelsoConstraints)
	if err != nil {
		return core.TokenResult{}, constraintsErr(err)
	}
	subj, err := s.parseAccess(ctx, req.SubjectToken)
	if err != nil && !errors.Is(err, errAccess) {
		return core.TokenResult{}, asOAuth(err)
	}
	if err != nil {
		return core.TokenResult{}, oauthErr("invalid_grant", "subject_token")
	}
	if err := s.checkLive(subj); err != nil || ids.WorkspaceID(subj.Kelso.Wsp) != wsp {
		return core.TokenResult{}, oauthErr("invalid_grant", "subject_token")
	}
	if subj.Cnf == nil {
		return core.TokenResult{}, oauthErr("invalid_request", "actor_token required: the subject token is not DPoP-bound")
	}
	if req.DPoP == "" {
		return core.TokenResult{}, oauthErr("invalid_dpop_proof", "a DPoP proof is required")
	}
	p, err := s.verifyProof(ctx, proofInput{wsp: wsp, proof: req.DPoP, method: req.Method, url: req.URL, accessToken: req.SubjectToken})
	if err != nil {
		return core.TokenResult{}, s.dpopOAuthErr(ctx, wsp, err)
	}
	if p.jkt != subj.Cnf.JKT {
		return core.TokenResult{}, oauthErr("invalid_dpop_proof", "the proof must be signed with the subject token's key")
	}
	var m minted
	st, err := s.withLiveRefreshIDs(ctx, wsp, func(q *store.Queries, st core.Standing, fresh *refreshIDs) error {
		l, err := s.loadLineage(ctx, q, wsp, subj.Kelso.Fam, st)
		refused := late(err) // answered below, once the caller has proven who it is
		if err != nil && refused == nil {
			return asOAuth(err)
		}
		if err := l.withinRoles(ctx, q); err != nil {
			return asOAuth(err)
		}
		leaf := l.leaf()
		ws, err := s.enterSession(ctx, q, l)
		if err != nil {
			return asOAuth(err)
		}
		if ok, err := tokenMatchesFamily(ctx, q, subj, l); err != nil {
			return asOAuth(err)
		} else if !ok {
			return oauthErr("invalid_grant", "subject_token")
		}
		if core.Level(leaf.Level) != core.LevelStandard {
			return oauthErr("invalid_grant", "only standard tokens delegate")
		}
		// Only pairing creates an agent's root family bound to kelso-cli. It may make its MCP child from /v1;
		// other agent logins and delegated families stay bound to the resource their person chose.
		paired := l.leafKind() == ids.KindAgent && leaf.ParentFamilyID == nil && l.root.Kind() == ids.KindUser &&
			deref(leaf.ClientID) == "kelso-cli" && deref(leaf.Resource) == s.issuer+"/v1" && aud == s.issuer+"/mcp"
		if k := l.leafKind(); k != ids.KindUser && k != ids.KindDevice && !paired {
			return oauthErr("invalid_grant", "this login is bound to its resource")
		}
		if err := appClient(ctx, l); err != nil {
			return err
		}
		if err := s.spendOAuth(&p); err != nil {
			return err
		}
		if refused != nil {
			return asOAuth(refused)
		}
		if err := s.checkExchangeSession(ctx, l, ws); err != nil {
			return err
		}
		served := resourceScopes(aud, s.issuer)
		scopes := reqScopes
		if err := withinCeiling(st, scopes); err != nil {
			return err
		}
		if scopes == nil {
			scopes = intersectScopes(l.scopes, served)
		} else if !subsetScopes(scopes, l.scopes) || !subsetScopes(scopes, served) {
			return oauthErr("invalid_scope", "")
		}
		if len(scopes) == 0 {
			return oauthErr("invalid_scope", "the subject holds no scope this resource serves")
		}
		child, follows, err := childOf(ctx, q, l, cons)
		if err != nil {
			return err
		}
		if cons.Connections == nil && l.app() != "" {
			// An app's connections follow its user's consent (27 Changing a consent), which is written to the app's own
			// family: a copy here would miss the ones added later. Without one the child holds its parent's, always.
			child.Connections, child.May = nil, nil
		}
		notAfter := l.notAfter
		if cons.TTL > 0 {
			t := l.now.Add(cons.TTL)
			if notAfter != nil && t.After(*notAfter) {
				return oauthErr("invalid_request", "kelso_constraints: ttl")
			}
			notAfter = &t
		}
		famID := ids.New(ids.PrefixFamily)
		wsid, err := s.resolveSession(ctx, q, sessionReq{
			wsp: wsp, subject: l, newFamily: famID, root: l.root, session: req.KelsoSession, taint: req.KelsoSessionTaint,
			taintFrom: req.KelsoTaintFrom,
		})
		if err != nil {
			return err
		}
		m, err = s.createFamily(ctx, q, fresh, familySpec{
			wsp: wsp, id: famID, principal: core.PrincipalID(leaf.PrincipalID), parent: l, root: l.root,
			level: core.LevelStandard, scopes: scopes, cons: child, follows: follows, wsid: wsid, jkt: subj.Cnf.JKT,
			clientID: deref(leaf.ClientID), aud: aud, notAfter: notAfter, refreshable: true, grant: "token-exchange",
		})
		return err
	})
	if err != nil {
		return core.TokenResult{}, faultOAuth(st, err, subj.Cnf != nil)
	}
	return s.finish(ctx, m, TokenTypeAccess)
}

// childOf is what a login made from l may reach, as its own row says it, and the bundles it follows (nil: none). Whatever it
// says, the limits of l hold for it too at each use.
func childOf(ctx context.Context, q *store.Queries, l *lineage, req ConstraintRequest) (constraintSet, []string, error) {
	var err error
	if req.Connections, req.May, err = connectionIDs(ctx, q, l.wsp, l.root, l.eff.Connections, req.Connections, req.May); err != nil {
		return constraintSet{}, nil, constraintsErr(err)
	}
	child, err := narrow(l.eff, req)
	if err != nil {
		return constraintSet{}, nil, oauthErr("invalid_request", "kelso_constraints: "+fieldOf(err))
	}
	leaf := l.leaf()
	follows := req.Follow != nil || req.Connections == nil && leaf.Reach == core.ReachBundles
	if child.nothing(follows) {
		return constraintSet{}, nil, oauthErr("invalid_request", "kelso_constraints: nothing left")
	}
	switch {
	case req.Follow != nil:
		if l.leafKind() != ids.KindDevice || l.app() != "" {
			return constraintSet{}, nil, oauthErr("invalid_request", "kelso_constraints: only your own login can make one that follows your access bundles")
		}
		p := core.Principal{Workspace: l.wsp, Constraints: l.eff.toCore(l.now, nil)}
		bundles, _, err := follow(ctx, q, p, string(l.root), req)
		if ke := (*kelso.Error)(nil); errors.As(err, &ke) && ke.Code != problem.Internal {
			return constraintSet{}, nil, oauthErr("invalid_request", "kelso_constraints: "+ke.Detail)
		} else if err != nil {
			return constraintSet{}, nil, asOAuth(err)
		}
		child.Connections = append([]string{}, req.Connections...)
		return child, bundles, nil
	case follows:
		// It follows what the one above follows: a copy of the connections of now would miss the later ones.
		if err := lockOwner(ctx, q, l.wsp, string(l.root)); err != nil {
			return constraintSet{}, nil, asOAuth(err)
		}
		var own constraintSet
		if err := json.Unmarshal(leaf.Constraints, &own); err != nil {
			return constraintSet{}, nil, oauthInternal(err)
		}
		child.Connections, child.May, child.Except = own.Connections, own.May, own.Except
		return child, append([]string{}, leaf.Follows...), nil
	}
	return child, nil, nil
}

// constraintsErr is the answer to a kelso_constraints that can't be read, or whose connections can't be used.
func constraintsErr(err error) error {
	var le limitError
	switch {
	case errors.As(err, &le):
		return oauthErr("invalid_request", "kelso_constraints: "+le.Error())
	case errors.Is(err, ErrConstraintsFormat):
		return oauthErr("invalid_request", "kelso_constraints")
	}
	return asOAuth(err)
}

func fieldOf(err error) string {
	switch {
	case errors.Is(err, errWiderConnections):
		return "connections"
	case errors.Is(err, errWiderMay):
		return "may"
	case errors.Is(err, errWiderOps):
		return "ops"
	case errors.Is(err, errWiderIPs):
		return "ip_allow"
	case errors.Is(err, errWiderTTL):
		return "ttl"
	}
	return "invalid"
}

// ---------------------------------------------------------------------------------------------------------------
// Work sessions (05 Work sessions, ADR-0017)
// ---------------------------------------------------------------------------------------------------------------

type sessionReq struct {
	wsp       ids.WorkspaceID
	subject   *lineage // the minting lineage; nil when a root family is minted
	minter    ids.PrincipalKind
	newFamily string
	root      core.PrincipalID
	session   string // "", "new" or a ws_ id
	taint     string // "", none, base, high
	taintFrom string // with session "child": space-separated references
	forAgent  bool   // the new family is an agent's (token exchange with an actor)
}

// resolveSession returns the work session of a new family:
//
//   - "" inherits the subject's session (none if it has none);
//
//   - "new" creates one, allowed only when the minter is a user or a device and no app acts for them (an agent subject
//     gets session_inherit_required, so an agent can't launder taint by trading its token for a clean one; an app gets
//     insufficient_scope, for itself and for an agent it mints);
//
//   - a ws_ id joins that session, allowed only when it was created by the new family's own lineage (a family in
//     the subject's chain, or the root user's web session); an agent subject and an app's own token may only name
//     their own session, and an app names none for an agent it mints.
//
//   - "child" (with a ChildSessions configured) mints a child of the inherited session for a new agent, tainted by
//     taintFrom (ChildSessions.Mint); an agent subject can't ask for it (agents inherit), nor a resource exchange;
//     without ChildSessions it is malformed.
//
// A requested starting taint raises the session's taint (never lowers it).
func (s *Service) resolveSession(ctx context.Context, q *store.Queries, r sessionReq) (string, error) {
	taint := core.Taint(r.taint)
	switch taint {
	case "", core.TaintNone, core.TaintBase, core.TaintHigh:
	default:
		return "", kelso.New(problem.InvalidInput, "kelso_session_taint")
	}
	if r.taintFrom != "" && r.session != "child" {
		return "", kelso.New(problem.InvalidInput, "kelso_taint_from needs kelso_session=child")
	}
	minter := r.minter
	inherited := ""
	if r.subject != nil {
		minter = r.subject.leafKind()
		inherited = deref(r.subject.leaf().Wsid)
	}
	if r.subject != nil && r.subject.asserted() && r.session != "" && r.session != "child" {
		return "", refusedOAuth("invalid_scope", "The app cannot choose a work session.", 400, kelso.New(problem.InsufficientScope, "kelso_session"))
	}
	agentMinter := minter != ids.KindUser && minter != ids.KindDevice
	// An app acts as its user, but starts no session: that needs a policy rule (sessions:create, 05 Work sessions), and
	// there is none yet. Its own token stays in its own session, whose taint it would leave behind in another one. The
	// refusal looks at no session, so it doesn't tell whether the named one exists.
	if r.subject != nil && appOwn(r.subject) {
		own := r.session == "" || r.session == "child" || r.session == inherited
		switch {
		case r.session == "new":
			return "", kelso.New(problem.InsufficientScope, "sessions:create")
		case !own && !r.forAgent:
			return "", kelso.New(problem.InsufficientScope, "kelso_session: an app's own token stays in its session")
		}
	}
	// An agent an app mints starts at least at the app's mint_taint_floor, whatever kelso_session says (23 Taint,
	// ADR-0031): absent means a child of the app's session with no references, and naming a session is refused, since
	// joining one would skip the floor (and could taint the app's own). An app without a session has none to take a child
	// from, and starts none. With no kelso_session, a kelso_session_taint raises the child after it is minted.
	var raiseChild core.Taint
	if !agentMinter && r.forAgent && r.subject != nil && r.subject.app() != "" {
		switch r.session {
		case "":
			if inherited == "" {
				return "", kelso.New(problem.InsufficientScope, "sessions:create")
			}
			r.session, raiseChild, taint = "child", taint, ""
		case "child":
		default:
			return "", kelso.New(problem.InvalidInput, "kelso_session: an app's agent takes kelso_session=child")
		}
	}
	switch r.session {
	case "":
		if inherited == "" {
			if taint != "" && taint != core.TaintNone {
				return "", kelso.New(problem.InvalidInput, "kelso_session_taint needs a session")
			}
			return "", nil
		}
		return inherited, s.joinSession(ctx, q, r, inherited, taint)
	case "child":
		if s.children == nil {
			return "", kelso.New(problem.InvalidInput, "kelso_session")
		}
		id, err := s.childSession(ctx, q, r, inherited, taint)
		if err != nil || raiseChild == "" || raiseChild == core.TaintNone {
			return id, err
		}
		if _, err := q.RaiseWorkSessionTaint(ctx, string(raiseChild), string(r.wsp), id); err != nil {
			return "", kelso.Wrap(problem.Internal, err, "")
		}
		return id, nil
	case "new":
		if agentMinter {
			return "", kelso.New(problem.SessionInheritRequired, "")
		}
		if taint == "" {
			taint = core.TaintNone
		}
		id := ids.New(ids.PrefixSession)
		now := s.now()
		if _, err := q.InsertWorkSession(ctx, store.InsertWorkSessionParams{
			WorkspaceID: string(r.wsp), ID: id, RootPrincipalID: string(r.root), CreatorFamilyID: &r.newFamily,
			Taint: string(taint), ConfMax: "public", CreatedAt: now, ExpiresAt: now.Add(s.cfg.SessionMax),
		}); err != nil {
			return "", kelso.Wrap(problem.Internal, err, "")
		}
		return id, s.appendAudit(ctx, q, r.wsp, "session.created", map[string]any{"session": id, "family": r.newFamily, "taint": string(taint)})
	default:
		if ids.Check(ids.PrefixSession, r.session) != nil {
			return "", kelso.New(problem.InvalidInput, "kelso_session")
		}
		if agentMinter && r.session != inherited {
			return "", kelso.New(problem.SessionInheritRequired, "")
		}
		return r.session, s.joinSession(ctx, q, r, r.session, taint)
	}
}

// childSession mints a child of the inherited session through ChildSessions. The references are checked against the
// minting lineage's chain: they must have been delivered to it or read by it.
func (s *Service) childSession(ctx context.Context, q *store.Queries, r sessionReq, parent string, taint core.Taint) (string, error) {
	if !r.forAgent || r.subject == nil {
		return "", kelso.New(problem.InvalidInput, "kelso_session=child mints an agent")
	}
	if k := r.subject.leafKind(); k != ids.KindUser && k != ids.KindDevice {
		return "", kelso.New(problem.InvalidInput, "kelso_session=child: agents inherit their session")
	}
	if parent == "" {
		return "", kelso.New(problem.InvalidInput, "kelso_session=child needs a session to inherit")
	}
	if taint != "" && !r.subject.asserted() {
		return "", kelso.New(problem.InvalidInput, "kelso_session_taint with kelso_session=child")
	}
	refs := strings.Fields(r.taintFrom)
	if len(r.taintFrom) > 4096 || len(refs) > core.MaxTaintFrom {
		return "", kelso.New(problem.InvalidInput, "kelso_taint_from")
	}
	from := make([]core.Ref, len(refs))
	for i, ref := range refs {
		if ids.CheckTaintSource(ref) != nil {
			return "", kelso.New(problem.InvalidInput, "kelso_taint_from")
		}
		from[i] = core.Ref(ref)
	}
	leaf := r.subject.leaf()
	subject := core.Chain{IDs: slices.Clone(r.subject.chain)}
	owner := core.OwnerOf(core.Principal{ID: core.PrincipalID(leaf.PrincipalID), Kind: r.subject.leafKind(), Chain: subject,
		App: string(r.subject.app()), ClientID: deref(leaf.ClientID)})
	request := core.ChildRequest{Parent: core.SessionID(parent), Owner: owner, Subject: subject, App: r.subject.app(), TaintFrom: from}
	if r.subject.asserted() {
		work, err := s.lockWork(ctx, q, r.wsp, r.root, r.subject.app(), r.subject.fams[len(r.subject.fams)-1].ManagedWork)
		if err != nil {
			return "", err
		}
		agents, read, err := s.agentsSession(ctx, q, work, parent)
		if err != nil {
			return "", err
		}
		request.Existing, request.Floor, request.App = core.SessionID(agents.ID), maxTaint(maxTaint(r.subject.floor, taint), read), ""
	}
	ws, err := s.children.Mint(ctx, q, r.wsp, request)
	if err != nil {
		return "", err
	}
	return string(ws.ID), s.appendAudit(ctx, q, r.wsp, "session.created", map[string]any{"session": string(ws.ID),
		"family": r.newFamily, "taint": string(ws.Taint), "parent": parent})
}

// joinSession checks that a session is inside the lineage and open, and raises its taint when asked. The lineage
// is checked first: an unknown session and one outside the lineage are both invalid_input ("outside the lineage"),
// and only a session of the caller's own lineage that has ended (closed, expired, or idle too long) is session_ended,
// so the code tells nothing about other lineages. A child CLI profile tells a parent re-login (outside the lineage)
// from an ended session this way (24 Work sessions).
func (s *Service) joinSession(ctx context.Context, q *store.Queries, r sessionReq, id string, taint core.Taint) error {
	ws, err := q.GetWorkSession(ctx, string(r.wsp), id)
	if err != nil {
		if store.IsNotFound(err) {
			return kelso.New(problem.InvalidInput, "kelso_session: outside the lineage")
		}
		return kelso.Wrap(problem.Internal, err, "")
	}
	if !s.inLineage(ws, r.subject, r.root) {
		return kelso.New(problem.InvalidInput, "kelso_session: outside the lineage")
	}
	if !s.sessionUsable(ws, r.root) {
		return kelso.New(problem.SessionEnded, "kelso_session")
	}
	if taint != "" && taint != core.TaintNone {
		return raiseSession(ctx, q, r.wsp, id, taint)
	}
	return nil
}

// inLineage reports whether a session was created by a family of the lineage or by the root user's web session.
func (s *Service) inLineage(ws store.WorkSession, l *lineage, root core.PrincipalID) bool {
	if ws.RootPrincipalID != string(root) {
		return false
	}
	if ws.CreatorFamilyID == nil {
		return deref(ws.CreatorPrincipalID) == string(root)
	}
	return l != nil && slices.Contains(l.familyIDs(), *ws.CreatorFamilyID)
}
