package tokens

import (
	"cmp"
	"context"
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

// familySpec describes a family to create in the caller's transaction.
type familySpec struct {
	actingUser  *core.ActingUser
	wsp         ids.WorkspaceID
	id          string
	principal   core.PrincipalID
	parent      *lineage // nil for a root family (device flow, authorization code)
	root        core.PrincipalID
	level       core.Level
	scopes      []string
	cons        constraintSet
	follows     []string // the access bundles it follows; nil: it follows none, empty: all of them are gone
	wsid        string
	jkt         string // "" for a bearer family
	clientID    string
	app         core.AppID // the registered app the family is issued to (code redemption only)
	aud         string
	notAfter    *time.Time // by the database's clock
	authTime    *time.Time
	refreshable bool
	grant       string
	kept        bool // its person keeps it until they end it; a root family also takes that over (keptAlready)
}

// minted is what a grant hands back after its transaction commits: the access token to sign and the refresh token.
type minted struct {
	issue   issue
	refresh string
	ends    time.Time // the access's end, zero for never
	kept    bool      // its person keeps it until they end it
}

// createFamily inserts a family (and its first refresh token when refreshable) and returns what to sign.
func (s *Service) createFamily(ctx context.Context, q *store.Queries, r *refreshIDs, f familySpec) (minted, error) {
	depth := int32(0)
	chain := []core.PrincipalID{f.root}
	var parentID *string
	if f.parent != nil {
		depth = f.parent.leaf().Depth + 1
		chain = slices.Clone(f.parent.chain)
		pid := f.parent.leaf().ID
		parentID = &pid
	}
	if f.principal != chain[len(chain)-1] {
		if slices.Contains(chain, f.principal) {
			return minted{}, kelso.New(problem.InvalidInput, "principal already in the chain")
		}
		chain = append(chain, f.principal)
	}
	if len(chain) > MaxChainLen || depth >= MaxChainLen { // a root family has depth 0, and a lineage at most MaxChainLen families
		return minted{}, kelso.New(problem.InvalidInput, "delegation too deep")
	}
	if f.notAfter == nil && !f.refreshable {
		return minted{}, kelso.New(problem.Internal, "non-refreshable family without ceiling")
	}
	reach := core.ReachFixed
	switch {
	case f.follows != nil:
		if reach = core.ReachBundles; f.cons.Connections == nil {
			f.cons.Connections = []string{} // a missing list would mean all of them to whoever reads only the list
		}
	case f.cons.Connections == nil:
		reach = core.ReachAll
		if f.cons.Personal {
			reach = core.ReachPersonal
		}
	}
	cons, err := json.Marshal(f.cons)
	if err != nil {
		return minted{}, kelso.Wrap(problem.Internal, err, "")
	}
	scopes := f.scopes
	if scopes == nil {
		scopes = []string{}
	}
	if f.parent != nil {
		// What hangs on an access takes its chosen end over. Whoever takes that end off holds the same lock, so the new family is
		// either among those that lose it, or never gets it.
		access := f.parent.fams[len(f.parent.fams)-1]
		if access.NotAfter != nil {
			end, err := q.AccessChosenEnd(ctx, string(f.wsp), access.ID)
			if err != nil {
				return minted{}, kelso.Wrap(problem.Internal, err, "")
			}
			if end == nil || !end.Equal(*access.NotAfter) {
				return minted{}, errEndMoved
			}
		}
	}
	kept := f.kept
	if !kept && f.parent == nil && f.refreshable && f.notAfter == nil {
		holder := cmp.Or(string(f.app), string(f.principal))
		if kept, err = keptAlready(ctx, q, f.wsp, string(f.root), holder); err != nil {
			return minted{}, err
		}
	}
	made, err := q.InsertTokenFamily(ctx, store.InsertTokenFamilyParams{
		WorkspaceID: string(f.wsp), ID: f.id, PrincipalID: string(f.principal), ParentFamilyID: parentID,
		RootPrincipalID: strPtr(string(f.root)), Level: string(f.level), Scopes: scopes, Constraints: cons,
		Wsid: strPtr(f.wsid), DpopJkt: strPtr(f.jkt), ClientID: strPtr(f.clientID), Depth: depth,
		NotAfter: f.notAfter, AuthTime: f.authTime, Refreshable: f.refreshable, Resource: strPtr(f.aud),
		AppID: strPtr(string(f.app)), IdleLifted: kept, Follows: f.follows != nil,
	})
	if err != nil {
		return minted{}, kelso.Wrap(problem.Internal, err, "")
	}
	if len(f.follows) > 0 {
		if err := q.FollowBundles(ctx, string(f.wsp), f.id, f.follows); err != nil {
			return minted{}, kelso.Wrap(problem.Internal, err, "")
		}
	}
	if f.notAfter != nil && !f.notAfter.After(made.Now) {
		return minted{}, kelso.New(problem.InvalidInput, "ttl")
	}
	ends := endOf(made.AccessEnd, f.notAfter)
	if f.parent != nil {
		ends = endOf(f.parent.fams[len(f.parent.fams)-1].AccessEnd, minPtr(f.notAfter, f.parent))
	}
	var refresh string
	if f.refreshable {
		if refresh, err = s.insertRefresh(ctx, q, r, f.wsp, f.id, nil, s.locatorEnd(f.jkt != "", f.notAfter)); err != nil {
			return minted{}, err
		}
	}
	fields := map[string]any{
		"family": f.id, "principal": string(f.principal), "root": string(f.root), "level": string(f.level),
		"scopes": scopes, "grant": f.grant, "dpop": f.jkt != "", "chain": chain, "reach": reach,
	}
	if f.actingUser != nil {
		fields["acting_user"] = f.actingUser
	} else if f.parent != nil && f.parent.asserted() {
		external := f.parent.fams[len(f.parent.fams)-1].RootExternalID
		if external == "" {
			return minted{}, core.CheckUnavailable(nil)
		}
		fields["acting_user"] = core.ActingUser{ID: core.UserID(f.root), ExternalID: external, StatedBy: f.parent.app()}
	}
	if f.follows != nil {
		fields["follows"] = f.follows
	}
	if parentID != nil {
		fields["parent"] = *parentID
	}
	if len(f.cons.Connections) > 0 { // absent: what reach says
		fields["connections"] = f.cons.Connections
	}
	if len(f.cons.May) > 0 { // absent: no limit of what it may do there
		fields["may"] = f.cons.May
	}
	if f.wsid != "" {
		fields["session"] = f.wsid
	}
	if f.clientID != "" {
		fields["client_id"] = f.clientID
	}
	if f.notAfter != nil {
		fields["not_after"] = f.notAfter.UTC().Format(time.RFC3339)
	}
	if kept {
		fields["until_ended"] = true
	}
	if err := s.appendAudit(ctx, q, f.wsp, "token.family_created", fields); err != nil {
		return minted{}, err
	}
	ttl := s.accessTTL(f.level)
	return minted{
		issue: issue{
			wsp: f.wsp, family: f.id, chain: chain, aud: f.aud, scopes: scopes, level: f.level, wsid: f.wsid, cv: 1,
			jkt: f.jkt, clientID: f.clientID, ttl: within(ttl, made.Now, minPtr(f.notAfter, f.parent)),
		},
		refresh: refresh,
		ends:    ends,
		kept:    kept,
	}, nil
}

// accessTTL is the lifetime of an access token at level: TopTTL for the top level, AccessTTL otherwise.
func (s *Service) accessTTL(level core.Level) time.Duration {
	if level == core.LevelTop {
		return s.cfg.TopTTL
	}
	return s.cfg.AccessTTL
}

// minPtr is the earlier of a ceiling and a parent lineage's ceiling.
func minPtr(a *time.Time, parent *lineage) *time.Time {
	if parent == nil || parent.notAfter == nil {
		return a
	}
	if a == nil || parent.notAfter.Before(*a) {
		t := *parent.notAfter
		return &t
	}
	return a
}

// refreshIDs are the ids of the refresh tokens a grant issues. Each has its locator before the grant commits.
type refreshIDs struct {
	located []located
	next    int
	stale   []string   // whose locator would end before the token
	expires *time.Time // of the locator of the token that has no id yet, nil for none
	spent   string     // the token that the grant used up
}

// located is an id whose locator lives until ends, nil for ever.
type located struct {
	id   string
	ends *time.Time
}

// outlives reports whether the locator is there for as long as a token that ends at expires. The end of a bearer token moves on with
// each round, by less than a locator is kept past its own.
func (l located) outlives(expires *time.Time) bool {
	return l.ends == nil || expires != nil && !expires.After(l.ends.Add(time.Hour))
}

// spentLocatorTTL is how long a used refresh token is found: its use ends what was stolen.
const spentLocatorTTL = 30 * 24 * time.Hour

// bearerRefreshTTL is the lifetime of a refresh token that no key binds, whatever the access allows (kelso_family_end).
const bearerRefreshTTL = 24 * time.Hour

// locatorEnd is when the locator of a refresh token issued now is of no more use: never, if a key binds the token and no
// ceiling ends it, because it then lives as long as the access.
func (s *Service) locatorEnd(bound bool, ceiling *time.Time) *time.Time {
	if bound {
		return ceiling
	}
	end := minTime(s.now().Add(bearerRefreshTTL), ceiling)
	return &end
}

var (
	// errNoRefreshID ends a round of withRefreshIDs: the grant is allowed, and needs one more id.
	errNoRefreshID = errors.New("tokens: a refresh token needs its locator first")
	// errEndMoved ends a round too: the end of the family was changed after the round had read it.
	errEndMoved = errors.New("tokens: the end of the access was changed meanwhile")
)

// take gives the next id. A token that lives longer than the round before said, because its access lost its end meanwhile, needs
// another: once the locator is gone, nothing finds the token.
func (r *refreshIDs) take(expires *time.Time) (string, error) {
	if r.next < len(r.located) && !r.located[r.next].outlives(expires) {
		for _, l := range r.located[r.next:] {
			r.stale = append(r.stale, l.id)
		}
		r.located = r.located[:r.next]
	}
	if r.next == len(r.located) {
		r.expires = expires
		return "", errNoRefreshID
	}
	r.next++
	return r.located[r.next-1].id, nil
}

// withRefreshIDs runs a grant in a transaction. A locator is on the identity side, whose connections are never waited for
// while a transaction holds one here, and a stranger must not be able to fill the table. So the grant runs until it needs
// an id, which means that it checked everything, and is rolled back; the locator is written; and the grant runs again from
// its start, since a revocation or another use of the credential may have come between. The locator comes before the
// commit: after it, a failure would leave the old token spent and the new one unusable, and the client's retry would end
// the family as a reuse. One whose grant then fails names a token that nobody got, and is dropped.
//
// fn runs more than once: what it does outside the transaction must stand a repetition, and what can refuse the grant
// comes before the id.
func (s *Service) withRefreshIDs(ctx context.Context, wsp ids.WorkspaceID, fn func(q *store.Queries, r *refreshIDs) error) error {
	return s.refreshRounds(ctx, wsp, func() {}, fn)
}

// withLiveRefreshIDs is withRefreshIDs for a grant that asks the live check. Each round gets a standing of its own: a stop may
// have come while the locator was written. It returns the last one.
func (s *Service) withLiveRefreshIDs(ctx context.Context, wsp ids.WorkspaceID,
	fn func(q *store.Queries, st core.Standing, r *refreshIDs) error) (st core.Standing, err error) {
	err = s.refreshRounds(ctx, wsp, func() { st = s.standing(ctx, wsp) },
		func(q *store.Queries, r *refreshIDs) error { return fn(q, st, r) })
	return st, err
}

func (s *Service) refreshRounds(ctx context.Context, wsp ids.WorkspaceID, before func(), fn func(q *store.Queries, r *refreshIDs) error) error {
	r := &refreshIDs{}
	deadlocks := 0
	for {
		r.next = 0
		before()
		err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error { return fn(q, r) })
		if errors.Is(err, errEndMoved) {
			continue
		}
		// The round that a deadlock ended may be the one that ends the access of a stolen token.
		if store.IsDeadlock(err) && deadlocks < store.DeadlockTries-1 {
			deadlocks++
			continue
		}
		if !errors.Is(err, errNoRefreshID) {
			s.settleLocators(ctx, wsp, r, err == nil)
			return err
		}
		id := ids.New(ids.PrefixRefreshToken)
		if s.locators != nil {
			if err := s.locators.AddLocator(ctx, store.LocatorRefreshToken, id, wsp, r.expires); err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
		}
		r.located = append(r.located, located{id: id, ends: r.expires})
	}
}

// settleLocators ends the locators that a grant leaves behind. A failure leaves a row that names a token which is refused.
func (s *Service) settleLocators(ctx context.Context, wsp ids.WorkspaceID, r *refreshIDs, granted bool) {
	if s.locators == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
	defer cancel()
	unused := r.located
	if granted {
		unused = r.located[r.next:]
	}
	drop := r.stale
	for _, l := range unused {
		drop = append(drop, l.id)
	}
	var err error
	for _, id := range drop {
		err = errors.Join(err, s.locators.DropLocator(ctx, store.LocatorRefreshToken, id, wsp))
	}
	if granted && r.spent != "" {
		err = errors.Join(err, s.locators.ExpireLocator(ctx, store.LocatorRefreshToken, r.spent, wsp, s.now().Add(spentLocatorTTL)))
	}
	if err != nil {
		s.log.WarnContext(ctx, "locator of a refresh token not cleared", "workspace", string(wsp), "err", err)
	}
}

// settleTimeout bounds settleLocators, which a client waits for.
const settleTimeout = 2 * time.Second

func (s *Service) insertRefresh(ctx context.Context, q *store.Queries, r *refreshIDs, wsp ids.WorkspaceID, fam string, from *string, expires *time.Time) (string, error) {
	id, err := r.take(expires)
	if err != nil {
		return "", err
	}
	secret := NewSecret()
	if _, err := q.InsertRefreshToken(ctx, store.InsertRefreshTokenParams{
		WorkspaceID: string(wsp), ID: id, FamilyID: fam, SecretHash: HashSecret(secret), RotatedFrom: from,
	}); err != nil {
		return "", kelso.Wrap(problem.Internal, err, "")
	}
	return FormatSecret(KindRefresh, id, secret), nil
}

// finish signs the access token of a committed grant and builds the response.
func (s *Service) finish(ctx context.Context, m minted, issuedType string) (core.TokenResult, error) {
	tok, exp, err := s.mintAccess(ctx, m.issue)
	if err != nil {
		return core.TokenResult{}, asOAuth(err)
	}
	r := core.TokenResult{
		AccessToken: tok, TokenType: "Bearer", ExpiresIn: exp, RefreshToken: m.refresh,
		Scope: strings.Join(m.issue.scopes, " "), IssuedTokenType: issuedType, Session: core.SessionID(m.issue.wsid),
		AccessEnds: m.ends,
	}
	if m.issue.jkt != "" {
		r.TokenType = "DPoP"
	}
	if s.cfg.DPoPNonces {
		if n, err := s.nonces.current(ctx, m.issue.wsp, s.now()); err == nil {
			r.DPoPNonce = n
		}
	}
	return r, nil
}

// ---------------------------------------------------------------------------------------------------------------
// Token endpoint
// ---------------------------------------------------------------------------------------------------------------

// Token implements core.AuthorizationServer: POST /oauth2/token.
func (s *Service) Token(ctx context.Context, home core.WorkspaceID, req core.TokenRequest) (core.TokenResult, error) {
	if ids.Check(ids.PrefixWorkspace, string(home)) != nil {
		return core.TokenResult{}, oauthInternal(errors.New("tokens: malformed workspace"))
	}
	if req.KelsoWork != "" && req.GrantType != GrantUserAssertion { // ignored, it would promise a separation that isn't there
		return core.TokenResult{}, refusedParameter(kelso.New(problem.InvalidInput, "kelso_work"))
	}
	if req.GrantType == GrantClientCredentials && s.managing != nil {
		return s.grantManaging(ctx, home, req)
	}
	if req.GrantType == GrantUserAssertion {
		return s.grantAssertion(ctx, home, req)
	}
	wsp, err := s.grantWorkspace(ctx, home, req)
	if err != nil {
		return core.TokenResult{}, asOAuth(err)
	}
	r, err := s.grant(ctx, wsp, req)
	if oauthFault(err) { // what the grant's own transactions answered already is none: this is a key, a nonce or a client
		return core.TokenResult{}, faultOAuth(s.standing(ctx, wsp), err, false)
	}
	return r, err
}

// grant is Token in the workspace the request is for.
func (s *Service) grant(ctx context.Context, wsp core.WorkspaceID, req core.TokenRequest) (core.TokenResult, error) {
	if req.ClientAssertion != "" || req.ClientAssertionType != "" {
		if s.apps == nil {
			// private_key_jwt belongs to registered apps (AppRegistry); refuse rather than ignore it.
			return core.TokenResult{}, oauthErr("invalid_client", "client assertions are not supported")
		}
		// The server nonce first, without spending anything: use_dpop_nonce must leave the assertion's jti
		// unspent, so the client retries with the same assertion and the nonce (RFC 9449 §8). The grant verifies the
		// whole proof.
		if lacks, err := s.proofLacksNonce(ctx, wsp, req.DPoP); err != nil {
			return core.TokenResult{}, oauthInternal(err)
		} else if lacks {
			return core.TokenResult{}, s.dpopOAuthErr(ctx, wsp, errUseNonce)
		}
		var c core.AppClient
		var err error
		if acting, ok := s.managing.(AssertingApps); ok && s.standing(ctx, wsp).App != "" {
			var client ActingClient
			client, err = acting.VerifyActing(ctx, s.issuer, req.ClientAssertionType, req.ClientAssertion)
			if err == nil {
				err = client.Spend(ctx)
				c.ClientID = string(client.App)
			}
		} else {
			c, err = s.apps.AuthenticateClient(ctx, wsp, req.ClientAssertionType, req.ClientAssertion)
		}
		if err != nil {
			if kelso.CodeOf(err) == problem.CheckUnavailable {
				return core.TokenResult{}, asOAuth(err)
			}
			if kelso.CodeOf(err) == problem.Internal {
				return core.TokenResult{}, oauthInternal(err)
			}
			return core.TokenResult{}, oauthErr("invalid_client", "client assertion")
		}
		if req.ClientID != "" && req.ClientID != c.ClientID {
			return core.TokenResult{}, oauthErr("invalid_client", "client mismatch")
		}
		req.ClientID = c.ClientID
		ctx = withAuthenticatedClient(ctx, c.ClientID)
	}
	switch req.GrantType {
	case GrantDeviceCode:
		return s.grantDeviceCode(ctx, wsp, req)
	case GrantTokenExchange:
		return s.grantExchange(ctx, wsp, req)
	case GrantRefreshToken:
		return s.grantRefresh(ctx, wsp, req)
	case GrantAuthorizationCode:
		return s.grantAuthorizationCode(ctx, wsp, req)
	}
	return core.TokenResult{}, oauthErr("unsupported_grant_type", "")
}

// grantWorkspace is the workspace a token request is for: its refresh token's or its subject token's. Codes are only
// issued at home, where the web sessions that approve them are. A credential that is unknown or not valid leaves home,
// where the grant refuses it like any other. The answer is a place to look and no authority: the grant verifies the
// credential, the client and the proof inside that workspace alone.
func (s *Service) grantWorkspace(ctx context.Context, home core.WorkspaceID, req core.TokenRequest) (core.WorkspaceID, error) {
	switch req.GrantType {
	case GrantRefreshToken:
		id, _, err := ParseSecret(KindRefresh, req.RefreshToken)
		if err != nil {
			return home, nil //nolint:nilerr // the grant refuses it
		}
		wsp, err := s.refreshWorkspace(ctx, home, id)
		if err != nil { // nobody can say whose it is, so it may be a managed workspace's
			return "", core.CheckUnavailable(err)
		}
		return wsp, nil
	case GrantTokenExchange:
		c, err := s.parseAccess(ctx, req.SubjectToken)
		if errors.Is(err, errAccess) {
			return home, nil
		}
		return ids.WorkspaceID(c.Kelso.Wsp), err
	}
	return home, nil
}

// refreshWorkspace is the workspace of the refresh token with id. One without a locator is unknown, or was issued before
// refresh tokens had locators, when home was the only workspace.
func (s *Service) refreshWorkspace(ctx context.Context, home core.WorkspaceID, id string) (core.WorkspaceID, error) {
	if s.locators == nil {
		return home, nil
	}
	wsp, err := s.locators.Locate(ctx, store.LocatorRefreshToken, id)
	if errors.Is(err, store.ErrNoLocator) {
		return home, nil
	}
	return wsp, err
}

// client looks up a registered client that may use grant; a registered app must have authenticated.
func (s *Service) client(ctx context.Context, wsp core.WorkspaceID, id, grant string) (Client, error) {
	return s.clientAuth(ctx, wsp, id, grant, true)
}

// clientAuth is client; with appAuth false a registered app's client id is accepted without its assertion (an agent the
// app minted names the app's client but proves itself with its own DPoP key).
func (s *Service) clientAuth(ctx context.Context, wsp core.WorkspaceID, id, grant string, appAuth bool) (Client, error) {
	c, err := s.lookupClient(ctx, wsp, id)
	if err != nil {
		return Client{}, err
	}
	if !c.allows(grant) {
		return Client{}, oauthErr("unauthorized_client", "grant not allowed for this client")
	}
	// A registered app authenticates with private_key_jwt on every grant (ADR-0031); a bare client_id is not enough.
	if appAuth && c.App != "" && !clientAuthenticated(ctx, c.ID) {
		return Client{}, oauthErr("invalid_client", "client authentication required")
	}
	return c, nil
}

type authenticatedClientKey struct{}

// withAuthenticatedClient records that the token request authenticated as client id (a verified client assertion).
func withAuthenticatedClient(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, authenticatedClientKey{}, id)
}

// clientAuthenticated reports whether the token request authenticated as client id.
func clientAuthenticated(ctx context.Context, id string) bool {
	v, _ := ctx.Value(authenticatedClientKey{}).(string)
	return id != "" && v == id
}

// appOwn reports whether the lineage's leaf is the app's own family: the app acts with it as the user (code
// redemption, refresh, resource exchange). An agent the app minted is not: it holds only its own key.
func appOwn(l *lineage) bool {
	return l.app() != "" && l.leafKind() == ids.KindUser
}

// appClient checks a lineage whose leaf is an app's own family: the request must authenticate as the app's client (a
// refresh token or a subject token of an app is not redeemable with a bare client_id). An agent family in an app's
// lineage proves itself with its DPoP key alone.
func appClient(ctx context.Context, l *lineage) error {
	if !appOwn(l) {
		return nil
	}
	if !clientAuthenticated(ctx, deref(l.leaf().ClientID)) {
		return oauthErr("invalid_client", "client authentication required")
	}
	return nil
}

// appGrant asks the AppRegistry what an app's family may hold (its ceilings and the user's consent). A refusal is
// invalid_grant.
func (s *Service) appGrant(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, r core.AppGrantRequest) (core.AppGrant, error) {
	if s.apps == nil {
		return core.AppGrant{}, oauthErr("invalid_grant", "")
	}
	g, err := s.apps.Grant(ctx, q, wsp, r)
	switch {
	case err == nil:
		return g, nil
	case kelso.CodeOf(err) == problem.Internal:
		return core.AppGrant{}, oauthInternal(err)
	}
	return core.AppGrant{}, oauthErr("invalid_grant", "app grant")
}

// connectionStrings converts the consent's connections to the constraint's form; nil stays nil.
func connectionStrings(cs []core.ConnectionID) []string {
	if cs == nil {
		return nil
	}
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = string(c)
	}
	return out
}

// lookupClient returns a static client, or an app client from the AppRegistry when there is one. An app client gets no
// AllowBearer and no DeviceBound; its scope cap, level and automation are the app registry's to apply.
func (s *Service) lookupClient(ctx context.Context, wsp core.WorkspaceID, id string) (Client, error) {
	if c, ok := s.clients[id]; ok {
		return c, nil
	}
	if s.apps == nil || id == "" {
		return Client{}, oauthErr("invalid_client", "unknown client")
	}
	ac, err := s.apps.Client(ctx, wsp, id)
	switch {
	case kelso.CodeOf(err) == problem.NotFound:
		return Client{}, oauthErr("invalid_client", "unknown client")
	case err != nil:
		return Client{}, oauthInternal(err)
	}
	return Client{ID: ac.ClientID, App: ac.App, Name: ac.Name, RedirectURIs: slices.Clone(ac.RedirectURIs),
		Grants: slices.Clone(ac.Grants), AppScopes: slices.Clone(ac.Scopes)}, nil
}

// tokenProof verifies the DPoP proof of a token request, if any (no ath: no access token is presented).
func (s *Service) tokenProof(ctx context.Context, wsp ids.WorkspaceID, req core.TokenRequest) (*proof, error) {
	if req.DPoP == "" {
		return nil, nil
	}
	pr, err := s.verifyProof(ctx, proofInput{wsp: wsp, proof: req.DPoP, method: req.Method, url: req.URL})
	if err != nil {
		return nil, s.dpopOAuthErr(ctx, wsp, err)
	}
	return &pr, nil
}

func (s *Service) dpopOAuthErr(ctx context.Context, wsp ids.WorkspaceID, err error) error {
	switch {
	case errors.Is(err, errUseNonce):
		e := oauthErr("use_dpop_nonce", "")
		if n, nerr := s.nonces.current(ctx, wsp, s.now()); nerr == nil {
			e.DPoPNonce = n
		} else {
			return oauthInternal(nerr)
		}
		return e
	case errors.Is(err, errProof), errors.Is(err, errReplay):
		return oauthErr("invalid_dpop_proof", "")
	}
	return oauthInternal(err)
}

// recheckFamily asks the upstream provider about the root user of the family a refresh token belongs to (the backstop
// of ADR-0026 §6), before the refresh's transaction: no provider call holds one. Only a token whose secret matches is
// looked at, so an unauthenticated caller can't make the gateway call the provider; anything the refresh itself refuses
// (an unknown, used or expired token) is left to it. A provider that doesn't answer fails the refresh with
// upstream_unavailable (503, the client retries) and changes nothing; a link that needs a fresh upstream sign-in ends
// the refresh with invalid_grant.
func (s *Service) recheckFamily(ctx context.Context, wsp ids.WorkspaceID, id, secret string) error {
	if s.upstream == nil {
		return nil
	}
	var root core.UserID
	st := s.standing(ctx, wsp)
	err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		rt, err := q.GetRefreshToken(ctx, string(wsp), id)
		if err != nil || !SecretMatches(secret, rt.SecretHash) || rt.UsedAt != nil {
			return nil //nolint:nilerr // the refresh itself refuses it
		}
		l, err := s.loadLineage(ctx, q, wsp, rt.FamilyID, st)
		if err != nil {
			return nil //nolint:nilerr // the refresh itself refuses it
		}
		if l.root.Kind() == ids.KindUser { // no provider knows an agent of the workspace
			root = core.UserID(l.root)
		}
		return nil
	})
	if err != nil || root == "" {
		return faultOAuth(st, err, false)
	}
	_, err = s.upstream.Recheck(ctx, wsp, root)
	switch {
	case kelso.CodeOf(err) == problem.UpstreamUnavailable:
		return &core.OAuthError{Code: "temporarily_unavailable", Description: string(problem.UpstreamUnavailable),
			Status: 503, Err: err}
	case kelso.CodeOf(err) == problem.UpstreamAuthFailed:
		return &core.OAuthError{Code: "invalid_grant", Description: string(problem.UpstreamAuthFailed), Status: 400, Err: err}
	case err != nil:
		return oauthInternal(err)
	}
	return nil
}

// grantRefresh rotates a refresh token (05 Refresh tokens): the presented token is marked used exactly once and a
// new one issued; presenting a used token again is reuse and revokes the family and its subtree.
func (s *Service) grantRefresh(ctx context.Context, wsp ids.WorkspaceID, req core.TokenRequest) (core.TokenResult, error) {
	id, secret, err := ParseSecret(KindRefresh, req.RefreshToken)
	if err != nil {
		return core.TokenResult{}, oauthErr("invalid_grant", "")
	}
	pr, err := s.tokenProof(ctx, wsp, req)
	if err != nil {
		return core.TokenResult{}, err
	}
	asked, ok := parseScope(req.Scope)
	if !ok {
		return core.TokenResult{}, oauthErr("invalid_scope", "")
	}
	if err := s.recheckFamily(ctx, wsp, id, secret); err != nil {
		return core.TokenResult{}, err
	}
	var (
		m      minted
		reused bool
		family string
		retry  *graceEntry // reused within the grace window of a rotation this instance did
		rotate *graceEntry // this rotation, for its retries
	)
	st, err := s.withLiveRefreshIDs(ctx, wsp, func(q *store.Queries, st core.Standing, fresh *refreshIDs) error {
		rt, err := q.GetRefreshToken(ctx, string(wsp), id)
		if err != nil {
			if store.IsNotFound(err) {
				return oauthErr("invalid_grant", "")
			}
			return oauthInternal(err)
		}
		// A wrong secret for a real id is a guess, not a theft signal: refuse without touching the family.
		if !SecretMatches(secret, rt.SecretHash) {
			return oauthErr("invalid_grant", "")
		}
		now := s.now()
		if rt.UsedAt != nil {
			reused = true
		} else if _, err := q.UseRefreshToken(ctx, &now, string(wsp), id); err != nil {
			if !store.IsNotFound(err) {
				return oauthInternal(err)
			}
			reused = true // a concurrent use won the row
		}
		family = rt.FamilyID
		if reused && s.cfg.RefreshGrace > 0 && pr != nil {
			// A retry of a rotation this instance did, within the window, is answered after the transaction
			// (graceRetry), which also checks the client, the key and the successor.
			if e := s.grace.lookup(wsp, id); e != nil {
				if cur, err := q.GetRefreshToken(ctx, string(wsp), id); err == nil && cur.UsedAt != nil &&
					now.Sub(*cur.UsedAt) <= s.cfg.RefreshGrace {
					retry = e
					return nil
				}
			}
		}
		if reused {
			revoked, err := s.revokeTree(ctx, q, wsp, rt.FamilyID, "refresh token reuse")
			if err != nil {
				return err
			}
			return s.appendAudit(ctx, q, wsp, "token.refresh_reused", map[string]any{"family": rt.FamilyID, "refresh_token": id, "revoked": revoked})
		}
		l, err := s.loadLineage(ctx, q, wsp, rt.FamilyID, st)
		refused := late(err) // answered below, once the client has proven who it is
		if err != nil && refused == nil {
			return asOAuth(err)
		}
		leaf := l.leaf()
		if refused != nil && leaf.DpopJkt == nil && !clientAuthenticated(ctx, deref(leaf.ClientID)) {
			return asOAuth(refused.unproven()) // a bearer token proves nobody: no other fault may tell this from a revoked one
		}
		if err := l.withinRoles(ctx, q); err != nil {
			return asOAuth(err)
		}
		if !leaf.Refreshable {
			return oauthErr("invalid_grant", "")
		}
		if otherClient(leaf, req.ClientID) {
			return oauthErr("invalid_client", "client mismatch")
		}
		if req.ClientID != "" {
			if _, err := s.clientAuth(store.Join(ctx, q), wsp, req.ClientID, GrantRefreshToken, l.app() == "" || appOwn(l)); err != nil {
				return err
			}
		}
		if err := appClient(ctx, l); err != nil {
			return err
		}
		// A DPoP-bound family refreshes only with a proof by the same key (RFC 9449 §5).
		if leaf.DpopJkt != nil && (pr == nil || pr.jkt != *leaf.DpopJkt) {
			return oauthErr("invalid_dpop_proof", "key mismatch")
		}
		if err := s.spendOAuth(pr); err != nil {
			return err
		}
		scopes := asked
		if err := withinCeiling(st, scopes); err != nil {
			return err
		}
		if scopes == nil {
			scopes = l.scopes
		} else if !subsetScopes(scopes, l.scopes) {
			return oauthErr("invalid_scope", "")
		}
		// An app's family is re-granted on every refresh: a lowered ceiling or a revoked consent ends it here. Its
		// connections need no check: a change of the consent is written to the family's constraint in the same
		// transaction (apps.Registry), and every verification reads that.
		if app := l.app(); app != "" && !l.asserted() {
			g, err := s.appGrant(ctx, q, wsp, core.AppGrantRequest{App: app, User: core.UserID(l.root), Scopes: scopes, Level: core.Level(leaf.Level)})
			if err != nil {
				return err
			}
			if !subsetScopes(scopes, g.Scopes) {
				return oauthErr("invalid_grant", "scope above the app's grant")
			}
		}
		// The audience stays the family's (RFC 8707 §2.2): a resource may be named, but only the one minted for.
		aud := deref(leaf.Resource)
		if aud == "" || req.Resource != "" {
			named, ok := s.resourceAudience(req.Resource)
			if !ok || (aud != "" && named != aud) {
				return oauthErr("invalid_target", "")
			}
			aud = named
		}
		stored := deref(leaf.Wsid)
		if err := s.checkRenewalSession(ctx, q, l); err != nil {
			return asOAuth(err)
		}
		if refused != nil { // the transaction rolls back: the refresh token stays unused, for when the access is back
			return asOAuth(refused)
		}
		// It locks the family. Whoever changes its end holds that lock or waits for it, and then sees the new token.
		if end, err := q.FamilyRenewed(ctx, string(wsp), leaf.ID); err != nil {
			return oauthInternal(err)
		} else if (end == nil) != (leaf.NotAfter == nil) || end != nil && !end.Equal(*leaf.NotAfter) {
			return errEndMoved
		}
		if err := s.renewSession(ctx, q, l, stored, s.accessTTL(core.Level(leaf.Level))); err != nil {
			return asOAuth(err)
		}
		refresh, err := s.insertRefresh(ctx, q, fresh, wsp, leaf.ID, &id, s.locatorEnd(leaf.DpopJkt != nil, l.notAfter))
		if err != nil {
			return oauthInternal(err)
		}
		if err := s.touch(ctx, q, wsp, leaf.PrincipalID, req.ClientAddr); err != nil {
			return err
		}
		// Only in the round that can commit: an entry of the round before it would be left over, and settling that one
		// after a failure would drop the entry of the refresh that won.
		if leaf.DpopJkt != nil && s.cfg.RefreshGrace > 0 {
			rotate = s.grace.begin(wsp, id, now, s.cfg.RefreshGrace)
		}
		fresh.spent = id
		m = minted{
			issue: issue{
				wsp: wsp, family: leaf.ID, chain: l.chain, aud: aud, scopes: scopes, level: core.Level(leaf.Level),
				wsid: deref(l.leaf().Wsid), cv: leaf.ConstraintsVersion, jkt: deref(leaf.DpopJkt), clientID: deref(leaf.ClientID),
				ttl: within(s.accessTTL(core.Level(leaf.Level)), l.now, l.notAfter),
			},
			refresh: refresh,
			ends:    l.accessEnd(),
		}
		return nil
	})
	if err != nil {
		s.grace.settle(wsp, id, rotate, "", nil)
		return core.TokenResult{}, faultOAuth(st, err, false)
	}
	if retry != nil {
		res, ok, err := s.graceRetry(ctx, wsp, req, pr, family, id, retry)
		switch {
		case err != nil:
			return core.TokenResult{}, asOAuth(err)
		case ok:
			return res, nil
		}
		// Not a retry the grace covers: reuse, as without it.
		if err := s.stop(ctx, wsp, func(q *store.Queries) error {
			revoked, err := s.revokeTree(ctx, q, wsp, family, "refresh token reuse")
			if err != nil {
				return err
			}
			return s.appendAudit(ctx, q, wsp, "token.refresh_reused", map[string]any{"family": family, "refresh_token": id, "revoked": revoked})
		}); err != nil {
			return core.TokenResult{}, asOAuth(err)
		}
		return core.TokenResult{}, oauthErr("invalid_grant", "")
	}
	if reused {
		return core.TokenResult{}, oauthErr("invalid_grant", "")
	}
	r, err := s.finish(ctx, m, "")
	if err != nil {
		s.grace.settle(wsp, id, rotate, "", nil)
		return r, err
	}
	successor := ""
	if sid, _, perr := ParseSecret(KindRefresh, r.RefreshToken); perr == nil {
		successor = sid
	}
	res := r
	s.grace.settle(wsp, id, rotate, successor, &res)
	return r, nil
}
