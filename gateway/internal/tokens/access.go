package tokens

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// accessClaims are the claims of an access token (RFC 9068; 05 Access tokens).
type accessClaims struct {
	Iss      string      `json:"iss"`
	Sub      string      `json:"sub"`
	Aud      string      `json:"aud"`
	Exp      int64       `json:"exp"`
	Iat      int64       `json:"iat"`
	Jti      string      `json:"jti"`
	ClientID string      `json:"client_id,omitempty"`
	Scope    string      `json:"scope"`
	Cnf      *cnfClaim   `json:"cnf,omitempty"`
	Act      *actClaim   `json:"act,omitempty"`
	Kelso    kelsoClaims `json:"kelso"`
}

type cnfClaim struct {
	JKT string `json:"jkt"`
}

// actClaim nests from the immediate actor outward (RFC 8693 §4.1).
type actClaim struct {
	Sub string    `json:"sub"`
	Act *actClaim `json:"act,omitempty"`
}

type kelsoClaims struct {
	Wsp  string `json:"wsp"`
	Lvl  string `json:"lvl"`
	Fam  string `json:"fam"`
	Wsid string `json:"wsid,omitempty"`
	Cv   int32  `json:"cv"`
}

const accessTyp = "at+jwt"

// actOf builds the act claim of a chain (root first): the actors above the leaf, immediate actor outermost.
func actOf(chain []core.PrincipalID) *actClaim {
	var act *actClaim
	for i := 0; i < len(chain)-1; i++ {
		act = &actClaim{Sub: string(chain[i]), Act: act}
	}
	return act
}

// chainOfAct rebuilds the chain (root first) from sub and act, or nil if act is deeper than MaxChainLen.
func chainOfAct(sub string, act *actClaim) []core.PrincipalID {
	out := []core.PrincipalID{core.PrincipalID(sub)}
	for a := act; a != nil; a = a.Act {
		if len(out) >= MaxChainLen {
			return nil
		}
		out = append(out, core.PrincipalID(a.Sub))
	}
	slices.Reverse(out)
	return out
}

// issue describes an access token to sign for a family.
type issue struct {
	wsp      ids.WorkspaceID
	family   string
	chain    []core.PrincipalID
	aud      string
	scopes   []string
	level    core.Level
	wsid     string
	cv       int32
	jkt      string // "" for a bearer token
	clientID string
	ttl      time.Duration
}

// within is ttl, or what is left at now until the ceiling if that is less. Both are times of the database's clock (05 The
// clock): a gateway whose own runs ahead or behind gives a token the same length.
func within(ttl time.Duration, now time.Time, ceiling *time.Time) time.Duration {
	if ceiling != nil {
		return min(ttl, ceiling.Sub(now))
	}
	return ttl
}

// mintAccess signs an access token that lives for ttl.
func (s *Service) mintAccess(ctx context.Context, in issue) (token string, expiresIn int, err error) {
	now := s.now()
	exp := now.Add(in.ttl)
	if in.ttl <= 0 {
		return "", 0, kelso.New(problem.Unauthenticated, "expired")
	}
	c := accessClaims{
		Iss: s.issuer, Sub: string(in.chain[len(in.chain)-1]), Aud: in.aud, Exp: exp.Unix(), Iat: now.Unix(),
		Jti: ids.New("at_"), ClientID: in.clientID, Scope: strings.Join(in.scopes, " "), Act: actOf(in.chain),
		Kelso: kelsoClaims{Wsp: string(in.wsp), Lvl: string(in.level), Fam: in.family, Wsid: in.wsid, Cv: in.cv},
	}
	if in.jkt != "" {
		c.Cnf = &cnfClaim{JKT: in.jkt}
	}
	tok, err := s.sign(ctx, in.wsp, accessTyp, c)
	if err != nil {
		return "", 0, err
	}
	return tok, int(exp.Sub(now) / time.Second), nil
}

var errAccess = kelso.New(problem.Unauthenticated, "")

// parseAccess verifies an access token's signature, issuer and shape. It doesn't check expiry, audience or the
// family: callers do, as their use requires.
func (s *Service) parseAccess(ctx context.Context, token string) (accessClaims, error) {
	j, err := parseJWS(token)
	if err != nil {
		return accessClaims{}, errAccess
	}
	if !strings.EqualFold(j.header.Typ, accessTyp) && !strings.EqualFold(j.header.Typ, "application/"+accessTyp) {
		return accessClaims{}, errAccess
	}
	if j.header.Kid == "" || len(j.header.Kid) > 64 || j.header.JWK != nil {
		return accessClaims{}, errAccess
	}
	var c accessClaims
	if err := strictJSON(j.payload, &c); err != nil {
		return accessClaims{}, errAccess
	}
	wsp := ids.WorkspaceID(c.Kelso.Wsp)
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return accessClaims{}, errAccess
	}
	key, fresh, err := s.verifier(ctx, wsp, j.header.Kid)
	if err != nil {
		if errors.Is(err, errJWSSig) {
			return accessClaims{}, errAccess
		}
		return accessClaims{}, s.fault(ctx, wsp, kelso.Wrap(problem.Internal, err, ""))
	}
	if err := j.verify(key); err != nil {
		return accessClaims{}, errAccess
	}
	s.vkeys.store(wsp, fresh)
	if c.Iss != s.issuer || ids.Check(ids.PrefixFamily, c.Kelso.Fam) != nil || c.Jti == "" {
		return accessClaims{}, errAccess
	}
	chain := chainOfAct(c.Sub, c.Act)
	if chain == nil {
		return accessClaims{}, errAccess
	}
	for _, id := range chain {
		if id.Kind() == "" {
			return accessClaims{}, errAccess
		}
	}
	if c.Cnf != nil && !validJKT(c.Cnf.JKT) {
		return accessClaims{}, errAccess
	}
	return c, nil
}

// checkLive checks expiry and issue time.
func (s *Service) checkLive(c accessClaims) error {
	now := s.now()
	if now.Unix() >= c.Exp || c.Iat > now.Add(proofFutureMax).Unix() {
		return kelso.New(problem.Unauthenticated, "expired")
	}
	return nil
}

// ---------------------------------------------------------------------------------------------------------------
// Lineage
// ---------------------------------------------------------------------------------------------------------------

// lineage is a verified family chain.
type lineage struct {
	wsp      ids.WorkspaceID
	fams     []store.GetTokenFamilyChainRow // leaf first
	chain    []core.PrincipalID             // root first
	root     core.PrincipalID
	eff      constraintSet
	follows  bool // it, or one above it, follows access bundles
	scopes   []string
	notAfter *time.Time // the earliest ceiling in the chain
	floor    core.Taint // the managing app's live floor
	now      time.Time  // when the chain was read, by the database's clock
}

// accessEnd is when the access of the lineage ends if nothing more happens, zero for never.
func (l *lineage) accessEnd() time.Time { return endOf(l.fams[len(l.fams)-1].AccessEnd, l.notAfter) }

// endOf is an end the store gave (seconds since 1970, 0: never), or the ceiling if that comes first.
func endOf(secs int64, ceiling *time.Time) time.Time {
	var end time.Time
	if secs != 0 {
		end = time.Unix(secs, 0).UTC()
	}
	if ceiling != nil && (end.IsZero() || ceiling.Before(end)) {
		end = *ceiling
	}
	return end
}

// endedBy says why the access of a root family is over by the database's clock, nil while it isn't or when somebody revoked it.
func endedBy(root store.GetTokenFamilyChainRow) *kelso.Error {
	switch {
	case !root.Refreshable: // a top-level session: no access, with an end of its own
		return nil
	case root.RevokedAt != nil && root.RevokedReason == string(problem.AuthorizationInactive):
		return errInactive
	case root.RevokedAt != nil && root.RevokedReason == string(problem.AuthorizationExpired):
		return errAccessExpired
	case root.RevokedAt != nil:
		return nil
	case root.PastCeiling:
		return errAccessExpired
	case root.AccessEnded:
		return errInactive
	}
	return nil
}

func (l *lineage) leaf() store.GetTokenFamilyChainRow { return l.fams[0] }

// reaches are the connections it reaches now, nil for every one its person can use; an empty list for none.
func (l *lineage) reaches() []string {
	return slices.DeleteFunc(slices.Clone(l.eff.Connections), func(id string) bool { return id == emptyMark })
}

// access returns the root family.
func (l *lineage) access() core.FamilyID { return core.FamilyID(l.fams[len(l.fams)-1].ID) }

// app returns the registered app the lineage acts with: the nearest family's app_id ("" for none).
func (l *lineage) app() core.AppID {
	for _, f := range l.fams {
		if f.AppID != nil {
			return core.AppID(*f.AppID)
		}
	}
	return ""
}

func (l *lineage) leafKind() ids.PrincipalKind { return core.PrincipalID(l.leaf().PrincipalID).Kind() }

// familyIDs returns the ids of every family in the lineage.
func (l *lineage) familyIDs() []string {
	out := make([]string, len(l.fams))
	for i, f := range l.fams {
		out[i] = f.ID
	}
	return out
}

// wayBack is what helps when an access is over; the last part is for an agent with a login from the web admin.
const wayBack = "sign in or connect the app again, or give the agent a new login (Connect a CLI or agent in the web admin, then " +
	"kelso agent import)"

var (
	errRevoked = kelso.New(problem.Unauthenticated, "revoked")
	// errUserDisabled is always a lateRefusal: enabling the user brings the lineage back.
	errUserDisabled = kelso.New(problem.UserDisabled, "")
	errExpired      = kelso.New(problem.Unauthenticated, "expired")
	// errInactive and errAccessExpired are always lateRefusals: only a new authorization by the person helps.
	errInactive = kelso.New(problem.AuthorizationInactive,
		"nobody used this access for as long as this kelso allows; "+wayBack+". Keep the new one with kelso devices keep "+
			"--until-ended if it is used rarely. Who runs kelso sets that time with KELSO_ACCESS_IDLE_DEFAULT and "+
			"KELSO_ACCESS_IDLE_MAX, and sees it with kelso-gateway admin access-limits show")
	errAccessExpired = kelso.New(problem.AuthorizationExpired,
		"this access has reached the end chosen for it, or the greatest age that this kelso allows; "+wayBack+
			". Who runs kelso sets that age with KELSO_ACCESS_AGE_MAX")
)

// nothingLeft refuses a lineage whose effective constraints allow nothing. The answer is the same whatever else is true of it; only
// the cause, which no caller is told, says whether it has ended for another reason (nil: it hasn't).
func nothingLeft(ended error) error {
	if ended == nil {
		ended = core.ErrNothingAllowed
	}
	return kelso.Wrap(problem.Unauthenticated, ended, "constraints allow nothing")
}

// rooted reports whether the chain may start where it does: at a person, or at an agent of the workspace by itself. Such an agent
// has its own access and no app: an app acts for a person only. An app that manages the workspace vouches for the people in it,
// so nothing starts there without one.
func (l *lineage) rooted(st core.Standing) bool {
	switch l.root.Kind() {
	case ids.KindUser:
		return true
	case ids.KindAgent:
		first := l.fams[len(l.fams)-1]
		return first.PrincipalID == string(l.root) && first.Manager == "" && st.App == "" && l.app() == ""
	}
	return false
}

// loadLineage reads a family and its ancestors and checks every member: not revoked, not over (kelso_family_end), its
// principal and the root active, one root throughout, and a chain that ends at a root family.
// A missing ancestor, a parent cycle or an over-long chain fails closed (revoked). A lineage whose only fault is that its
// access ended by the clock, a disabled root user, or a refusal of the live check (st, read before the transaction), is
// returned with a lateRefusal; every other fault comes first.
//
// A family exchanged from another one of the same principal (05 Resource exchange) stands for the use of it: what ends the
// one above alone doesn't count, so a client that renews only the exchanged token keeps its access. An agent's family has
// another principal and doesn't stand for its parent's.
//
// A lineage that only reaches nothing for now is returned too, with core.ErrNothingAllowed as the cause of its refusal.
func (s *Service) loadLineage(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, fam string, st core.Standing) (*lineage, error) {
	return s.lineageOf(ctx, q, wsp, fam, st, false)
}

// lineageOf is loadLineage; with idleLeaf the family itself may be over for lack of a renewal, but not its access.
func (s *Service) lineageOf(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, fam string, st core.Standing, idleLeaf bool) (*lineage, error) {
	rows, err := q.GetTokenFamilyChain(ctx, string(wsp), fam)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if len(rows) == 0 {
		return nil, errRevoked
	}
	root := deref(rows[0].RootPrincipalID)
	l := &lineage{wsp: wsp, fams: rows, root: core.PrincipalID(root), now: rows[0].Now, floor: st.MintTaintFloor}
	if !l.rooted(st) {
		return nil, errRevoked
	}
	disabled, noUser := false, false
	over := endedBy(rows[len(rows)-1])
	for i, f := range rows {
		if int(f.Hop) != i || deref(f.RootPrincipalID) != root {
			return nil, errRevoked
		}
		if !f.AgentOfRoot { // the agent has another owner than the chain it acts in
			return nil, errRevoked
		}
		if f.AwaitsKey { // no token names it, and nothing may act for it before the new key is bound
			return nil, errRevoked
		}
		last := i == len(rows)-1
		if last != (f.ParentFamilyID == nil) || (!last && *f.ParentFamilyID != rows[i+1].ID) {
			return nil, errRevoked
		}
		if f.RootStatus == core.UserDisabled {
			disabled = true
		} else if f.RootStatus != core.UserActive && (f.Manager != "" || st.App != "" || st.Refusal != nil) {
			noUser = true // the live check refuses it, and says why
		} else if f.RootStatus != core.UserActive {
			return nil, errRevoked
		}
		// The root user's own family has their status as its principal's. Removing a user revokes their families too: of the
		// two, the live check names the removal. What ended with the access was revoked for the same reason, and its device
		// signed out.
		withAccess := over != nil && (f.RevokedAt == nil || f.RevokedReason == string(over.Code))
		if !noUser && !withAccess && (f.RevokedAt != nil || f.PrincipalStatus != "active" && (f.PrincipalID != root || !disabled)) {
			return nil, errRevoked
		}
		ended := f.Ended
		if i == 0 && idleLeaf || i > 0 && rows[i-1].PrincipalID == f.PrincipalID {
			ended = f.AccessEnded
		}
		if over == nil && ended {
			return nil, errExpired
		}
		cs, err := reached(f.Constraints, f.Reach, f.Followed)
		if err != nil {
			return nil, errRevoked
		}
		l.follows = l.follows || f.Reach == core.ReachBundles
		if i == 0 {
			l.eff, l.scopes = cs, f.Scopes
		} else {
			l.eff, l.scopes = intersect(l.eff, cs), intersectScopes(l.scopes, f.Scopes)
		}
		if f.NotAfter != nil && (l.notAfter == nil || f.NotAfter.Before(*l.notAfter)) {
			t := *f.NotAfter
			l.notAfter = &t
		}
	}
	if st.Ceiling != nil { // a lowered ceiling works at once, also on tokens given out before
		l.scopes = slices.DeleteFunc(slices.Clone(l.scopes), func(sc string) bool { return !st.Ceiling.AllowsScope(sc) })
	}
	if len(rows) > MaxChainLen {
		return nil, errRevoked
	}
	// The chain: the root, then each family's principal from the rootmost family down, without repeats.
	l.chain = []core.PrincipalID{l.root}
	for i := len(rows) - 1; i >= 0; i-- {
		p := core.PrincipalID(rows[i].PrincipalID)
		if p != l.chain[len(l.chain)-1] {
			if slices.Contains(l.chain, p) {
				return nil, errRevoked
			}
			l.chain = append(l.chain, p)
		}
	}
	if len(l.chain) > MaxChainLen {
		return nil, errRevoked
	}
	first := rows[len(rows)-1] // the key a token was issued with counts for all that was derived from it
	revoked, refusal := st.Check(core.ManagedSide{App: core.AppID(first.Manager), History: first.History,
		Kid: deref(first.ManagedKid), NoUser: noUser})
	// The intersection along the chain allows nothing (an ancestor was narrowed away from this family): the
	// family can't do anything, so it is refused like a revoked one. One that follows bundles reaches something again once they
	// hold something, so it lives on without a connection.
	if l.eff.nothing(l.follows) {
		switch {
		case revoked || noUser:
			return nil, nothingLeft(errRevoked)
		case over != nil:
			return nil, nothingLeft(over)
		case disabled:
			return nil, nothingLeft(errUserDisabled)
		}
		return l, nothingLeft(nil)
	}
	if l.root.Kind() == ids.KindAgent {
		if err := l.withGivenMay(ctx, q); err != nil {
			return nil, err
		}
	}
	switch {
	case revoked:
		return nil, errRevoked
	case over != nil:
		return l, &lateRefusal{over}
	case refusal != nil:
		return l, &lateRefusal{refusal}
	case noUser: // Check refuses it; if it ever didn't, the family is still over
		return nil, errRevoked
	case disabled:
		return l, &lateRefusal{errUserDisabled}
	}
	return l, nil
}

// withGivenMay adds what an agent of the workspace may do on what it was given. It stands with the agent and not with its login, so a
// change holds at the next use, for the helpers too.
func (l *lineage) withGivenMay(ctx context.Context, q *store.Queries) error {
	rows, err := q.WorkspaceAgentMay(ctx, string(l.wsp), string(l.root))
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	given := maps.Clone(l.eff.May)
	for _, r := range rows {
		may := r.May
		if own, limited := given[r.ConnectionID]; limited {
			may = slices.DeleteFunc(slices.Clone(may), func(c string) bool { return !slices.Contains(own, c) })
		}
		given = withMay(given, r.ConnectionID, may)
	}
	l.eff.May = given
	return nil
}

// tokenMatchesFamily reports whether an access token is its family's: same subject, chain, level, session and key. l has
// entered its session (enterSession). A token that names an earlier session matches when that one went on in the
// family's: it acts in the family's session, so a renewal doesn't cut off the tokens still in use.
func tokenMatchesFamily(ctx context.Context, q *store.Queries, c accessClaims, l *lineage) (bool, error) {
	leaf := l.leaf()
	if c.Sub != leaf.PrincipalID || !slices.Equal(chainOfAct(c.Sub, c.Act), l.chain) || c.Kelso.Lvl != leaf.Level ||
		(c.Cnf == nil) != (leaf.DpopJkt == nil) || (c.Cnf != nil && c.Cnf.JKT != *leaf.DpopJkt) {
		return false, nil
	}
	if c.Kelso.Wsid == deref(leaf.Wsid) {
		return true, nil
	}
	if c.Kelso.Wsid == "" || leaf.Wsid == nil || !outlivesSession(l) {
		return false, nil
	}
	ws, err := currentSession(ctx, q, l.wsp, c.Kelso.Wsid)
	return err == nil && ws.ID == *leaf.Wsid, err
}

// sessionUsable checks a work session for use by a lineage: open, inside its lifetime and idle limit, not continued by
// another one, and of the same root.
func (s *Service) sessionUsable(ws store.WorkSession, root core.PrincipalID) bool {
	now := s.now()
	return ws.ClosedAt == nil && ws.ContinuedBy == nil && now.Before(ws.ExpiresAt) && now.Before(ws.LastActiveAt.Add(s.cfg.SessionIdle)) &&
		ws.RootPrincipalID == string(root)
}

// WorkspaceAgentScopes are all that an agent of the workspace may hold: no role gives it more or less. Nothing here
// decides or administers.
var WorkspaceAgentScopes = []string{core.ScopeApprovalsRead, core.ScopeApprovalsWait, core.ScopeCatalogRead, core.ScopeContentRelease,
	core.ScopeEventsRead, core.ScopeEventsWatch, core.ScopeGraphQLRaw, core.ScopeHTTPRaw, core.ScopeOpsRead, core.ScopeOpsWrite}

// rootBound returns the workspace role names of a chain's root and the scopes a token family under it may hold. An agent of the
// workspace has no role.
func rootBound(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, root core.PrincipalID) (names, scopes []string, err error) {
	if root.Kind() == ids.KindAgent {
		return nil, slices.Clone(WorkspaceAgentScopes), nil
	}
	return userBound(ctx, q, wsp, string(root))
}

// userBound returns the workspace role names of user and the scopes a token family rooted at them may hold: what
// those roles allow (05 rule 1). Connection-scoped roles act through connection membership, not scopes.
func userBound(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, user string) (names, scopes []string, err error) {
	roles, err := q.ListUserRoles(ctx, string(wsp), user)
	if err != nil {
		return nil, nil, kelso.Wrap(problem.Internal, err, "")
	}
	var perms []string
	for _, r := range roles {
		if r.Scope != "workspace" {
			continue
		}
		if !slices.Contains(names, r.Name) {
			names = append(names, r.Name)
		}
		perms = append(perms, r.Permissions...)
	}
	return names, authn.TokenScopesFor(perms), nil
}

// withinRoles bounds a lineage's scopes by what its root may hold now, as principalOf does, so that a
// token minted from it (refresh, exchange) never carries a scope the user lost (05 rule 1).
func (l *lineage) withinRoles(ctx context.Context, q *store.Queries) error {
	_, bound, err := rootBound(ctx, q, l.wsp, l.root)
	if err != nil {
		return err
	}
	l.scopes = intersectScopes(l.scopes, bound)
	return nil
}

// principalOf builds the principal of a verified lineage. Its scopes are the lineage's, bounded by what the root
// user's roles allow now: a role taken away narrows every token of theirs on its next use.
func (s *Service) principalOf(ctx context.Context, q *store.Queries, l *lineage, st core.Standing) (core.Principal, error) {
	leaf := l.leaf()
	names, bound, err := rootBound(ctx, q, l.wsp, l.root)
	if err != nil {
		return core.Principal{}, err
	}
	effective := l.eff
	if effective.Personal {
		own, err := q.PersonalConnectionIDs(ctx, string(l.wsp), string(l.root))
		if err != nil {
			return core.Principal{}, kelso.Wrap(problem.Internal, err, "")
		}
		if len(own) == 0 {
			own = []string{emptyMark}
		}
		effective.Connections = intersectLists(effective.Connections, own, func(id string, list []string) bool { return slices.Contains(list, id) })
	}
	p := core.Principal{
		Workspace:   l.wsp,
		ID:          core.PrincipalID(leaf.PrincipalID),
		Kind:        core.PrincipalID(leaf.PrincipalID).Kind(),
		Level:       core.Level(leaf.Level),
		Roles:       names,
		Scopes:      intersectScopes(l.scopes, bound),
		Chain:       core.Chain{IDs: slices.Clone(l.chain)},
		Family:      core.FamilyID(leaf.ID),
		Access:      l.access(),
		Session:     core.SessionID(deref(leaf.Wsid)),
		ClientID:    deref(leaf.ClientID),
		App:         string(l.app()),
		DPoP:        leaf.DpopJkt != nil,
		Constraints: effective.toCore(l.now, l.notAfter),
		CountsFor:   core.FamilyID(leaf.CountsFor),
		UseDue:      leaf.UseDue,
		AccessEnds:  l.accessEnd(),

		ManagedEpoch: st.Epoch, ManagedNarrowings: st.Narrowings, Ceiling: st.Ceiling, ManagedAutomation: st.Automation,
		Derived: st.App != "" && len(l.fams) > 1, WithoutAgent: s.withoutAgent(l),
	}
	if l.asserted() {
		external := l.fams[len(l.fams)-1].RootExternalID
		if external == "" {
			return core.Principal{}, core.CheckUnavailable(nil)
		}
		p.ActingUser = &core.ActingUser{ID: core.UserID(l.root), ExternalID: external, StatedBy: l.app()}
	}
	if leaf.AuthTime != nil {
		p.AuthTime = *leaf.AuthTime
	}
	return p, nil
}

// standsNow answers what a family may do now, from its verified lineage: a request, what outlives one (Current) and what
// waited for a person (CheckLineage) all get it here. usable judges the work session (nil: none) the lineage acts in.
func (s *Service) standsNow(ctx context.Context, q *store.Queries, l *lineage, st core.Standing,
	usable func(*store.WorkSession) error) (core.Principal, error) {
	ws, err := s.enterSession(ctx, q, l)
	if err != nil {
		return core.Principal{}, err
	}
	if err := usable(ws); err != nil {
		return core.Principal{}, err
	}
	return s.principalOf(ctx, q, l, st)
}

// ---------------------------------------------------------------------------------------------------------------
// core.TokenService
// ---------------------------------------------------------------------------------------------------------------

// VerifyAccess implements core.TokenService: the signature, issuer, audience and lifetime of the access token, its
// DPoP binding (RFC 9449 §7: htm, htu, ath, jti replay, nonce), then the family chain (revocation is immediate:
// it's read on every call), the work session, and the effective constraints and scopes along the chain.
func (s *Service) VerifyAccess(ctx context.Context, req core.AccessRequest) (core.Principal, error) {
	c, err := s.parseAccess(ctx, req.Token)
	if err != nil {
		return core.Principal{}, err
	}
	if err := s.checkLive(c); err != nil {
		return core.Principal{}, err
	}
	aud, ok := s.audience(req.Resource)
	if !ok || c.Aud != aud {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "audience")
	}
	wsp := ids.WorkspaceID(c.Kelso.Wsp)
	scheme := strings.ToLower(req.Scheme)
	switch {
	case c.Cnf != nil:
		// A DPoP-bound token is accepted only with the DPoP scheme and a proof by its key (no downgrade to Bearer).
		if scheme != "dpop" || req.DPoP == "" {
			return core.Principal{}, kelso.New(problem.InvalidDPoP, "proof required")
		}
		pr, err := s.verifyProof(ctx, proofInput{wsp: wsp, proof: req.DPoP, method: req.Method, url: req.URL, accessToken: req.Token})
		if err != nil {
			if errors.Is(err, errUseNonce) {
				if _, err := s.DPoPNonce(ctx, wsp); err != nil { // there is none to tell the client to use
					return core.Principal{}, err
				}
				return core.Principal{}, &kelso.Error{Code: problem.InvalidDPoP, Detail: "use_dpop_nonce",
					Err: &core.NonceWanted{Workspace: wsp}}
			}
			return core.Principal{}, s.fault(ctx, wsp, dpopKelsoErr(err))
		}
		if pr.jkt != c.Cnf.JKT {
			return core.Principal{}, kelso.New(problem.InvalidDPoP, "key mismatch")
		}
		if err := s.spend(&pr); err != nil {
			return core.Principal{}, dpopKelsoErr(err)
		}
	case scheme != "bearer":
		return core.Principal{}, kelso.New(problem.InvalidDPoP, "token is not DPoP-bound")
	}
	var p core.Principal
	st := s.standing(ctx, wsp)
	err = s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		l, err := s.loadLineage(ctx, q, wsp, c.Kelso.Fam, st)
		refused := late(err) // answered last
		if err != nil && refused == nil {
			return err
		}
		if refused != nil && c.Cnf == nil { // a bearer token proves nobody: no other fault may tell this from a revoked one
			return refused.unproven()
		}
		p, err = s.standsNow(ctx, q, l, st, func(ws *store.WorkSession) error {
			if ok, err := tokenMatchesFamily(ctx, q, c, l); err != nil {
				return err
			} else if !ok {
				return errRevoked
			}
			return s.useSession(ctx, q, ws, l.root)
		})
		if err != nil {
			return err
		}
		p.TokenExpiresAt = time.Unix(c.Exp, 0)
		// The token's scope can be narrower than the family's (refresh with a narrower scope), never wider.
		p.Scopes = intersectScopes(p.Scopes, strings.Fields(c.Scope))
		// ip_allow: an unknown address never passes a restricted family.
		if len(p.Constraints.IPAllow) > 0 && (!req.ClientAddr.IsValid() || !IPAllowed(p.Constraints, req.ClientAddr)) {
			return outsideAuthorization("client address outside ip_allow")
		}
		if refused != nil {
			return refused
		}
		return nil
	})
	if err != nil {
		return core.Principal{}, st.Fault(asKelso(err), c.Cnf != nil)
	}
	return p, nil
}

// useSession refuses a work session (nil: none) that is over, and records that it was used.
func (s *Service) useSession(ctx context.Context, q *store.Queries, ws *store.WorkSession, root core.PrincipalID) error {
	if ws == nil {
		return nil
	}
	if !s.sessionUsable(*ws, root) {
		return kelso.New(problem.Unauthenticated, "session ended")
	}
	now := s.now()
	if err := q.TouchWorkSession(ctx, now, string(ws.WorkspaceID), ws.ID, now.Add(-sessionTouchMin)); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}

// Current answers p, a principal VerifyAccess returned, as its family stands now, for a response that outlives its
// request: the token's own expiry, then the family chain, the work session and the user as VerifyAccess reads them, and
// never a scope p didn't have. A stop since p was admitted ends it, also when the app was started again.
// It counts as use of the work session, as the requests of a client that polls do.
func (s *Service) Current(ctx context.Context, p core.Principal) (core.Principal, error) {
	if p.Family == "" {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	}
	if !s.now().Before(p.TokenExpiresAt) {
		return core.Principal{}, errExpired
	}
	var now core.Principal
	st := s.standing(ctx, p.Workspace)
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		l, err := s.loadLineage(ctx, q, p.Workspace, string(p.Family), st)
		if refused := late(err); refused != nil && !p.DPoP {
			return refused.unproven() // as VerifyAccess tells a bearer token
		}
		if err != nil {
			return err
		}
		if st.Epoch != p.ManagedEpoch {
			return errRevoked
		}
		now, err = s.standsNow(ctx, q, l, st, func(ws *store.WorkSession) error { return s.useSession(ctx, q, ws, l.root) })
		now.Scopes, now.TokenExpiresAt = intersectScopes(now.Scopes, p.Scopes), p.TokenExpiresAt
		return err
	})
	if err != nil {
		return core.Principal{}, st.Fault(asKelso(err), p.DPoP)
	}
	return now, nil
}

// Standing answers what a family may do now, for work that goes on without a request: a watch. A work session that ran out
// doesn't end that, and neither does a family that nobody renews: it goes on for as long as its access. A session that
// somebody closed does: that stops whoever works in it for good.
func (s *Service) Standing(ctx context.Context, wsp core.WorkspaceID, family core.FamilyID) (core.Principal, error) {
	var p core.Principal
	st := s.standing(ctx, wsp)
	err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		open := func(ws *store.WorkSession) error {
			if ws != nil && ws.ClosedAt != nil {
				return errRevoked
			}
			return nil
		}
		l, err := s.lineageOf(ctx, q, wsp, string(family), st, true)
		if errors.Is(err, core.ErrNothingAllowed) { // whether its session was closed counts all the same
			ws, over := s.enterSession(ctx, q, l)
			if over == nil {
				over = open(ws)
			}
			if over != nil {
				return over
			}
		}
		if err != nil {
			return err
		}
		p, err = s.standsNow(ctx, q, l, st, open)
		return err
	})
	if err != nil {
		return core.Principal{}, st.Fault(asKelso(err), true)
	}
	return p, nil
}

func asKelso(err error) error {
	if err == nil {
		return nil
	}
	var ke *kelso.Error
	if errors.As(err, &ke) {
		return ke
	}
	return kelso.Wrap(problem.Internal, err, "")
}

func dpopKelsoErr(err error) error {
	switch {
	case errors.Is(err, errReplay):
		return kelso.New(problem.InvalidDPoP, "replayed")
	case errors.Is(err, errProof):
		return kelso.New(problem.InvalidDPoP, "")
	}
	return kelso.Wrap(problem.Internal, err, "")
}

// scopeFor is the scope a descriptor's action needs (05 Scopes): ops:read for read ops, ops:write for every other op
// (an unknown kind counts as a write), and the raw doors' own scopes; a raw request that isn't a read needs ops:write
// beside them (rawWrites). MCP tool calls are left to the caller.
func scopeFor(d core.Descriptor) string {
	switch {
	case d.Tier == core.TierHTTP:
		return core.ScopeHTTPRaw
	case d.Tier == core.TierGraphQL:
		return core.ScopeGraphQLRaw
	case d.Op != nil && d.Op.Kind == "read":
		return core.ScopeOpsRead
	case d.Op != nil:
		return core.ScopeOpsWrite
	case d.HTTP != nil:
		return core.ScopeHTTPRaw
	case d.GraphQL != nil:
		return core.ScopeGraphQLRaw
	}
	return ""
}

// rawWrites reports whether d is a raw request that isn't recognised as a read.
func rawWrites(d core.Descriptor) bool {
	raw := d.Tier == core.TierHTTP || d.Tier == core.TierGraphQL || d.Op == nil && (d.HTTP != nil || d.GraphQL != nil)
	return raw && (d.Op == nil || d.Op.Kind != "read")
}

// neededFor are the categories a login needs on the connection for d. The kind of a request nobody classified is the worst,
// unless kelso recognised it as a read (30 Categories).
func neededFor(d core.Descriptor) []string {
	cats := manifest.Categories
	switch {
	case d.Op != nil && d.Op.Known():
		cats = d.Op.Categories()
	case d.Op != nil && d.Op.Kind == manifest.KindRead:
		cats = []string{manifest.CategoryRead}
	}
	return core.LimitCategories(&d, cats)
}

// CheckLineage implements core.TokenService: at approval execution (08 rule 3) the family and every ancestor must
// still be valid, the session it was asked for in (d.Session, when named) must still be the family's or have gone on in it,
// and the stored request must still be inside the family's current effective constraints. A named session that ran out goes
// on in a next one, which this starts. It returns the requester, in the session it acts in now, and never with a scope
// that d.Principal, when it names any, didn't have: the token of the request may have been narrower than its family.
func (s *Service) CheckLineage(ctx context.Context, wsp core.WorkspaceID, family core.FamilyID, d core.Descriptor) (core.Principal, error) {
	var p core.Principal
	st := s.standing(ctx, wsp)
	err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		l, err := s.loadLineage(ctx, q, wsp, string(family), st)
		if err != nil {
			return err
		}
		var ws *store.WorkSession
		p, err = s.standsNow(ctx, q, l, st, func(w *store.WorkSession) error { ws = w; return nil }) // ws is judged last
		if err != nil {
			return err
		}
		if !ConnectionAllowed(p.Constraints, d.Connection.ID) {
			return outsideAuthorization("constraints: connection")
		}
		switch {
		case d.Tier == core.TierHTTP || d.Tier == core.TierGraphQL:
			// A raw request is the tier's grant op to a token's constraints (catalog.RawConnection), whatever class it has.
			if !OpAllowed(p.Constraints, string(d.Tier)+".raw", 0) {
				return outsideAuthorization("constraints: op")
			}
		case d.Op != nil && !OpAllowed(p.Constraints, d.Op.ID, d.Op.Version):
			return outsideAuthorization("constraints: op")
		}
		if out := p.Constraints.LeavesOut(d.Connection.ID, neededFor(d)); out != "" {
			return outsideAuthorization("constraints: may (" + out + ")")
		}
		if asked := d.Principal.Scopes; len(asked) > 0 {
			p.Scopes = intersectScopes(p.Scopes, asked)
		}
		// The family may have been narrowed since the request: its scopes must still cover the action.
		if sc := scopeFor(d); sc != "" && !slices.Contains(p.Scopes, sc) {
			return core.MissingScope(p, sc)
		}
		if rawWrites(d) && !slices.Contains(p.Scopes, core.ScopeOpsWrite) {
			return core.RawNeedsWrite(p)
		}
		p.Session, err = s.sessionOfHeld(ctx, q, l, st, d.Session.ID, ws)
		return err
	})
	if err != nil {
		return core.Principal{}, st.Fault(asKelso(err), true) // no caller: a stop is said to whoever reads the approval
	}
	return p, nil
}

// RevokeFamily implements core.TokenService: the family and its subtree are revoked in one statement, the sessions
// they created end, and the next verification of any of their tokens fails on every gateway instance.
func (s *Service) RevokeFamily(ctx context.Context, wsp core.WorkspaceID, family core.FamilyID, reason string) error {
	if ids.Check(ids.PrefixFamily, string(family)) != nil {
		return kelso.New(problem.NotFound, "family")
	}
	return asKelso(s.stop(ctx, wsp, func(q *store.Queries) error {
		_, err := s.revokeTree(ctx, q, wsp, string(family), reason)
		return err
	}))
}

// stop is the transaction of whatever ends an access, run again after a deadlock.
func (s *Service) stop(ctx context.Context, wsp ids.WorkspaceID, fn func(q *store.Queries) error) error {
	return store.AgainAfterDeadlock(func() error { return s.st.WithWorkspace(ctx, wsp, fn) })
}

func (s *Service) revokeTree(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, family, reason string) ([]string, error) {
	return revokeTreeAt(ctx, q, s.audit, wsp, family, reason, s.now())
}

func (s *Service) afterRevoke(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, revoked []string, reason string) error {
	return audit.FamiliesRevoked(ctx, q, s.audit, wsp, s.now(), revoked, reason)
}

// safeReason keeps a revocation reason short and printable: it is stored and audited, and reasons come from code,
// not from users, but a caller could pass anything.
func safeReason(r string) string {
	if len(r) > 64 {
		r = r[:64]
	}
	return strings.Map(func(c rune) rune {
		if c < 0x20 || c > 0x7e {
			return '?'
		}
		return c
	}, r)
}

// NarrowFamily narrows a family's own constraints and scopes in place (05 Act chains: "cv is the constraints
// version, so a narrowing takes effect at once"). It never widens: req and scopes must be inside the family's
// current set (nil scopes keep them). Descendants narrow with it at their next verification, because effective
// rights are recomputed along the chain on every use.
func (s *Service) NarrowFamily(ctx context.Context, wsp core.WorkspaceID, family core.FamilyID, req ConstraintRequest, scopes []string) error {
	if ids.Check(ids.PrefixFamily, string(family)) != nil {
		return kelso.New(problem.NotFound, "family")
	}
	st := s.standing(ctx, wsp)
	err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		f, err := q.GetTokenFamily(ctx, string(wsp), string(family))
		if err != nil {
			if store.IsNotFound(err) {
				return kelso.New(problem.NotFound, "family")
			}
			return kelso.Wrap(problem.Internal, err, "")
		}
		// An idle family can still be narrowed: one exchanged from it may live on.
		l, err := s.lineageOf(ctx, q, wsp, f.ID, st, true)
		if err != nil {
			return err
		}
		cur, err := reached(f.Constraints, f.Reach, l.leaf().Followed)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if req.Follow != nil {
			return kelso.New(problem.InvalidInput, "constraints: follow")
		}
		if req.Connections, req.May, err = connectionIDs(ctx, q, wsp, l.root, cur.Connections, req.Connections, req.May); err != nil {
			return kelso.New(problem.InvalidInput, "constraints: "+err.Error())
		}
		next, err := narrow(cur, req)
		if err != nil {
			return kelso.New(problem.InvalidInput, "constraints: "+fieldOf(err))
		}
		// Narrowing to nothing along the chain is a revocation in disguise: refuse it, the caller revokes instead.
		if next.nothing(l.follows) || intersect(l.eff, next).nothing(l.follows) {
			return kelso.New(problem.InvalidInput, "constraints: nothing left; revoke the family instead")
		}
		if req.TTL != 0 {
			return kelso.New(problem.InvalidInput, "constraints: ttl")
		}
		if scopes == nil {
			scopes = f.Scopes
		} else {
			// Narrowed to what the family holds and its root may still hold.
			_, bound, err := rootBound(ctx, q, wsp, l.root)
			if err != nil {
				return err
			}
			if !subsetScopes(scopes, intersectScopes(f.Scopes, bound)) {
				return kelso.New(problem.InsufficientScope, "scopes")
			}
		}
		if f.Reach == core.ReachBundles {
			var le limitError
			if next, err = stillFollowing(f.Constraints, cur, next); errors.As(err, &le) {
				return kelso.New(problem.InvalidInput, "constraints: "+le.Error())
			} else if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
		}
		raw, err := json.Marshal(next)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		n, err := q.NarrowTokenFamily(ctx, raw, scopes, string(wsp), f.ID)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if n == 0 {
			return kelso.New(problem.NotFound, "family")
		}
		return s.appendAudit(ctx, q, wsp, "token.family_narrowed", map[string]any{"family": f.ID, "scopes": scopes})
	})
	return asKelso(err)
}

// stillFollowing is what is stored of a login that follows bundles once it was narrowed from cur to next. What it lost stays
// away from it whatever is done with the bundles, and their later additions reach it.
func stillFollowing(stored []byte, cur, next constraintSet) (constraintSet, error) {
	var own constraintSet
	if err := json.Unmarshal(stored, &own); err != nil {
		return constraintSet{}, err
	}
	lost := func(id string) bool { return !slices.Contains(next.Connections, id) }
	next.Except = own.Except
	for _, id := range cur.Connections {
		if id != emptyMark && lost(id) {
			next.Except = append(next.Except, id)
		}
	}
	next.Connections = slices.DeleteFunc(own.Connections, lost)
	for id := range next.May { // what may be done is stored in the login's own entry
		if !slices.Contains(next.Connections, id) {
			return constraintSet{}, mayError("a connection that only a bundle holds can't be limited by itself")
		}
	}
	return next, nil
}

// outsideAuthorization is the refusal of what the token's own limits leave out.
func outsideAuthorization(detail string) *kelso.Error {
	return &kelso.Error{Code: problem.PolicyDenied, Detail: detail, Layer: kelso.LayerAuthorization}
}

func (l *lineage) asserted() bool {
	first := l.fams[len(l.fams)-1]
	return deref(first.ManagedKid) != "" && first.AppID != nil && *first.AppID == first.Manager && first.PrincipalID == string(l.root)
}
