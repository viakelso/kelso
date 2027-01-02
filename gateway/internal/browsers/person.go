package browsers

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"net/netip"
	"slices"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// PersonSession contains management state, never the browser's contents or a viewer's admission secret.
type PersonSession struct {
	Session string    `json:"session,omitempty"`
	Profile string    `json:"profile"`
	State   string    `json:"state,omitempty"`
	EndsAt  time.Time `json:"ends_at,omitempty"`
	Saved   bool      `json:"saved"`
	Busy    bool      `json:"busy"`
	Used    bool      `json:"used"` // a browser ran on the profile, so it may hold sign-ins and what an agent left
}

// ViewerGrant is returned once to the signed-in person. Its address must not be logged or persisted by the client.
type ViewerGrant struct {
	Viewer    string    `json:"viewer"`
	Address   string    `json:"address"`
	ExpiresAt time.Time `json:"expires_at"`
}

// BeginSignIn gives a person an exclusive session, without taking over or cutting an agent's browser. A length of 0 or a
// nil clean is not said: either joins what runs. Otherwise the length is 15 minutes, and clean must be said once a browser
// has run on the profile.
func (s *Service) BeginSignIn(ctx context.Context, by core.Principal, ref string, length time.Duration, clean *bool) (out PersonSession, err error) {
	if err = s.profilePerson(by); err != nil {
		return out, err
	}
	if by.WebSession == "" && by.Family == "" {
		return out, kelso.New(problem.Unauthenticated, "sign in first")
	}
	if !core.SteppedUp(ctx) {
		return out, kelso.New(problem.StepUpRequired, "starting a sign-in needs a touch")
	}
	if length != 0 && length < time.Second || length > MaxLength || length%time.Second != 0 {
		return out, kelso.New(problem.InvalidInput, "session length")
	}
	err = s.profileChange(ctx, by, ref, func(p *profile) error {
		if err := p.signInLogin(by); err != nil {
			return err
		}
		if p.closed {
			return kelso.New(problem.Conflict, "the workspace is closed")
		}
		if p.off != "" {
			return kelso.New(problem.Conflict, p.off)
		}
		if p.atProvider() {
			return kelso.New(problem.InvalidInput, "sign-in through a provider is not available")
		}
		if p.uncertainHere() {
			return kelso.New(problem.Conflict, "wait for the worker to confirm the previous browser ended")
		}
		if p.cur != nil {
			if deref(p.cur.PersonID) != string(by.ID) || p.cur.State == stateEnding {
				return kelso.New(problem.Conflict, "the profile already has a browser; end it first")
			}
			settings, err := p.q.BrowserPersonSessionGet(p.ctx, p.row.WorkspaceID, p.cur.ID)
			if err != nil {
				return err
			}
			if len(settings) != 1 || clean != nil && settings[0].Clean != *clean || length != 0 && time.Duration(p.cur.LengthS)*time.Second != length {
				return kelso.New(problem.Conflict, "finish the running sign-in first before changing its clean start or length")
			}
			var e error
			out, e = p.personView(by)
			return e
		}
		empty := clean == nil || *clean
		if clean == nil {
			used, err := p.q.BrowserProfileUsed(p.ctx, p.row.WorkspaceID, p.con.ID)
			if err != nil {
				return err
			}
			if used {
				return kelso.New(problem.InvalidInput, "clean: a browser has run on this profile; say whether to start empty or to keep what is there")
			}
		}
		length := cmp.Or(length, 15*time.Minute)
		id := ids.New(ids.PrefixBrowserSession)
		seconds := int32(length / time.Second) //nolint:gosec // length is bounded by MaxLength
		if err := p.q.BrowserPersonSessionInsert(p.ctx, store.BrowserPersonSessionInsertParams{WorkspaceID: p.row.WorkspaceID, ID: id, ConnectionID: p.con.ID, PersonID: string(by.ID), LengthS: seconds, Now: p.now}); err != nil {
			return err
		}
		if err := p.q.BrowserPersonRecordInsert(p.ctx, store.BrowserPersonRecordInsertParams{WorkspaceID: p.row.WorkspaceID, ID: id, PersonID: string(by.ID), WebSession: optional(by.WebSession), LoginFamily: optional(string(by.Family)), Scopes: by.Scopes, Clean: empty, EndsAt: p.now.Add(length)}); err != nil {
			return err
		}
		var err error
		if p.cur, err = p.session(id); err != nil {
			return err
		}
		p.row.SessionID, p.dirty = &id, true
		// Nobody has control before a viewer is admitted; this id is never an admission grant.
		if err := p.want(ids.New(ids.PrefixBrowserViewer)); err != nil {
			return err
		}
		run, err := p.running()
		if err != nil {
			return err
		}
		run.EmptyProfile = empty
		if p.row.Want, err = protojson.Marshal(run); err != nil {
			return err
		}
		out, err = p.personView(by)
		return err
	})
	return out, err
}

// SignInSession reads the person's latest sign-in and whether another browser currently holds the profile.
func (s *Service) SignInSession(ctx context.Context, by core.Principal, ref string) (out PersonSession, err error) {
	if err = s.profilePerson(by); err != nil {
		return out, err
	}
	err = s.profileChange(ctx, by, ref, func(p *profile) error { var err error; out, err = p.personView(by); return err })
	return out, err
}

func (p *profile) personView(by core.Principal) (out PersonSession, err error) {
	out.Profile = p.con.ID
	rows, err := p.q.BrowserPersonLatest(p.ctx, p.row.WorkspaceID, p.con.ID, string(by.ID))
	if err != nil {
		return out, err
	}
	if len(rows) == 1 {
		b := rows[0]
		records, err := p.q.BrowserPersonSessionGet(p.ctx, p.row.WorkspaceID, b.ID)
		if err != nil {
			return out, err
		}
		if len(records) != 1 {
			return out, kelso.New(problem.Internal, "missing person session")
		}
		out.Session, out.State, out.EndsAt, out.Saved = b.ID, b.State, records[0].EndsAt, records[0].SavedAt != nil
	}
	out.Busy = p.cur != nil && p.cur.ID != out.Session
	out.Used, err = p.q.BrowserProfileUsed(p.ctx, p.row.WorkspaceID, p.con.ID)
	return out, err
}

// EndSignIn requests a clean stop; the session remains ending until the worker confirms its end.
func (s *Service) EndSignIn(ctx context.Context, by core.Principal, ref string) (out PersonSession, err error) {
	if err = s.profilePerson(by); err != nil {
		return out, err
	}
	err = s.profileChange(ctx, by, ref, func(p *profile) error {
		if p.cur != nil && deref(p.cur.PersonID) == string(by.ID) {
			if err := p.end(p.cur, "person_finished"); err != nil {
				return err
			}
		}
		var err error
		out, err = p.personView(by)
		return err
	})
	return out, err
}

// OpenSignInViewer rotates a single-use viewer, leaving the person's browser session alive across a lost viewer.
func (s *Service) OpenSignInViewer(ctx context.Context, by core.Principal, ref string) (out ViewerGrant, err error) {
	if err = s.profilePerson(by); err != nil {
		return out, err
	}
	var refusal error
	err = s.profileChange(ctx, by, ref, func(p *profile) error {
		if err := p.signInLogin(by); err != nil {
			return err
		}
		if p.cur == nil || deref(p.cur.PersonID) != string(by.ID) || p.cur.State == stateEnding {
			return notFound("person session")
		}
		lost, err := p.lost(p.cur)
		if err != nil {
			return err
		}
		if lost == "" {
			lost = p.over(0)
		}
		if lost != "" {
			refusal = kelso.New(problem.PolicyDenied, "the person session ended")
			return p.end(p.cur, lost)
		}
		previous, err := p.q.BrowserViewersEnd(p.ctx, p.now, p.row.WorkspaceID, p.cur.ID)
		if err != nil {
			return err
		}
		id, secret := ids.New(ids.PrefixBrowserViewer), rand.Text()
		hash := sha256.Sum256([]byte(secret))
		until := p.now.Add(time.Minute)
		if end := p.cur.CreatedAt.Add(time.Duration(p.cur.LengthS) * time.Second); end.Before(until) {
			until = end
		}
		constraints, err := json.Marshal(by.Constraints)
		if err != nil {
			return err
		}
		loginEnd := by.TokenExpiresAt
		var loginEndsAt *time.Time
		if !loginEnd.IsZero() {
			loginEndsAt = &loginEnd
			if loginEnd.Before(until) {
				until = loginEnd
			}
		}
		if err := p.q.BrowserViewerInsert(p.ctx, store.BrowserViewerInsertParams{WorkspaceID: p.row.WorkspaceID, ID: id, SessionID: p.cur.ID, UserID: string(by.ID), Control: true, SecretHash: hash[:], ExpiresAt: until,
			WebSession: optional(by.WebSession), LoginFamily: optional(string(by.Family)), Scopes: by.Scopes, Constraints: constraints, LoginEndsAt: loginEndsAt}); err != nil {
			return err
		}
		store.AfterCommit(p.ctx, func(context.Context) {
			for _, old := range previous {
				p.s.line(deref(p.con.BrowserHostID)).send(&v1.GatewayFrame{Frame: &v1.GatewayFrame_EndView{EndView: &v1.EndView{ViewerId: old}}})
			}
		})
		if err := p.want(id); err != nil {
			return err
		}
		out = ViewerGrant{Viewer: id, Address: s.cfg.Origin + "/browser-view/" + id + "#" + secret, ExpiresAt: until}
		return nil
	})
	if err == nil {
		err = refusal
	}
	return out, err
}

func (p *profile) personAllowed(b *store.BrowserSession) (who core.Principal, lost string, err error) {
	rows, err := p.q.BrowserPersonSessionGet(p.ctx, p.row.WorkspaceID, b.ID)
	if err != nil {
		return who, "", err
	}
	if len(rows) != 1 {
		return who, "access_ended", nil
	}
	r := rows[0]
	if !p.now.Before(r.EndsAt) {
		return who, "time_up", nil
	}
	return p.personLogin(r.UserID, r.WebSession, r.LoginFamily, r.Scopes)
}

func (p *profile) personLogin(user string, web, family *string, scopes []string) (who core.Principal, lost string, err error) {
	who = core.Principal{Workspace: p.s.cfg.Workspace, ID: core.PrincipalID(user), Kind: ids.KindUser, Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(user)}}, Scopes: scopes}
	if web != nil {
		if p.s.cfg.Sessions == nil {
			return who, "access_ended", nil
		}
		ws, e := p.s.cfg.Sessions.WebSession(p.ctx, p.s.cfg.Workspace, *web)
		if e != nil && kelso.CodeOf(e) != problem.NotFound {
			return who, "", e
		}
		if e != nil || !ws.Live(p.now) || ws.User != core.UserID(user) {
			return who, "access_ended", nil
		}
	} else {
		if p.s.cfg.PersonTokens == nil || family == nil {
			return who, "access_ended", nil
		}
		now, e := p.s.cfg.PersonTokens.Standing(p.ctx, p.s.cfg.Workspace, core.FamilyID(*family))
		if e != nil {
			if c := kelso.CodeOf(e); c == problem.Internal || c == problem.Transient {
				return who, "", e
			}
			return who, "access_ended", nil
		}
		if now.ID != who.ID || !person(now) || len(now.Constraints.Connections) > 0 && !slices.Contains(now.Constraints.Connections, p.con.ID) {
			return who, "access_ended", nil
		}
		who.Constraints = now.Constraints
		who.Scopes = slices.DeleteFunc(slices.Clone(scopes), func(sc string) bool { return !now.HasScope(sc) })
	}
	members, err := p.q.TeamGetUser(p.ctx, p.row.WorkspaceID, user)
	if err != nil {
		return who, "", err
	}
	if len(members) != 1 || members[0].Status != "active" {
		return who, "access_ended", nil
	}
	who.Roles = members[0].Roles
	if !manages(who, p.con) {
		return who, "access_ended", nil
	}
	if family != nil && !profileLoginScope(who, p.con) {
		return who, "access_ended", nil
	}
	return who, "", nil
}

func (p *profile) viewerAllowed(v store.BrowserViewerGetRow, address netip.Addr) (bool, error) {
	if !address.IsValid() && v.ClientAddress != "" {
		address, _ = netip.ParseAddr(v.ClientAddress)
	}
	if v.LoginEndsAt != nil && !p.now.Before(*v.LoginEndsAt) {
		return false, nil
	}
	var limits core.Constraints
	if err := json.Unmarshal(v.Constraints, &limits); err != nil {
		return false, err
	}
	if len(limits.Connections) > 0 && !slices.Contains(limits.Connections, p.con.ID) {
		return false, nil
	}
	if !tokens.IPAllowed(limits, address) {
		return false, nil
	}
	who, lost, err := p.personLogin(v.UserID, v.WebSession, v.LoginFamily, v.Scopes)
	return lost == "" && err == nil && tokens.IPAllowed(who.Constraints, address), err
}

func (p *profile) endViewer(id string) error {
	if err := p.q.BrowserViewerEnd(p.ctx, p.now, p.row.WorkspaceID, id); err != nil {
		return err
	}
	store.AfterCommit(p.ctx, func(context.Context) {
		p.s.line(deref(p.con.BrowserHostID)).send(&v1.GatewayFrame{Frame: &v1.GatewayFrame_EndView{EndView: &v1.EndView{ViewerId: id}}})
	})
	return nil
}

func (s *Service) renewViewer(ctx context.Context, f from, r *v1.Renew) (ok bool, err error) {
	var rows []store.BrowserViewerGetRow
	if err = s.tx(ctx, func(q *store.Queries) (err error) {
		rows, err = q.BrowserViewerGet(ctx, string(s.cfg.Workspace), r.GetViewerId())
		return err
	}); err != nil || len(rows) != 1 {
		return false, err
	}
	err = s.ofHost(ctx, f, rows[0].ConnectionID, func(p *profile) error {
		views, err := p.q.BrowserViewerGet(p.ctx, p.row.WorkspaceID, r.GetViewerId())
		if err != nil {
			return err
		}
		number, valid := numberOf(r.GetNumber())
		if !valid || len(views) != 1 || views[0].UsedAt == nil || views[0].EndedAt != nil || p.cur == nil || views[0].SessionID != p.cur.ID || p.cur.State == stateEnding || number != p.row.Number {
			return nil
		}
		lost, err := p.lost(p.cur)
		if err != nil {
			return err
		}
		if lost == "" {
			lost = p.over(0)
		}
		if lost != "" {
			return p.end(p.cur, lost)
		}
		allowed, err := p.viewerAllowed(views[0], netip.Addr{})
		if err != nil {
			return err
		}
		if !allowed {
			return p.endViewer(views[0].ID)
		}
		ok = true
		return nil
	})
	return ok && err == nil, err
}

// viewerAccess is the admitted viewer's stream binding, without its one-time secret.
type viewerAccess struct {
	access
	viewer, session string
	control         bool
	endsAt          time.Time
}

var errNoViewer = kelso.New(problem.Unauthenticated, "the link opens no viewer; open it again from the profile page")

// byViewer consumes admission once, or checks an already admitted connection under the profile's lock.
func (s *Service) byViewer(ctx context.Context, id, secret string, consume bool, then func(*profile) error, remote ...netip.Addr) (a viewerAccess, err error) {
	hash := sha256.Sum256([]byte(secret))
	fits := func(v store.BrowserViewerGetRow) bool {
		return !consume || v.UsedAt == nil && subtle.ConstantTimeCompare(v.SecretHash, hash[:]) == 1
	}
	var row store.BrowserViewerGetRow
	if err = s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.BrowserViewerGet(ctx, string(s.cfg.Workspace), id)
		if err != nil {
			return err
		}
		if len(rows) != 1 || !fits(rows[0]) {
			return errNoViewer
		}
		row = rows[0]
		return nil
	}); err != nil {
		return a, err
	}
	refused := false
	err = s.change(ctx, row.ConnectionID, func(p *profile) error {
		rows, err := p.q.BrowserViewerGet(p.ctx, p.row.WorkspaceID, id)
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return errNoViewer
		}
		v := rows[0]
		if !fits(v) || v.EndedAt != nil || p.cur == nil || p.cur.ID != v.SessionID || p.cur.State == stateEnding || deref(p.cur.PersonID) != v.UserID {
			return errNoViewer
		}
		if consume && !p.now.Before(v.ExpiresAt) || !consume && v.UsedAt == nil {
			return errNoViewer
		}
		lost, err := p.lost(p.cur)
		if err != nil {
			return err
		}
		if lost == "" {
			lost = p.over(0)
		}
		if lost != "" {
			refused = true
			return p.end(p.cur, lost)
		}
		var address netip.Addr
		if consume && len(remote) > 0 {
			address = remote[0]
		}
		allowed, err := p.viewerAllowed(v, address)
		if err != nil {
			return err
		}
		if !allowed {
			refused = true
			return p.endViewer(id)
		}
		if consume {
			clientAddress := ""
			if address.IsValid() {
				clientAddress = address.String()
			}
			n, err := p.q.BrowserViewerUse(p.ctx, p.now, clientAddress, p.row.WorkspaceID, id)
			if err != nil {
				return err
			}
			if n != 1 {
				return errNoViewer
			}
		}
		run, err := p.running()
		if err != nil {
			return err
		}
		a = viewerAccess{access: access{host: deref(p.con.BrowserHostID), con: p.con.ID, number: p.row.Number}, viewer: id, session: p.cur.ID, control: v.Control && run.GetViewerId() == id}
		a.endsAt = p.cur.CreatedAt.Add(time.Duration(p.cur.LengthS) * time.Second)
		if v.LoginEndsAt != nil && v.LoginEndsAt.Before(a.endsAt) {
			a.endsAt = *v.LoginEndsAt
		}
		if then != nil {
			return then(p)
		}
		return nil
	})
	if refused && err == nil {
		err = errNoViewer
	}
	if err != nil {
		a = viewerAccess{}
	}
	return a, err
}

// Session ending revokes every viewer before the worker can answer a later lease question.
func (p *profile) endPersonViewers(b *store.BrowserSession) error {
	if b.PersonID == nil {
		return nil
	}
	views, err := p.q.BrowserViewersEnd(p.ctx, p.now, p.row.WorkspaceID, b.ID)
	if err != nil {
		return err
	}
	store.AfterCommit(p.ctx, func(context.Context) {
		for _, id := range views {
			p.s.line(deref(p.con.BrowserHostID)).send(&v1.GatewayFrame{Frame: &v1.GatewayFrame_EndView{EndView: &v1.EndView{ViewerId: id}}})
		}
	})
	return nil
}

// A token with only personal-connection management cannot reuse a broader login's shared browser session.
func profileLoginScope(by core.Principal, con store.Connection) bool {
	return by.HasScope(core.ScopeAdminConnections) || con.OwnerUserID != nil && *con.OwnerUserID == string(by.ID) && by.HasScope(core.ScopeAdminPersonalConnections)
}
func (p *profile) signInLogin(by core.Principal) error {
	if !by.TokenExpiresAt.IsZero() && !p.now.Before(by.TokenExpiresAt) {
		return kelso.New(problem.Unauthenticated, "sign in first")
	}
	if len(by.Constraints.Connections) > 0 && !slices.Contains(by.Constraints.Connections, p.con.ID) {
		return notFound("browser profile")
	}
	if by.Family != "" {
		if !profileLoginScope(by, p.con) {
			return kelso.New(problem.InsufficientScope, "connection management")
		}
		if p.s.cfg.PersonTokens == nil {
			return kelso.New(problem.Unauthenticated, "sign in first")
		}
		now, err := p.s.cfg.PersonTokens.Standing(p.ctx, p.s.cfg.Workspace, by.Family)
		if err != nil {
			return err
		}
		if now.ID != by.ID || !person(now) {
			return kelso.New(problem.Unauthenticated, "sign in first")
		}
		if len(now.Constraints.Connections) > 0 && !slices.Contains(now.Constraints.Connections, p.con.ID) {
			return notFound("browser profile")
		}
		if !profileLoginScope(now, p.con) {
			return kelso.New(problem.InsufficientScope, "connection management")
		}
		return nil
	}
	if p.s.cfg.Sessions == nil || by.WebSession == "" {
		return kelso.New(problem.Unauthenticated, "sign in first")
	}
	now, err := p.s.cfg.Sessions.WebSession(p.ctx, p.s.cfg.Workspace, by.WebSession)
	if err != nil {
		return err
	}
	if !now.Live(p.now) || now.User != core.UserID(by.ID) {
		return kelso.New(problem.Unauthenticated, "sign in first")
	}
	return nil
}
