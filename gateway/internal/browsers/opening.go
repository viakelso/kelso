package browsers

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// openRisk is the sentence every approver sees (38 What kelso guarantees, and what it doesn't).
const openRisk = "Whoever may open a profile may do everything its signed-in accounts can do."

const (
	maxPurpose  = 500  // characters
	maxStartURL = 2048 // bytes
	maxHosts    = 100
)

// Profile is a browser profile to make.
type Profile struct {
	Label string
	Host  string // the browser host it lives on, or
	// Provider is the connection of the provider that has it (id or label), and External its id there. Every public site can be
	// reached from it.
	Provider, External string
	// Personal makes it the maker's own. Otherwise it is shared, which takes an owner or admin.
	Personal bool
	// Hosts it may reach: "example.com", "*.example.com", "example.com:8443", or "*" for every public site on ports 80 and 443.
	// An address has to be listed by itself, also beside "*".
	Hosts        []string
	MaxFileBytes int64
}

// externalRe is what an id at a provider may look like. It goes into addresses.
var externalRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

// CreateProfile makes a profile. Whether opening it asks follows the permission settings. Only a person can make one.
func (s *Service) CreateProfile(ctx context.Context, p core.Principal, in Profile) (core.ConnectionID, error) {
	if err := s.here(p); err != nil {
		return "", err
	}
	switch {
	case p.Root() != p.ID || p.ID.Kind() != ids.KindUser:
		return "", kelso.New(problem.PolicyDenied, "only a person makes a browser profile")
	case !in.Personal && !slices.Contains(p.Roles, store.RoleOwner) && !slices.Contains(p.Roles, store.RoleAdmin):
		return "", kelso.New(problem.PolicyDenied, "a shared browser profile takes an owner or admin")
	case !brokerlocal.ValidLabel(in.Label) || ids.Check(ids.PrefixConnection, in.Label) == nil:
		return "", kelso.New(problem.InvalidInput, "label")
	case (in.Host == "") == (in.Provider == ""):
		return "", kelso.New(problem.InvalidInput, "a browser host or a provider")
	case in.Provider != "" && (!externalRe.MatchString(in.External) || len(in.Hosts) > 0 || in.MaxFileBytes != 0):
		return "", kelso.New(problem.InvalidInput, "a provider's profile has an id there, and no hosts or max_file_bytes")
	case in.Provider == "" && !validHosts(in.Hosts):
		return "", kelso.New(problem.InvalidInput, "hosts")
	case in.MaxFileBytes < 0:
		return "", kelso.New(problem.InvalidInput, "max_file_bytes")
	}
	ref := core.ConnectionRef{ID: core.ConnectionID(ids.New(ids.PrefixConnection)), Label: in.Label, Connector: core.ConnectorBrowser, Scope: "shared"}
	if in.Personal {
		ref.Scope, ref.Owner = "personal", core.UserID(p.ID)
	}
	wsp := string(s.cfg.Workspace)
	var provider store.Connection
	var account string
	if in.Provider != "" {
		var err error
		if provider, account, err = s.providerFor(ctx, p, in); err != nil {
			return "", err
		}
	}
	// Pending until its policy is there, so that nobody opens it before.
	if err := s.tx(ctx, func(q *store.Queries) error {
		if err := s.profileMaker(ctx, q, p, in.Personal); err != nil {
			return err
		}
		if in.Host != "" {
			// Locked, so that a host that is given up meanwhile is seen gone here, and the list of profiles that the
			// person who gave it up was shown can't change under the change (admin.GiveUpBrowserHost).
			hosts, err := q.BrowserHostLock(ctx, wsp, in.Host)
			if err != nil {
				return err
			}
			if len(hosts) != 1 || hosts[0].Status != "active" || hosts[0].Scope == "personal" && (!in.Personal || deref(hosts[0].OwnerUserID) != string(p.ID)) {
				return notFound("browser host")
			}
		}
		if in.Provider != "" {
			if err := s.giveUp(ctx, q, p.ID, provider.Connector, account, in.External); err != nil {
				return err
			}
		}
		taken, err := q.ConnectionGet(ctx, wsp, in.Label)
		if err != nil {
			return err
		}
		retired, err := q.ConnectionLabelRetired(ctx, wsp, in.Label)
		if err != nil {
			return err
		}
		if len(taken)+len(retired) > 0 {
			return kelso.New(problem.Conflict, "the label is or was another connection's; choose another")
		}
		if _, err := q.ConnectionInsert(ctx, store.ConnectionInsertParams{WorkspaceID: wsp, ID: string(ref.ID), Label: in.Label,
			Connector: core.ConnectorBrowser, ConnectorMajor: 1, Scope: ref.Scope, OwnerUserID: optional(string(ref.Owner)), BrowserHostID: optional(in.Host), BrowserProviderID: optional(provider.ID),
			Config: json.RawMessage(`{}`), Status: "pending", Health: "unknown", Origin: "tunnel", Now: s.now()}); err != nil {
			return err
		}
		if in.Provider != "" { // it was asked outside this transaction; the insert has locked its row
			now, err := q.ConnectionGet(ctx, wsp, provider.ID)
			if err != nil {
				return err
			}
			if len(now) != 1 || now[0].Status != "active" {
				return notFound("browser provider")
			}
		}
		if in.Host != "" {
			return q.BrowserProfileInsert(ctx, wsp, string(ref.ID), in.Hosts, in.MaxFileBytes)
		}
		err = q.BrowserProfileInsertAtProvider(ctx, store.BrowserProfileInsertAtProviderParams{WorkspaceID: wsp, ConnectionID: string(ref.ID),
			Provider: provider.Connector, ProviderAccount: account, ProviderProfile: in.External})
		if store.IsUniqueViolation(err) {
			return kelso.New(problem.Conflict, "the provider's profile is or was connected already; make a new one there")
		}
		return err
	}); err != nil {
		return "", err
	}
	abandon := func() {
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = s.tx(end, func(q *store.Queries) error { return q.ConnectionAbandon(end, s.now(), wsp, string(ref.ID)) })
	}
	if _, err := s.cfg.Policies.EnsureConnection(ctx, s.cfg.Workspace, ref, "", nil, p.ID); err != nil {
		abandon()
		return "", err
	}
	err := s.tx(ctx, func(q *store.Queries) error {
		if err := s.profileMaker(ctx, q, p, in.Personal); err != nil {
			return err
		}
		if n, err := q.BrowserProfileActivate(ctx, s.now(), wsp, string(ref.ID)); err != nil {
			return err
		} else if n != 1 {
			return kelso.New(problem.Conflict, "the browser profile was removed while it was made")
		}
		return s.audit(ctx, q, core.AuditAdmin, EventProfileCreated, map[string]any{"connection": string(ref.ID), "label": in.Label, "scope": ref.Scope, "host": in.Host, "provider": provider.ID, "hosts": in.Hosts, "actor": string(p.ID)})
	})
	if err != nil {
		// A canceled activation can still be in flight. Keep the pending creation until giveUp's age check.
		if ctx.Err() == nil {
			abandon()
		}
		return "", err
	}
	return ref.ID, nil
}

// giveUp lets a provider's profile be connected again after its connection was removed, or was never finished. While a
// browser may still write it, it stays taken. So does a personal one for anybody but its owner: its sign-ins are still there.
func (s *Service) giveUp(ctx context.Context, q *store.Queries, by core.PrincipalID, provider, account, external string) error {
	wsp := string(s.cfg.Workspace)
	left, err := q.BrowserProfilesLeft(ctx, store.BrowserProfilesLeftParams{WorkspaceID: wsp, Provider: provider, ProviderAccount: account,
		ProviderProfile: external, Before: s.now().Add(-makeTime), By: string(by)})
	for _, con := range left {
		err = errors.Join(err, q.BrowserProfileRelease(ctx, s.now(), wsp, con), q.ConnectionAbandon(ctx, s.now(), wsp, con))
	}
	return err
}

// providerFor finds the provider of a new profile and asks it for the account that its key opens. Its key opens every profile
// there, so only who decides about the provider connects one.
func (s *Service) providerFor(ctx context.Context, p core.Principal, in Profile) (con store.Connection, account string, err error) {
	if err := s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.ConnectionGet(ctx, string(s.cfg.Workspace), in.Provider)
		if err == nil && len(rows) == 1 {
			con = rows[0]
		}
		return err
	}); err != nil {
		return con, "", err
	}
	at := s.cfg.Providers[con.Connector]
	switch {
	case con.Status != "active" || at == nil || con.OwnerUserID != nil && *con.OwnerUserID != string(p.ID):
		return con, "", notFound("browser provider")
	case !manages(p, con):
		return con, "", kelso.New(problem.PolicyDenied, "only an owner or admin connects a profile of a shared provider")
	case con.OwnerUserID != nil && !in.Personal:
		return con, "", kelso.New(problem.InvalidInput, "your own provider has only profiles of your own")
	}
	call, cancel := context.WithTimeout(ctx, callTime)
	defer cancel()
	if account, err = at.Account(call, s.cfg.Workspace, core.ConnectionID(con.ID), p.Root(), in.External); err != nil {
		return con, "", asKelso(err)
	}
	return con, account, nil
}

func (s *Service) here(p core.Principal) error {
	if p.Workspace != s.cfg.Workspace {
		return kelso.New(problem.PolicyDenied, "this workspace has no browser profiles")
	}
	return nil
}

// OpenRequest asks for a session in a profile.
type OpenRequest struct {
	Profile  string // id or label; empty: the only one that the caller can see
	Purpose  string
	StartURL string // empty: a blank page
	Length   time.Duration
}

// Opened is a session that was asked for. With an Approval, a person decides first.
type Opened struct {
	Session  string
	Approval *core.Approval
}

func (r OpenRequest) check() error {
	if strings.TrimSpace(r.Purpose) == "" || !utf8.ValidString(r.Purpose) || utf8.RuneCountInString(r.Purpose) > maxPurpose {
		return kelso.New(problem.InvalidInput, "purpose")
	}
	if r.Length < time.Minute || r.Length > MaxLength || r.Length%time.Second != 0 {
		return kelso.New(problem.InvalidInput, "length: whole seconds, from a minute to 4 hours")
	}
	if r.StartURL == "" {
		return nil
	}
	// Never url.Parse's error: it quotes the address.
	if u, err := url.Parse(r.StartURL); err != nil || len(r.StartURL) > maxStartURL || u.Host == "" || u.User != nil ||
		u.Scheme != "http" && u.Scheme != "https" {
		return kelso.New(problem.InvalidInput, "start_url: http or https, without a user name or password")
	}
	return nil
}

// input is what an approval of an opening covers. It has no session id, so that asking for the same again finds the
// approval that waits.
func input(b store.BrowserSession) (json.RawMessage, error) {
	return json.Marshal(map[string]any{"purpose": b.Purpose, "start_url": b.StartUrl, "length_s": b.LengthS, "family": b.FamilyID,
		"work_session": b.WorkSessionID})
}

func (s *Service) descriptorHash(b store.BrowserSession, in json.RawMessage) ([]byte, error) {
	return grant.DescriptorHash(string(s.cfg.Workspace), b.ConnectionID, core.OpBrowserOpenName, in)
}

// offText says what keeps a profile from being opened: itself, or what it lives on, each of which somebody else can end. ""
// if nothing does. kelso browser open gives each text its remedy.
func offText(con store.Connection, holder string) string {
	switch {
	case con.Status != "active":
		return "the browser profile is off"
	case holder == "active":
		return ""
	case con.BrowserHostID == nil:
		return "the browser profile's provider is off"
	case holder == "paused":
		return "the browser profile's worker is paused"
	case holder == "pending":
		return "the browser profile's worker waits for approval"
	}
	return "the browser profile's worker was withdrawn"
}

// Request opens a session for p, or asks a person whether it may. Only a token can: a person without an agent will open
// one through their viewer.
func (s *Service) Request(ctx context.Context, p core.Principal, r OpenRequest) (Opened, error) {
	if err := s.here(p); err != nil {
		return Opened{}, err
	}
	if p.Family == "" {
		return Opened{}, kelso.New(problem.PolicyDenied, "a browser session is opened with a token")
	}
	if p.Session == "" {
		return Opened{}, kelso.New(problem.PolicyDenied, "a browser session needs a work session, which records that its agent has read untrusted pages")
	}
	if !slices.Contains(p.Scopes, core.ScopeOpsWrite) {
		return Opened{}, core.MissingScope(p, core.ScopeOpsWrite)
	}
	if err := r.check(); err != nil {
		return Opened{}, err
	}
	if r.Profile == "" {
		var err error
		if r.Profile, err = s.onlyProfile(ctx, p); err != nil {
			return Opened{}, err
		}
	}
	row, err := s.profileFor(ctx, p, r.Profile)
	if err != nil {
		return Opened{}, err
	}
	con := row.Connection
	if off := offText(con, row.HolderStatus); off != "" {
		return Opened{}, kelso.New(problem.Conflict, off)
	}
	if err := s.change(ctx, con.ID, func(p *profile) error {
		text, err := p.uncertainText()
		if err == nil && text != "" {
			err = kelso.New(problem.Conflict, text)
		}
		return err
	}); err != nil {
		return Opened{}, err
	}
	b := store.BrowserSession{WorkspaceID: string(s.cfg.Workspace), ID: ids.New(ids.PrefixBrowserSession), ConnectionID: con.ID,
		FamilyID: new(string(p.Family)), WorkSessionID: new(string(p.Session)), Purpose: r.Purpose, StartUrl: r.StartURL,
		LengthS: int32(r.Length / time.Second), State: stateAsked} //nolint:gosec // at most MaxLength (check)
	d := s.descriptor(con, b.Purpose, b.StartUrl, int(b.LengthS))
	in, err := input(b)
	if err != nil {
		return Opened{}, err
	}
	if err := s.cfg.Outbound.CheckOutbound(ctx, d, in); err != nil {
		return Opened{}, asKelso(err)
	}
	who, err := s.cfg.Tokens.CheckLineage(ctx, s.cfg.Workspace, p.Family, d)
	if err != nil {
		return Opened{}, asKelso(err)
	}
	if who.Session != p.Session {
		return Opened{}, kelso.New(problem.Unauthenticated, "work session")
	}
	// The same again is the session that there is. Its access is checked while it runs, as any other's.
	same := ""
	if err := s.tx(ctx, func(q *store.Queries) (err error) { same, err = sameAs(ctx, q, b); return err }); err != nil || same != "" {
		return Opened{Session: same}, err
	}
	dec, err := s.decide(ctx, who, d, false)
	if err != nil {
		return Opened{}, asKelso(err)
	}
	insert := func(q *store.Queries) error {
		return q.BrowserSessionInsert(ctx, store.BrowserSessionInsertParams{WorkspaceID: b.WorkspaceID, ID: b.ID, ConnectionID: b.ConnectionID,
			FamilyID: b.FamilyID, WorkSessionID: b.WorkSessionID, Purpose: b.Purpose, StartUrl: b.StartUrl, LengthS: b.LengthS, Now: s.now()})
	}
	switch dec.Outcome {
	case core.OutcomeAllow, core.OutcomeAsk:
		var out Opened
		err = s.tx(ctx, func(q *store.Queries) error {
			if err := q.ApprovalLock(ctx, string(who.Root()), b.WorkspaceID); err != nil {
				return err
			}
			// Approval reads can expire a request under its row lock. Lock those rows before taking the profile.
			pending, err := q.BrowserSessionSameAsked(ctx, store.BrowserSessionSameAskedParams{WorkspaceID: b.WorkspaceID,
				ConnectionID: b.ConnectionID, FamilyID: b.FamilyID, WorkSessionID: b.WorkSessionID,
				Purpose: b.Purpose, StartUrl: b.StartUrl, LengthS: b.LengthS})
			if err != nil {
				return err
			}
			var held []core.Approval
			for _, id := range pending {
				if _, err := q.ApprovalGetForUpdate(ctx, b.WorkspaceID, deref(id)); err != nil {
					return err
				}
				view, err := s.cfg.Approvals.View(store.Join(ctx, q), who, core.ApprovalID(deref(id)))
				if err != nil {
					return asKelso(err)
				}
				switch view.Approval.Status {
				case core.ApprovalPending, core.ApprovalApproved, core.ApprovalExecuting:
					held = append(held, view.Approval)
				}
			}
			return s.changeIn(ctx, q, con.ID, func(p *profile) error {
				if same, err = sameAs(p.ctx, q, b); err != nil || same != "" {
					out.Session = same
					return err
				}
				for _, a := range held {
					first, err := p.session(a.Bind["session"])
					if err != nil {
						return err
					}
					if first.State == stateAsked {
						out = Opened{Session: first.ID, Approval: &a}
						return nil
					}
				}
				if err := insert(q); err != nil {
					return err
				}
				if dec.Outcome == core.OutcomeAllow {
					out.Session = b.ID
					return p.open(&b, "", who.ID)
				}
				d.Principal = who
				a, err := s.hold(p.ctx, d, dec, b)
				if err != nil {
					return asKelso(err)
				}
				if a.Bind["session"] != b.ID {
					if err := q.BrowserSessionForget(ctx, b.WorkspaceID, b.ID); err != nil {
						return err
					}
				}
				// Without it, nothing would tell the session that its approval has ended.
				if err := q.BrowserSessionAsked(ctx, string(a.ID), b.WorkspaceID, a.Bind["session"]); err != nil {
					return err
				}
				out = Opened{Session: a.Bind["session"], Approval: &a}
				return nil
			})
		})
		return out, err
	default:
		return Opened{}, core.Denial(dec)
	}
}

// sameAs is the session that the request of b has opened already, "" if there is none or it has ended.
func sameAs(ctx context.Context, q *store.Queries, b store.BrowserSession) (string, error) {
	ids, err := q.BrowserSessionSame(ctx, store.BrowserSessionSameParams{WorkspaceID: b.WorkspaceID, ConnectionID: b.ConnectionID, FamilyID: b.FamilyID,
		WorkSessionID: b.WorkSessionID, Purpose: b.Purpose, StartUrl: b.StartUrl, LengthS: b.LengthS})
	if err != nil || len(ids) == 0 {
		return "", err
	}
	return ids[0], nil
}

// onlyProfile is the id of the one profile that p can see. If there are several, the refusal names them.
func (s *Service) onlyProfile(ctx context.Context, p core.Principal) (string, error) {
	var all []store.BrowserProfileLabelsRow
	if err := s.tx(ctx, func(q *store.Queries) (err error) {
		all, err = q.BrowserProfileLabels(ctx, string(s.cfg.Workspace))
		return err
	}); err != nil {
		return "", err
	}
	var id string
	var labels []string
	for _, c := range all {
		if _, err := s.profileFor(ctx, p, c.ID); err != nil {
			if kelso.CodeOf(err) == problem.NotFound {
				continue
			}
			return "", asKelso(err)
		} else {
			id, labels = c.ID, append(labels, c.Label)
		}
	}
	switch len(labels) {
	case 0:
		return "", notFound("browser profile")
	case 1:
		return id, nil
	}
	return "", kelso.New(problem.InvalidInput, "name one of the browser profiles: "+strings.Join(labels, ", "))
}

// profileFor looks up a profile by id or label. One that p can't see doesn't exist.
func (s *Service) profileFor(ctx context.Context, p core.Principal, ref string) (row store.BrowserProfileConnectionRow, err error) {
	if err := s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.BrowserProfileConnection(ctx, string(s.cfg.Workspace), ref)
		if err == nil && len(rows) != 1 {
			return notFound("browser profile")
		}
		if err == nil {
			row = rows[0]
		}
		return err
	}); err != nil {
		return row, err
	}
	who := p
	if p.Family != "" {
		d := s.descriptor(row.Connection, "", "", 0)
		if who, err = s.cfg.Tokens.CheckLineage(ctx, s.cfg.Workspace, p.Family, d); err != nil {
			if code := kelso.CodeOf(err); code == problem.Internal || code == problem.Transient {
				return row, asKelso(err)
			}
			return row, notFound("browser profile")
		}
	}
	if ok, err := s.cfg.Members.Visible(ctx, who, core.ConnectionID(row.Connection.ID)); err != nil {
		return row, asKelso(err)
	} else if !ok || row.Connection.Status == "removed" {
		return row, notFound("browser profile")
	}
	return row, nil
}

// hold asks a person: never a reviewer agent, never the one who asks, and never in a batch.
func (s *Service) hold(ctx context.Context, d core.Descriptor, dec core.Decision, b store.BrowserSession) (core.Approval, error) {
	in, err := input(b)
	if err != nil {
		return core.Approval{}, err
	}
	dh, err := s.descriptorHash(b, in)
	if err != nil {
		return core.Approval{}, err
	}
	d.Session = core.SessionRef{ID: d.Principal.Session, Taint: dec.Taint}
	dec.Floor, dec.NoBatch = true, true
	dec.Approvers.HumanOnly, dec.Approvers.Reviewers, dec.Approvers.AllowSelf = true, false, false
	length := (time.Duration(b.LengthS) * time.Second).String()
	text := "Purpose: " + b.Purpose + "\nLength: " + length
	if b.StartUrl != "" {
		text += "\nStarts at: " + b.StartUrl
	}
	return s.cfg.Approvals.Hold(ctx, core.HoldRequest{Call: core.CallID(ids.New(ids.PrefixCall)), Descriptor: d, Decision: dec, DH: [32]byte(dh),
		Bind: map[string]string{"session": b.ID}, N: 1, Summary: "Open a browser session of " + length, Input: in,
		Preview: kit.Preview{Text: text, RiskNotes: []string{openRisk}}, Origin: core.OfNoService()})
}

// Execute implements core.InternalOp for kelso.browser.open@1. It puts the approved session in the profile's queue, in
// the transaction of the approval. The host hears of it once that has committed.
func (s *Service) Execute(ctx context.Context, q *store.Queries, a core.Approval) ([]byte, error) {
	if q == nil || a.Workspace != s.cfg.Workspace || a.Op != core.OpBrowserOpenName {
		return nil, kelso.New(problem.Internal, "browsers: not an approval of this")
	}
	id := a.Bind["session"]
	if err := asKelso(s.changeIn(ctx, q, string(a.Connection), func(p *profile) error {
		b, err := p.session(id)
		if err != nil {
			return err
		}
		in, err := input(*b)
		if err != nil {
			return err
		}
		if dh, err := s.descriptorHash(*b, in); err != nil || !bytes.Equal(dh, a.DH[:]) {
			return kelso.New(problem.Conflict, "the session isn't the one that was approved")
		}
		return p.open(b, string(a.ID), a.Requester.Leaf())
	})); err != nil {
		return nil, err
	}
	return json.Marshal(map[string]string{"session": id})
}

// open puts a session that may open into the queue. It has its turn at once if nobody else has the profile.
func (p *profile) open(b *store.BrowserSession, approval string, by core.PrincipalID) error {
	queue, err := p.q.BrowserSessionsQueued(p.ctx, b.WorkspaceID, b.ConnectionID)
	if err != nil {
		return err
	}
	if len(queue) >= MaxQueue {
		return kelso.New(problem.Conflict, "too many sessions wait for this browser profile")
	}
	if own, err := p.q.BrowserSessionsQueuedBy(p.ctx, b.WorkspaceID, b.ConnectionID, deref(b.FamilyID)); err != nil {
		return err
	} else if own >= MaxQueueEach {
		return kelso.New(problem.Conflict, "too many sessions of this person wait for this browser profile")
	}
	// It will read pages that kelso never sees.
	if err := p.s.cfg.Taints.RaiseIn(p.ctx, p.q, p.s.cfg.Workspace, core.SessionID(deref(b.WorkSessionID)), core.TaintBase); err != nil {
		return err
	}
	if n, err := p.q.BrowserSessionQueue(p.ctx, p.now, optional(approval), b.WorkspaceID, b.ID); err != nil {
		return err
	} else if n != 1 {
		return kelso.New(problem.Conflict, "the browser session was opened already")
	}
	f := map[string]any{"session": b.ID, "connection": b.ConnectionID, "principal": string(by), "length_s": b.LengthS}
	if approval != "" {
		f["approval"] = approval
	}
	if o := originOf(b.StartUrl); o != "" {
		f["origin"] = o
	}
	if err := p.s.audit(p.ctx, p.q, core.AuditConfig, EventSessionOpened, f); err != nil {
		return err
	}
	if p.cur != nil {
		return nil
	}
	_, err = p.next()
	return err
}

// Session is what its opener sees of a session.
type Session struct {
	ID, State string
	// Profile is the label of its profile.
	Profile   string
	EndReason string
	// Approval is the one that it waits for, "" once that is decided.
	Approval string
	// Length is how long its agent may use it. It ends by EndsBy at the latest, nil until the agent has connected.
	Length time.Duration
	EndsBy *time.Time
	// WaitsFor is what it waits for, if that is more than a moment: another session that has the profile, or that nobody can
	// tell whether a browser of it still runs, with who can change that.
	WaitsFor string
}

// of is change for the session id of the one that opened it: the same token family and work session. To anybody else
// there is no such session.
func (s *Service) of(ctx context.Context, p core.Principal, id string, fn func(p *profile, b *store.BrowserSession) error) error {
	if err := s.here(p); err != nil {
		return err
	}
	return s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.BrowserSessionGet(ctx, string(s.cfg.Workspace), id)
		if err != nil {
			return err
		}
		if len(rows) != 1 || p.Family == "" || deref(rows[0].FamilyID) != string(p.Family) || deref(rows[0].WorkSessionID) != string(p.Session) {
			return notFound("browser session")
		}
		return s.changeIn(ctx, q, rows[0].ConnectionID, func(p *profile) error {
			b, err := p.session(id) // again, under the lock
			if err != nil {
				return err
			}
			if p.cur != nil && p.cur.ID == id {
				b = p.cur
			}
			return fn(p, b)
		})
	})
}

// Get is the state of a session.
func (s *Service) Get(ctx context.Context, p core.Principal, id string) (out Session, err error) {
	err = s.of(ctx, p, id, func(p *profile, b *store.BrowserSession) error {
		if b.State == stateAsked {
			if err := p.q.BrowserSessionsNotApproved(p.ctx, p.now, b.WorkspaceID, &b.ID); err != nil {
				return err
			}
			if b, err = p.session(id); err != nil {
				return err
			}
		}
		out = Session{ID: b.ID, State: b.State, Profile: p.con.Label, EndReason: deref(b.EndReason), Length: time.Duration(b.LengthS) * time.Second}
		if b.State == stateAsked {
			out.Approval = deref(b.ApprovalID)
		}
		if b.State != stateEnded && b.State != stateEnding {
			out.EndsBy = endsBy(b, p.now)
		}
		if b.State == stateWaiting || b.State == stateEnding {
			if out.WaitsFor, err = p.uncertainText(); err != nil || out.WaitsFor != "" {
				return err
			}
		}
		if b.State == stateWaiting && p.cur != nil && p.cur.ID != b.ID {
			own := deref(p.cur.FamilyID) == deref(b.FamilyID) && deref(p.cur.WorkSessionID) == deref(b.WorkSessionID)
			out.WaitsFor = inUseText(p.cur, own, p.now)
		}
		return nil
	})
	return out, err
}

// endsBy is when a session ends at the latest, nil until its agent has connected.
func endsBy(b *store.BrowserSession, now time.Time) *time.Time {
	if b.ActiveAt == nil || b.TurnAt == nil {
		return nil
	}
	end := b.ActiveAt.Add(time.Duration(b.LengthS)*time.Second + personTime(b, now))
	if last := b.TurnAt.Add(MaxLength); last.Before(end) {
		end = last
	}
	return &end
}

// inUseText says who has the profile, to one that waits for it. It names a session only to the login that opened it: an
// agent's own may be left over from a command that was killed, and then only closing it makes the wait shorter.
func inUseText(cur *store.BrowserSession, own bool, now time.Time) string {
	switch {
	case cur.State == stateEnding:
		return "the browser of the session before this one is closing"
	case cur.PersonSince != nil || cur.PersonID != nil:
		return "a person uses the browser profile now" // their time doesn't count, so no end can be named
	}
	who, free := "another session", ""
	if own {
		who, free = "your own session "+cur.ID, "; close it if nothing uses it any more"
	}
	until := ""
	if end := endsBy(cur, now); end != nil {
		until = " until " + end.UTC().Format(time.RFC3339) + " at the latest"
	}
	return who + " has the browser profile" + until + free
}

// Close ends a session. The approval of one that waits for it is taken back first: the same request would join it, and
// whoever approved would open nothing. Automatic cleanup may set onlyWithoutPerson: the last profile lock decides
// whether control has passed to a person since the caller read the state.
func (s *Service) Close(ctx context.Context, p core.Principal, id string, onlyWithoutPerson ...bool) error {
	var approval core.ApprovalID
	if err := s.of(ctx, p, id, func(_ *profile, b *store.BrowserSession) error {
		if b.State == stateAsked {
			approval = core.ApprovalID(deref(b.ApprovalID))
		}
		return nil
	}); err != nil {
		return err
	}
	if approval != "" {
		// It may have been decided since. Then the session is open now, or its approval has ended already.
		if _, err := s.cfg.Approvals.Withdraw(ctx, s.cfg.Workspace, approval, string(p.ID), "the browser session was closed"); err != nil &&
			kelso.CodeOf(err) != problem.ApprovalClosed {
			return asKelso(err)
		}
	}
	return s.of(ctx, p, id, func(p *profile, b *store.BrowserSession) error {
		if len(onlyWithoutPerson) > 0 && onlyWithoutPerson[0] {
			run, err := p.running()
			if err != nil {
				return err
			}
			if b.State == statePerson || p.cur != nil && p.cur.ID == b.ID && run.GetViewerId() != "" {
				return nil
			}
		}
		return p.end(b, "closed")
	})
}

// TokenPrefix begins every token that an agent connects to its browser with.
const TokenPrefix = "kelso_cdp_" //nolint:gosec // G101: only how it begins

// Token makes a new token with which the session's agent connects to its browser. It replaces the one before, and ends when
// control changes. Only its hash is stored.
func (s *Service) Token(ctx context.Context, p core.Principal, id string) (string, error) {
	tok, lost := TokenPrefix+rand.Text()+rand.Text(), ""
	if err := s.of(ctx, p, id, func(p *profile, b *store.BrowserSession) (err error) {
		if lost, err = p.agentMay(b); err != nil || lost != "" {
			return err
		}
		sum := sha256.Sum256([]byte(tok))
		return p.q.BrowserSessionToken(p.ctx, sum[:], p.row.Number, b.WorkspaceID, b.ID)
	}); err != nil {
		return "", err
	}
	if lost != "" {
		return "", kelso.New(problem.PolicyDenied, "the browser session ends: "+lost)
	}
	return tok, nil
}

// Connect is the address at which the session's agent connects to its browser, with what opens it. It is a secret, which no log,
// error or stored answer may have. A new one for a browser on a host of ours replaces the one before.
func (s *Service) Connect(ctx context.Context, p core.Principal, id string) (string, error) {
	ours := false
	if err := s.of(ctx, p, id, func(p *profile, _ *store.BrowserSession) error { ours = !p.atProvider(); return nil }); err != nil {
		return "", err
	}
	if !ours {
		return s.Address(ctx, p, id)
	}
	tok, err := s.Token(ctx, p, id)
	if err != nil {
		return "", err
	}
	return "ws" + strings.TrimPrefix(s.cfg.Origin, "http") + strings.Replace(AgentPath, "{session}", id, 1) + "?token=" + tok, nil
}

// agentMay refuses unless the session's agent has control now. If its access is gone, it ends the session and says why.
func (p *profile) agentMay(b *store.BrowserSession) (lost string, err error) {
	if err := p.agentHas(b); err != nil {
		return "", err
	}
	if lost = p.over(0); lost == "" {
		if lost, err = p.lost(b); err != nil {
			return "", err
		}
	}
	if lost == "" {
		return "", nil
	}
	return lost, p.end(b, lost)
}

// access is what an agent's token opens: the browser of a profile, at one number of its wanted state.
type access struct {
	host, con string
	number    int64
}

var errNoToken = kelso.New(problem.Unauthenticated, "the token opens no browser; fetch a new one")

// byToken is what a token for the session id opens. Whoever has the token is the agent, so it is refused in one way,
// whatever is wrong with it, and nobody waits for a profile's lock because of a guess. then, if any, runs with the answer,
// before anything can change it.
func (s *Service) byToken(ctx context.Context, id, token string, then func(*profile) error) (a access, err error) {
	sum := sha256.Sum256([]byte(token))
	fits := func(b store.BrowserSession) bool { return subtle.ConstantTimeCompare(b.AgentToken, sum[:]) == 1 }
	con, lost := "", ""
	if err := s.tx(ctx, func(q *store.Queries) error {
		rows, err := q.BrowserSessionGet(ctx, string(s.cfg.Workspace), id)
		if err != nil {
			return err
		}
		if len(rows) != 1 || !fits(rows[0]) {
			return errNoToken
		}
		con = rows[0].ConnectionID
		return nil
	}); err != nil {
		return a, err
	}
	if err := s.change(ctx, con, func(p *profile) (err error) {
		if p.cur == nil || p.cur.ID != id || !fits(*p.cur) || p.cur.AgentNumber == nil || *p.cur.AgentNumber != p.row.Number {
			return errNoToken
		}
		a = access{host: deref(p.con.BrowserHostID), con: con, number: p.row.Number}
		if lost, err = p.agentMay(p.cur); err != nil || lost != "" || then == nil {
			return err
		}
		return then(p)
	}); err != nil {
		return access{}, err
	}
	if lost != "" {
		return access{}, errNoToken
	}
	return a, nil
}

// agentHas refuses unless the host has confirmed that the session's agent has control, and nothing else is wanted since.
func (p *profile) agentHas(b *store.BrowserSession) error {
	run, err := p.running()
	if err != nil {
		return err
	}
	if p.cur == nil || p.cur.ID != b.ID || b.State != stateReady && b.State != stateActive || run.GetAgent() == nil {
		return kelso.New(problem.Conflict, "the agent doesn't have control of the browser")
	}
	return nil
}
