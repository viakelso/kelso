package tunnelhub

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"net/netip"
	"regexp"
	"time"

	"connectrpc.com/connect"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/sas"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	browserhostv1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
)

// This file enrols browser hosts (38 Enrolment) as brokers are enrolled: a join token, Register, a certificate of the
// workspace's broker CA that renews itself. What a certificate is good for follows from the records, as for pools: a
// host's key is in browser_hosts and in no broker's or pool's record. So the Tunnel and the Pool refuse it, because they
// find no broker or pool, and the Link refuses a broker's or a pool's, because it finds no host.

// The kinds of join token (broker_join_tokens.kind).
const (
	tokenBroker = "broker"
	tokenHost   = "browser_host"
)

// The states of a browser host (browser_hosts.status).
const (
	HostPending = "pending" // registered with a token to paste; waits until a person compares the code
	HostActive  = "active"
	HostPaused  = "paused"  // let in no more until resumed; its certificate stays
	HostLeaving = "leaving" // withdrawn in order: nothing new starts there until its browsers are confirmed gone. Not set yet
	HostRemoved = "removed" // withdrawn: nothing of it is let in, its profiles stay; it may come back from its own state
	HostGone    = "gone"    // whoever may manage it said that it doesn't come back: final, its key is never let in again
)

// MaxHostTokenTTL bounds a browser host's join token (38 Enrolment: one use, 10 minutes).
const MaxHostTokenTTL = 10 * time.Minute

// hostName is the form of a browser host's name: what a person reads, and the name of its containers' label.
var hostName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// HostToken is what a browser host's join token is for.
type HostToken struct {
	Name string
	// Owner is the person whose personal host it is, who may put only their own personal profiles on it. "": a shared host,
	// which only an owner or an admin may enrol.
	Owner core.UserID
	// Local names the machine on which the person who makes the token starts the host with it, never showing it to anybody,
	// and Key is the key id (brk_…) of the key the host made there before. Such a token is good for that key alone, and makes
	// its host active at once, with no code to compare: the same person holds both ends. Local "": a token to paste on another
	// machine, whose host waits until a person types the code it shows (ApproveHost); Key is then "".
	Local string
	Key   core.BrokerID
}

// NewHostToken creates a single-use join token for a browser host, committing to the workspace's present trust bundle. The
// caller has checked who may make it and confirmed it with a step-up, naming the machine for a local one. by is the person
// who makes it: in the same transaction they must still be a member who may manage such a host, and, for a local token
// whose key is a host's already, that host.
func (h *Hub) NewHostToken(ctx context.Context, wsp core.WorkspaceID, by core.PrincipalID, t HostToken, ttl time.Duration) (IssuedJoinToken, error) {
	if !hostName.MatchString(t.Name) {
		return IssuedJoinToken{}, kelso.New(problem.InvalidInput, "a browser host's name is lower-case letters, digits and dashes")
	}
	if len(t.Local) > 255 {
		return IssuedJoinToken{}, kelso.New(problem.InvalidInput, "the machine's name is too long")
	}
	// Without the key, a local token would let in whoever comes first with it, with nobody asked.
	if (t.Local == "") != (t.Key == "") || t.Key != "" && ids.Check(ids.PrefixBroker, string(t.Key)) != nil {
		return IssuedJoinToken{}, kelso.New(problem.InvalidInput, "a local token names the machine and the key the host made there")
	}
	if ttl <= 0 || ttl > MaxHostTokenTTL {
		ttl = MaxHostTokenTTL
	}
	_, bundleHash, err := h.TrustBundle(ctx, wsp)
	if err != nil {
		return IssuedJoinToken{}, err
	}
	now := h.cfg.Clock.Now()
	out, secretHash := newJoinToken(now.Add(ttl), bundleHash)
	scope, owner, local, key := "shared", (*string)(nil), (*string)(nil), (*string)(nil)
	if t.Owner != "" {
		scope, owner = "personal", ptr(string(t.Owner))
	}
	if t.Local != "" {
		local, key = ptr(t.Local), ptr(string(t.Key))
	}
	if err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if ok, err := mayManageNow(ctx, q, wsp, string(by), scope, owner); err != nil {
			return err
		} else if !ok {
			return errMayNot
		}
		if t.Key != "" {
			known, err := q.BrowserHostByKey(ctx, string(wsp), string(t.Key))
			if err != nil {
				return err
			}
			if len(known) == 1 {
				if ok, err := mayManageNow(ctx, q, wsp, string(by), known[0].Scope, known[0].OwnerUserID); err != nil {
					return err
				} else if !ok {
					return kelso.New(problem.Conflict, "this key is a browser host's that you may not manage")
				}
			}
		}
		return q.HostJoinTokenInsert(ctx, store.HostJoinTokenInsertParams{WorkspaceID: string(wsp), ID: out.ID, HostName: &t.Name,
			HostScope: &scope, HostOwner: owner, LocalMachine: local, LocalKey: key, SecretHash: secretHash, TrustBundleHash: bundleHash,
			CreatedBy: string(by), ExpiresAt: out.ExpiresAt, Now: now})
	}); kelso.CodeOf(err) != problem.Internal {
		return IssuedJoinToken{}, err
	} else if err != nil {
		return IssuedJoinToken{}, kelso.Wrap(problem.Internal, err, "")
	}
	if err := h.cfg.Locators.AddLocator(ctx, store.LocatorJoinToken, out.ID, wsp, &out.ExpiresAt); err != nil {
		return IssuedJoinToken{}, kelso.Wrap(problem.Internal, err, "")
	}
	return out, nil
}

func ptr[T any](v T) *T { return &v }

// errMayNot refuses a person who may not manage the host, as the workspace records them now.
var errMayNot = kelso.New(problem.LevelRequired, "whoever makes a browser host's token or approves it must still be a member who may manage it: an owner or admin for a shared host, the owner for a personal one")

// mayManageNow reports whether user may manage a host of scope and owner at this moment, by what the workspace records
// of them in q's transaction: an active member with brokers.manage for a shared host or another person's, or with
// connections.personal (or connections.manage) for their own personal one. What a token's scopes or a step-up said
// earlier doesn't count: a right taken away since must not let a machine in.
func mayManageNow(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user, scope string, owner *string) (bool, error) {
	if scope == "personal" && owner != nil && *owner == user {
		return store.HoldsNow(ctx, q, string(wsp), user, store.PermBrokersManage, store.PermConnectionPersonal, store.PermConnectionsManage)
	}
	return store.HoldsNow(ctx, q, string(wsp), user, store.PermBrokersManage)
}

// The audit events of browser hosts.
const (
	EventHostRegistered = "browser.host_registered" // host, name, status, from
	EventHostApproved   = "browser.host_approved"   // host
	EventHostPaused     = "browser.host_paused"     // host, paused
	EventHostWithdrawn  = "browser.host_withdrawn"  // host
	EventHostGone       = "browser.host_gone"       // host, via when the operator said so
)

// errNameTaken is a new host with the name of one the workspace has. A host that comes back from its own state keeps its
// record; another machine needs another name.
var errNameTaken = connect.NewError(connect.CodeAlreadyExists, errors.New("a browser host with this name is enrolled already"))

// registerHost is Register for a browser host. As for a broker, the first call binds the token to the host's key, and later
// ones ask with it until a person has approved the host; a local token makes it active at once.
func (h *Hub) registerHost(ctx context.Context, req *connect.Request[brokerv1.RegisterRequest], tok JoinToken) (*connect.Response[brokerv1.RegisterResult], error) {
	m := req.Msg
	denied := connect.NewError(connect.CodePermissionDenied, errors.New("join token refused"))
	idPub := ed25519.PublicKey(m.GetIdentityPub())
	if len(idPub) != ed25519.PublicKeySize || len(m.GetSealingPub()) != 0 || len(m.GetSealingPubSig()) != 0 || m.GetPool() {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a browser host has an identity key and no sealing key"))
	}
	// Without the CSR, whoever has a token could register a key that isn't theirs and hold the token for it.
	if !ownsIdentity(m.GetCsr(), idPub) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("csr"))
	}
	key := core.BrokerID(grant.BrokerID(idPub))
	code, err := sas.DeriveHost(idPub, h.cfg.GID, tok.ID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("sas"))
	}
	from, _ := netip.ParseAddr(peerHost(req.Peer().Addr))
	wsp, err := h.trust.joinWorkspace(ctx, tok.ID, from)
	if errors.Is(err, store.ErrNoLocator) {
		return nil, denied
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("registration failed"))
	}
	bundle, bundleHash, ca, err := h.trust.bundle(ctx, wsp)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("trust bundle unavailable"))
	}
	if isPool, err := h.isPool(ctx, key); err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("registration failed"))
	} else if isPool {
		return nil, denied
	}
	now := h.cfg.Clock.Now()
	// The claim decides between registrations of one key as a host, a broker and a pool that run at the same time. Its
	// record is the host the key is for: a new one, or the one the key was claimed for before.
	claim, err := h.claimWith(ctx, wsp, tok, key, store.KeyBrowserHost, ids.New(ids.PrefixBrowserHost),
		func(q *store.Queries) (bool, error) {
			hs, err := q.BrowserHostByKey(ctx, string(wsp), string(key))
			return len(hs) != 0, err
		},
		func(t store.BrokerJoinToken) error { return hostTokenFits(t, key, now, bundleHash) })
	if err != nil {
		return nil, err
	}
	var row store.BrowserHost
	var replaced *string // the token of a host that came with a new one
	err = h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		// The order of the locks is the maker's row (store.HoldMember), the host, then the tokens: a host's old token and
		// its new one used at once would otherwise wait for each other, as this one takes the old one too.
		maker, err := q.JoinTokenMaker(ctx, string(wsp), tok.ID)
		if err != nil {
			return err
		}
		if len(maker) != 1 {
			return denied
		}
		if _, err := store.HoldMember(ctx, q, string(wsp), maker[0]); err != nil {
			return err
		}
		// Locked before it is checked: a change of its owner or scope that commits meanwhile is what is checked.
		hs, err := q.BrowserHostByKeyForUpdate(ctx, string(wsp), string(key))
		if err != nil {
			return err
		}
		toks, err := q.JoinTokenGetForUpdate(ctx, string(wsp), tok.ID)
		if err != nil {
			return err
		}
		if len(toks) != 1 || subtle.ConstantTimeCompare(toks[0].SecretHash, SecretHash(tok.Secret)) != 1 || toks[0].CreatedBy != maker[0] {
			return denied
		}
		t := toks[0]
		if t.UsedByBrokerID != nil && *t.UsedByBrokerID != string(key) {
			return denied // bound to another registrant
		}
		if err := hostTokenFits(t, key, now, bundleHash); err != nil {
			return err
		}
		// Who made the token must still be allowed to: it lets a machine in, and takes over the host of its key.
		if ok, err := mayManageNow(ctx, q, wsp, t.CreatedBy, *t.HostScope, t.HostOwner); err != nil {
			return err
		} else if !ok {
			return denied
		}
		// A key is a broker's or a host's, never both.
		if bs, err := q.BrokerGet(ctx, string(wsp), string(key)); err != nil || len(bs) != 0 {
			return errors.Join(err, denied)
		}
		if len(hs) == 1 && claim.Record != "" && hs[0].ID != claim.Record {
			return denied
		}
		// The host of this key is found by the key, not by the name the token asks for: its maker must be allowed to
		// manage that host too, or a copy of its key and a token for a new name would take it over.
		if len(hs) == 1 {
			if ok, err := mayManageNow(ctx, q, wsp, t.CreatedBy, hs[0].Scope, hs[0].OwnerUserID); err != nil {
				return err
			} else if !ok {
				return denied
			}
		}
		if len(hs) == 0 && claim.Record == "" {
			return denied // it had a record when the token was checked
		}
		if len(hs) == 0 {
			// Its record may have another key now: this one is then an older key of that host, which opens nothing.
			if had, err := q.BrowserHostGet(ctx, string(wsp), claim.Record); err != nil || len(had) != 0 {
				return errors.Join(err, denied)
			}
		}
		if len(hs) == 1 && hs[0].JoinTokenID != nil && *hs[0].JoinTokenID == tok.ID {
			// The same host asks again: it waits for its approval, or the answer that made it active was lost (then the token
			// is used, and it was refused above).
			row = hs[0]
			return nil
		}
		// A host that waits for its code may come with a new token, as when its setup runs again. So may an active one whose
		// certificate never reached it: with a local token for its key it gets one at once, with any other it waits for a
		// person to compare its new code. A host that is paused, withdrawn or gone never does. A new host's token is bound
		// to its key already (claimWith).
		if len(hs) == 1 && (hs[0].Status != HostPending && hs[0].Status != HostActive || t.UsedByBrokerID != nil) {
			return denied
		}
		if named, err := q.BrowserHostByName(ctx, string(wsp), *t.HostName); err != nil {
			return err
		} else if len(named) != 0 && (len(hs) == 0 || named[0].ID != hs[0].ID) {
			return errNameTaken
		}
		status, approvedBy, approvedAt := HostPending, (*string)(nil), (*time.Time)(nil)
		if t.LocalMachine != nil { // whoever made it started the host: nothing to compare
			status, approvedBy, approvedAt = HostActive, &t.CreatedBy, &now
		}
		var rows []store.BrowserHost
		if len(hs) == 1 {
			replaced = hs[0].JoinTokenID
			rows, err = q.BrowserHostRetoken(ctx, store.BrowserHostRetokenParams{WorkspaceID: string(wsp), ID: hs[0].ID,
				Name: *t.HostName, Status: status, Scope: *t.HostScope, OwnerUserID: t.HostOwner, JoinTokenID: &tok.ID, Sas: code,
				Version: trim(m.GetVersion(), 64), RegisteredFrom: peerHost(req.Peer().Addr), ApprovedBy: approvedBy,
				ApprovedAt: approvedAt})
			if store.IsCheckViolation(err) { // kelso_browser_host_holds_none
				err = errHoldsProfiles
			}
			if err == nil && len(rows) != 1 {
				err = denied
			}
			if err == nil && replaced != nil { // so that it can't take the record back
				err = q.JoinTokenConsume(ctx, now, string(wsp), *replaced)
			}
		} else {
			var r store.BrowserHost
			r, err = q.BrowserHostInsert(ctx, store.BrowserHostInsertParams{WorkspaceID: string(wsp), ID: claim.Record,
				Name: *t.HostName, Status: status, Scope: *t.HostScope, OwnerUserID: t.HostOwner, KeyID: ptr(string(key)),
				IdentityPub: idPub, JoinTokenID: &tok.ID, JoinGid: h.cfg.GID, Sas: code, Version: trim(m.GetVersion(), 64),
				RegisteredFrom: peerHost(req.Peer().Addr), ApprovedBy: approvedBy, ApprovedAt: approvedAt, Now: now})
			rows = []store.BrowserHost{r}
		}
		if err != nil {
			return err
		}
		row = rows[0]
		if err := q.JoinTokenBind(ctx, string(key), string(wsp), tok.ID); err != nil {
			return err
		}
		return h.note(ctx, wsp, EventHostRegistered, map[string]any{"host": row.ID, "name": row.Name, "status": status,
			"from": row.RegisteredFrom, "again": replaced != nil})(q)
	})
	if err != nil {
		var ce *connect.Error
		if errors.As(err, &ce) {
			return nil, ce
		}
		h.cfg.Log.ErrorContext(ctx, "browser host registration", "err", err)
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("registration failed"))
	}
	if replaced != nil {
		if err := h.cfg.Locators.DropLocator(ctx, store.LocatorJoinToken, *replaced, wsp); err != nil {
			h.cfg.Log.WarnContext(ctx, "the locator of a replaced join token stays", "workspace", string(wsp), "err", err)
		}
	}
	res := &brokerv1.RegisterResult{BrokerId: string(key), BrowserHostId: row.ID, Sas: code, Status: brokerv1.RegisterResult_STATUS_PENDING}
	switch row.Status {
	case HostPending:
		// It asks with its token until somebody approves it, also past the token's expiry.
		if err := h.cfg.Locators.KeepLocator(ctx, store.LocatorJoinToken, tok.ID, wsp); err != nil {
			h.cfg.Log.WarnContext(ctx, "the locator of a waiting browser host's join token still expires", "workspace", string(wsp), "err", err)
		}
		return connect.NewResponse(res), nil
	case HostActive:
	default:
		return nil, denied // paused or withdrawn while it waited
	}
	// The certificate counts only with the token used up in the same step, by one registration of those at once.
	der, err := h.issueHost(ctx, wsp, ca, row, m.GetCsr(), func(q *store.Queries) error {
		n, err := q.JoinTokenUse(ctx, now, string(wsp), tok.ID)
		if err == nil && n != 1 {
			err = errTokenSpent
		}
		return err
	})
	if errors.Is(err, errTokenSpent) {
		return nil, denied
	}
	if errors.Is(err, errNoCA) {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("the broker CA changed"))
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("csr"))
	}
	if err := h.cfg.Locators.DropLocator(ctx, store.LocatorJoinToken, tok.ID, wsp); err != nil {
		h.cfg.Log.WarnContext(ctx, "the locator of a used join token stays", "workspace", string(wsp), "err", err)
	}
	res.Status, res.Certificate, res.TrustBundle = brokerv1.RegisterResult_STATUS_ACTIVE, der, bundle
	return connect.NewResponse(res), nil
}

// issueHost signs a host's certificate with the workspace's CA, which must still be the one the caller checked. also runs
// in the transaction that records it, after the host's row is written; optional.
func (h *Hub) issueHost(ctx context.Context, wsp core.WorkspaceID, by *x509.Certificate, row store.BrowserHost, csr []byte,
	also func(q *store.Queries) error) ([]byte, error) {
	c, err := h.trust.sameCA(ctx, wsp, by)
	if err != nil {
		return nil, err
	}
	der, notAfter, err := c.issue(csr, core.BrokerID(*row.KeyID), row.IdentityPub, h.cfg.Clock.Now(), h.trust.certLife)
	if err != nil {
		return nil, err
	}
	if err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		// The host before the token that also takes, in the order of a registration.
		if err := q.BrowserHostCertificateIssued(ctx, notAfter, string(wsp), row.ID); err != nil {
			return err
		}
		if also != nil {
			return also(q)
		}
		return nil
	}); err != nil {
		if errors.Is(err, errTokenSpent) {
			return nil, err
		}
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return der, nil
}

// errHoldsProfiles is a token that would make a host that holds profiles somebody else's, or shared.
var errHoldsProfiles = connect.NewError(connect.CodeFailedPrecondition, errors.New("the browser host holds profiles, so the token can't change whose it is"))

var errTokenSpent = errors.New("tunnelhub: the join token was used meanwhile")

// isHost reports whether the key with this id is a browser host's.
func (h *Hub) isHost(ctx context.Context, wsp core.WorkspaceID, key core.BrokerID) (bool, error) {
	var found bool
	err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		hs, err := q.BrowserHostByKey(ctx, string(wsp), string(key))
		found = len(hs) != 0
		return err
	})
	return found, err
}

// hostOf returns the host of the request's client certificate: one whose present key it is, in the workspace of the CA
// that signed it. d says whether an expired certificate is taken.
func (h *Hub) hostOf(ctx context.Context, d inDate) (peer, store.BrowserHost, error) {
	p, err := h.peerBroker(ctx, d)
	if err != nil {
		return p, store.BrowserHost{}, err
	}
	var hs []store.BrowserHost
	if err := h.cfg.Tx(ctx, p.wsp, func(q *store.Queries) error {
		var err error
		hs, err = q.BrowserHostByKey(ctx, string(p.wsp), string(p.brk))
		return err
	}); err != nil {
		return p, store.BrowserHost{}, errStore
	}
	if len(hs) != 1 {
		return p, store.BrowserHost{}, errNotHost
	}
	return p, hs[0], nil
}

var (
	errNotHost        = connect.NewError(connect.CodePermissionDenied, errors.New("not a browser host"))
	errHostNotActive  = connect.NewError(connect.CodePermissionDenied, errors.New("the browser host isn't active"))
	errHostWithdrawn  = connect.NewError(connect.CodePermissionDenied, errors.New(HostWithdrawnMessage))
	errHostGone       = connect.NewError(connect.CodePermissionDenied, errors.New(HostGoneMessage))
	errOtherWorkspace = connect.NewError(connect.CodePermissionDenied, errors.New("the browser host belongs to another workspace"))
)

// HostWithdrawnMessage is the refusal of a browser host that a person withdrew. kelso-browserd tells it apart: its profiles
// stay on the machine until somebody removes them there.
const HostWithdrawnMessage = "browser host withdrawn"

// HostGoneMessage is the refusal of a browser host that somebody said doesn't come back. It is final: the host can only
// delete its profiles' data on its machine, which kelso browser does without the gateway.
const HostGoneMessage = "browser host gone for good"

// HostIn returns who is at the other end of a Link request: the id of an active browser host of wsp, from its client
// certificate alone. Every other certificate, and a host of another workspace, is refused.
func (h *Hub) HostIn(wsp core.WorkspaceID) func(ctx context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		p, row, err := h.hostOf(ctx, onlyInDate)
		switch {
		case err != nil:
			return "", err
		case p.wsp != wsp:
			return "", errOtherWorkspace
		case row.Status == HostRemoved:
			return "", errHostWithdrawn
		case row.Status == HostGone:
			return "", errHostGone
		case row.Status != HostActive:
			return "", errHostNotActive
		}
		return row.ID, nil
	}
}

// RenewHost issues a fresh certificate to the browser host of the request's client certificate. As for a broker it takes
// one that has expired, however long ago: the machine may have been off, and its profiles are of no use without its
// identity. A paused host renews too, so that it can come back when it is resumed.
func (h *Hub) RenewHost(ctx context.Context, req *connect.Request[browserhostv1.RenewCertificateRequest]) (*connect.Response[browserhostv1.RenewCertificateResult], error) {
	p, row, err := h.hostOf(ctx, expiredToo)
	switch {
	case err != nil:
		return nil, err
	case row.Status == HostRemoved:
		return nil, errHostWithdrawn
	case row.Status == HostGone:
		return nil, errHostGone
	case row.Status != HostActive && row.Status != HostPaused && row.Status != HostLeaving:
		return nil, errHostNotActive
	}
	der, err := h.issueHost(ctx, p.wsp, p.ca, row, req.Msg.GetCsr(), nil)
	if errors.Is(err, errNoCA) {
		return nil, errPeer
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("csr"))
	}
	return connect.NewResponse(&browserhostv1.RenewCertificateResult{Certificate: der}), nil
}

// ApproveHost makes a pending host active, with the code that a person with the right typed from the host. The code
// names the registration that was compared: one that came with another token since has another code, and isn't
// approved. The host gets its certificate the next time it asks.
func (h *Hub) ApproveHost(ctx context.Context, wsp core.WorkspaceID, id, code string, by core.PrincipalID) (store.BrowserHost, error) {
	return h.changeHost(ctx, wsp, id, by, EventHostApproved, nil, func(q *store.Queries, row store.BrowserHost) ([]store.BrowserHost, error) {
		if row.Status == HostPending && !sas.Equal(row.Sas, code) {
			return nil, kelso.New(problem.InvalidInput, "the code isn't the one that the browser host shows; don't approve it")
		}
		if ok, err := mayManageNow(ctx, q, wsp, string(by), row.Scope, row.OwnerUserID); err != nil {
			return nil, err
		} else if !ok {
			return nil, errMayNot
		}
		return q.BrowserHostApprove(ctx, store.BrowserHostApproveParams{By: string(by), Now: h.cfg.Clock.Now(), WorkspaceID: string(wsp),
			ID: id, Sas: row.Sas})
	})
}

// PauseHost lets an active host in no more, or lets a paused one in again. Its certificate, its profiles and their data
// stay. The caller cuts its connection.
func (h *Hub) PauseHost(ctx context.Context, wsp core.WorkspaceID, id string, pause bool, by core.PrincipalID) (store.BrowserHost, error) {
	return h.changeHost(ctx, wsp, id, by, EventHostPaused, map[string]any{"paused": pause}, func(q *store.Queries, _ store.BrowserHost) ([]store.BrowserHost, error) {
		return q.BrowserHostPause(ctx, pause, string(wsp), id)
	})
}

// WithdrawHost takes a host out of the workspace: from now on its certificates and renewals are refused. Its profiles stay
// as records, and their data on its machine, until somebody deletes them. The caller cuts its connection.
func (h *Hub) WithdrawHost(ctx context.Context, wsp core.WorkspaceID, id string, by core.PrincipalID) (store.BrowserHost, error) {
	return h.changeHost(ctx, wsp, id, by, EventHostWithdrawn, nil, func(q *store.Queries, _ store.BrowserHost) ([]store.BrowserHost, error) {
		return q.BrowserHostWithdraw(ctx, string(by), h.cfg.Clock.Now(), string(wsp), id)
	})
}

// GiveUpHost records that a host doesn't come back, as whoever may manage it says with a step-up: its machine or its key
// is lost. It is final. Its key is never let in again, also not to come back, so nothing can start in its profiles any
// more, and their records may be closed. Their data may still be on that machine. The caller cuts its connection.
// shown, if set, runs under the host's lock before the change, and refuses it with its error: what the person was shown
// is compared there, since a profile can't be attached to the host while the lock is held (browsers.Service.CreateProfile).
func (h *Hub) GiveUpHost(ctx context.Context, wsp core.WorkspaceID, id string, by core.PrincipalID, shown func(*store.Queries) error) (store.BrowserHost, error) {
	return h.changeHost(ctx, wsp, id, by, EventHostGone, nil, func(q *store.Queries, _ store.BrowserHost) ([]store.BrowserHost, error) {
		if shown != nil {
			if err := shown(q); err != nil {
				return nil, err
			}
		}
		return q.BrowserHostGiveUp(ctx, string(by), h.cfg.Clock.Now(), string(wsp), id)
	})
}

// OperatorGivesUpHost is GiveUpHost by whoever runs the gateway's host, for a workspace that is being deleted: nobody of it may be
// left to say so, and the deletion waits for the host's word. In any other workspace its own people decide.
func OperatorGivesUpHost(ctx context.Context, wsp core.WorkspaceID, id string, tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error,
	log core.AuditLog, clock core.Clock) error {
	h := &Hub{cfg: Config{Tx: tx, Audit: log, Clock: clock}}
	_, err := h.changeHost(ctx, wsp, id, "operator", EventHostGone, map[string]any{"via": "host"}, func(q *store.Queries, _ store.BrowserHost) ([]store.BrowserHost, error) {
		closed, err := q.FenceClosed(ctx, string(wsp))
		if err != nil {
			return nil, err
		}
		if !closed {
			return nil, errNotDeleted
		}
		return q.BrowserHostGiveUp(ctx, "operator", clock.Now(), string(wsp), id)
	})
	return err
}

// errNotDeleted is invalid input, which changeHost passes on.
var errNotDeleted = kelso.New(problem.InvalidInput, "the workspace isn't being deleted")

// changeHost applies change and writes event, in one transaction. A host the change doesn't apply to is a conflict.
func (h *Hub) changeHost(ctx context.Context, wsp core.WorkspaceID, id string, by core.PrincipalID, event string, fields map[string]any,
	change func(q *store.Queries, locked store.BrowserHost) ([]store.BrowserHost, error)) (store.BrowserHost, error) {
	var row store.BrowserHost
	err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		// Whoever changes it is held before the host, for a change that reads their rights (store.HoldMember).
		if _, err := store.HoldMember(ctx, q, string(wsp), string(by)); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		hs, err := q.BrowserHostLock(ctx, string(wsp), id)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if len(hs) != 1 {
			return kelso.New(problem.NotFound, "browser host")
		}
		rows, err := change(q, hs[0])
		if c := kelso.CodeOf(err); err != nil && c != problem.Internal {
			return err // a refusal of the change's own
		}
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if len(rows) != 1 {
			return kelso.New(problem.Conflict, "the browser host is "+hs[0].Status)
		}
		row = rows[0]
		f := map[string]any{"host": id, "actor": string(by)}
		for k, v := range fields {
			f[k] = v
		}
		return h.note(ctx, wsp, event, f)(q)
	})
	return row, err
}

// errTokenRefused is a join token that doesn't let this key register in this role.
var errTokenRefused = connect.NewError(connect.CodePermissionDenied, errors.New("join token refused"))

// errOtherRole is a key that registered in the other role before. The token stays bound to it.
var errOtherRole = connect.NewError(connect.CodePermissionDenied, errors.New(
	"join token refused: this key is registered as a broker or as a browser host already, and the token is now bound to it; register with a new key and a new token"))

// hostTokenFits checks that a join token lets key register as a browser host now.
func hostTokenFits(t store.BrokerJoinToken, key core.BrokerID, now time.Time, bundleHash []byte) error {
	switch {
	case t.Kind != tokenHost || t.HostName == nil || t.HostScope == nil:
		return errTokenRefused
	case t.LocalKey != nil && *t.LocalKey != string(key): // made for the key of another host
		return errTokenRefused
	}
	return tokenFits(t, now, bundleHash)
}

// tokenFits checks what a join token of either kind needs: not used up, not expired unless it is bound, made with the
// gateway keys of now.
func tokenFits(t store.BrokerJoinToken, now time.Time, bundleHash []byte) error {
	if t.UsedAt != nil || (t.UsedByBrokerID == nil && !now.Before(t.ExpiresAt)) {
		return errTokenRefused
	}
	if subtle.ConstantTimeCompare(t.TrustBundleHash, bundleHash) != 1 {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("the gateway keys changed since the token was created; create a new join token"))
	}
	return nil
}

// claimWith claims key for a registration with tok, unless known reports that the key has a record of this role in
// wsp already, whose claim is made: then it returns no claim, and the registration goes on as before. Otherwise the
// claim is written only after tok was checked with fits and bound to key, in one transaction: a refused registration,
// or one token sent with many keys, would leave claims for good. A key that has the other role is refused then, and the
// token stays bound to it. Binding again for the same key is nothing, so a registration that stopped after it can be
// asked again. The error is the one to answer with.
func (h *Hub) claimWith(ctx context.Context, wsp core.WorkspaceID, tok JoinToken, key core.BrokerID, role, record string,
	known func(q *store.Queries) (bool, error), fits func(store.BrokerJoinToken) error) (c store.KeyClaim, err error) {
	claim := false
	err = h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		toks, err := q.JoinTokenGetForUpdate(ctx, string(wsp), tok.ID)
		if err != nil {
			return err
		}
		if len(toks) != 1 || subtle.ConstantTimeCompare(toks[0].SecretHash, SecretHash(tok.Secret)) != 1 {
			return errTokenRefused
		}
		if k, err := known(q); err != nil || k {
			return err
		}
		t := toks[0]
		if t.UsedByBrokerID != nil && *t.UsedByBrokerID != string(key) {
			return errTokenRefused // bound to another registrant
		}
		// Bound or not: a key without a record has nothing that waits for its approval, and a token that was refused
		// after it was bound would otherwise outlive its end.
		if !h.cfg.Clock.Now().Before(t.ExpiresAt) {
			return errTokenRefused
		}
		if err := fits(t); err != nil {
			return err
		}
		claim = true
		return q.JoinTokenBind(ctx, string(key), string(wsp), tok.ID)
	})
	var ce *connect.Error
	if errors.As(err, &ce) {
		return store.KeyClaim{}, ce
	}
	if err == nil && claim {
		c, err = h.claim(ctx, wsp, key, role, record)
	}
	if err != nil {
		h.cfg.Log.ErrorContext(ctx, "a key's claim", "err", err)
		return store.KeyClaim{}, connect.NewError(connect.CodeUnavailable, errors.New("registration failed"))
	}
	if claim && c.Role != role {
		return store.KeyClaim{}, errOtherRole
	}
	return c, nil
}

// claim claims key for role and record, or returns the claim that holds (store.KeyClaim).
func (h *Hub) claim(ctx context.Context, wsp core.WorkspaceID, key core.BrokerID, role, record string) (store.KeyClaim, error) {
	return h.cfg.Locators.ClaimKey(ctx, ids.WorkspaceID(wsp), string(key), role, record, h.cfg.Clock.Now())
}
