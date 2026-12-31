package tunnelhub

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"net/netip"
	"time"

	"connectrpc.com/connect"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/reqbody"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/poolwire"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// This file pairs broker pools with the gateway and tells them from brokers (37 Broker pool; the records are in brokerpools). The
// broker CA of the workspace whose operator paired a pool, its home, signs the pool's certificate. What a certificate is good for
// follows from the records: a pool has none among the brokers, and a broker or a store none among the pools.

var errNoPools = kelso.New(problem.Internal, "this gateway takes no broker pools")

// NewPoolToken creates a single-use join token for a broker pool, whose home is wsp.
func (h *Hub) NewPoolToken(ctx context.Context, wsp core.WorkspaceID, ttl time.Duration) (IssuedJoinToken, error) {
	if h.cfg.Pools == nil {
		return IssuedJoinToken{}, errNoPools
	}
	if ttl <= 0 || ttl > MaxJoinTokenTTL {
		ttl = MaxJoinTokenTTL
	}
	_, bundleHash, err := h.TrustBundle(ctx, wsp)
	if err != nil {
		return IssuedJoinToken{}, err
	}
	now := h.cfg.Clock.Now()
	out, secretHash := newJoinToken(now.Add(ttl), bundleHash)
	if err := h.cfg.Pools.Invite(ctx, brokerpools.Invitation{Home: wsp, TokenID: out.ID, SecretHash: secretHash, TrustBundleHash: bundleHash,
		Expires: out.ExpiresAt}, now); err != nil {
		return IssuedJoinToken{}, kelso.Wrap(problem.Internal, err, "")
	}
	if err := h.cfg.Locators.AddLocator(ctx, store.LocatorJoinToken, out.ID, wsp, &out.ExpiresAt); err != nil {
		return IssuedJoinToken{}, kelso.Wrap(problem.Internal, err, "")
	}
	return out, nil
}

// isPool reports whether the key with this broker id is a pool's. Until q's transaction ends, the key can't become one in wsp, so
// that is where the caller makes it a broker's.
func (h *Hub) isPool(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.BrokerID) (bool, error) {
	if h.cfg.Pools == nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTime) // the transaction holds a connection meanwhile
	defer cancel()
	if err := q.BrokerKeyLock(ctx, string(wsp), string(id)); err != nil {
		return false, err
	}
	p, err := h.cfg.Pools.Get(ctx, id)
	return p != nil, err
}

// poolRegistration is what Register has checked and read before it knows a pool from a broker.
type poolRegistration struct {
	tok                JoinToken
	id                 core.BrokerID
	sas                string
	home               core.WorkspaceID
	from               netip.Addr
	bundle, bundleHash []byte
	ca                 *x509.Certificate
}

// registerPool is Register for a pool. As there, the first call binds the token to the pool's key, and later ones ask until the
// operator has approved it.
func (h *Hub) registerPool(ctx context.Context, m *brokerv1.RegisterRequest, r poolRegistration) (*connect.Response[brokerv1.RegisterResult], error) {
	denied := connect.NewError(connect.CodePermissionDenied, errors.New("join token refused"))
	failed := connect.NewError(connect.CodeUnavailable, errors.New("registration failed"))
	if h.cfg.Pools == nil {
		return nil, denied
	}
	now := h.cfg.Clock.Now()
	var status string
	// Within a workspace a key is a pool's or a broker's. Other workspaces aren't asked: a role there gives nothing here.
	err := h.cfg.Tx(ctx, r.home, func(q *store.Queries) error {
		ctx, cancel := context.WithTimeout(ctx, lookupTime) // as in isPool
		defer cancel()
		if err := q.BrokerKeyLock(ctx, string(r.home), string(r.id)); err != nil {
			return err
		}
		bs, err := q.BrokerGet(ctx, string(r.home), string(r.id))
		if err != nil {
			return err
		}
		if len(bs) != 0 {
			return brokerpools.ErrRefused
		}
		status, err = h.cfg.Pools.Register(ctx, brokerpools.Registration{Home: r.home, TokenID: r.tok.ID, SecretHash: SecretHash(r.tok.Secret),
			TrustBundleHash: r.bundleHash, ID: r.id, IdentityPub: m.GetIdentityPub(), SealingPub: m.GetSealingPub(), SAS: r.sas, Proved: ownsIdentity(m.GetCsr(), m.GetIdentityPub()),
			Version: trim(m.GetVersion(), 64), From: addrText(r.from)}, now)
		return err
	})
	switch {
	case errors.Is(err, brokerpools.ErrRevoked) && ownsIdentity(m.GetCsr(), m.GetIdentityPub()):
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New(RevokedMessage))
	case errors.Is(err, brokerpools.ErrRevoked), errors.Is(err, brokerpools.ErrRefused):
		return nil, denied
	case errors.Is(err, brokerpools.ErrKeysChanged):
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the gateway keys changed since the token was created; create a new join token"))
	case err != nil:
		h.cfg.Log.ErrorContext(ctx, "broker pool registration", "err", err)
		return nil, failed
	}
	res := &brokerv1.RegisterResult{BrokerId: string(r.id), Sas: r.sas, Status: brokerv1.RegisterResult_STATUS_PENDING}
	if status != brokerpools.Active {
		if err := h.cfg.Locators.KeepLocator(ctx, store.LocatorJoinToken, r.tok.ID, r.home); err != nil {
			h.cfg.Log.WarnContext(ctx, "the locator of a waiting pool's join token still expires", "err", err)
		}
		return connect.NewResponse(res), nil
	}
	der, err := h.issuePool(ctx, peer{wsp: r.home, brk: r.id, ca: r.ca}, m.GetIdentityPub(), m.GetCsr())
	if err != nil {
		return nil, err
	}
	switch err := h.cfg.Pools.TokenUsed(ctx, r.home, r.tok.ID, r.id, now); {
	case errors.Is(err, brokerpools.ErrRefused):
		return nil, denied
	case err != nil:
		return nil, failed
	}
	if err := h.cfg.Locators.DropLocator(ctx, store.LocatorJoinToken, r.tok.ID, r.home); err != nil {
		h.cfg.Log.WarnContext(ctx, "the locator of a used join token stays", "err", err)
	}
	res.Status, res.Certificate, res.TrustBundle = brokerv1.RegisterResult_STATUS_ACTIVE, der, r.bundle
	return connect.NewResponse(res), nil
}

func addrText(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.Unmap().String()
}

// issuePool signs a pool's certificate with its home's CA, which must still be the one that p was checked against.
func (h *Hub) issuePool(ctx context.Context, p peer, identityPub ed25519.PublicKey, csr []byte) ([]byte, error) {
	c, err := h.trust.sameCA(ctx, p.wsp, p.ca)
	if errors.Is(err, errNoCA) {
		return nil, errPeer
	}
	if err != nil {
		return nil, errStore
	}
	der, notAfter, err := c.issue(csr, p.brk, identityPub, h.cfg.Clock.Now(), h.trust.certLife)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("csr"))
	}
	var expired *time.Time
	if p.late && !h.askedLately(p) {
		expired = &p.cert.NotAfter
	}
	if err := h.cfg.Pools.CertificateIssued(ctx, p.wsp, p.brk, notAfter, expired, h.cfg.Clock.Now()); err != nil {
		return nil, errStore
	}
	h.asked(p)
	return der, nil
}

// poolPeer returns the pool of the request's client certificate.
func (h *Hub) poolPeer(ctx context.Context, d inDate) (peer, *brokerpools.Pool, error) {
	p, err := h.peerBroker(ctx, d)
	if err != nil {
		return p, nil, err
	}
	if h.cfg.Pools == nil {
		return p, nil, errPoolGone
	}
	row, err := h.cfg.Pools.Get(ctx, p.brk)
	switch {
	case err != nil:
		return p, nil, errStore
	case row == nil || row.WorkspaceID != string(p.wsp):
		return p, nil, errPoolGone
	case row.Status == brokerpools.Revoked:
		return p, nil, errPoolRevoked
	case row.Status != brokerpools.Active:
		return p, nil, errPoolGone
	}
	return p, row, nil
}

var (
	errPoolGone    = connect.NewError(connect.CodePermissionDenied, errors.New("not an active broker pool"))
	errPoolRevoked = connect.NewError(connect.CodePermissionDenied, errors.New(RevokedMessage))
)

type poolService struct{ h *Hub }

type poolStream = connect.BidiStream[brokerv1.PoolFrame, brokerv1.PoolGatewayFrame]

// RenewCertificate issues a fresh certificate to a pool. As for a broker, and here alone, the old one may have expired: otherwise
// a pool that was off for longer than a day would take the credentials of all its workspaces with it.
func (s *poolService) RenewCertificate(ctx context.Context, req *connect.Request[brokerv1.RenewCertificateRequest]) (*connect.Response[brokerv1.RenewCertificateResult], error) {
	p, row, err := s.h.poolPeer(ctx, expiredToo)
	if err != nil {
		return nil, err
	}
	der, err := s.h.issuePool(ctx, p, row.IdentityPub, req.Msg.GetCsr())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&brokerv1.RenewCertificateResult{Certificate: der}), nil
}

// Connect runs one connection of a pool.
func (s *poolService) Connect(ctx context.Context, stream *poolStream) error {
	h := s.h
	p, _, err := h.poolPeer(ctx, onlyInDate)
	if err != nil {
		return err
	}
	hello, err := receivePoolHello(ctx, stream)
	switch {
	case err != nil:
		return err
	case hello.GetProtocol() != poolwire.Protocol:
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("no common protocol version"))
	case !poolwire.ValidHello(hello.GetVersion(), hello.GetRun()):
		return connect.NewError(connect.CodeInvalidArgument, errors.New("version or run"))
	case hello.GetPoolId() != string(p.brk):
		return connect.NewError(connect.CodePermissionDenied, errors.New("hello names another pool"))
	}
	reqbody.Stream(ctx) // an active pool with its certificate: from here on the connection has no end
	epoch, err := h.cfg.Pools.Connected(ctx, p.brk, hello.GetRun(), hello.GetVersion(), h.cfg.Clock.Now())
	switch {
	case errors.Is(err, brokerpools.ErrNotActive):
		return errPoolGone
	case err != nil:
		return errStore
	}
	l := newPoolLink(ctx, h, p, epoch, hello.GetVersion())
	defer l.end(nil)
	if !h.link(l) {
		return errOlderLink
	}
	defer h.unlink(l)
	return l.serve(stream)
}

func receivePoolHello(ctx context.Context, stream *poolStream) (*brokerv1.PoolHello, error) {
	type res struct {
		f   *brokerv1.PoolFrame
		err error
	}
	ch := make(chan res, 1)
	go func() {
		f, err := stream.Receive()
		ch <- res{f, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		if r.f.GetHello() == nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the first frame must be hello"))
		}
		return r.f.GetHello(), nil
	case <-time.After(HelloTimeout):
		return nil, connect.NewError(connect.CodeDeadlineExceeded, errors.New("no hello"))
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
