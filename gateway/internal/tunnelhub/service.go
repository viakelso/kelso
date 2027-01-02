package tunnelhub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/reflect/protoreflect"

	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	browserhostv1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/reqbody"
	"viakelso.com/kelso/gateway/internal/routes"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/poolwire"
	"viakelso.com/kelso/pkg/sas"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// Mount adds the procedures of the Tunnel and Pool services to r. The server's TLS config must be one VerifyClients was called on.
func (h *Hub) Mount(r *routes.Set) {
	path, handler := brokerv1connect.NewTunnelHandler(&service{h: h}, connect.WithReadMaxBytes(ChunkSize*2))
	mount(r, brokerv1.File_kelso_broker_v1_tunnel_proto.Services().ByName("Tunnel"), peerCert(handler))
	poolPath, poolHandler := brokerv1connect.NewPoolHandler(&poolService{h: h}, connect.WithReadMaxBytes(poolwire.MaxFrame))
	mount(r, brokerv1.File_kelso_broker_v1_pool_proto.Services().ByName("Pool"), peerCert(poolHandler))
	// A procedure this version doesn't have, which a newer broker may call.
	r.Handle(path, openapi.WorkspaceAny, http.NotFoundHandler())
	r.Handle(poolPath, openapi.WorkspaceAny, http.NotFoundHandler())
}

// MountLink adds the procedures of kelso.browserhost.v1.Link to r, served by handler (browsers.Service.Handler, at path),
// with the client certificate in the request context for HostIn and RenewHost.
func (h *Hub) MountLink(r *routes.Set, path string, handler http.Handler) {
	mount(r, browserhostv1.File_kelso_browserhost_v1_link_proto.Services().ByName("Link"), peerCert(handler))
	r.Handle(path, openapi.WorkspaceAny, http.NotFoundHandler())
}

// procedureClass is the workspace class of each of their procedures.
var procedureClass = map[string]openapi.WorkspaceClass{
	brokerv1connect.TunnelRegisterProcedure:            openapi.WorkspaceCredential, // the join token
	brokerv1connect.TunnelConnectProcedure:             openapi.WorkspaceCredential, // the broker's certificate
	brokerv1connect.TunnelRenewCertificateProcedure:    openapi.WorkspaceCredential,
	brokerv1connect.PoolConnectProcedure:               openapi.WorkspaceCredential, // the pool's certificate
	brokerv1connect.PoolRenewCertificateProcedure:      openapi.WorkspaceCredential,
	browserhostv1connect.LinkConnectProcedure:          openapi.WorkspaceCredential, // the browser host's certificate
	browserhostv1connect.LinkCarryProcedure:            openapi.WorkspaceCredential,
	browserhostv1connect.LinkRenewCertificateProcedure: openapi.WorkspaceCredential,
}

// mount adds a route for each procedure of svc, so that a new one needs a class like any other route.
func mount(r *routes.Set, svc protoreflect.ServiceDescriptor, h http.Handler) {
	for i := range svc.Methods().Len() {
		p := "/" + string(svc.FullName()) + "/" + string(svc.Methods().Get(i).Name())
		r.Handle(p, procedureClass[p], h)
	}
}

type (
	peerKey       struct{}
	controllerKey struct{}

	// shown is the client certificate chain a request's connection presented, and the client's address.
	shown struct {
		chain []*x509.Certificate
		from  netip.Addr
	}
)

// peerCert puts the presented client certificate chain and the response's controller in the request context.
func peerCert(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			r = r.WithContext(context.WithValue(r.Context(), peerKey{}, shown{r.TLS.PeerCertificates, core.ClientAddr(r, nil)}))
		}
		r = r.WithContext(context.WithValue(r.Context(), controllerKey{}, http.NewResponseController(w)))
		next.ServeHTTP(w, r)
	})
}

// The bounds of a client's certificate chain: its certificate, and at most the CA's beside it. The CA signs brokers only
// (its path length is 0), so no other certificate can help one to verify.
const (
	maxChain      = 2
	maxChainBytes = 8 << 10
)

var errPeer = connect.NewError(connect.CodeUnauthenticated, errors.New("client certificate not valid"))

// VerifyClients makes a server with this TLS config ask for a client certificate and refuse, in the handshake, one that
// isn't, or wasn't, a broker's of a workspace here. A client without one may go on, to join or to use the API. The config must be
// complete: the handshakes use a copy of it.
func (h *Hub) VerifyClients(c *tls.Config) {
	c.ClientAuth = tls.RequestClientCert
	base := c.Clone()
	// A config per handshake, since VerifyConnection isn't told the client's address.
	c.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		var from netip.Addr
		if a, err := netip.ParseAddrPort(hello.Conn.RemoteAddr().String()); err == nil {
			from = a.Addr()
		}
		cc := base.Clone()
		// Not VerifyPeerCertificate, which a resumed session skips.
		cc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return nil
			}
			ctx, cancel := context.WithTimeout(context.Background(), lookupTime)
			defer cancel()
			// Which procedure is wanted isn't known yet. All but RenewCertificate refuse an expired certificate (peerBroker).
			_, err := h.admit(ctx, shown{cs.PeerCertificates, from}, expiredToo)
			return err
		}
		return cc, nil
	}
}

// peer is a broker authenticated by its client certificate.
type peer struct {
	wsp  core.WorkspaceID // the workspace of the CA that verified the certificate
	brk  core.BrokerID
	cert *x509.Certificate
	ca   *x509.Certificate
	late bool // the certificate has expired
}

// inDate says whether admit takes a certificate that has expired, or that begins later: the gateway's clock was ahead when it
// signed that one.
type inDate bool

const (
	onlyInDate inDate = true
	expiredToo inDate = false
)

// peerBroker returns the broker of the request's client certificate. It verifies it again: a connection can outlive the
// certificate and the CA that verified it.
func (h *Hub) peerBroker(ctx context.Context, d inDate) (peer, error) {
	s, _ := ctx.Value(peerKey{}).(shown)
	if len(s.chain) == 0 {
		return peer{}, connect.NewError(connect.CodeUnauthenticated, errors.New("client certificate required"))
	}
	return h.admit(ctx, s, d)
}

// admit verifies a client's certificate against one CA alone, the registered one it says signed it, so a CA can't vouch
// for a broker of another workspace. The workspace is that CA's registration, never what a name, a header or a message
// says. An unknown CA, a removed one and a wrong signature are the same refusal.
//
// Anyone can send a certificate, also a copy of a broker's: in the handshake the client hasn't proved yet that it has the
// key. So what can be checked without the store comes first, a CA that isn't registered costs one lookup, and the lookups
// are bounded (lookups).
func (h *Hub) admit(ctx context.Context, s shown, d inDate) (peer, error) {
	chain, size := s.chain, 0
	for _, c := range chain {
		size += len(c.Raw)
	}
	if len(chain) > maxChain || size > maxChainBytes {
		return peer{}, errPeer
	}
	leaf := chain[0]
	brk := core.BrokerID(leaf.Subject.CommonName)
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || ids.Check(ids.PrefixBroker, string(brk)) != nil || grant.BrokerID(pub) != string(brk) {
		return peer{}, errPeer
	}
	ca, err := h.trust.signerOf(ctx, leaf, s.from)
	if errors.Is(err, errNoCA) {
		return peer{}, errPeer
	}
	if err != nil {
		return peer{}, connect.NewError(connect.CodeUnavailable, errors.New("broker CA unavailable"))
	}
	now := h.cfg.Clock.Now()
	at, late, early := now, now.After(leaf.NotAfter), now.Before(leaf.NotBefore)
	if late || early {
		if d == onlyInDate || now.After(ca.cert.NotAfter) {
			return peer{}, errPeer
		}
		// As it is on a day of its own; everything else about it must hold.
		if at = leaf.NotAfter; early {
			at = leaf.NotBefore
		}
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return peer{}, errPeer
	}
	return peer{wsp: ca.wsp, brk: brk, cert: leaf, ca: ca.cert, late: late}, nil
}

type service struct{ h *Hub }

type tunnelStream = connect.BidiStream[brokerv1.BrokerFrame, brokerv1.GatewayFrame]

// send writes one frame to the broker within SendTimeout. A frame that takes longer resets the stream.
func (h *Hub) send(ctx context.Context, stream *tunnelStream, f *brokerv1.GatewayFrame) error {
	return h.within(ctx, func() error { return stream.Send(f) })
}

// within runs a send to ctx's client, which may take SendTimeout.
func (h *Hub) within(ctx context.Context, send func() error) error {
	rc, _ := ctx.Value(controllerKey{}).(*http.ResponseController)
	if rc == nil {
		return connect.NewError(connect.CodeInternal, errors.New("no response controller"))
	}
	if err := rc.SetWriteDeadline(time.Now().Add(h.cfg.SendTimeout)); err != nil {
		return connect.NewError(connect.CodeInternal, errors.New("no write deadline"))
	}
	if err := send(); err != nil {
		return err
	}
	return rc.SetWriteDeadline(time.Time{})
}

// errNoRoom refuses a session of a workspace that has its part of the sessions (shares.go). The broker tries again.
var errNoRoom = connect.NewError(connect.CodeResourceExhausted, errors.New("the gateway has as many broker sessions as it can hold"))

// errStore is stillAdmitted's answer when it couldn't read whether the session may go on.
var errStore = connect.NewError(connect.CodeUnavailable, errors.New("store unavailable"))

// stillAdmitted reads the session's admission again and reports whether it may go on: the CA that verified the broker
// is still its workspace's, and the broker is active and in the group the session was opened for.
func (h *Hub) stillAdmitted(ctx context.Context, ss *session) (store.Broker, error) {
	id := caID(ss.ca.SubjectKeyId)
	ca, err := h.trust.known.get(ctx, id, id)
	switch {
	case errors.Is(err, errNoCA) || (err == nil && (ca.wsp != ss.wsp || !ca.cert.Equal(ss.ca))):
		return store.Broker{}, errPeer
	case err != nil:
		return store.Broker{}, errStore
	}
	row, err := h.brokerRow(ctx, ss.wsp, ss.brk)
	switch {
	case err != nil && kelso.CodeOf(err) != problem.NotFound:
		return row, errStore
	case err == nil && row.Status == "revoked":
		return row, errRevoked
	case err != nil || row.Status != "active":
		return row, connect.NewError(connect.CodePermissionDenied, errors.New("broker not active"))
	case row.GroupID != ss.group:
		return row, connect.NewError(connect.CodeUnavailable, errors.New("the broker moved to another group"))
	}
	link, err := h.poolStoreStands(ctx, row)
	if err == nil && link != nil && link.Run != ss.poolRun {
		err = errOtherRun
	}
	return row, err
}

// watchAdmission reads a session's admission again and again, and returns why the session must end; nil when it ended
// otherwise. confirmed is when it was last read. A store that can't be read says nothing about the broker, so a short
// outage doesn't end every tunnel at once; one that lasts RecheckLimit does, or a removed broker could go on for as long
// as the store is unreachable.
func (h *Hub) watchAdmission(ctx context.Context, ss *session, notAfter, confirmed time.Time) error {
	expiry := h.expiry(notAfter)
	defer func() { expiry.Stop() }()
	for {
		// The last check before the limit begins early enough to get its answer.
		limit := confirmed.Add(h.cfg.RecheckLimit)
		last := limit.Add(-min(lookupTime, h.cfg.RecheckLimit/4))
		recheck := time.NewTimer(min(h.cfg.Recheck, time.Until(last)))
		expired := false
		select {
		case <-recheck.C:
		case <-expiry.C:
			expired = true
		case <-ss.done:
		case <-ctx.Done():
		}
		recheck.Stop()
		if ss.ended() || ctx.Err() != nil {
			return nil
		}
		now := time.Now()
		cctx, cancel := context.WithDeadline(ctx, earlier(now.Add(lookupTime), limit))
		row, err := h.stillAdmitted(cctx, ss)
		cancel()
		switch {
		case err == nil:
			confirmed = now
		case !errors.Is(err, errStore) || expired || !now.Before(last):
			return err
		}
		if expired {
			// The broker renews its certificate during a long session, which goes on until the renewed one expires.
			if row.CertNotAfter == nil || !row.CertNotAfter.After(h.cfg.Clock.Now()) {
				return connect.NewError(connect.CodeUnauthenticated, errors.New("client certificate expired"))
			}
			expiry = h.expiry(*row.CertNotAfter)
		}
	}
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// expiry fires when a session's certificate expires.
func (h *Hub) expiry(notAfter time.Time) *time.Timer {
	return h.cfg.expiryTimer(notAfter.Sub(h.cfg.Clock.Now()))
}

// brokerRow reads a broker record of the workspace.
func (h *Hub) brokerRow(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID) (store.Broker, error) {
	var row store.Broker
	err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.BrokerGet(ctx, string(wsp), string(brk))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if len(rows) != 1 {
			return kelso.New(problem.NotFound, "broker")
		}
		row = rows[0]
		return nil
	})
	return row, err
}

// The runs of a broker the gateway remembers: the newest keepRuns, and an older one until its tunnels have been silent
// for runSilence, which is many heartbeats.
const (
	keepRuns   = 100
	runSilence = time.Hour
)

// brokerRun is the number of the run that names itself id (Hello.run): the one it got at its first tunnel, else the next.
// The transaction holds the lock on the broker's row (BrokerHello).
func brokerRun(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, id string) (int64, error) {
	known, err := q.BrokerRunKnown(ctx, string(wsp), string(brk), id)
	if err != nil {
		return 0, err
	}
	if len(known) > 0 {
		return known[0], nil
	}
	run, err := q.BrokerRunNew(ctx, string(wsp), string(brk), id)
	if err != nil {
		return 0, err
	}
	return run, q.BrokerRunsPrune(ctx, string(wsp), string(brk), keepRuns, runSilence.Seconds())
}

// Connect runs one tunnel session.
func (s *service) Connect(ctx context.Context, stream *tunnelStream) error {
	n := s.h.attempt()
	p, err := s.h.peerBroker(ctx, onlyInDate)
	if err != nil {
		return err
	}
	err = s.connect(ctx, stream, p, n)
	s.h.noteRefusal(ctx, p, n, err)
	return err
}

func (s *service) connect(ctx context.Context, stream *tunnelStream, p peer, attempt uint64) error {
	h := s.h
	wsp, brk := p.wsp, p.brk
	hello, err := receiveHello(ctx, stream)
	if err != nil {
		return err
	}
	if hello.GetBrokerId() != string(brk) {
		return connect.NewError(connect.CodePermissionDenied, errors.New("hello names another broker"))
	}
	if !slices.Contains(hello.GetProtocolVersions(), ProtocolMajor) {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("no common protocol version"))
	}
	if hello.GetRun() == "" {
		return connect.NewError(connect.CodeFailedPrecondition, tooOld("run in its hello"))
	}
	row, err := h.brokerRow(ctx, wsp, brk)
	switch {
	case err != nil && kelso.CodeOf(err) != problem.NotFound:
		return errStore // says nothing of the broker
	case err == nil && row.Status == "revoked":
		return errRevoked
	case err != nil || row.Status != "active":
		return connect.NewError(connect.CodePermissionDenied, errors.New("broker not active"))
	}
	poolRun, err := h.checkPermit(ctx, row, hello.GetPoolPermit())
	if err != nil {
		return err
	}
	reqbody.Stream(ctx) // an active broker with its certificate: from here on the session has no end
	ks, err := h.Keyset(ctx, wsp)
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("keyset unavailable"))
	}
	if !h.hasRoom(sessionKey{wsp, brk}) { // before the broker is recorded as connected and told so
		return errNoRoom
	}
	now := h.cfg.Clock.Now()
	manifests, _ := json.Marshal(manifestRefs(hello.GetManifests()))
	mode := hello.GetStoreMode()
	if mode != "gateway-sealed" {
		mode = "local"
	}
	var run int64
	if err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
		if err := q.BrokerHello(ctx, store.BrokerHelloParams{WorkspaceID: string(wsp), ID: string(brk),
			Version: trim(hello.GetVersion(), 64), StateDigest: hello.GetStateDigest(), Manifests: manifests,
			StoreMode: mode, Now: now}); err != nil {
			return err
		}
		run, err = brokerRun(ctx, q, wsp, brk, trim(hello.GetRun(), 64))
		return err
	}); err != nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("store unavailable"))
	}
	if h.cfg.QuestionRun != nil {
		if err := h.cfg.QuestionRun(ctx, wsp, brk, run); err != nil {
			h.cfg.Log.WarnContext(ctx, "live service questions of an earlier broker run could not be ended", "workspace", string(wsp), "broker", string(brk))
		}
	}
	questions, retention := serviceQuestionWelcome(h.cfg, hello.GetServiceQuestions())
	ksHash := sha256.Sum256(ks)
	if err := h.send(ctx, stream, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Welcome{Welcome: &brokerv1.Welcome{
		Selected: ProtocolMajor, ServerTimeUnixMs: now.UnixMilli(), KeysetHash: ksHash[:],
		ServiceQuestions: questions, ServiceQuestionRetentionSeconds: uint64(retention),
		FileProtocol:      grant.FileProtocol,    // this gateway decodes records with file fields
		Approvers:         h.approvers(ctx, wsp), // 26: offered; the broker's operator pins it or not
		OauthCallback:     h.cfg.OAuthCallback,
		McpResultBody:     true,              // large MCP answers follow in ExecBody frames (session.onResult)
		MaxResponseBody:   h.cfg.MaxResponse, // the broker reads no more from a service
		MaxRequestBody:    h.cfg.MaxRequest,  // nor takes a larger request
		MaxRequestHeaders: h.cfg.MaxHeaders,
		ReceiptVersion:    grant.ReceiptV4, // 12 The receipt
	}}}); err != nil {
		return err
	}
	ss := newSession(h, p, row.GroupID, hello)
	ss.run, ss.attempt, ss.poolRun = run, attempt, poolRun
	defer func() {
		ss.close()
		h.remove(ss)
		ctx, cancel := audit.Outlive(ctx)
		defer cancel()
		_ = h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
			return q.BrokerDisconnected(ctx, h.cfg.Clock.Now(), string(wsp), string(brk))
		})
		h.presence(wsp)
	}()
	if !h.add(ss) { // the last place went since the check above
		return errNoRoom
	}
	h.presence(wsp)
	go ss.askRecords(ctx)
	go ss.disableConnections(ctx)
	// A revocation or a move since the check above found no session to end (Disconnect): look again now that there is
	// one. A change after this ends it.
	confirmed := time.Now()
	if _, err := h.stillAdmitted(ctx, ss); err != nil {
		return err
	}
	if h.cfg.Sources != nil {
		// Replayed once the session can send; proposals wait for the send loop below.
		go func() {
			if err := h.cfg.Sources.BrokerUp(ctx, wsp, brk, hello.GetWatchProtocol()); err != nil {
				h.cfg.Log.WarnContext(ctx, "source replay", "workspace", string(wsp), "broker", string(brk), "err", err)
			}
		}()
	}
	recvErr := make(chan error, 1)
	go func() {
		// A panic while handling a broker frame ends this session, never the gateway.
		defer func() {
			if v := recover(); v != nil {
				h.cfg.Log.Error("tunnel receive panicked", "broker", string(brk), "type", fmt.Sprintf("%T", v))
				recvErr <- connect.NewError(connect.CodeInternal, errors.New("internal error"))
			}
		}()
		recvErr <- s.receive(ctx, ss, stream)
	}()
	// Beside the send loop, which a slow broker or a slow store must not keep from its frames, nor the check from its time.
	// The session ends here for everybody who uses it, also while a frame to the broker still waits to be written.
	notAdmitted := make(chan error, 1)
	go func() {
		if err := h.watchAdmission(ctx, ss, p.cert.NotAfter, confirmed); err != nil {
			notAdmitted <- err
			h.remove(ss)
			ss.close()
		}
	}()
	err = s.sendAll(ctx, ss, stream, recvErr)
	select {
	case why := <-notAdmitted: // whatever its end led to first
		return why
	default:
		return err
	}
}

// sendAll writes the session's frames until the session ends or its stream fails.
func (s *service) sendAll(ctx context.Context, ss *session, stream *tunnelStream, recvErr <-chan error) error {
	for {
		if ss.ended() { // before a frame that waits as well
			return connect.NewError(connect.CodeUnavailable, errors.New("session replaced or closed"))
		}
		select {
		case f := <-ss.send:
			if err := s.h.send(ctx, stream, f); err != nil {
				return err
			}
		case err := <-recvErr:
			return err
		case <-ss.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func receiveHello(ctx context.Context, stream *tunnelStream) (*brokerv1.Hello, error) {
	type res struct {
		f   *brokerv1.BrokerFrame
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
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the first frame must be Hello"))
		}
		return r.f.GetHello(), nil
	case <-time.After(HelloTimeout):
		return nil, connect.NewError(connect.CodeDeadlineExceeded, errors.New("no Hello"))
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// receive reads broker frames until the stream ends or the broker breaks the protocol.
func (s *service) receive(ctx context.Context, ss *session, stream *tunnelStream) error {
	h := s.h
	wi := newWatchIn(ctx, ss)
	for {
		f, err := stream.Receive()
		if err != nil {
			return err
		}
		select {
		case <-ss.done: // an ended session takes nothing more from its broker
			return errClosed
		default:
		}
		if err := checkRevisions(f); err != nil { // before anything of the frame counts
			return err
		}
		switch fr := f.GetFrame().(type) {
		case *brokerv1.BrokerFrame_Result:
			if err := ss.onResult(fr.Result); err != nil {
				return connect.NewError(connect.CodeInvalidArgument, err)
			}
		case *brokerv1.BrokerFrame_Body:
			if err := ss.onBody(fr.Body); err != nil {
				return connect.NewError(connect.CodeInvalidArgument, err)
			}
		case *brokerv1.BrokerFrame_UploadCredit: // upload.go
			if err := ss.onUploadCredit(fr.UploadCredit); err != nil {
				return connect.NewError(connect.CodeInvalidArgument, err)
			}
		case *brokerv1.BrokerFrame_Trailer: // stream.go
			if err := ss.onTrailer(fr.Trailer); err != nil {
				return connect.NewError(connect.CodeInvalidArgument, err)
			}
		case *brokerv1.BrokerFrame_State: // the first after Hello, and the first a broker can be refused for (checkRevisions)
			h.accepted(ss)
			ss.setApproverCreds(fr.State.GetApproverCreds())
			ss.setManagement(fr.State.GetManagementMode(), fr.State.GetLocks(), fr.State.GetCredentials())
			ss.setInstallMode(fr.State.GetInstallMode())
			now := h.cfg.Clock.Now()
			_ = h.cfg.Tx(ctx, ss.wsp, func(q *store.Queries) error {
				if err := q.BrokerStateDigest(ctx, fr.State.GetStateDigest(), now, string(ss.wsp), string(ss.brk)); err != nil {
					return err
				}
				return q.BrokerRunSeen(ctx, string(ss.wsp), string(ss.brk), ss.run)
			})
			if h.cfg.State != nil {
				todo, err := h.cfg.State.BrokerState(ctx, ss.wsp, ss.brk, ss.run, fr.State)
				if err != nil {
					h.cfg.Log.WarnContext(ctx, "broker state report", "workspace", string(ss.wsp), "broker", string(ss.brk), "err", err)
				}
				ss.records.follow(todo, ss.awaited(fr.State.GetChanges()))
			}
			// Last: who waits for an outcome compares it with the digests this report stored (routing.Applied).
			ss.onChanges(fr.State.GetChanges())
		case *brokerv1.BrokerFrame_RecordAnswer:
			ss.onRecord(ctx, fr.RecordAnswer)
		case *brokerv1.BrokerFrame_EntryNumber:
			ss.onEntryNumber(fr.EntryNumber)
		case *brokerv1.BrokerFrame_Health:
			now := h.cfg.Clock.Now()
			_ = h.cfg.Tx(ctx, ss.wsp, func(q *store.Queries) error {
				if err := q.BrokerSeen(ctx, now, string(ss.wsp), string(ss.brk)); err != nil {
					return err
				}
				return q.BrokerRunSeen(ctx, string(ss.wsp), string(ss.brk), ss.run)
			})
			if notice := fr.Health.GetServiceQuestionEnd(); notice != nil && h.cfg.QuestionEnd != nil {
				if err := h.cfg.QuestionEnd(ctx, ss.wsp, ss.brk, ss.run, notice); err != nil {
					h.cfg.Log.WarnContext(ctx, "live service question end notice could not be recorded", "workspace", string(ss.wsp), "broker", string(ss.brk))
				}
			}
			if a := fr.Health.GetAlerts(); len(a) > 0 {
				h.cfg.Log.WarnContext(ctx, "broker alerts", "workspace", string(ss.wsp), "broker", string(ss.brk), "alerts", trimAll(a))
			}
		case *brokerv1.BrokerFrame_KeysetRequest:
			docs, err := h.trust.keysetsSince(ctx, ss.wsp, fr.KeysetRequest.GetPinnedSeq())
			if err != nil {
				continue // the broker asks again
			}
			for _, doc := range docs {
				_ = ss.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Keyset{Keyset: &brokerv1.Keyset{Document: doc}}})
			}
		case *brokerv1.BrokerFrame_ApproversRequest:
			// 26: the broker's operator asks for the current offer (a passkey added or removed since Welcome).
			_ = ss.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_ApproverOffer{ApproverOffer: &brokerv1.ApproverOffer{
				RequestId: trim(fr.ApproversRequest.GetRequestId(), 64), Approvers: h.approvers(ctx, ss.wsp)}}})
		case *brokerv1.BrokerFrame_StoreGet:
			// Brokers keep credentials locally; the gateway-sealed mode is not served.
			_ = ss.enqueue(ctx, &brokerv1.GatewayFrame{Frame: &brokerv1.GatewayFrame_Store{Store: &brokerv1.StoreBlob{
				RequestId: fr.StoreGet.GetRequestId(), CredentialId: fr.StoreGet.GetCredentialId(), NotFound: true}}})
		case *brokerv1.BrokerFrame_Event:
			// Push-stream events (monitoring) aren't supported; dropped.
		case *brokerv1.BrokerFrame_WatchBatch:
			wi.batch(ctx, fr.WatchBatch)
		case *brokerv1.BrokerFrame_WatchBatchChunk:
			wi.chunk(ctx, fr.WatchBatchChunk)
		case *brokerv1.BrokerFrame_PollSummary:
			wi.summary(ctx, fr.PollSummary)
		case *brokerv1.BrokerFrame_SourceStatus:
			wi.status(ctx, fr.SourceStatus)
		case *brokerv1.BrokerFrame_BudgetShare:
			wi.share(ctx, fr.BudgetShare)
		case *brokerv1.BrokerFrame_Hello:
			return connect.NewError(connect.CodeInvalidArgument, errors.New("hello is only the first frame"))
		default:
			// Unknown frames from a newer minor version are ignored (additive protocol).
		}
	}
}

// tooOld is the refusal of a broker from before a field the gateway can't do without.
func tooOld(missing string) error {
	return fmt.Errorf("this kelso-broker is too old for the gateway: it names no %s; update kelso-broker", missing)
}

// checkRevisions refuses what says something of a connection record without its place in the broker's order: the gateway
// couldn't tell an old record from a new one, and might bring back a wider one. A negative revision is no place, and after
// the highest number no later change of the run could count.
func checkRevisions(f *brokerv1.BrokerFrame) error {
	check := func(what string, revision int64, needed bool) error {
		switch {
		case revision < 0 || revision == math.MaxInt64:
			return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("%s: record_revision %d is out of range", what, revision))
		case revision == 0 && needed:
			return connect.NewError(connect.CodeFailedPrecondition, tooOld("record_revision in a "+what))
		}
		return nil
	}
	switch fr := f.GetFrame().(type) {
	case *brokerv1.BrokerFrame_State:
		if err := check("state report", fr.State.GetRecordRevision(), true); err != nil {
			return err
		}
		for _, c := range fr.State.GetChanges() {
			if err := check("change outcome", c.GetRecordRevision(), wroteRecord(c)); err != nil {
				return err
			}
		}
	case *brokerv1.BrokerFrame_RecordAnswer:
		return check("record answer", fr.RecordAnswer.GetRecordRevision(),
			len(fr.RecordAnswer.GetObject()) != 0 || fr.RecordAnswer.GetNoConnection())
	}
	return nil
}

// wroteRecord reports whether c is the outcome of a change that wrote a connection record: it brings the record, or was
// applied as proposed. A deletion on the host (applied_locally, without a record) leaves none, and needs no place.
func wroteRecord(c *brokerv1.ChangeOutcome) bool {
	switch c.GetKind() {
	case brokerv1.ChangeProposal_SETTINGS, brokerv1.ChangeProposal_SOURCE:
		return false
	case brokerv1.ChangeProposal_CREATE, brokerv1.ChangeProposal_NARROW, brokerv1.ChangeProposal_REFRESH:
		if c.GetStatus() == brokerlocal.OutcomeApplied {
			return true
		}
	}
	return len(c.GetObject()) != 0
}

type manifestRef struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Digest  []byte `json:"digest"`
}

func manifestRefs(ms []*brokerv1.ManifestRef) []manifestRef {
	out := make([]manifestRef, 0, min(len(ms), 256))
	for i, m := range ms {
		if i == 256 {
			break
		}
		out = append(out, manifestRef{ID: trim(m.GetId(), 64), Version: trim(m.GetVersion(), 64), Digest: m.GetDigest()})
	}
	return out
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func trimAll(ss []string) []string {
	out := make([]string, 0, min(len(ss), 16))
	for i, s := range ss {
		if i == 16 {
			break
		}
		out = append(out, trim(s, 64))
	}
	return out
}

// RenewCertificate issues a fresh certificate to a broker over mTLS. It alone takes a certificate that has expired, however
// long ago: a broker, or the whole installation, may have been off, and the broker's credentials are of no use without its
// identity. It alone takes one that begins later, too. What ends a broker is its revocation.
func (s *service) RenewCertificate(ctx context.Context, req *connect.Request[brokerv1.RenewCertificateRequest]) (*connect.Response[brokerv1.RenewCertificateResult], error) {
	h := s.h
	p, err := h.peerBroker(ctx, expiredToo)
	if err != nil {
		return nil, err
	}
	wsp, brk := p.wsp, p.brk
	row, err := h.brokerRow(ctx, wsp, brk)
	switch {
	case err != nil && kelso.CodeOf(err) != problem.NotFound:
		return nil, errStore // says nothing of the broker
	case err == nil && row.Status == "revoked":
		return nil, errRevoked
	case err != nil || row.Status != "active":
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("broker not active"))
	}
	if _, err := h.poolStoreStands(ctx, row); err != nil {
		return nil, err
	}
	var note func(q *store.Queries) error
	// The broker's record says nothing here: with an old copy of the broker's folder, somebody renews an expired certificate while the
	// broker itself is in date.
	if p.late && !h.askedLately(p) {
		note = h.note(ctx, wsp, EventBrokerRenewedLate, map[string]any{"broker": string(brk),
			"expired_at": p.cert.NotAfter.UTC().Format(time.RFC3339)})
	}
	der, err := h.issue(ctx, wsp, p.ca, brk, row.IdentityPub, req.Msg.GetCsr(), note)
	if errors.Is(err, errNoCA) {
		return nil, errPeer
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("csr"))
	}
	h.asked(p)
	return connect.NewResponse(&brokerv1.RenewCertificateResult{Certificate: der}), nil
}

// lateAsk is the newest renewal of a broker or a pool with an expired certificate. Each active one has at most one.
type lateAsk struct {
	serial string
	at     time.Time
}

// sameReturn is how soon the same expired certificate must be shown again to be the same return: a broker that can't store the new
// one asks every minute.
const sameReturn = time.Hour

// asked remembers that p got a new certificate, if it showed an expired one.
func (h *Hub) asked(p peer) {
	if !p.late {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lateAsks[sessionKey{p.wsp, p.brk}] = lateAsk{serial: p.cert.SerialNumber.String(), at: h.cfg.Clock.Now()}
}

// askedLately reports whether this expired certificate got a new one a short time ago, so that its return is in the audit log.
// Another gateway, or one that started since, doesn't know and writes it again.
func (h *Hub) askedLately(p peer) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	a, ok := h.lateAsks[sessionKey{p.wsp, p.brk}]
	return ok && a.serial == p.cert.SerialNumber.String() && h.cfg.Clock.Now().Sub(a.at) < sameReturn
}

// note returns what appends an entry to the workspace's audit log, for the transaction of what it is about.
func (h *Hub) note(ctx context.Context, wsp core.WorkspaceID, event string, fields map[string]any) func(q *store.Queries) error {
	return func(q *store.Queries) error {
		if h.cfg.Audit == nil {
			return nil
		}
		return h.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: event,
			Time: h.cfg.Clock.Now(), Fields: fields})
	}
}

// issue signs a broker's certificate with the workspace's CA, which must still be the one the caller checked. also runs in
// the transaction that records it; optional.
func (h *Hub) issue(ctx context.Context, wsp core.WorkspaceID, by *x509.Certificate, brk core.BrokerID, identityPub []byte, csr []byte,
	also func(q *store.Queries) error) ([]byte, error) {
	c, err := h.trust.sameCA(ctx, wsp, by)
	if err != nil {
		return nil, err
	}
	der, notAfter, err := c.issue(csr, brk, identityPub, h.cfg.Clock.Now(), h.trust.certLife)
	if err != nil {
		return nil, err
	}
	if err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if err := q.BrokerCertificateIssued(ctx, notAfter, string(wsp), string(brk)); err != nil || also == nil {
			return err
		}
		return also(q)
	}); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return der, nil
}

// JoinToken is a parsed "kelso_join_<id>_<secret>".
type JoinToken struct {
	ID     string // "join_<id>"
	Secret string
}

// ParseJoinToken splits a join token kelso_join_<id>_<secret> (api/testvectors/jointoken.json): <id> is alphanumeric,
// the secret is everything after the next underscore, and the join token id is join_<id>.
func ParseJoinToken(s string) (JoinToken, bool) {
	rest, ok := strings.CutPrefix(s, "kelso_join_")
	if !ok || len(s) > 256 {
		return JoinToken{}, false
	}
	id, secret, ok := strings.Cut(rest, "_")
	if !ok || id == "" || secret == "" {
		return JoinToken{}, false
	}
	for _, c := range []byte(id) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return JoinToken{}, false
		}
	}
	return JoinToken{ID: "join_" + id, Secret: secret}, true
}

// SecretHash is how a join token secret is stored.
func SecretHash(secret string) []byte {
	h := sha256.Sum256([]byte("kelso-join-v1\x00" + secret))
	return h[:]
}

// Register enrols a broker with a join token (06 Registration). The first call binds the token to the broker's
// identity key and creates the broker record (pending, or active when the group auto-approves); later calls with
// the same token and key poll until an admin approves; the token is consumed when the broker becomes active and
// receives its certificate and the trust bundle the token committed to. An active broker may join again with a new token
// and its keys: it keeps its id, its group and its approval.
func (s *service) Register(ctx context.Context, req *connect.Request[brokerv1.RegisterRequest]) (*connect.Response[brokerv1.RegisterResult], error) {
	h := s.h
	m := req.Msg
	denied := connect.NewError(connect.CodePermissionDenied, errors.New("join token refused"))
	tok, ok := ParseJoinToken(m.GetJoinToken())
	if !ok || ids.Check(ids.PrefixJoinToken, tok.ID) != nil {
		return nil, denied
	}
	idPub := ed25519.PublicKey(m.GetIdentityPub())
	if m.GetBrowserHost() {
		return h.registerHost(ctx, req, tok)
	}
	if len(idPub) != ed25519.PublicKeySize || len(m.GetSealingPub()) != 32 ||
		!sas.VerifySealingKey(m.GetIdentityPub(), m.GetSealingPub(), m.GetSealingPubSig()) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("identity or sealing key"))
	}
	brk := core.BrokerID(grant.BrokerID(idPub))
	code, err := sas.Derive(m.GetIdentityPub(), m.GetSealingPub(), h.cfg.GID, tok.ID)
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
	if m.GetPool() {
		return h.registerPool(ctx, m, poolRegistration{tok: tok, id: brk, sas: code, home: wsp, from: from, bundle: bundle, bundleHash: bundleHash, ca: ca})
	}
	if isPool, err := h.isPool(ctx, brk); err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("registration failed"))
	} else if isPool { // as in registerPool
		return nil, denied
	}
	if isHost, err := h.isHost(ctx, wsp, brk); err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("registration failed"))
	} else if isHost { // a browser host's key opens no tunnel
		return nil, denied
	}
	now := h.cfg.Clock.Now()
	// The claim decides between registrations of one key as a broker, a pool and a host that run at the same time: the
	// looks above can't, as each writes a table of its own.
	if _, err := h.claimWith(ctx, wsp, tok, brk, store.KeyBroker, string(brk),
		func(q *store.Queries) (bool, error) {
			bs, err := q.BrokerGet(ctx, string(wsp), string(brk))
			return len(bs) != 0, err
		},
		func(t store.BrokerJoinToken) error {
			if t.Kind != tokenBroker || t.GroupID == nil { // a browser host's: Register with browser_host
				return errTokenRefused
			}
			return tokenFits(t, now, bundleHash)
		}); err != nil {
		return nil, err
	}
	var row store.Broker
	var group string
	err = h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		// The order of the locks is the maker's row, for a group that lets brokers in (store.HoldMember), the broker, then
		// the token, as for a browser host.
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
		bs, err := q.BrokerGetForUpdate(ctx, string(wsp), string(brk))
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
		if t.Kind != tokenBroker || t.GroupID == nil { // a browser host's: Register with browser_host
			return denied
		}
		group = *t.GroupID
		if t.UsedByBrokerID != nil && *t.UsedByBrokerID != string(brk) {
			return denied // bound to another registrant
		}
		if t.UsedAt != nil || (t.UsedByBrokerID == nil && !now.Before(t.ExpiresAt)) {
			return denied
		}
		if subtle.ConstantTimeCompare(t.TrustBundleHash, bundleHash) != 1 {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("the gateway keys changed since the token was created; create a new join token"))
		}
		if len(bs) == 1 {
			row = bs[0]
			if row.Status == "revoked" && ownsIdentity(m.GetCsr(), idPub) {
				// The caller holds a valid join token and the identity key: telling it the identity was revoked lets
				// a broker that never joined start again with a new identity (06 Registration).
				return errRevoked
			}
			if subtle.ConstantTimeCompare(row.SealingPub, m.GetSealingPub()) != 1 {
				return denied
			}
			group = row.GroupID
			if row.JoinTokenID == tok.ID {
				return nil
			}
			// Another token than it joined with. A waiting broker stays with the one its approval is for. An active one was
			// approved with these keys: the last answer of its join was lost, or its operator joins it again. Without the
			// CSR, whoever has a token could change the record of a broker whose public keys it knows.
			// A pool's store stays with its enrolment: without that it would be let in without a permit.
			if row.Status != "active" || t.UsedByBrokerID != nil || !ownsIdentity(m.GetCsr(), idPub) || ofPool(row) {
				return denied
			}
			again, err := q.BrokerRejoin(ctx, store.BrokerRejoinParams{JoinTokenID: tok.ID, JoinGid: h.cfg.GID, Sas: code,
				WorkspaceID: string(wsp), ID: string(brk)})
			if err != nil {
				return err
			}
			if len(again) != 1 {
				return denied
			}
			row = again[0]
			if err := q.JoinTokenBind(ctx, string(brk), string(wsp), tok.ID); err != nil {
				return err
			}
			return h.note(ctx, wsp, EventBrokerRejoined, map[string]any{"broker": string(brk), "join_token": tok.ID})(q)
		}
		// A new broker's token is bound to its key already (claimWith).
		gs, err := q.BrokerGroupGet(ctx, string(wsp), group)
		if err != nil || len(gs) != 1 {
			return errors.Join(errors.New("tunnelhub: broker group"), err)
		}
		status := "pending"
		if gs[0].AutoApprove && gs[0].RequiredAssurance == "none" {
			// Such a group lets a broker in on the word of whoever made its token, who must still be a member who may
			// manage brokers. Otherwise it waits for an approval, as in any other group.
			ok, err := store.HoldsNow(ctx, q, string(wsp), t.CreatedBy, store.PermBrokersManage)
			if err != nil {
				return err
			}
			if ok {
				status = "active"
			} else {
				h.cfg.Log.InfoContext(ctx, "a broker waits for an approval: whoever made its join token may no longer manage brokers",
					"workspace", string(wsp), "broker", string(brk), "join_token", tok.ID)
			}
		}
		claims, _ := json.Marshal(hostClaims(m.GetHostClaims()))
		row, err = q.BrokerInsert(ctx, store.BrokerInsertParams{WorkspaceID: string(wsp), ID: string(brk), GroupID: group,
			IdentityPub: m.GetIdentityPub(), SealingPub: m.GetSealingPub(), SealingPubSig: m.GetSealingPubSig(),
			Status: status, Assurance: "none", Version: trim(m.GetVersion(), 64), Sas: code, HostClaims: claims,
			JoinTokenID: tok.ID, JoinGid: h.cfg.GID, RegisteredFrom: peerHost(req.Peer().Addr), Now: now})
		if err != nil {
			return err
		}
		return q.JoinTokenBind(ctx, string(brk), string(wsp), tok.ID)
	})
	if err != nil {
		var ce *connect.Error
		if errors.As(err, &ce) {
			return nil, ce
		}
		h.cfg.Log.ErrorContext(ctx, "broker registration", "err", err)
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("registration failed"))
	}
	res := &brokerv1.RegisterResult{BrokerId: string(brk), Sas: code, Status: brokerv1.RegisterResult_STATUS_PENDING}
	if row.Status == "revoked" {
		return nil, errRevoked
	}
	if row.Status != "active" {
		// The broker asks with its token until somebody approves it, also past the token's expiry. Each time, so that a
		// failure is made good by the next; the sweep leaves a day for that.
		if err := h.cfg.Locators.KeepLocator(ctx, store.LocatorJoinToken, tok.ID, wsp); err != nil {
			h.cfg.Log.WarnContext(ctx, "the locator of a waiting broker's join token still expires", "workspace", string(wsp), "err", err)
		}
		return connect.NewResponse(res), nil
	}
	der, err := h.issue(ctx, wsp, ca, brk, row.IdentityPub, m.GetCsr(), nil)
	if errors.Is(err, errNoCA) {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("the broker CA changed"))
	}
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("csr"))
	}
	if err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		return q.JoinTokenConsume(ctx, now, string(wsp), tok.ID)
	}); err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("registration failed"))
	}
	// Nothing joins with the token any more. A locator that stays only takes a row.
	if err := h.cfg.Locators.DropLocator(ctx, store.LocatorJoinToken, tok.ID, wsp); err != nil {
		h.cfg.Log.WarnContext(ctx, "the locator of a used join token stays", "workspace", string(wsp), "err", err)
	}
	gc, err := groupConfig(group)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, errors.New("group config"))
	}
	res.Status, res.Certificate, res.TrustBundle, res.GroupConfig = brokerv1.RegisterResult_STATUS_ACTIVE, der, bundle, gc
	res.Approvers = h.approvers(ctx, wsp) // 26: the owners' passkeys, which kelso-broker join pins
	return connect.NewResponse(res), nil
}

func groupConfig(group string) ([]byte, error) {
	return dcbor.Marshal(map[string]any{"v": 1, "group": group})
}

// The audit events of a broker that comes back.
const (
	// EventBrokerRenewedLate: a broker renewed its certificate after it had expired (broker, expired_at). It is how an old
	// copy of a broker's folder would come back too.
	EventBrokerRenewedLate = "broker.renewed_after_expiry"
	// EventBrokerRejoined: an active broker joined again with a new token (broker, join_token).
	EventBrokerRejoined = "broker.rejoined"
)

// RevokedMessage is the refusal of a revoked broker identity (the broker's tunnel.RevokedMessage).
const RevokedMessage = "broker revoked"

var errRevoked = connect.NewError(connect.CodePermissionDenied, errors.New(RevokedMessage))

// ownsIdentity reports whether csr is signed by the identity key, proving the caller holds it.
func ownsIdentity(csrDER []byte, idPub ed25519.PublicKey) bool {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil {
		return false
	}
	pub, ok := csr.PublicKey.(ed25519.PublicKey)
	return ok && pub.Equal(idPub)
}

// peerHost is the IP address of a connection's peer ("" when it isn't one).
func peerHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	return a.Unmap().String()
}

func hostClaims(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if len(out) == 16 {
			break
		}
		out[trim(k, 64)] = trim(v, 256)
	}
	return out
}

// MaxJoinTokenTTL bounds a join token's life (06 Registration: single-use, at most 1 h).
const MaxJoinTokenTTL = time.Hour

// IssuedJoinToken is a new join token: the secret string is shown once and never stored.
type IssuedJoinToken struct {
	Token           string
	ID              string // join_<id>: an input of the SAS
	Group           string
	ExpiresAt       time.Time
	TrustBundleHash []byte
}

// NewJoinToken creates a single-use join token for a broker group of the workspace, committing to its current trust bundle.
// may, when not nil, runs first in the same transaction: an error from it refuses the token.
func (h *Hub) NewJoinToken(ctx context.Context, wsp core.WorkspaceID, group string, by core.PrincipalID, ttl time.Duration,
	may func(*store.Queries) error) (IssuedJoinToken, error) {
	if ttl <= 0 || ttl > MaxJoinTokenTTL {
		ttl = MaxJoinTokenTTL
	}
	_, bundleHash, err := h.TrustBundle(ctx, wsp)
	if err != nil {
		return IssuedJoinToken{}, err
	}
	now := h.cfg.Clock.Now()
	out, secretHash := newJoinToken(now.Add(ttl), bundleHash)
	id := out.ID
	err = h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if may != nil {
			if err := may(q); err != nil {
				return err
			}
		}
		gs, err := q.BrokerGroupGet(ctx, string(wsp), group)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if len(gs) != 1 {
			return kelso.New(problem.NotFound, "broker group")
		}
		out.Group = gs[0].ID
		if err := q.JoinTokenInsert(ctx, store.JoinTokenInsertParams{WorkspaceID: string(wsp), ID: id,
			GroupID: &gs[0].ID, SecretHash: secretHash, TrustBundleHash: bundleHash, CreatedBy: string(by),
			ExpiresAt: out.ExpiresAt, Now: now}); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		return nil
	})
	if err != nil {
		return IssuedJoinToken{}, err
	}
	if err := h.cfg.Locators.AddLocator(ctx, store.LocatorJoinToken, id, wsp, &out.ExpiresAt); err != nil {
		return IssuedJoinToken{}, kelso.Wrap(problem.Internal, err, "")
	}
	return out, nil
}

// newJoinToken makes a token and the hash that is stored of its secret.
func newJoinToken(expires time.Time, bundleHash []byte) (tok IssuedJoinToken, secretHash []byte) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret) // crypto/rand.Read never fails (Go 1.24+)
	sec := hex.EncodeToString(secret)
	id := ids.New(ids.PrefixJoinToken)
	return IssuedJoinToken{Token: "kelso_join_" + strings.TrimPrefix(id, "join_") + "_" + sec, ID: id, ExpiresAt: expires,
		TrustBundleHash: bundleHash}, SecretHash(sec)
}

// locateJoinTokens adds the locators of wsp's join tokens from before tokens had them. Without one, a broker that waited
// for its approval while the gateway was updated would be refused for good: its record is bound to its token, so a new
// token doesn't help it.
func (h *Hub) locateJoinTokens(ctx context.Context, wsp core.WorkspaceID) error {
	var toks []store.JoinTokensInUseRow
	if err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var err error
		toks, err = q.JoinTokensInUse(ctx, string(wsp), h.cfg.Clock.Now())
		return err
	}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	for _, t := range toks {
		_, err := h.cfg.Locators.Locate(ctx, store.LocatorJoinToken, t.ID)
		if errors.Is(err, store.ErrNoLocator) {
			expires := &t.ExpiresAt
			if t.UsedByBrokerID != nil {
				expires = nil // its broker waits for the approval, however long that takes
			}
			err = locate(ctx, h.cfg.Locators, store.LocatorJoinToken, t.ID, wsp, expires)
		}
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
	}
	return nil
}

func serviceQuestionWelcome(cfg Config, offered uint32) (uint32, uint32) {
	if cfg.ServiceQuestions != 1 || offered != 1 {
		return 0, 0
	}
	retention := cfg.ServiceQuestionRetention
	if retention == 0 {
		retention = 24 * time.Hour
	}
	if retention < time.Second || retention > 365*24*time.Hour {
		return 0, 0
	}
	return 1, uint32(retention / time.Second)
}
