package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/pkg/gatewaydial"
)

// renewCheck is how often the worker looks by the wall clock whether its certificate is due (38 Enrolment: from 12 hours
// before its end, like a broker's); it looks before each Connect too. A timer for the whole wait would stand still while
// the machine sleeps. renewQuiet is the pause after a renewal whose certificate is due again at once: this machine's clock
// is then hours off, and asking again changes nothing. renewTime bounds one renewal.
var (
	renewCheck = time.Minute
	renewQuiet = time.Hour
	renewTime  = time.Minute
	// caAfter is how long the gateway refuses the certificate before the worker says to enrol again: a gateway whose
	// database is away ends the handshake the same way, and that heals by itself.
	caAfter = 5 * time.Minute
)

// What the worker says, once, when the gateway refuses it until a person acts.
const (
	saidWithdrawn = "a person withdrew this worker at the gateway, so it gets no work; its profiles stay on this machine. Taking it back isn't built yet: only removing it here is"
	saidGone      = "the gateway says this worker doesn't come back, so it gets no work ever again; its profiles can only be deleted on this machine"
	saidCA        = "the gateway refuses this worker's certificate, as when the workspace's CA was replaced: enrol it again with a new join token; its key, its memory and its profiles stay"
	saidClock     = "the certificate the gateway just renewed is due again at once by this machine's clock, so this machine's clock seems wrong, fast by hours or slow by minutes, or the gateway's was ahead when it signed: it is renewed again in an hour"
)

// link is what the worker needs to reach its gateway: the enrolment, its key and certificate, and an HTTP client whose
// every connection checks the gateway's identity before anything is sent.
type link struct {
	state     string
	log       *slog.Logger
	key       ed25519.PrivateKey
	certs     *gatewaydial.Certificates
	transport *gatewaydial.Transport
	client    *http.Client
	origin    string

	mu       sync.Mutex
	enrolled enrolled        // rewritten when the gateway's identity moves on
	said     map[string]bool // what was said once
	refused  time.Time       // since when the gateway refuses the certificate; zero: it doesn't

	renewing  sync.Mutex // one renewal at a time; guards quiet and lastError
	quiet     time.Time
	lastError string
}

// openLink reads the enrolment from the state folder.
func openLink(state string, l limits, log *slog.Logger) (*link, error) {
	b, err := os.ReadFile(filepath.Join(state, gatewayFile)) //nolint:gosec // the worker's own folder
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("this worker isn't enrolled: run kelso-browserd -enrol with a join token")
	}
	if err != nil {
		return nil, err
	}
	var e enrolled
	if err := json.Unmarshal(b, &e); err != nil || e.V != 1 {
		return nil, fmt.Errorf("%s can't be read", gatewayFile)
	}
	gid, err := b64.DecodeString(e.GatewayIdentity)
	if err != nil || len(gid) != 32 {
		return nil, fmt.Errorf("%s: the gateway identity", gatewayFile)
	}
	ca, err := b64.DecodeString(e.WorkspaceCA)
	if err != nil || len(ca) == 0 {
		return nil, fmt.Errorf("%s: the workspace's CA", gatewayFile)
	}
	key, err := identity(state, false)
	if err != nil {
		return nil, err
	}
	pemBytes, err := os.ReadFile(filepath.Join(state, certFile)) //nolint:gosec // the worker's own folder
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s is missing: enrol this worker again with a new join token; its key, its memory and its profiles stay", certFile)
	}
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s holds no certificate", certFile)
	}
	certs, err := gatewaydial.NewCertificates(pairWith(key), block.Bytes, ca, func(der []byte) error {
		return replace(filepath.Join(state, certFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", certFile, err)
	}
	roots, err := gatewayRoots(state)
	if err != nil {
		return nil, err
	}
	k := &link{state: state, log: log, key: key, certs: certs, enrolled: e, said: map[string]bool{}}
	gw := &gatewaydial.Gateway{URL: e.Gateway, GID: gid, RootCAs: roots, BindingOnly: e.BindingOnly, Certificate: certs.Current,
		HTTP2: receiving(l), Proxy: http.ProxyFromEnvironment, OnRotated: k.rotated}
	if k.origin, err = gw.Origin(); err != nil {
		return nil, err
	}
	k.transport = &gatewaydial.Transport{Gateway: gw}
	k.client = &http.Client{Transport: k.transport}
	return k, nil
}

// pairWith pairs a certificate the gateway issued with the key, once it is for this key.
func pairWith(key ed25519.PrivateKey) func([]byte) (*tls.Certificate, error) {
	return func(der []byte) (*tls.Certificate, error) { return certificate(der, key) }
}

// rotated writes down the gateway's new identity, so that the next start needn't check the whole chain again.
func (k *link) rotated(gid []byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.enrolled.GatewayIdentity = b64.EncodeToString(gid)
	b, err := json.Marshal(k.enrolled)
	if err == nil {
		err = replace(filepath.Join(k.state, gatewayFile), b)
	}
	if err != nil {
		k.log.Warn("the gateway's new identity isn't written down; the next start checks its way there again", "error", err)
	}
}

// linkClient is the Link to the gateway. Each Connect renews the certificate first when it is due, and a refusal that
// only a person can undo is said once.
func (k *link) linkClient() browserhostv1connect.LinkClient {
	return renewingLink{browserhostv1connect.NewLinkClient(k.client, k.origin, connect.WithInterceptors(refusals{k})), k}
}

type renewingLink struct {
	browserhostv1connect.LinkClient
	k *link
}

func (r renewingLink) Connect(ctx context.Context) *connect.BidiStreamForClient[v1.HostFrame, v1.GatewayFrame] {
	r.k.renewIfDue(ctx)
	return r.LinkClient.Connect(ctx)
}

// renew looks every renewCheck until ctx ends whether the certificate is due, also when it has ended long ago, as the
// gateway renews that too.
func (k *link) renew(ctx context.Context) {
	t := time.NewTicker(renewCheck)
	defer t.Stop()
	for {
		k.renewIfDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// renewIfDue renews the certificate when it is due. After a renewal the next request goes over a new connection, as only
// a new handshake shows the new certificate; the connection of now stays for the streams on it.
func (k *link) renewIfDue(ctx context.Context) {
	k.renewing.Lock()
	defer k.renewing.Unlock()
	if !k.certs.Due() || time.Now().Before(k.quiet) {
		return
	}
	err := k.renewOnce(ctx)
	switch {
	case err != nil && ctx.Err() != nil:
		return
	case err != nil:
		// Each new error once: the same one every minute says nothing new.
		if kind := errorKind(err); kind != k.lastError {
			k.log.Warn("the certificate isn't renewed yet", "error", err)
			k.lastError = kind
		}
		return
	}
	k.lastError = ""
	k.transport.Fresh()
	k.log.Info("the certificate is renewed", "until", k.certs.NotAfter())
	if k.certs.Due() {
		k.quiet = time.Now().Add(renewQuiet)
		k.say(saidClock)
	}
}

func (k *link) renewOnce(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, renewTime)
	defer cancel()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: keyID(k.key)}}, k.key)
	if err != nil {
		return err
	}
	res, err := k.linkClient().RenewCertificate(ctx, connect.NewRequest(&v1.RenewCertificateRequest{Csr: csr}))
	if err != nil {
		return err
	}
	return k.certs.Accept(res.Msg.GetCertificate())
}

// say logs a sentence once.
func (k *link) say(sentence string) {
	k.mu.Lock()
	said := k.said[sentence]
	k.said[sentence] = true
	k.mu.Unlock()
	if !said {
		k.log.Error(sentence)
	}
}

// heard says what a refusal of the gateway means for the worker, once, when only a person can undo it. A renewal takes
// an expired certificate too, so its "unauthenticated" means the CA.
func (k *link) heard(err error, renewal bool) {
	switch {
	case err == nil:
	case connect.CodeOf(err) == connect.CodePermissionDenied && refusal(err) == hostWithdrawn:
		k.say(saidWithdrawn)
	case connect.CodeOf(err) == connect.CodePermissionDenied && refusal(err) == hostGone:
		k.say(saidGone)
	case errors.Is(err, gatewaydial.ErrCertificateRefused) || renewal && connect.CodeOf(err) == connect.CodeUnauthenticated:
		k.certificateRefused()
	}
}

// certificateRefused says to enrol again once the gateway has refused the certificate for caAfter.
func (k *link) certificateRefused() {
	k.mu.Lock()
	if k.refused.IsZero() {
		k.refused = time.Now()
	}
	long := time.Since(k.refused) >= caAfter
	k.mu.Unlock()
	if long {
		k.say(saidCA)
	}
}

// connected forgets a refusal of the certificate: the gateway took it, on a Connect or a renewal.
func (k *link) connected() {
	k.mu.Lock()
	k.refused = time.Time{}
	delete(k.said, saidCA)
	k.mu.Unlock()
}

// The gateway's texts of the two refusals (tunnelhub.HostWithdrawnMessage and HostGoneMessage).
const (
	hostWithdrawn = "browser host withdrawn"
	hostGone      = "browser host gone for good"
)

// refusals hands every error of the Link to heard.
type refusals struct{ k *link }

func (r refusals) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		res, err := next(ctx, req)
		if err == nil {
			r.k.connected() // a renewal proves the CA right, also while a Connect is refused for another reason
		}
		r.k.heard(err, true) // the Link's only unary call is RenewCertificate
		return res, err
	}
}

func (r refusals) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return func(ctx context.Context, s connect.Spec) connect.StreamingClientConn {
		return &heardConn{StreamingClientConn: next(ctx, s), k: r.k, connect: s.Procedure == browserhostv1connect.LinkConnectProcedure}
	}
}

func (refusals) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}

type heardConn struct {
	connect.StreamingClientConn
	k       *link
	connect bool        // the Connect, whose first answer says that the gateway let the worker in
	first   atomic.Bool // that answer came
}

func (c *heardConn) Send(m any) error {
	err := c.StreamingClientConn.Send(m)
	c.k.heard(err, false)
	return err
}

// Receive forgets a refusal only at the first frame of a Connect, the gateway's Settings. Each later one would start the
// time of a refusal anew: the answers to the renewals of running browsers come more often than caAfter.
func (c *heardConn) Receive(m any) error {
	err := c.StreamingClientConn.Receive(m)
	if err == nil && c.connect && !c.first.Swap(true) {
		c.k.connected()
	}
	c.k.heard(err, false)
	return err
}
