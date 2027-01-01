// Package mail is the broker's mail transport (ADR-0060; 32 The broker's mail transport): it runs one verb of
// pkg/mailwire that passed steps 1–9 against the connection's IMAP or submission server, through
// github.com/emersion/go-imap/v2 and github.com/emersion/go-smtp, and runs the mail identity probe.
//
//   - Step 10: the server is the slot's imap:// or submission:// fence entry of the connection record (never anything
//     the request names); every connection goes through the netguard dialer (resolve, check, connect to the checked
//     address; private addresses only for a host the local operator allowed).
//   - TLS always: TLS 1.2 or later; implicit TLS, or STARTTLS as a required upgrade (a server that refuses it fails
//     with tls_required; the client asks for the capabilities again after it). With the config tls_pin the leaf's
//     SPKI hash must equal it and the system roots are not consulted (tls_pin_mismatch otherwise).
//   - Step 11: the broker builds every command from the validated arguments with the libraries' typed API. Reads
//     open the folder with EXAMINE and fetch with BODY.PEEK; a verb that names a UIDVALIDITY runs only while the folder
//     still has it; expunges are UID EXPUNGE of the named UIDs, and a server without UIDPLUS gets none (unsupported).
//   - Sessions: authenticated IMAP sessions are pooled per connection and slot, at most max_sessions (config,
//     default 4); a session that failed is closed, never reused. SMTP sessions live for one submission.
//
// Errors are *verify.OutboundError with the refusal code and whether a command may have reached the server. Their
// causes never carry the password, the arguments or the server's text.
package mail

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"log/slog"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-sasl"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// Connection settings the transport reads (32 Settings), with manifest defaults (manifest.ConfigValue).
const (
	ConfigIMAPTLS     = "imap_tls"
	ConfigSMTPTLS     = "smtp_tls"
	ConfigPin         = "tls_pin"
	ConfigMaxSessions = "max_sessions"
	// ConfigConnectTimeout and ConfigSignInTimeout are the connection's own connect and probe bounds, in whole
	// seconds from 1 up (Config.ConnectTimeout and Config.ProbeTimeout are the defaults when it has none).
	ConfigConnectTimeout = "connect_timeout"
	ConfigSignInTimeout  = "sign_in_timeout"
	TLSImplicit          = "implicit"
	TLSStartTLS          = "starttls"
	// DefaultMaxSessions is the session bound when neither the connection nor the manifest says.
	DefaultMaxSessions = 4
)

// Refusal codes of the mail transport (beyond grant's).
const (
	RefusalTLSRequired      = "tls_required"
	RefusalTLSPinMismatch   = "tls_pin_mismatch"
	RefusalSenderNotAllowed = "sender_not_allowed"
	RefusalAuthFailed       = "auth_failed"
)

// Session lifetimes: an idle session older than idleCheck answers a NOOP before it is used again; one idle longer
// than idleMax is closed instead.
const (
	idleCheck = time.Minute
	idleMax   = 10 * time.Minute
)

// Config configures New.
type Config struct {
	// Dialer is the SSRF guard every connection goes through. Required.
	Dialer *netguard.Dialer
	// Admission is the current per-origin policy for managed staged passwords. Ordinary credentials keep Dialer.
	Admission func(origin string) ServerAdmission
	// RootCAs verifies server certificates when the connection pins none; nil uses the system roots.
	RootCAs *x509.CertPool
	// Credentials returns a slot's credential. Required.
	Credentials func(ctx context.Context, con, slot string) (store.Credential, error)
	// Now is the clock for session ages. Default time.Now.
	Now func() time.Time
	// Log receives warnings without secrets or content. Default slog.Default().
	Log *slog.Logger
	// Hostname is the name the broker announces in SMTP EHLO. Default "localhost".
	Hostname string
	// ConnectTimeout bounds one TCP connect to a server, every address of its host together, when neither the
	// connection nor its manifest gives connect_timeout (a manifest before 1.2.0) or the value isn't one. Default
	// DefaultConnectTimeout.
	ConnectTimeout time.Duration
	// Store keeps the owner's decisions on held intake mail (held.go); nil keeps none (the owner verbs fail).
	Store *store.Store
	// ProbeTimeout bounds the identity probe's sign-in at one server, connect included, when neither the connection
	// nor its manifest gives sign_in_timeout or the value isn't one. Default DefaultProbeTimeout.
	ProbeTimeout time.Duration
	// MaxAnswer is the most a server's answer to one command may hold in memory, body sections aside (answer.go):
	// read as it is now. Default DefaultMaxAnswer.
	MaxAnswer func() int64
	// MaxNesting is how deep the body structures of an answer may nest. Default DefaultMaxNesting.
	MaxNesting int
	// MaxReply is the most a submission server's reply to one command may take, in bytes. Default DefaultMaxReply.
	MaxReply int64
}

// DefaultMaxAnswer, DefaultMaxNesting and DefaultMaxReply are the defaults of the broker's settings for what a mail
// server's answer may make it hold (32 Response size). What the libraries keep of an answer is up to thirty times its
// size on the wire. A search of a million messages takes about 8 MiB; real mail nests a few levels; a reply is a few
// lines of 512 octets (RFC 5321 4.5.3.1.5), and reading one costs time with the square of its length.
const (
	DefaultMaxAnswer  = 8 << 20
	DefaultMaxNesting = 100
	DefaultMaxReply   = 64 << 10
)

// DefaultConnectTimeout and DefaultProbeTimeout are the defaults of the connection settings connect_timeout and
// sign_in_timeout (32 Settings). They keep a probe of a server the broker can't reach (a port the host's network
// drops, which never answers the SYN) inside what its callers wait: the IMAP and the submission server each take at
// most DefaultProbeTimeout, 24 s for both, inside the gateway's 30 s for a credential put (25 s by default for a
// check) and the control socket's minute, so the answer is endpoint_unreachable, naming the server, not the caller's
// timeout. A kernel's own connect timeout is about two minutes per address; a reachable server answers a SYN in well
// under a second, and 8 s covers the kernel's SYN retries at 1 s and 3 s.
const (
	DefaultConnectTimeout = 8 * time.Second
	DefaultProbeTimeout   = 12 * time.Second
)

// Transport runs mail verbs and the mail probe. It is safe for concurrent use.
type Transport struct {
	c Config
	// permits decides whether a credential may be used (SetPermit).
	permits atomic.Pointer[Permit]

	mu    sync.Mutex
	pools map[string]*pool // by connection and slot
}

// New returns a Transport.
func New(c Config) (*Transport, error) {
	if c.Dialer == nil || c.Credentials == nil {
		return nil, errors.New("mail: dialer and credentials are required")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
	if c.Hostname == "" {
		c.Hostname = "localhost"
	}
	if c.ConnectTimeout <= 0 {
		c.ConnectTimeout = DefaultConnectTimeout
	}
	if c.ProbeTimeout <= 0 {
		c.ProbeTimeout = DefaultProbeTimeout
	}
	if c.MaxAnswer == nil {
		c.MaxAnswer = func() int64 { return DefaultMaxAnswer }
	}
	if c.MaxNesting <= 0 {
		c.MaxNesting = DefaultMaxNesting
	}
	if c.MaxReply <= 0 {
		c.MaxReply = DefaultMaxReply
	}
	return &Transport{c: c, pools: map[string]*pool{}}, nil
}

func fail(code string, sent bool, cause string) *verify.OutboundError {
	return &verify.OutboundError{Code: code, Sent: sent, Err: errors.New(cause)}
}

// endpoint is a resolved server: the fence entry, the TLS mode, the pin and the connection's own bounds.
type endpoint struct {
	scheme  string
	host    string
	port    uint16
	tls     string
	pin     []byte        // SHA-256 of the leaf's SubjectPublicKeyInfo, or nil
	connect time.Duration // connect_timeout; 0: the transport's default
	signIn  time.Duration // sign_in_timeout; 0: the transport's default
}

func (e endpoint) addr() string { return net.JoinHostPort(e.host, strconv.Itoa(int(e.port))) }

// target is the endpoint as the fence names it: submission://smtp.example.com:465.
func (e endpoint) target() string { return e.scheme + "://" + e.addr() }

// server is the endpoint as a stored credential names its servers.
func (e endpoint) server() string {
	return brokerlocal.FenceEntry{Scheme: e.scheme, Host: e.host, Port: &e.port}.Server()
}

// ParsePin parses a tls_pin value: "sha256/" and the base64 of a 32-byte SHA-256.
func ParsePin(v string) ([]byte, error) {
	b64, ok := strings.CutPrefix(v, "sha256/")
	if !ok {
		return nil, errors.New("mail: a pin is sha256/<base64>")
	}
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != sha256.Size {
		return nil, errors.New("mail: a pin is sha256/<base64 of 32 bytes>")
	}
	return b, nil
}

// Pin returns the tls_pin value of a certificate: its SPKI hash.
func Pin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256/" + base64.StdEncoding.EncodeToString(sum[:])
}

// endpointOf resolves the server for verb from the record's fence and config (step 10): the slot's imap:// entry, or
// its submission:// entry for smtp.submit.
func endpointOf(m *manifest.Manifest, rec brokerlocal.ConnectionRecord, slot, verb string) (endpoint, error) {
	e, ok := manifest.MailEndpoint(rec, slot, verb)
	if !ok {
		return endpoint{}, fail(grant.RefusalFenceViolation, false, "no mail fence entry for the verb")
	}
	modeKey := ConfigIMAPTLS
	if e.Scheme == brokerlocal.SchemeSubmission {
		modeKey = ConfigSMTPTLS
	}
	mode, _ := manifest.ConfigValue(*m, rec.Config, modeKey)
	if mode == "" {
		mode = TLSImplicit
	}
	if mode != TLSImplicit && mode != TLSStartTLS {
		return endpoint{}, fail(RefusalTLSRequired, false, "unknown TLS mode")
	}
	ep := endpoint{scheme: e.Scheme, host: e.Host, port: *e.Port, tls: mode,
		connect: seconds(m, rec, ConfigConnectTimeout), signIn: seconds(m, rec, ConfigSignInTimeout)}
	if v, ok := manifest.ConfigValue(*m, rec.Config, ConfigPin); ok {
		pin, err := ParsePin(v)
		if err != nil {
			return endpoint{}, fail(RefusalTLSPinMismatch, false, "invalid pin")
		}
		ep.pin = pin
	}
	return ep, nil
}

// seconds reads a bound of the connection in whole seconds from 1 up (one too large for a Duration reads as the
// largest); 0, the transport's default, for a value that is none. Like max_sessions, a value the gateway would
// have refused (a record written past it) falls back to the default rather than refusing the verb.
func seconds(m *manifest.Manifest, rec brokerlocal.ConnectionRecord, key string) time.Duration {
	v, ok := manifest.ConfigValue(*m, rec.Config, key)
	if !ok {
		return 0
	}
	n, err := strconv.ParseInt(v, 10, 64)
	switch {
	case err == nil && n >= 1 && n <= math.MaxInt64/int64(time.Second):
		return time.Duration(n) * time.Second
	case err == nil && n >= 1, errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(v, "-"):
		return math.MaxInt64
	}
	return 0
}

// connectTimeout and signInTimeout are the endpoint's bounds: the connection's own, else the transport's.
func (t *Transport) connectTimeout(ep endpoint) time.Duration {
	if ep.connect > 0 {
		return ep.connect
	}
	return t.c.ConnectTimeout
}

func (t *Transport) signInTimeout(ep endpoint) time.Duration {
	if ep.signIn > 0 {
		return ep.signIn
	}
	return t.c.ProbeTimeout
}

// errPin marks a handshake refused by the pin.
var errPin = errors.New("mail: certificate does not match the pin")

// tlsConfig is the client TLS configuration for an endpoint: TLS 1.2 or later; the pin instead of the roots when
// set, else the roots and the host name.
func (t *Transport) tlsConfig(ep endpoint, alpn string) *tls.Config {
	c := &tls.Config{ServerName: ep.host, MinVersion: tls.VersionTLS12, RootCAs: t.c.RootCAs}
	if alpn != "" {
		c.NextProtos = []string{alpn}
	}
	if ep.pin != nil {
		pin := ep.pin
		// The pin replaces chain and name verification (a Bridge or home server with its own certificate):
		// VerifyConnection checks the leaf's key against it, so InsecureSkipVerify skips only the roots.
		c.InsecureSkipVerify = true
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errPin
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
				return errPin
			}
			return nil
		}
	}
	return c
}

// dial connects to an endpoint through the SSRF guard, within the connect timeout. A server it can't reach is
// refused endpoint_unreachable before any byte of the verb left (Sent false): its cause is a *state.Unreachable
// naming the endpoint and how, which the probe reports and a verb's refusal carries as its detail. Neither names the
// login or the password.
func (t *Transport) dial(ctx context.Context, ep endpoint) (net.Conn, error) {
	if input, ok := ctx.Value(inputProbeKey{}).(*inputProbe); ok {
		if t.c.Admission == nil {
			return nil, fail(grant.RefusalSSRFBlocked, false, "server admission unavailable")
		}
		d := t.c.Admission(ep.target())
		dctx, cancel := context.WithTimeout(ctx, t.connectTimeout(ep))
		defer cancel()
		conn, err := d.DialContext(dctx, "tcp", ep.addr())
		if err != nil {
			if !input.staged {
				code := grant.RefusalEndpointUnreachable
				if state.Code(err) == "destination_not_admitted" {
					code = grant.RefusalSSRFBlocked
				}
				return nil, fail(code, false, "server admission refused")
			}
			failure := &state.ProbeFailure{Code: "server_unreachable", Class: "unavailable", Sent: input.sent.Load()}
			if state.Code(err) == "destination_not_admitted" {
				failure.Code, failure.Class = "destination_not_admitted", "configuration"
			}
			return nil, failure
		}
		if guard, ok := conn.(interface{ CheckAdmission() error }); ok {
			input.admission = guard.CheckAdmission
		} else {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, fail(grant.RefusalSSRFBlocked, false, "server admission unavailable")
		}
		return conn, nil
	}
	unreachable := func(cause string) error {
		u := &state.Unreachable{Target: ep.target(), Cause: cause}
		return &verify.OutboundError{Code: grant.RefusalEndpointUnreachable, Err: u, Detail: u.Error() + state.UnreachableHint}
	}
	if _, err := t.c.Dialer.Check(ctx, ep.host); err != nil {
		if errors.Is(err, netguard.ErrBlocked) {
			return nil, fail(grant.RefusalSSRFBlocked, false, "address blocked")
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, unreachable("the host name doesn't resolve")
		}
		if ctx.Err() != nil {
			return nil, unreachable("no answer before the request's deadline")
		}
		return nil, unreachable("the host name could not be looked up")
	}
	connect := t.connectTimeout(ep)
	dctx, cancel := context.WithTimeout(ctx, connect)
	defer cancel()
	conn, err := t.c.Dialer.DialContext(dctx, "tcp", ep.addr())
	if err != nil {
		switch {
		case errors.Is(err, netguard.ErrBlocked):
			return nil, fail(grant.RefusalSSRFBlocked, false, "address blocked")
		case ctx.Err() != nil:
			return nil, unreachable("no answer before the request's deadline")
		case dctx.Err() != nil, isTimeout(err):
			return nil, unreachable("connect timeout (no answer in " + connect.String() + ")")
		case errors.Is(err, syscall.ECONNREFUSED):
			return nil, unreachable("connection refused")
		case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
			return nil, unreachable("no route to the host")
		}
		return nil, unreachable("connect failed")
	}
	return conn, nil
}

// isTimeout reports whether err is a network timeout.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// tlsError maps a TLS failure to its refusal: the pin, else tls_required (a certificate that doesn't verify, a
// server without TLS on that port).
func tlsError(err error) error {
	if errors.Is(err, errPin) {
		return fail(RefusalTLSPinMismatch, false, "certificate does not match the pin")
	}
	return fail(RefusalTLSRequired, false, "TLS handshake failed")
}

// Permit decides whether a credential may be used by any of whom, for an operation with these scopes (state.State.Permit).
type Permit func(c store.Credential, whom []string, use appuse.Use) error

// SetPermit installs who decides about the use of credentials: the state is built after the transport, which it probes with.
// Without one every verb is refused; a probe needs none.
func (t *Transport) SetPermit(p Permit) { t.permits.Store(&p) }

// credential reads the slot's password and the login, for a use by any of whom (grant.Action.Consumer). The secret is the password: an account password, an app
// password or a Bridge password (32 Credentials and sign-in).
func (t *Transport) credential(ctx context.Context, m *manifest.Manifest, rec brokerlocal.ConnectionRecord, slot string, ep endpoint, whom []string) (string, store.Credential, error) {
	login, ok := manifest.ConfigValue(*m, rec.Config, mailwire.ConfigLogin)
	if !ok {
		return "", store.Credential{}, fail(grant.RefusalCredentialMissing, false, "no login")
	}
	cred, err := t.c.Credentials(ctx, rec.ID, slot)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", store.Credential{}, fail(grant.RefusalCredentialMissing, false, "no credential in the slot")
		}
		return "", store.Credential{}, fail(grant.RefusalUpstreamError, false, "no usable credential in the slot")
	}
	if cred.Kind != store.KindToken || cred.Secret.Empty() {
		cred.Secret.Clear()
		return "", store.Credential{}, fail(grant.RefusalUpstreamError, false, "the slot holds no password")
	}
	if err := state.CheckServers(*m, rec, cred.Meta()); err != nil {
		cred.Secret.Clear()
		return "", store.Credential{}, movedPassword(err)
	}
	err = errors.New("mail: nobody decides about the use of credentials")
	if p := t.permits.Load(); p != nil {
		err = (*p)(cred, whom, appuse.UseFor(false, nil))
	}
	if err != nil {
		cred.Secret.Clear()
		return "", store.Credential{}, verify.NotPermitted(err)
	}
	if stagedPassword(cred) {
		if err := t.checkAdmission(ctx, ep); err != nil {
			cred.Secret.Clear()
			return "", store.Credential{}, verify.NotPermitted(err)
		}
	}
	return login, cred, nil
}

// movedPassword is the refusal of a password entered for another server. Nothing was sent.
func movedPassword(err error) error {
	return &verify.OutboundError{Code: grant.RefusalCredentialMoved, Err: err, Detail: err.Error()}
}

// session is one authenticated IMAP session.
type session struct {
	c    *client
	last time.Time
}

// openIMAP connects, secures and authenticates one IMAP session.
func (t *Transport) openIMAP(ctx context.Context, ep endpoint, login string, cred store.Credential) (*client, error) {
	return t.openIMAPWith(ctx, ep, login, cred, nil)
}

// openIMAPWith is openIMAP with a handler of the server's unilateral data (an IDLE session's EXISTS).
func (t *Transport) openIMAPWith(ctx context.Context, ep endpoint, login string, cred store.Credential,
	h *imapclient.UnilateralDataHandler) (*client, error) {
	ctx = admissionContext(ctx, cred)
	password, err := cred.SecretFor(ep.server())
	if err != nil {
		return nil, movedPassword(err)
	}
	conn, err := t.dial(ctx, ep)
	if err != nil {
		return nil, err
	}
	c := &client{answer: &meter{limit: t.c.MaxAnswer}}
	if input, ok := ctx.Value(inputProbeKey{}).(*inputProbe); ok {
		c.admission = input.admission
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var secured net.Conn
	if ep.tls == TLSStartTLS {
		secured, err = startTLS(ctx, conn, t.tlsConfig(ep, ""))
	} else {
		tc := tls.Client(conn, t.tlsConfig(ep, "imap"))
		secured, err = tc, tc.HandshakeContext(ctx)
	}
	if err != nil {
		_ = conn.Close()
		return nil, tlsError(err)
	}
	c.Client = imapclient.New(&nestedConn{meteredConn: meteredConn{secured, c.answer}, max: t.c.MaxNesting},
		&imapclient.Options{UnilateralDataHandler: h})
	if err := c.WaitGreeting(); err != nil {
		_ = c.Close()
		return nil, c.answer.refusal(fail(grant.RefusalUpstreamError, false, "no greeting"), false)
	}
	if c.State() == imap.ConnStateAuthenticated {
		// PREAUTH: the server authenticated the connection by other means; the credential was not checked.
		_ = c.Close()
		return nil, fail(RefusalAuthFailed, false, "the server sent PREAUTH")
	}
	if err := t.admitAuth(ctx, ep); err != nil {
		_ = c.Close()
		return nil, err
	}
	caps := c.Caps()
	pw := string(password)
	switch {
	case caps.Has(imap.AuthCap(sasl.Plain)):
		markInputSent(ctx)
		err = c.Authenticate(sasl.NewPlainClient("", login, pw))
	case caps.Has(imap.CapLoginDisabled):
		err = errors.New("no usable authentication")
	default:
		markInputSent(ctx)
		err = c.Login(login, pw).Wait()
	}
	if err != nil {
		_ = c.Close()
		return nil, c.answer.refusal(fail(RefusalAuthFailed, false, "authentication failed"), false)
	}
	return c, nil
}

// pool holds the idle sessions of one connection and slot, and a semaphore of max_sessions tokens. IDLE sessions
// (idle.go) hold tokens too, at most max_sessions - 1 of them, so a verb always has a session to wait for.
type pool struct {
	key    string // what the sessions were opened with: server, TLS, pin, login, credential version, size
	sem    chan struct{}
	mu     sync.Mutex
	idle   []*session
	idlers int // tokens IDLE sessions hold
	// retired is closed when another pool replaces this one (poolFor) or the transport closes: an IDLE session
	// opened with it ends at once rather than hold a session the new pool's max_sessions doesn't count.
	retired chan struct{}
}

// retire tells p's IDLE sessions to end. Called once, under Transport.mu, as p leaves Transport.pools.
func (p *pool) retire() { close(p.retired) }

// tryIdle takes a token for an IDLE session without waiting: only while every IDLE session together leaves one
// token to the verbs, and only when one is free now.
func (p *pool) tryIdle() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.idlers >= cap(p.sem)-1 {
		return false
	}
	select {
	case p.sem <- struct{}{}:
		p.idlers++
		return true
	default:
		return false
	}
}

// endIdle gives an IDLE session's token back.
func (p *pool) endIdle() {
	p.mu.Lock()
	p.idlers--
	p.mu.Unlock()
	<-p.sem
}

func (p *pool) closeIdle() {
	p.mu.Lock()
	idle := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, s := range idle {
		_ = s.c.Close()
	}
}

// poolFor returns the pool of a connection and slot for key, replacing (and closing) one opened otherwise.
func (t *Transport) poolFor(con, slot, key string, size int) *pool {
	t.mu.Lock()
	defer t.mu.Unlock()
	id := con + "\x00" + slot
	if p := t.pools[id]; p != nil {
		if p.key == key {
			return p
		}
		p.retire()
		go p.closeIdle() // its sessions were opened with another server, pin, login, password or size
	}
	p := &pool{key: key, sem: make(chan struct{}, size), retired: make(chan struct{})}
	t.pools[id] = p
	return p
}

// maxSessions is the connection's max_sessions: any count from 1 up (one too large for an int reads as the largest
// int: no upper bound but the machine's), the default for a value that is none.
func maxSessions(m *manifest.Manifest, rec brokerlocal.ConnectionRecord) int {
	if v, ok := manifest.ConfigValue(*m, rec.Config, ConfigMaxSessions); ok {
		n, err := strconv.Atoi(v)
		switch {
		case err == nil && n >= 1:
			return n
		case errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(v, "-"):
			return math.MaxInt
		}
	}
	return DefaultMaxSessions
}

// poolOf reads the slot's credential and returns the pool of sessions opened with it, the login and the credential.
func (t *Transport) poolOf(ctx context.Context, m *manifest.Manifest, rec brokerlocal.ConnectionRecord, slot string,
	ep endpoint, whom []string) (*pool, string, store.Credential, error) {
	login, cred, err := t.credential(ctx, m, rec, slot, ep, whom)
	if err != nil {
		return nil, "", store.Credential{}, err
	}
	size := maxSessions(m, rec)
	key := strings.Join([]string{ep.scheme, ep.host, strconv.Itoa(int(ep.port)), ep.tls, string(ep.pin), login,
		strconv.FormatUint(uint64(cred.Version), 10), strconv.Itoa(size)}, "\x00")
	return t.poolFor(rec.ID, slot, key, size), login, cred, nil
}

// acquire takes a session of the pool for the connection and slot, opening one while fewer than max_sessions
// are open; release must be called with whether the session is still good.
func (t *Transport) acquire(ctx context.Context, m *manifest.Manifest, rec brokerlocal.ConnectionRecord, slot string,
	ep endpoint, whom []string) (*session, func(good bool), [][]byte, error) {
	p, login, cred, err := t.poolOf(ctx, m, rec, slot, ep, whom)
	if err != nil {
		return nil, nil, nil, err
	}
	injected := [][]byte{cred.SecretUnsent()}
	select {
	case p.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, injected, fail(grant.RefusalRateLimited, false, "no free mail session")
	}
	release := func(s *session, good bool) {
		if good && s != nil {
			s.last = t.c.Now()
			p.mu.Lock()
			p.idle = append(p.idle, s)
			p.mu.Unlock()
		} else if s != nil {
			_ = s.c.Close()
		}
		<-p.sem
	}
	for {
		p.mu.Lock()
		var s *session
		if n := len(p.idle); n > 0 {
			s, p.idle = p.idle[n-1], p.idle[:n-1]
		}
		p.mu.Unlock()
		if s == nil {
			break
		}
		select {
		case <-s.c.Closed(): // the server or the network dropped it while it waited (a restart, a kick)
			_ = s.c.Close()
			continue
		default:
		}
		if stagedPassword(cred) {
			if err := checkConnectionAdmission(s.c.admission); err != nil {
				release(s, false)
				return nil, nil, injected, err
			}
		}
		age := t.c.Now().Sub(s.last)
		if age > idleMax {
			_ = s.c.Close()
			continue
		}
		if age > idleCheck {
			if err := s.c.Noop().Wait(); err != nil {
				_ = s.c.Close()
				continue
			}
		}
		s.c.answer.fresh()
		return s, func(good bool) { release(s, good) }, injected, nil
	}
	c, err := t.openIMAP(ctx, ep, login, cred)
	if err != nil {
		release(nil, false)
		return nil, nil, injected, err
	}
	c.answer.fresh()
	s := &session{c: c, last: t.c.Now()}
	return s, func(good bool) { release(s, good) }, injected, nil
}

// Close closes every idle session and ends the IDLE sessions.
func (t *Transport) Close() {
	t.mu.Lock()
	pools := t.pools
	t.pools = map[string]*pool{}
	for _, p := range pools {
		p.retire()
	}
	t.mu.Unlock()
	for _, p := range pools {
		p.closeIdle()
	}
}

// Exec runs a mail call that passed steps 1–9 (verify.Mail).
func (t *Transport) Exec(ctx context.Context, c verify.MailCall) (*verify.MailResponse, error) {
	if c.Manifest == nil {
		return nil, fail(grant.RefusalUpstreamError, false, "no manifest")
	}
	ep, err := endpointOf(&c.Manifest.Manifest, c.Record, c.Slot, c.Verb)
	if err != nil {
		return nil, err
	}
	if mailwire.IsSMTP(c.Verb) {
		return t.submit(ctx, c, ep)
	}
	s, release, injected, err := t.acquire(ctx, &c.Manifest.Manifest, c.Record, c.Slot, ep, []string{c.Grant.Act.Consumer})
	if err != nil {
		return &verify.MailResponse{Injected: injected}, err
	}
	// The libraries' commands take no context: closing the client ends a command the deadline overran. A session
	// closed that way is never reused.
	stop := context.AfterFunc(ctx, func() { _ = s.c.Close() })
	limit, lerr := mailwire.ParseLimit(c.Record.Config[mailwire.ConfigFolders])
	if lerr != nil {
		stop()
		release(true)
		return &verify.MailResponse{Injected: injected}, fail(grant.RefusalCeilingDenied, false, "invalid folder limit")
	}
	intake := t.intakeOf(c.Record)
	var (
		res  mailwire.Result
		sent bool
	)
	if mailwire.IsOwnerVerb(c.Verb) {
		res, err = t.ownerVerb(s.c, c, intake)
	} else {
		res, sent, err = runVerb(s.c, c.Verb, c.Args, c.Body, c.MaxResponseBytes, limit, intake, c.DraftsOnly)
	}
	err = s.c.answer.refusal(err, sent)
	expired := !stop()
	good := err == nil && !expired
	release(good)
	if err != nil || expired {
		code := grant.RefusalUpstreamError
		var oe *verify.OutboundError
		if errors.As(err, &oe) {
			return &verify.MailResponse{Injected: injected}, err
		}
		return &verify.MailResponse{Injected: injected}, fail(code, sent, "the IMAP session failed")
	}
	return &verify.MailResponse{Result: res, Injected: injected}, nil
}

// errProbe is the only error the mail probe returns.
var errProbe = errors.New("mail: identity probe failed")
