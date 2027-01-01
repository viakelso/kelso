package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/browser/internal/memory"
	"viakelso.com/kelso/pkg/gatewaydial"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/sas"
)

// The files of the enrolment in the state folder. The key is made once and never replaced: it is what the worker is to
// the gateway, and the proof with which it comes back. ca.pem, when it is there, holds the roots for the gateway's TLS
// certificate instead of the system's.
const (
	keyFile     = "key.pem"      // the identity key, Ed25519
	certFile    = "cert.pem"     // the certificate the gateway issued for it
	rootsFile   = "ca.pem"       // optional
	gatewayFile = "gateway.json" // the gateway it is enrolled with, pinned
	joinFile    = "join.json"    // a join under way, until the gateway has answered it for good
	memoryDir   = "memory"
)

// registerPoll is the time between two registrations while the worker waits for its code to be typed; retryFor is how
// long it tries again when the gateway doesn't answer at all, before it ends and leaves the join to a restart.
var (
	registerPoll = 5 * time.Second
	retryFor     = 10 * time.Minute
)

// enrolled is gateway.json: the gateway the worker is enrolled with, and the identity it pins.
type enrolled struct {
	V               int    `json:"v"`
	Gateway         string `json:"gateway"`
	GatewayIdentity string `json:"gateway_identity"` // base64url of the gid
	Host            string `json:"host"`             // brh_…
	Workspace       string `json:"workspace"`        // wsp_…, of the trust bundle
	WorkspaceCA     string `json:"workspace_ca"`     // base64url of the DER of the CA its certificates are from
	BindingOnly     bool   `json:"binding_only,omitempty"`
}

// joining is join.json: what a restart needs to go on with the same token, and so with the same code.
type joining struct {
	V               int    `json:"v"`
	Token           string `json:"token"`
	Gateway         string `json:"gateway"`
	GatewayIdentity string `json:"gateway_identity"`
	TrustBundleHash string `json:"trust_bundle_hash"`
	BindingOnly     bool   `json:"binding_only,omitempty"`
}

var b64 = base64.RawURLEncoding

// identity is the worker's key, made in its state folder the first time create is set.
func identity(state string, create bool) (ed25519.PrivateKey, error) {
	path := filepath.Join(state, keyFile)
	b, err := os.ReadFile(path) //nolint:gosec // the worker's own folder
	if errors.Is(err, os.ErrNotExist) && !create {
		return nil, errors.New("this worker has no key: it isn't enrolled. Run kelso-browserd -enrol with a join token")
	}
	// Here, where a key is made, so that -key before -enrol is stopped too.
	if errors.Is(err, os.ErrNotExist) && exists(filepath.Join(state, gatewayFile)) {
		return nil, errors.New("this worker was enrolled before and its key is missing, so it can't prove to be the same worker: it makes no new key. " +
			"A new key would be another worker with this one's memory; the way back for a lost key isn't built yet")
	}
	if errors.Is(err, os.ErrNotExist) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		// Whole or not at all: half a key would end every later start.
		if err := replace(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
			return nil, err
		}
		return key, nil
	}
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s holds no key", keyFile)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", keyFile, err)
	}
	key, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s holds a key that isn't Ed25519", keyFile)
	}
	return key, nil
}

func keyID(key ed25519.PrivateKey) string { return grant.BrokerID(key.Public().(ed25519.PublicKey)) } //nolint:forcetypeassert // Ed25519

// errRefused ends a join whose token the gateway won't take. A new token is the only way on, so the worker doesn't try
// again with this one.
var errRefused = errors.New("the gateway refused the join token: it is unknown, used up or expired, or whoever made it may no longer let this worker in; make a new one")

// errNameTaken ends a join whose name another worker of the workspace has.
var errNameTaken = errors.New("another worker of the workspace has this name: enrol this one under another name, with a new join token for that name. " +
	"A withdrawn worker keeps its name; only one marked at the gateway as not coming back frees it")

// enrolOptions are what -enrol needs beyond the state folder; the token comes on standard input.
type enrolOptions struct {
	gateway, gatewayIdentity, trustBundleHash string
	bindingOnly                               bool
}

// enrol registers the worker with a join token, waits while a person types its code, and keeps what the gateway gives
// it. The token comes on standard input, so that it is in no process list; without one it goes on with the join that a
// restart interrupted, with the same token and so the same code. A worker that was enrolled before and has lost its
// memory says so and stops: it isn't new, and a new memory would let it forget which sessions it has run.
func enrol(ctx context.Context, state string, o enrolOptions, in io.Reader, out io.Writer) error {
	if exists(filepath.Join(state, gatewayFile)) && !exists(filepath.Join(state, memoryDir)) {
		return errors.New("this worker was enrolled before and its memory is missing, so it doesn't know which sessions it has run: it starts nothing. " +
			"Its key and its profiles stay; the way back, which the gateway confirms, isn't built yet")
	}
	key, err := identity(state, true)
	if err != nil {
		return err
	}
	if terminal(in) {
		_, _ = fmt.Fprintln(out, "paste the join token and press Enter, or press Enter to go on with the join under way:")
	}
	token, err := readToken(in)
	if err != nil {
		return err
	}
	j, err := joinOf(state, token, o)
	if err != nil {
		return err
	}
	gid, _ := b64.DecodeString(j.GatewayIdentity)
	bundleHash, _ := b64.DecodeString(j.TrustBundleHash)
	tokenID, _ := gatewaydial.JoinTokenID(j.Token)
	code, err := sas.DeriveHost(key.Public().(ed25519.PublicKey), gid, tokenID) //nolint:forcetypeassert // Ed25519
	if err != nil {
		return err
	}
	roots, err := gatewayRoots(state)
	if err != nil {
		return err
	}
	gw := &gatewaydial.Gateway{URL: j.Gateway, GID: gid, RootCAs: roots, BindingOnly: j.BindingOnly, Proxy: http.ProxyFromEnvironment}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: keyID(key)}}, key)
	if err != nil {
		return err
	}
	req := &brokerv1.RegisterRequest{JoinToken: j.Token, IdentityPub: key.Public().(ed25519.PublicKey), Csr: csr, Version: version(), //nolint:forcetypeassert // Ed25519
		BrowserHost: true}
	_, _ = fmt.Fprintf(out, "worker key %s\n", keyID(key))
	told, lastAnswer, lastError := false, time.Now(), ""
	for {
		res, err := register(ctx, gw, req)
		switch {
		case ctx.Err() != nil:
			return ctx.Err() // join.json stays: a restart goes on
		case errors.Is(err, gatewaydial.ErrBindingMissing) || errors.Is(err, gatewaydial.ErrIdentityChanged):
			// Not the gateway of the token, or somebody in between: nothing is sent, and trying again changes nothing.
			return fmt.Errorf("the gateway didn't prove to be the one the join token names, so nothing was sent to it this time: %w. "+
				"The join stays in %s: once the gateway is right again, run this again to go on with the same token", err, joinFile)
		case connect.CodeOf(err) == connect.CodePermissionDenied:
			_ = os.Remove(filepath.Join(state, joinFile))
			return errRefused
		case connect.CodeOf(err) == connect.CodeAlreadyExists:
			_ = os.Remove(filepath.Join(state, joinFile))
			return errNameTaken
		case connect.CodeOf(err) == connect.CodeFailedPrecondition || connect.CodeOf(err) == connect.CodeInvalidArgument:
			_ = os.Remove(filepath.Join(state, joinFile))
			return fmt.Errorf("the gateway refused this worker's registration: %s", refusal(err))
		case err != nil:
			if time.Since(lastAnswer) > retryFor {
				return fmt.Errorf("the gateway doesn't answer (%w). The join stays in %s: run this again to go on with the same token", err, joinFile)
			}
			// Each new error once, while it tries again: a wrong address shouldn't look like patience.
			if kind := errorKind(err); kind != lastError {
				_, _ = fmt.Fprintf(out, "the gateway doesn't answer yet, trying again: %v\n", err)
				lastError = kind
			}
		case res.GetStatus() == brokerv1.RegisterResult_STATUS_ACTIVE:
			return accept(state, key, j, gw, bundleHash, res, out)
		case res.GetStatus() == brokerv1.RegisterResult_STATUS_PENDING:
			lastAnswer = time.Now()
			if !told {
				_, _ = fmt.Fprintf(out, "waiting for a person to type this code on the gateway's page: %s\n", code)
				told = true
			}
		default:
			return errors.New("the gateway answered the registration without a status")
		}
		t := time.NewTimer(registerPoll)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// joinOf is the join to go on with: the one that token begins, written down before the first registration, or the one a
// restart interrupted.
func joinOf(state, token string, o enrolOptions) (joining, error) {
	path := filepath.Join(state, joinFile)
	if token == "" {
		b, err := os.ReadFile(path) //nolint:gosec // the worker's own folder
		if errors.Is(err, os.ErrNotExist) {
			return joining{}, errors.New("no join token: give it on standard input")
		}
		if err != nil {
			return joining{}, err
		}
		var j joining
		if err := json.Unmarshal(b, &j); err != nil || j.V != 1 {
			return joining{}, fmt.Errorf("%s can't be read; give a new join token", joinFile)
		}
		return j, nil
	}
	if _, err := gatewaydial.JoinTokenID(token); err != nil {
		return joining{}, errors.New("that is no join token")
	}
	if _, err := gatewayid.CanonicalOrigin(o.gateway); err != nil {
		return joining{}, fmt.Errorf("-gateway: %w", err)
	}
	gid, err := parseGID(o.gatewayIdentity)
	if err != nil {
		return joining{}, err
	}
	if h, err := b64.DecodeString(o.trustBundleHash); err != nil || len(h) != 32 {
		return joining{}, errors.New("-trust-bundle-hash: a SHA-256 hash in base64url")
	}
	j := joining{V: 1, Token: token, Gateway: o.gateway, GatewayIdentity: b64.EncodeToString(gid), TrustBundleHash: o.trustBundleHash,
		BindingOnly: o.bindingOnly}
	b, err := json.Marshal(j)
	if err != nil {
		return joining{}, err
	}
	return j, replace(path, b)
}

// parseGID reads a gateway identity as the gateway's page and API give it: base64url of the hash, or kelso-gw:….
func parseGID(s string) ([]byte, error) {
	if strings.HasPrefix(s, "kelso-gw:") {
		return gatewayid.ParseFingerprint(s)
	}
	b, err := b64.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, errors.New("-gateway-identity: neither kelso-gw:… nor a SHA-256 hash in base64url")
	}
	return b, nil
}

// readToken reads a join token from the first line of in; "" when there is none.
func readToken(in io.Reader) (string, error) {
	if in == nil {
		return "", nil
	}
	line, err := bufio.NewReader(io.LimitReader(in, gatewaydial.MaxJoinTokenLen+2)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func register(ctx context.Context, gw *gatewaydial.Gateway, req *brokerv1.RegisterRequest) (*brokerv1.RegisterResult, error) {
	conn, err := gw.Dial(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	c := brokerv1connect.NewTunnelClient(conn.Client(), conn.Origin(), connect.WithGRPC())
	res, err := c.Register(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// accept checks what the gateway gave an active worker, and keeps it: the trust bundle is the token's and names the
// pinned gateway, and the certificate is for this key, from the bundle's CA. The memory is made here, once: only the first
// enrolment makes one.
func accept(state string, key ed25519.PrivateKey, j joining, gw *gatewaydial.Gateway, bundleHash []byte, res *brokerv1.RegisterResult,
	out io.Writer) error {
	tb, _, err := grant.DecodeTrustBundle(res.GetTrustBundle(), bundleHash)
	if err != nil {
		return fmt.Errorf("the gateway's trust bundle isn't the one of the join token: %w", err)
	}
	if !gatewayid.EqualGID(tb.GatewayIdentity, gw.Pinned()) {
		return errors.New("the gateway's trust bundle names another gateway than the join token")
	}
	if !strings.HasPrefix(res.GetBrowserHostId(), "brh_") {
		return errors.New("the gateway answered without the worker's id")
	}
	if _, err := gatewaydial.NewCertificates(pairWith(key), res.GetCertificate(), tb.BrokerCA, nil, nil); err != nil {
		return err
	}
	if err := replace(filepath.Join(state, certFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: res.GetCertificate()})); err != nil {
		return err
	}
	e := enrolled{V: 1, Gateway: j.Gateway, GatewayIdentity: b64.EncodeToString(gw.Pinned()), Host: res.GetBrowserHostId(),
		Workspace: tb.Wsp, WorkspaceCA: b64.EncodeToString(tb.BrokerCA), BindingOnly: j.BindingOnly}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if !exists(filepath.Join(state, memoryDir)) {
		if err := createMemory(filepath.Join(state, memoryDir)); err != nil {
			return err
		}
	}
	if err := replace(filepath.Join(state, gatewayFile), b); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(state, joinFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_, _ = fmt.Fprintf(out, "enrolled as %s in %s\n", e.Host, e.Workspace)
	return nil
}

// certificate pairs a certificate the gateway issued with the key, once it is for this key. Whether it is from the
// workspace's CA gatewaydial.Certificates checks.
func certificate(der []byte, key ed25519.PrivateKey) (*tls.Certificate, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("the gateway's certificate: %w", err)
	}
	if pub, ok := c.PublicKey.(ed25519.PublicKey); !ok || !pub.Equal(key.Public()) || c.Subject.CommonName != keyID(key) {
		return nil, errors.New("the gateway's certificate isn't for this worker's key")
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: c}, nil
}

// gatewayRoots are the roots for the gateway's TLS certificate: ca.pem when the state has one, else the system's.
func gatewayRoots(state string) (*x509.CertPool, error) {
	b, err := os.ReadFile(filepath.Join(state, rootsFile)) //nolint:gosec // the worker's own folder
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil //nolint:nilnil // the system's
	}
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s holds no certificate", rootsFile)
	}
	return roots, nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// writeNew writes a file that mustn't be there yet, only for the worker's user. A write that fails leaves no file.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the worker's own folder
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// terminal reports whether in is a terminal, where a person types. /dev/null is a character device too, so only asking
// the terminal tells.
func terminal(in io.Reader) bool {
	f, ok := in.(*os.File)
	return ok && isTerminal(f.Fd())
}

// localAddr is the own end of a connection in an error ("127.0.0.1:41234->"), new with each try.
var localAddr = regexp.MustCompile(`\S+->`)

// errorKind is an error without what changes from one try to the next, to say each kind once.
func errorKind(err error) string { return localAddr.ReplaceAllString(err.Error(), "") }

// replace writes a file whole or not at all, only for the worker's user.
func replace(path string, b []byte) error {
	tmp := path + ".new"
	_ = os.Remove(tmp)
	if err := writeNew(tmp, b); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// createMemory makes the memory of a worker that has just been enrolled for the first time.
var createMemory = memory.Create

// refusal is the gateway's own words of a refusal, without the code.
func refusal(err error) string {
	var ce *connect.Error
	if errors.As(err, &ce) {
		return ce.Message()
	}
	return err.Error()
}
