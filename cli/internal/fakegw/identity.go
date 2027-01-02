package fakegw

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/tlog"
	kelso "viakelso.com/kelso/sdk/go"
)

// identity is the fake's gateway identity (06 Gateway identity and TLS): a test CA and the TLS leaf it presents
// (replaceable between connections), the identity key, the TLS binding and the rotation chain.
type identity struct {
	mu        sync.Mutex
	caKey     *ecdsa.PrivateKey
	ca        *x509.Certificate
	leaf      tls.Certificate
	leafSPKI  [32]byte
	key       ed25519.PrivateKey
	chain     [][]byte
	binding   []byte
	noBinding bool
	serial    int64
	// discoveries counts /.well-known/kelso requests.
	discoveries int
}

func newIdentity() *identity {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err) //nolint:forbidigo // test support
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kelso fakegw test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		panic(err) //nolint:forbidigo // test support
	}
	ca, _ := x509.ParseCertificate(der)
	_, idKey, _ := ed25519.GenerateKey(rand.Reader)
	id := &identity{caKey: caKey, ca: ca, key: idKey, serial: 1}
	id.newLeafLocked()
	return id
}

// newLeafLocked issues a TLS certificate for loopback with a fresh key.
func (id *identity) newLeafLocked() {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err) //nolint:forbidigo // test support
	}
	id.serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(id.serial), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}, DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, id.ca, &k.PublicKey, id.caKey)
	if err != nil {
		panic(err) //nolint:forbidigo // test support
	}
	leaf, _ := x509.ParseCertificate(der)
	id.leaf = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
	id.leafSPKI = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
}

// signLocked signs a binding for origin listing keys, valid from iat for life.
func (id *identity) signLocked(origin string, iat time.Time, life time.Duration, keys ...[]byte) {
	o, err := gatewayid.CanonicalOrigin(origin)
	if err != nil {
		panic(err) //nolint:forbidigo // test support
	}
	b, err := gatewayid.SignBinding(context.Background(), gatewayid.NewSigner(id.key), gatewayid.Binding{
		V: 1, Origin: o, SPKI: keys, Iat: uint64(iat.Unix()), Exp: uint64(iat.Add(life).Unix()), //nolint:gosec // test times
	})
	if err != nil {
		panic(err) //nolint:forbidigo // test support
	}
	id.binding = b
}

func (g *Gateway) tlsConfig(*tls.ClientHelloInfo) (*tls.Config, error) {
	g.id.mu.Lock()
	defer g.id.mu.Unlock()
	return &tls.Config{Certificates: []tls.Certificate{g.id.leaf}, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}, nil
}

// Client returns an HTTP client that trusts the fake's test CA (so every TLS key the fake rotates to).
func (g *Gateway) Client() *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(g.id.ca)
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
}

// SPKI returns the SHA-256 of the current TLS key, base64url.
func (g *Gateway) SPKI() string {
	g.id.mu.Lock()
	defer g.id.mu.Unlock()
	return base64.RawURLEncoding.EncodeToString(g.id.leafSPKI[:])
}

// GID returns the current gateway identity hash.
func (g *Gateway) GID() []byte {
	g.id.mu.Lock()
	defer g.id.mu.Unlock()
	return gatewayid.GID(g.id.key.Public().(ed25519.PublicKey))
}

// Fingerprint returns the current gateway identity as kelso-gw:….
func (g *Gateway) Fingerprint() string { return gatewayid.Fingerprint(g.GID()) }

// RotateTLSKey makes the fake present a new TLS key on new connections. With bind, the identity key signs a new
// binding listing it (what kelso-gateway does on renewal); without, the old binding stays (a renewal without the
// deploy hook).
func (g *Gateway) RotateTLSKey(bind bool) {
	g.id.mu.Lock()
	defer g.id.mu.Unlock()
	g.id.newLeafLocked()
	if bind {
		g.id.signLocked(g.publicURL(), g.now(), 24*time.Hour, g.id.leafSPKI[:])
	}
}

// SelfSign gives the gateway a certificate signed with its own key.
func (g *Gateway) SelfSign() {
	g.reissue(func(c *x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey) { return c, nil })
}

// LogCertificate gives the gateway a certificate that says it is in the public logs, as those of public authorities do.
func (g *Gateway) LogCertificate() {
	g.reissue(func(c *x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey) {
		c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, Value: []byte{4, 0}}}
		return g.id.ca, g.id.caKey
	})
}

// reissue replaces the certificate for the same key. signer changes it and says who signs: no key means its own.
func (g *Gateway) reissue(signer func(*x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey)) {
	g.id.mu.Lock()
	defer g.id.mu.Unlock()
	tmpl := *g.id.leaf.Leaf
	k, _ := g.id.leaf.PrivateKey.(*ecdsa.PrivateKey)
	parent, by := signer(&tmpl)
	if by == nil {
		by = k
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, parent, &k.PublicKey, by)
	if err != nil {
		panic(err) //nolint:forbidigo // test support
	}
	leaf, _ := x509.ParseCertificate(der)
	g.id.leaf = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
}

// ExpireBinding re-signs the binding so that it expired a minute ago.
func (g *Gateway) ExpireBinding() {
	g.id.mu.Lock()
	defer g.id.mu.Unlock()
	g.id.signLocked(g.publicURL(), g.now().Add(-25*time.Hour), 24*time.Hour-time.Minute, g.id.leafSPKI[:])
}

// BindOrigin re-signs the binding for another origin.
func (g *Gateway) BindOrigin(origin string) {
	g.id.mu.Lock()
	defer g.id.mu.Unlock()
	g.id.signLocked(origin, g.now(), 24*time.Hour, g.id.leafSPKI[:])
}

// DropBinding makes the discovery document carry no binding.
func (g *Gateway) DropBinding() {
	g.id.mu.Lock()
	defer g.id.mu.Unlock()
	g.id.noBinding = true
}

// RotateIdentity replaces the identity key and re-signs the binding with it. With chain, the old key signs a
// rotation statement that is appended to the identity chain (kelso-gateway identity rotate); without, the chain is
// left as it was (a gateway whose old key may be compromised, or an impostor).
func (g *Gateway) RotateIdentity(chain bool) {
	g.id.mu.Lock()
	defer g.id.mu.Unlock()
	old := g.id.key
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	if chain {
		st, err := gatewayid.SignRotation(context.Background(), gatewayid.NewSigner(old), gatewayid.Rotation{
			V: 1, Prev: gatewayid.GID(old.Public().(ed25519.PublicKey)), Next: k.Public().(ed25519.PublicKey),
			Iat: uint64(g.now().Unix()), //nolint:gosec // test time
		})
		if err != nil {
			panic(err) //nolint:forbidigo // test support
		}
		g.id.chain = append(g.id.chain, st)
	}
	g.id.key = k
	g.id.signLocked(g.publicURL(), g.now(), 24*time.Hour, g.id.leafSPKI[:])
}

// Discoveries returns how many times /.well-known/kelso was fetched.
func (g *Gateway) Discoveries() int {
	g.id.mu.Lock()
	defer g.id.mu.Unlock()
	return g.id.discoveries
}

// GetDiscovery serves /.well-known/kelso with the gateway identity fields.
func (g *Gateway) GetDiscovery(context.Context, gen.GetDiscoveryRequestObject) (gen.GetDiscoveryResponseObject, error) {
	g.id.mu.Lock()
	defer g.id.mu.Unlock()
	g.id.discoveries++
	b64 := base64.RawURLEncoding.EncodeToString
	pub := b64(g.id.key.Public().(ed25519.PublicKey))
	g.mu.Lock()
	origin, keys, sign, tamper, issuer := g.AuditOrigin, g.AuditKeys, g.SignAuditKeys, g.TamperAuditKeys, g.Issuer
	g.mu.Unlock()
	if origin == "" {
		u, _ := url.Parse(g.publicURL())
		origin = tlog.Origin(u.Host, Workspace)
	}
	d := gen.GetDiscovery200JSONResponse{Version: "0.0.0-test", ApiVersions: []string{"v1"}, McpRevision: "2026-07-28",
		AuditOrigin: origin, GatewayIdentityPub: &pub}
	if issuer != "" {
		d.Issuer = &issuer
	}
	if keys != nil {
		list := make([]gen.AuditLogKey, len(keys))
		for i, k := range keys {
			list[i] = gen.AuditLogKey{Vkey: k.VKey, From: int(k.From)} //nolint:gosec // test sizes are small
			if k.Until != 0 {
				until := int(k.Until) //nolint:gosec // test sizes are small
				list[i].Until = &until
			}
			if k.Checkpoint != "" {
				list[i].Checkpoint = &k.Checkpoint
			}
		}
		d.PublicKeys = &gen.PublicKeys{AuditLog: &list}
		if sign && len(keys) > 0 {
			a := gatewayid.AuditKeys{V: gatewayid.Version, Log: origin, Iat: 1}
			a.Origin, _ = gatewayid.CanonicalOrigin(g.publicURL())
			for _, k := range keys {
				a.Keys = append(a.Keys, gatewayid.AuditKey{VKey: k.VKey, From: k.From, Until: k.Until})
			}
			if tamper {
				a.Keys[0].VKey += "x"
			}
			st, err := gatewayid.SignAuditKeys(context.Background(), gatewayid.NewSigner(g.id.key), a)
			if err != nil {
				g.T.Errorf("sign audit keys: %v", err)
			}
			s := b64(st)
			d.AuditKeysStatement = &s
		}
	}
	if !g.id.noBinding {
		bind := b64(g.id.binding)
		d.TlsBinding = &bind
	}
	if len(g.id.chain) > 0 {
		chain := make([]string, len(g.id.chain))
		for i, c := range g.id.chain {
			chain[i] = b64(c)
		}
		d.IdentityChain = &chain
	}
	return d, nil
}

// JoinTokenGID, when set, replaces the gateway identity in join tokens (a gateway lying about its identity).
func (g *Gateway) joinTokenGID() []byte {
	g.mu.Lock()
	override := g.JoinTokenGID
	g.mu.Unlock()
	if override != nil {
		return override
	}
	return g.GID()
}

// CreateJoinToken issues a join token after a step-up.
func (g *Gateway) CreateJoinToken(_ context.Context, req gen.CreateJoinTokenRequestObject) (gen.CreateJoinTokenResponseObject, error) {
	body := map[string]any{}
	if req.Body != nil && req.Body.Ttl != nil {
		body["ttl"] = *req.Body.Ttl
	}
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{
		Method: "POST", Route: "/v1/admin/broker-groups/{group}/join-tokens",
		Params: map[string]string{"group": req.Group}, Body: body,
	}) {
		return gen.CreateJoinTokendefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	b64 := base64.RawURLEncoding.EncodeToString
	tb := sha256.Sum256([]byte("trust-bundle"))
	tok := "kelso_join_1_secret"
	return gen.CreateJoinToken201JSONResponse{
		Id: "join_1", Token: tok, GatewayUrl: g.URL(), GatewayIdentity: b64(g.joinTokenGID()),
		TrustBundleHash: b64(tb[:]), ExpiresAt: g.now().Add(time.Hour).UTC().Truncate(time.Second),
		Command: "kelso-broker join --gateway " + g.URL() + " --token " + tok,
	}, nil
}
