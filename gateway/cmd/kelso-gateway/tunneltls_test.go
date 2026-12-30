package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"math/big"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/grant"
)

// The gateway's own TLS configuration verifies a client certificate in the handshake, takes a client without one, and
// tells nobody which other workspaces exist: the CA names it sends are its own workspace's only.
func TestServerVerifiesClientCertificates(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", dir)
	cli(t, "init", "--origin", gwOrigin, "--owner-handle", "alice")
	cert, key := ipCert(t)
	cli(t, "tls", "bind", "--cert", cert)
	f := serveFlags{dir: dir, listen: "127.0.0.1:0", cert: cert, key: key}
	g, err := assemble(t.Context(), f, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.close)
	other := storetest.NewWorkspace(t, db, g.st, "bob",
		func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
			if err := g.keys.Backend(ctx, wsp); err != nil {
				return err
			}
			return g.keys.Provision(ctx, q, wsp)
		})
	if _, err := g.hub.CA(t.Context(), other.ID); err != nil {
		t.Fatal(err)
	}
	home, err := g.hub.CA(t.Context(), g.cfg.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	tc, err := g.tlsConfig(t.Context(), f)
	if err != nil {
		t.Fatal(err)
	}

	// handshake returns the server's verdict, and the CA names it sent.
	handshake := func(client *tls.Certificate) (names [][]byte, err error) {
		t.Helper()
		a, b := net.Pipe()
		defer func() { _, _ = a.Close(), b.Close() }()
		go func() {
			c := tls.Client(b, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS13,
				GetClientCertificate: func(r *tls.CertificateRequestInfo) (*tls.Certificate, error) {
					names = r.AcceptableCAs
					return client, nil
				}})
			_ = c.HandshakeContext(t.Context())
			_, _ = c.Read(make([]byte, 1)) // takes the server's tickets or alert, which net.Pipe doesn't buffer
		}()
		_ = a.SetDeadline(time.Now().Add(10 * time.Second))
		err = tls.Server(a, tc).HandshakeContext(t.Context())
		return names, err
	}
	names, err := handshake(&tls.Certificate{})
	if err != nil {
		t.Fatalf("a client without a certificate: %v", err)
	}
	if !slices.EqualFunc(names, [][]byte{home.RawSubject}, slices.Equal) {
		t.Fatalf("%d CA names sent, want the home workspace's only", len(names))
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: grant.BrokerID(pub)},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), AuthorityKeyId: home.SubjectKeyId,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := handshake(&tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}); err == nil {
		t.Fatal("a certificate no broker CA signed was accepted")
	}
}
