package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/containers"
	"viakelso.com/kelso/browser/internal/host"
	"viakelso.com/kelso/browser/internal/memory"
)

// A second worker with the state of one that runs ends at once: it opens no backend, which would end the first one's
// browsers, and leaves the sockets alone. Neither does a worker whose memory can't be opened.
func TestASecondWorkerTouchesNothing(t *testing.T) {
	state, sockets := t.TempDir(), t.TempDir()
	socket := filepath.Join(sockets, "a-session")
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	opened := false
	o := options{gateway: "https://gateway.test", state: state, sockets: sockets, name: "test",
		limits: limits{streams, window, window}, writeTime: time.Second, stopTime: time.Second, viewers: host.DefaultViewers, rate: host.DefaultRate,
		open: func(context.Context, containers.Config) (backend.Backend, error) {
			opened = true
			return nil, errors.New("no backend in this test")
		}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	enrol(t, state)

	if err := run(o, log); opened || err == nil {
		t.Fatalf("without a memory: %v, and the backend was opened: %v", err, opened)
	}
	if err := memory.Create(filepath.Join(state, "memory")); err != nil {
		t.Fatal(err)
	}
	first, err := own(state) // the worker that runs
	if err != nil {
		t.Fatal(err)
	}
	if err := run(o, log); !errors.Is(err, errOwned) || opened {
		t.Errorf("a second worker: %v, and the backend was opened: %v", err, opened)
	}
	create := o
	create.create = true
	if err := run(create, log); !errors.Is(err, errOwned) {
		t.Errorf("a new memory beside a worker: %v", err)
	}
	if _, err := os.Stat(socket); err != nil {
		t.Errorf("the first worker's socket: %v", err)
	}
	_ = first.Close()
	if err := run(o, log); !opened || errors.Is(err, errOwned) {
		t.Errorf("once the first has ended: %v, and the backend was opened: %v", err, opened)
	}
}

// A worker never starts with limits that one HTTP/2 connection can't keep: the promise that unread data can't stop control
// would then not hold.
func TestLimits(t *testing.T) {
	const mib = 1 << 20
	for _, c := range []struct {
		l  limits
		ok bool
	}{
		{limits{streams, window, window}, true},
		{limits{126, 16 * mib, 16 * mib}, true},
		{limits{127, 16 * mib, 16 * mib}, false}, // each within its bounds, but more than 2^31 - 1 together
		{limits{256, 16 * mib, 16 * mib}, false},
		{limits{0, mib, mib}, false},
		{limits{257, 64 << 10, 64 << 10}, false},
		{limits{1, 32 << 10, mib}, false},
		{limits{1, mib, 32 << 20}, false},
	} {
		if err := c.l.check(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.l, err)
		}
	}
}

// enrol puts a CA and a certificate of the worker into the state, as an enrolment does.
func enrol(t *testing.T, state string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now(),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	for name, data := range map[string][]byte{"ca.pem": certPEM, "cert.pem": certPEM,
		"key.pem": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})} {
		if err := os.WriteFile(filepath.Join(state, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
