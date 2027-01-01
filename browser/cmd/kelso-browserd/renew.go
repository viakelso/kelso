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
	"time"

	"connectrpc.com/connect"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/api/gen/kelso/browserhost/v1/browserhostv1connect"
	"viakelso.com/kelso/pkg/gatewaydial"
)

// renewBefore is how long before its end the certificate is renewed (38 Enrolment: from 12 hours before, like a
// broker's); renewRetry the time between two tries that failed.
var (
	renewBefore = 12 * time.Hour
	renewRetry  = time.Minute
)

// certs is the worker's certificate of now, which a renewal replaces. A connection that is open keeps the one it began
// with.
type certs struct {
	mu  sync.Mutex
	cur *tls.Certificate
}

func (c *certs) get() *tls.Certificate {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur
}

func (c *certs) set(t *tls.Certificate) {
	c.mu.Lock()
	c.cur = t
	c.mu.Unlock()
}

// link is what the worker needs to reach its gateway: the enrolment, its key and certificate, and an HTTP client whose
// every connection checks the gateway's identity before anything is sent.
type link struct {
	enrolled enrolled
	key      ed25519.PrivateKey
	certs    *certs
	client   *http.Client
	origin   string
}

// openLink reads the enrolment from the state folder.
func openLink(state string, l limits) (*link, error) {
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
	key, err := identity(state, false)
	if err != nil {
		return nil, err
	}
	pemBytes, err := os.ReadFile(filepath.Join(state, certFile)) //nolint:gosec // the worker's own folder
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s holds no certificate", certFile)
	}
	cert, err := certificate(block.Bytes, key, nil)
	if err != nil {
		return nil, err
	}
	roots, err := gatewayRoots(state)
	if err != nil {
		return nil, err
	}
	c := &certs{cur: cert}
	gw := &gatewaydial.Gateway{URL: e.Gateway, GID: gid, RootCAs: roots, BindingOnly: e.BindingOnly, Certificate: c.get, HTTP2: receiving(l)}
	origin, err := gw.Origin()
	if err != nil {
		return nil, err
	}
	return &link{enrolled: e, key: key, certs: c, origin: origin, client: &http.Client{Transport: &gatewaydial.Transport{Gateway: gw}}}, nil
}

func (k *link) linkClient() browserhostv1connect.LinkClient {
	return browserhostv1connect.NewLinkClient(k.client, k.origin)
}

// renew keeps the certificate fresh until ctx ends: from renewBefore its end, also when it has ended long ago, as the
// gateway renews that too. The new one is written down before it is used.
func (k *link) renew(ctx context.Context, state string, log *slog.Logger) {
	for {
		wait := time.Until(k.certs.get().Leaf.NotAfter.Add(-renewBefore))
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
		if err := k.renewOnce(ctx, state); err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Warn("the certificate isn't renewed yet", "error", err)
			t := time.NewTimer(renewRetry)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			continue
		}
		log.Info("the certificate is renewed", "until", k.certs.get().Leaf.NotAfter)
	}
}

func (k *link) renewOnce(ctx context.Context, state string) error {
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: keyID(k.key)}}, k.key)
	if err != nil {
		return err
	}
	res, err := k.linkClient().RenewCertificate(ctx, connect.NewRequest(&v1.RenewCertificateRequest{Csr: csr}))
	if err != nil {
		return err
	}
	cert, err := certificate(res.Msg.GetCertificate(), k.key, nil)
	if err != nil {
		return err
	}
	if err := replace(filepath.Join(state, certFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: res.Msg.GetCertificate()})); err != nil {
		return err
	}
	k.certs.set(cert)
	return nil
}
