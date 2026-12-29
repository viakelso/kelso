package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"sync"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
)

// RenewBefore is how long before expiry the broker renews its certificate (06 Registration: 24 h certificates,
// renewed from 12 h before expiry).
const RenewBefore = 12 * time.Hour

// ErrCertificateExpired: the broker certificate expired before it could be renewed; the broker must re-join.
var ErrCertificateExpired = errors.New("tunnel: the broker certificate expired; run kelso-broker join again")

// Certificates holds the broker's current client certificate and renews it over mTLS with RenewCertificate. The
// private key never leaves the broker: the request carries a CSR only.
type Certificates struct {
	id   *Identity
	save func(der []byte) error
	now  func() time.Time

	mu       sync.Mutex
	cur      *tls.Certificate
	brokerCA []byte
}

// NewCertificates checks der against the identity key and the trust bundle's broker CA. save persists a renewed
// certificate (it is called before the new certificate is used).
func NewCertificates(id *Identity, der, brokerCA []byte, save func([]byte) error, now func() time.Time) (*Certificates, error) {
	if now == nil {
		now = time.Now
	}
	c, err := id.TLSCertificate(der)
	if err != nil {
		return nil, err
	}
	// Chained to the pinned broker CA, checked at the certificate's own start: an expired certificate is reported
	// by Expired, not here.
	if err := checkIssuer(der, brokerCA, c.Leaf.NotBefore.Add(time.Second)); err != nil {
		return nil, err
	}
	return &Certificates{id: id, brokerCA: brokerCA, save: save, now: now, cur: c}, nil
}

// SetBrokerCA replaces the broker CA renewals are checked against (after a local trust bundle repin).
func (c *Certificates) SetBrokerCA(der []byte) {
	c.mu.Lock()
	c.brokerCA = append([]byte(nil), der...)
	c.mu.Unlock()
}

// Current returns the certificate to present.
func (c *Certificates) Current() *tls.Certificate {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur
}

// NotAfter returns the current certificate's expiry.
func (c *Certificates) NotAfter() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur.Leaf.NotAfter
}

// Expired reports whether the current certificate has expired.
func (c *Certificates) Expired() bool { return !c.now().Before(c.NotAfter()) }

// Due reports whether the certificate should be renewed now.
func (c *Certificates) Due() bool { return !c.now().Before(c.NotAfter().Add(-RenewBefore)) }

// Renew renews the certificate if it is due and not expired. A failure leaves the current certificate in place.
func (c *Certificates) Renew(ctx context.Context, gw *Gateway) error {
	if !c.Due() || c.Expired() {
		return nil
	}
	conn, err := gw.Dial(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	csr, err := c.id.CSR()
	if err != nil {
		return err
	}
	client := brokerv1connect.NewTunnelClient(conn.Client(), conn.Origin(), connect.WithGRPC())
	resp, err := client.RenewCertificate(ctx, connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: csr}))
	if err != nil {
		return fmt.Errorf("tunnel: renew certificate: %w", err)
	}
	der := resp.Msg.GetCertificate()
	next, err := c.id.TLSCertificate(der)
	if err != nil {
		return err
	}
	c.mu.Lock()
	ca := c.brokerCA
	c.mu.Unlock()
	if err := checkIssuer(der, ca, c.now()); err != nil {
		return err
	}
	if !next.Leaf.NotAfter.After(c.NotAfter()) {
		return errors.New("tunnel: the renewed certificate does not expire later than the current one")
	}
	if c.save != nil {
		if err := c.save(der); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.cur = next
	c.mu.Unlock()
	return nil
}
