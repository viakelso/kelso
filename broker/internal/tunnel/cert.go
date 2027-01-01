package tunnel

import (
	"context"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/pkg/gatewaydial"
)

// RenewBefore is how long before expiry the broker renews its certificate (06 Registration: 24 h certificates,
// renewed from 12 h before expiry).
const RenewBefore = gatewaydial.RenewBefore

// ErrCertificateExpired: the broker certificate has expired and the gateway hasn't renewed it. The broker goes on asking.
var ErrCertificateExpired = errors.New("tunnel: the broker certificate has expired and is not renewed yet")

// ErrRevoked is what a broker's operator reads when the gateway says RevokedMessage.
var ErrRevoked = errors.New("an admin revoked this broker, and it stays revoked. To use this host again, set the broker's " +
	"folder aside, join a new broker with a new join token and connect its accounts again")

// ErrPoolRevoked is ErrRevoked for a broker pool, which only the gateway's operator can pair and revoke.
var ErrPoolRevoked = errors.New("the gateway's operator revoked this broker pool, and it stays revoked, with all its stores. " +
	"A new pool needs a folder of its own and a new token (kelso-gateway admin broker-pools token)")

// ErrStoreRevoked is ErrRevoked for a pool's store. Its host can't join it again; the gateway asks for another one.
var ErrStoreRevoked = errors.New("an admin revoked this workspace's store, and it stays revoked. The workspace can get another store " +
	"from its gateway, in which its accounts are connected again")

// Certificates holds the broker's current client certificate and renews it over mTLS with RenewCertificate. The
// private key never leaves the broker: the request carries a CSR only. What it keeps and checks is a browser worker's too
// (gatewaydial.Certificates).
type Certificates struct {
	*gatewaydial.Certificates
	id      *Identity
	pool    bool
	revoked error // what the operator reads when the gateway says RevokedMessage
}

// NewCertificates checks der against the identity key and the trust bundle's broker CA. save persists a renewed
// certificate (it is called before the new certificate is used).
func NewCertificates(id *Identity, der, brokerCA []byte, save func([]byte) error, now func() time.Time) (*Certificates, error) {
	c, err := gatewaydial.NewCertificates(id.TLSCertificate, der, brokerCA, save, now)
	if err != nil {
		return nil, fmt.Errorf("tunnel: %w", err)
	}
	return &Certificates{Certificates: c, id: id, revoked: ErrRevoked}, nil
}

// ForPool makes c a broker pool's: it is renewed at the service Pool, the only one that takes it.
func (c *Certificates) ForPool() *Certificates {
	c.pool, c.revoked = true, ErrPoolRevoked
	return c
}

// ForStore makes c that of a pool's store, which is renewed as a broker's is.
func (c *Certificates) ForStore() *Certificates {
	c.revoked = ErrStoreRevoked
	return c
}

// Accept takes a certificate that the gateway sent without being asked, as RenewCertificate's answer.
func (c *Certificates) Accept(der []byte) error {
	if err := c.Certificates.Accept(der); err != nil {
		return fmt.Errorf("tunnel: %w", err)
	}
	return nil
}

// SetBrokerCA replaces the broker CA renewals are checked against (after a local trust bundle repin).
func (c *Certificates) SetBrokerCA(der []byte) { c.SetCA(der) }

// Renew renews the certificate if it is due, also one that has expired: the broker may have been off for longer than it
// lives. A failure leaves the current certificate in place.
func (c *Certificates) Renew(ctx context.Context, gw *Gateway) error {
	if !c.Due() {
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
	req := connect.NewRequest(&brokerv1.RenewCertificateRequest{Csr: csr})
	var resp *connect.Response[brokerv1.RenewCertificateResult]
	if c.pool {
		resp, err = brokerv1connect.NewPoolClient(conn.Client(), conn.Origin(), connect.WithGRPC()).RenewCertificate(ctx, req)
	} else {
		resp, err = brokerv1connect.NewTunnelClient(conn.Client(), conn.Origin(), connect.WithGRPC()).RenewCertificate(ctx, req)
	}
	if Revoked(err) {
		return c.revoked
	}
	if err != nil {
		return fmt.Errorf("tunnel: renew certificate: %w", err)
	}
	return c.Accept(resp.Msg.GetCertificate())
}
