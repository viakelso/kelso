package gatewaydial

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"
	"time"
)

// RenewBefore is how long before its end a client certificate of the workspace's CA is renewed (06 Registration: 24 h
// certificates, renewed from 12 h before their end).
const RenewBefore = 12 * time.Hour

// Certificates holds the client certificate of now, from the workspace's CA, and takes its renewals: each is checked
// against that CA and must end later than the one before, unless that one began in the future by this clock.
type Certificates struct {
	pair func(der []byte) (*tls.Certificate, error)
	save func(der []byte) error
	now  func() time.Time

	mu  sync.Mutex
	cur *tls.Certificate
	ca  []byte
}

// NewCertificates checks der with pair, which checks that it is for the caller's key, and against the CA. save keeps a
// renewed certificate; it is called before the new one is used.
func NewCertificates(pair func(der []byte) (*tls.Certificate, error), der, ca []byte, save func([]byte) error,
	now func() time.Time) (*Certificates, error) {
	if now == nil {
		now = time.Now
	}
	c, err := pair(der)
	if err != nil {
		return nil, err
	}
	// Checked at the certificate's own start: an ended one is what Expired reports, and what a renewal makes good.
	if err := CheckIssuer(der, ca, c.Leaf.NotBefore.Add(time.Second)); err != nil {
		return nil, err
	}
	return &Certificates{pair: pair, save: save, now: now, cur: c, ca: append([]byte(nil), ca...)}, nil
}

// Accept takes a renewed certificate.
func (c *Certificates) Accept(der []byte) error {
	next, err := c.pair(der)
	if err != nil {
		return err
	}
	c.mu.Lock()
	ca := c.ca
	c.mu.Unlock()
	// At its own beginning, as for the first: by a clock that is off every new one would seem not valid yet or ended,
	// and the renewal would throw each away instead of reaching Due's answer, which tells of the clock.
	if err := CheckIssuer(der, ca, next.Leaf.NotBefore.Add(time.Second)); err != nil {
		return err
	}
	if !c.early() && !next.Leaf.NotAfter.After(c.NotAfter()) {
		return errors.New("the renewed certificate doesn't end later than the one before")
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

// SetCA replaces the CA that renewals are checked against.
func (c *Certificates) SetCA(der []byte) {
	c.mu.Lock()
	c.ca = append([]byte(nil), der...)
	c.mu.Unlock()
}

// Current is the certificate to show.
func (c *Certificates) Current() *tls.Certificate {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur
}

// NotAfter is the end of the certificate of now.
func (c *Certificates) NotAfter() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur.Leaf.NotAfter
}

// Expired reports whether the certificate of now has ended.
func (c *Certificates) Expired() bool { return !c.now().Before(c.NotAfter()) }

// early reports whether the certificate of now begins later: a clock was ahead when it was made. The gateway only renews it.
func (c *Certificates) early() bool { return c.now().Before(c.Current().Leaf.NotBefore) }

// Due reports whether the certificate is to be renewed now.
func (c *Certificates) Due() bool {
	return c.early() || !c.now().Before(c.NotAfter().Add(-RenewBefore))
}

// CheckIssuer checks that a client certificate chains to the workspace's CA at now.
func CheckIssuer(certDER, caDER []byte, now time.Time) error {
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return fmt.Errorf("the workspace's CA: %w", err)
	}
	c, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("the certificate: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := c.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("the certificate isn't from the workspace's CA: %w", err)
	}
	return nil
}
