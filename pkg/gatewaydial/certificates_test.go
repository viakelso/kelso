package gatewaydial_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/gatewaydial"
)

// ca issues client certificates as the gateway does: from 5 minutes back, for life.
type ca struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
	pub  ed25519.PublicKey // of the client
	priv ed25519.PrivateKey
	n    int64
}

func newCA(t *testing.T) *ca {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-48 * time.Hour),
		NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	cpub, cpriv, _ := ed25519.GenerateKey(rand.Reader)
	return &ca{cert: cert, key: key, pub: cpub, priv: cpriv}
}

func (c *ca) issue(t *testing.T, life time.Duration) []byte {
	t.Helper()
	c.n++
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(c.n), Subject: pkix.Name{CommonName: "test-client"},
		NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().Add(life), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		c.cert, c.pub, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (c *ca) pair(der []byte) (*tls.Certificate, error) {
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: c.priv, Leaf: leaf}, nil
}

// A clock more than 5 minutes slow, or a day fast, finds every renewed certificate not valid yet or ended. It still takes
// it, from the right CA, and Due then tells of the clock, instead of a renewal that throws each new one away.
func TestARenewalIsTakenByAClockThatIsOff(t *testing.T) {
	for _, off := range []time.Duration{-time.Hour, 30 * time.Hour} {
		c := newCA(t)
		now := func() time.Time { return time.Now().Add(off) }
		certs, err := gatewaydial.NewCertificates(c.pair, c.issue(t, 24*time.Hour), c.cert.Raw, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(1100 * time.Millisecond) // a certificate's end is in seconds, and a renewal has to end later
		if err := certs.Accept(c.issue(t, 24*time.Hour)); err != nil {
			t.Errorf("%v off: %v", off, err)
		}
		if !certs.Due() {
			t.Errorf("%v off: not due", off)
		}
		other := newCA(t)
		if err := certs.Accept(other.issue(t, 25*time.Hour)); err == nil {
			t.Errorf("%v off: a certificate of another CA was taken", off)
		}
	}
}
