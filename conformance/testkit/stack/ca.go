package stack

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"time"

	"viakelso.com/kelso/conformance/fakes"
)

// CA is a throwaway certificate authority: it issues the gateway's TLS certificate and front's. Its key lives only in
// memory; Pool and PEM are what clients trust.
type CA struct {
	Cert *x509.Certificate
	Pool *x509.CertPool
	PEM  []byte // the certificate, for SSL_CERT_FILE and NODE_EXTRA_CA_CERTS

	key *ecdsa.PrivateKey
}

// Lifetime is how long the CA and its certificates are valid: a dev stack may run for weeks of development.
const Lifetime = 30 * 24 * time.Hour

// NewCA makes a CA valid for Lifetime. Its key is in memory only, and X.509 name constraints bound what it can
// vouch for to localhost, loopback addresses and the hosts of the fakes (FrontHosts and the mail server's): a process told to trust it
// (SSL_CERT_FILE, NODE_EXTRA_CA_CERTS) trusts it for nothing else.
func NewCA() (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	_, v4, _ := net.ParseCIDR("127.0.0.0/8")
	_, v6, _ := net.ParseCIDR("::1/128")
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kelso test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(Lifetime + time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: append([]string{"localhost", fakes.HostMail}, FrontHosts()...),
		PermittedIPRanges: []*net.IPNet{v4, v6}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &CA{Cert: cert, Pool: pool, key: key, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

// IssuePEM returns a leaf certificate and its key (PEM) for names (DNS names or IP addresses).
func (ca *CA) IssuePEM(names ...string) (certPEM, keyPEM []byte, err error) {
	if len(names) == 0 {
		return nil, nil, errors.New("stack: a certificate needs a name")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, nil, err
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(Lifetime),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), nil
}

// Issue is IssuePEM as a tls.Certificate.
func (ca *CA) Issue(names ...string) (tls.Certificate, error) {
	c, k, err := ca.IssuePEM(names...)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(c, k)
}
