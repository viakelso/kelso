package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// TestVouched: the Connect page adds --tls-binding-only, which skips the CLI's authority check, only where no
// authority would pass. A public certificate must not lose that check, not even once it has expired.
func TestVouched(t *testing.T) {
	make := func(name string, ca bool, until time.Time, parent *x509.Certificate, by *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: until, IsCA: ca, BasicConstraintsValid: true}
		if !ca {
			c.DNSNames, c.ExtKeyUsage = []string{name}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		if parent == nil {
			parent, by = c, key
		}
		der, err := x509.CreateCertificate(rand.Reader, c, parent, key.Public(), by)
		if err != nil {
			t.Fatal(err)
		}
		if c, err = x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
		return c, key
	}
	later, before := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	root, rootKey := make("root", true, later, nil, nil)
	between, betweenKey := make("between", true, later, root, rootKey)
	leaf, _ := make("kelso.example.org", false, later, between, betweenKey)
	longer, _ := make("kelso.example.org", false, later.Add(time.Hour), between, betweenKey)
	expired, _ := make("kelso.example.org", false, before, between, betweenKey)
	local, localKey := make("local", true, later, nil, nil)
	own, _ := make("kelso.example.org", false, later, local, localKey)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(between)
	if _, err := longer.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates}); err != nil {
		t.Fatalf("the issuer-expires-first chain is valid now: %v", err)
	}
	for name, c := range map[string]struct {
		chain []*x509.Certificate
		want  bool
	}{
		"valid now, issuer expires first": {[]*x509.Certificate{longer, between}, true},
		"a public authority's":            {[]*x509.Certificate{leaf, between}, true},
		"a public authority's, expired":   {[]*x509.Certificate{expired, between}, true},
		"without the one between":         {[]*x509.Certificate{leaf}, false},
		"the local CA's":                  {[]*x509.Certificate{own}, false},
		"the local CA's, with the CA":     {[]*x509.Certificate{own, local}, false},
		"no certificate":                  {nil, false},
	} {
		var chain [][]byte
		for _, x := range c.chain {
			chain = append(chain, x.Raw)
		}
		if got := vouched(chain, roots); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
