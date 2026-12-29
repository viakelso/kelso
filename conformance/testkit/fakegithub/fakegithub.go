// Package fakegithub is a stand-in for api.github.com in the end-to-end suites: the web admin against a real gateway
// (the broker reaches it through its kelso_e2e hook) and the real install (a release broker reaches it over the test
// network, as a service on the broker's network: the network's DNS names it, its CA is in the system roots and the
// broker's outbound_allow_private lists the host).
//
// It answers the identity probe (GET /user), the repository lookup GitHub writes resolve their repo_id with (GET
// /repos/acme/api) and an issue comment on acme/api; everything else is 404. Each request it sees is written to the
// log as "METHOD PATH", so a suite can check what reached the service and when.
package fakegithub

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Host is the name the fake answers for.
const Host = "api.github.com"

// SecondToken belongs to a second account; every other token is the first's. One account is one connection.
const SecondToken = "e2e-second-token-not-a-secret" //nolint:gosec // G101: a made-up token for the fake

// Cert makes a self-signed certificate for Host that is also its own CA, valid for a day: the PEM goes into the
// broker's trust (SSL_CERT_FILE, or the system roots), the tls.Certificate into the server.
func Cert() (tls.Certificate, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: Host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{Host},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// Handler serves the fake API and writes "METHOD PATH" to log for every request, before answering it.
func Handler(log io.Writer) http.Handler {
	var mu sync.Mutex
	answer := func(w http.ResponseWriter, status int, body string) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /user", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.Header.Get("Authorization"), SecondToken) {
			answer(w, http.StatusOK, `{"id":5550004,"login":"e2e-second"}`)
			return
		}
		answer(w, http.StatusOK, `{"id":5550001,"login":"e2e-user"}`)
	})
	mux.HandleFunc("GET /repos/acme/api", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, http.StatusOK, `{"id":5550002,"full_name":"acme/api","name":"api","owner":{"login":"acme"}}`)
	})
	mux.HandleFunc("POST /repos/acme/api/issues/{number}/comments", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Body string `json:"body"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
			answer(w, http.StatusBadRequest, `{"message":"Problems parsing JSON"}`)
			return
		}
		out, _ := json.Marshal(map[string]any{"id": 5550003, "body": in.Body, "user": map[string]any{"login": "e2e-user"},
			"author_association": "OWNER", "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z",
			"html_url": "https://github.com/acme/api/issues/" + r.PathValue("number") + "#issuecomment-5550003"})
		answer(w, http.StatusCreated, string(out))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, http.StatusNotFound, `{"message":"Not Found"}`)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		_, _ = fmt.Fprintf(log, "%s %s\n", r.Method, r.URL.Path)
		mu.Unlock()
		mux.ServeHTTP(w, r)
	})
}
