package fakes

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
)

// OIDCControlClient is a client_secret_basic relying party, as the control handler registers it.
type OIDCControlClient struct {
	ID           string   `json:"id"`
	Secret       string   `json:"secret"`
	RedirectURIs []string `json:"redirect_uris"`
}

// OIDCControlEvent is a deprovisioning event to send, with the PEM roots the relying party's certificate chains to
// (empty: the system's).
type OIDCControlEvent struct {
	OIDCEvent
	CA string `json:"ca"`
}

// ControlHandler drives a provider that runs in another process (conformance/cmd/kelso-fake-oidc, in a container
// next to a gateway's) as a test drives one in its own process:
//
//	GET  /issuer    the issuer URL
//	GET  /ca        the CA certificate (PEM)
//	POST /register  an OIDCControlClient (JSON)
//	POST /signin    the OIDCLogin the next authorize request uses (JSON)
//	POST /event     send a deprovisioning event (OIDCControlEvent, JSON): answers {"status": the relying party's}
//
// It has no authentication: serve it to the test's host only.
func (o *OIDC) ControlHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /issuer", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(o.Issuer)) })
	mux.HandleFunc("GET /ca", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(o.CA.PEM) })
	mux.HandleFunc("POST /register", func(w http.ResponseWriter, r *http.Request) {
		var c OIDCControlClient
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&c); err != nil || c.ID == "" {
			http.Error(w, "an OIDCControlClient with an id", http.StatusBadRequest)
			return
		}
		o.Register(OIDCClient{ID: c.ID, Secret: c.Secret, RedirectURIs: c.RedirectURIs})
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /event", func(w http.ResponseWriter, r *http.Request) {
		var e OIDCControlEvent
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&e); err != nil {
			http.Error(w, "an OIDCControlEvent", http.StatusBadRequest)
			return
		}
		client := http.DefaultClient
		if e.CA != "" {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(e.CA)) {
				http.Error(w, "ca is not PEM", http.StatusBadRequest)
				return
			}
			client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
		}
		status, err := o.SendEvent(r.Context(), client, e.OIDCEvent)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"status": status})
	})
	mux.HandleFunc("POST /signin", func(w http.ResponseWriter, r *http.Request) {
		var l OIDCLogin
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&l); err != nil || l.Subject == "" {
			http.Error(w, "an OIDCLogin with a subject", http.StatusBadRequest)
			return
		}
		o.SignIn(l)
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
