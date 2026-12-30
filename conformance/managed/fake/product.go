package fake

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"time"

	"viakelso.com/kelso/conformance/managed"
)

// Info is what a product in another process needs to run against a fake. The keys are made for one run.
type Info struct {
	Gateway   string      `json:"gateway"` // the issuer
	Control   string      `json:"control"` // takes orders
	CAFile    string      `json:"ca_file"`
	ClientID  string      `json:"client_id"`
	Manage    managed.JWK `json:"manage_key"`
	Act       managed.JWK `json:"act_key"`
	ReturnURL string      `json:"return_url"`
}

// Session is a fake with one app, for a product in another process.
type Session struct {
	Gateway *Gateway
	Info    Info
	Client  *http.Client // trusts the gateway
	server  *httptest.Server
	control *http.Server
}

// StartSession serves a gateway and its control address on loopback and writes info.json and ca.pem into dir.
func StartSession(gateway, control, returnURL, dir string) (*Session, error) {
	manage, err := managed.NewKey("manage-1", "ES256")
	if err != nil {
		return nil, err
	}
	act, err := managed.NewKey("act-1", "ES256")
	if err != nil {
		return nil, err
	}
	s := &Session{Info: Info{ClientID: "app_" + managed.Random(26), ReturnURL: returnURL, CAFile: filepath.Join(dir, "ca.pem")}}
	if s.Info.Manage, err = manage.Private(); err != nil {
		return nil, err
	}
	if s.Info.Act, err = act.Private(); err != nil {
		return nil, err
	}
	s.Gateway, s.server, err = Start(gateway, Options{Apps: []App{{ClientID: s.Info.ClientID, Manage: []managed.JWK{manage.Public},
		Act: []managed.JWK{act.Public}, ReturnURLs: []string{returnURL}}}})
	if err != nil {
		return nil, err
	}
	s.Client = s.server.Client()
	s.Info.Gateway = "https://" + s.server.Listener.Addr().String()
	l, err := listen(control)
	if err != nil {
		s.Close()
		return nil, err
	}
	s.Info.Control = "http://" + l.Addr().String()
	s.control = &http.Server{Handler: s.Gateway.Control(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = s.control.Serve(l) }()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.server.Certificate().Raw})
	if err := os.WriteFile(s.Info.CAFile, ca, 0o600); err != nil {
		s.Close()
		return nil, err
	}
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetIndent("", "  ")
	if err := e.Encode(s.Info); err != nil {
		s.Close()
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "info.json"), []byte(b.String()), 0o600); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Close stops both servers.
func (s *Session) Close() {
	s.server.CloseClientConnections()
	s.server.Close()
	if s.control != nil {
		_ = s.control.Close()
	}
}
