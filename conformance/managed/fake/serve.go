package fake

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"time"
)

// Start serves a gateway with options o at a loopback address, or at any free one when it is empty. Origin is set to it.
// The certificate is httptest's, whose key everybody has: trust it in a test's process only.
func Start(address string, o Options) (*Gateway, *httptest.Server, error) {
	var g *Gateway
	l, err := listen(address)
	if err != nil {
		return nil, nil, err
	}
	s := &httptest.Server{Listener: l, Config: &http.Server{ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { g.ServeHTTP(w, r) })}}
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	o.Origin = "https://" + s.Listener.Addr().String()
	if g, err = New(o); err != nil {
		_ = l.Close()
		return nil, nil, err
	}
	s.StartTLS()
	return g, s, nil
}

func listen(address string) (net.Listener, error) {
	if address == "" {
		address = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, errors.New("the fake serves a loopback address only")
	}
	return new(net.ListenConfig).Listen(context.Background(), "tcp", address)
}
