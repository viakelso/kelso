package outbound

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/netguard"
)

// ServerAdmission admits one exact pool service origin and dials it through the current network policy.
type ServerAdmission interface {
	Check(context.Context) error
	DialContext(context.Context, string, string) (net.Conn, error)
}

func typedToken(kind, variant string, generation uint64) string {
	if kind == store.KindToken && variant == "token" && generation != 0 {
		return kind
	}
	return ""
}

func (o *Outbound) tokenServer(service, kind string, t netguard.Target) ServerAdmission {
	if o.c.SignInServer == nil || kind != store.KindToken || service != "mattermost" && service != "gitlab" {
		return nil
	}
	return o.c.SignInServer(service, "https://"+net.JoinHostPort(t.Host, portString(t.Port)))
}

func portString(port uint16) string {
	if port == 0 {
		return "443"
	}
	return strconv.Itoa(int(port))
}

func (o *Outbound) checkRecordHost(ctx context.Context, rec brokerlocal.ConnectionRecord, slot string, t netguard.Target) error {
	if o.c.SignInServer == nil || rec.Connector != "mattermost" && rec.Connector != "gitlab" {
		return o.checkHost(ctx, t)
	}
	if !slices.Contains(rec.Servers(slot, nil), "https://"+t.Authority()) {
		return o.checkHost(ctx, t)
	}
	var kind string
	if err := o.st.View(func(tx *store.Tx) error {
		meta, _, err := tx.CredentialMeta(rec.ID, slot)
		kind = typedToken(meta.Kind, meta.Variant, meta.Generation)
		return err
	}); err != nil {
		return fail("destination_not_admitted", false, "server admission unavailable")
	}
	if server := o.tokenServer(rec.Connector, kind, t); server != nil {
		if err := server.Check(ctx); err != nil {
			return fail("destination_not_admitted", false, "server admission refused")
		}
		return nil
	}
	return o.checkHost(ctx, t)
}

func (o *Outbound) tokenTransport(service, kind string, base http.RoundTripper) http.RoundTripper {
	if o.c.SignInServer == nil || kind != store.KindToken || service != "mattermost" && service != "gitlab" {
		return base
	}
	return &admittedTransport{o: o, service: service, base: base}
}

type admittedTransport struct {
	o       *Outbound
	service string
	base    http.RoundTripper
}

func (a *admittedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	target, err := netguard.ParseURL(req.URL.String())
	if err != nil {
		return nil, errors.New("outbound: invalid admitted target")
	}
	server := a.o.tokenServer(a.service, store.KindToken, target)
	if server == nil {
		return nil, errors.New("outbound: server admission unavailable")
	}
	if err := server.Check(req.Context()); err != nil {
		return nil, err
	}
	base, ok := a.base.(*http.Transport)
	if !ok {
		return nil, errors.New("outbound: admitted transport unavailable")
	}
	// A fresh HTTP/1 connection cannot inherit a withdrawn private exception from an idle pool or an HTTP/2 session.
	tr := base.Clone()
	tr.DisableKeepAlives, tr.ForceAttemptHTTP2 = true, false
	tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	var checkConnection func() error
	tr.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := server.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		tc := tls.Client(conn, &tls.Config{RootCAs: a.o.c.RootCAs, ServerName: target.Host, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
		timeout := tr.TLSHandshakeTimeout
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		handshake, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := tc.HandshakeContext(handshake); err != nil {
			_ = conn.Close()
			return nil, err
		}
		check, ok := conn.(interface{ CheckAdmission() error })
		if !ok {
			_ = conn.Close()
			return nil, errors.New("outbound: connection admission unavailable")
		}
		if err := check.CheckAdmission(); err != nil {
			_ = conn.Close()
			return nil, &state.ChangeError{Code: "destination_not_admitted"}
		}
		checkConnection = check.CheckAdmission
		return tc, nil
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err == nil && resp.StatusCode == http.StatusSwitchingProtocols {
		if socket, ok := resp.Body.(io.ReadWriteCloser); ok && checkConnection != nil {
			resp.Body = &admittedSocket{ReadWriteCloser: socket, check: checkConnection}
		}
	}
	return resp, err
}

type admittedSocket struct {
	io.ReadWriteCloser
	check func() error
}

func (s *admittedSocket) Read(p []byte) (int, error) {
	if err := s.check(); err != nil {
		_ = s.Close()
		return 0, err
	}
	n, err := s.ReadWriteCloser.Read(p)
	if denied := s.check(); denied != nil {
		_ = s.Close()
		return 0, denied
	}
	return n, err
}

func (s *admittedSocket) Write(p []byte) (int, error) {
	if err := s.check(); err != nil {
		_ = s.Close()
		return 0, err
	}
	return s.ReadWriteCloser.Write(p)
}
