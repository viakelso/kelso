package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/conformance/browserhost"
	"viakelso.com/kelso/pkg/clock"
	"viakelso.com/kelso/pkg/gatewaydial"
)

// linked is a worker enrolled with g whose first certificate lasts first, and its link; later ones last a day.
func linked(t *testing.T, first time.Duration, log *slog.Logger) (*browserhost.FakeGateway, *link, string) {
	t.Helper()
	g := browserhost.NewFakeGateway(t, clock.NewFake(time.Now()))
	g.CertLife(first)
	state := newState(t, g)
	enrolNow(t, g, state)
	g.CertLife(24 * time.Hour)
	l, err := openLink(state, limits{streams, window, window}, log)
	if err != nil {
		t.Fatal(err)
	}
	return g, l, state
}

// carry opens a stream as the worker does for an agent, and returns the gateway's refusal of it: the fake knows no such
// stream, so a refusal for that reason means that the connection was let in.
func carry(ctx context.Context, l *link) error {
	s := l.linkClient().Carry(ctx)
	defer func() { _ = s.CloseRequest() }()
	if err := s.Send(&v1.CarryUp{Frame: &v1.CarryUp_Attach{Attach: &v1.Attach{StreamId: 1}}}); err != nil {
		return err
	}
	_, err := s.Receive()
	return err
}

// A Connect renews a certificate that is due first, and later requests go over a connection that shows the new one:
// the gateway takes only a certificate in date on a Connect or a Carry, and a connection shows the one of its handshake.
// Without a new connection the link would be refused once the first certificate ends, renewed or not.
func TestARenewedCertificateIsShown(t *testing.T) {
	_, l, state := linked(t, 2*time.Second, quiet())
	first := l.certs.Current().Leaf
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := l.linkClient().Connect(ctx)
	if err := s.Send(&v1.HostFrame{Frame: &v1.HostFrame_Hello{Hello: &v1.Hello{}}}); err != nil {
		t.Fatal(err)
	}
	if l.certs.Current().Leaf.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatal("not renewed before the Connect")
	}
	time.Sleep(time.Until(first.NotAfter) + 500*time.Millisecond)
	if err := carry(ctx, l); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("a stream after the first certificate ended: %v", err)
	}
	again, err := openLink(state, limits{streams, window, window}, quiet())
	if err != nil || again.certs.Current().Leaf.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Errorf("the renewed certificate isn't written down: %v", err)
	}
}

// The renewal looks every renewCheck whether the certificate is due, by the wall clock.
func TestTheCertificateRenews(t *testing.T) {
	was := renewCheck
	renewCheck = 50 * time.Millisecond
	t.Cleanup(func() { renewCheck = was })
	_, l, _ := linked(t, gatewaydial.RenewBefore+time.Second, quiet())
	first := l.certs.Current().Leaf
	ctx, cancel := context.WithCancel(t.Context())
	renewing := make(chan struct{})
	go func() { defer close(renewing); l.renew(ctx) }()
	defer func() { cancel(); <-renewing }()
	for end := time.Now().Add(20 * time.Second); l.certs.Current().Leaf.SerialNumber.Cmp(first.SerialNumber) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not renewed")
		}
	}
}

// A renewed certificate that is due again at once, as when this machine's clock is hours ahead, is said once, and no
// renewal follows for renewQuiet: without the pause the worker would ask as fast as the gateway answers.
func TestAClockThatSeemsWrongIsSaidOnce(t *testing.T) {
	var said syncBuffer
	g, l, _ := linked(t, time.Hour, slog.New(slog.NewTextHandler(&said, nil)))
	g.CertLife(time.Hour)
	first := l.certs.Current().Leaf
	time.Sleep(1100 * time.Millisecond) // a certificate's end is in seconds, and a renewal has to end later
	for range 5 {
		l.renewIfDue(t.Context())
	}
	if l.certs.Current().Leaf.SerialNumber.Int64() != first.SerialNumber.Int64()+1 {
		t.Errorf("renewed from %v to %v", first.SerialNumber, l.certs.Current().Leaf.SerialNumber)
	}
	if n := strings.Count(said.String(), "clock seems hours wrong"); n != 1 {
		t.Errorf("said %d times: %s", n, said.String())
	}
}

// A renewed certificate from another CA than the workspace's is refused, and the one on disk stays.
func TestARenewalFromAnotherCAIsRefused(t *testing.T) {
	g, l, state := linked(t, time.Hour, quiet())
	before, err := os.ReadFile(filepath.Join(state, certFile))
	if err != nil {
		t.Fatal(err)
	}
	g.Wrong(browserhost.WrongIssuer)
	if err := l.renewOnce(t.Context()); err == nil {
		t.Fatal("taken")
	}
	after, _ := os.ReadFile(filepath.Join(state, certFile))
	if string(after) != string(before) {
		t.Error("the certificate on disk was replaced")
	}
	if b, _ := pem.Decode(after); b == nil || !l.certs.Current().Leaf.Equal(mustParse(t, b.Bytes)) {
		t.Error("the certificate of now was replaced")
	}
}

// What only a person can undo is said once, in a sentence that says what to do; the gateway's texts are the fake's.
func TestRefusalsAreSaidOnce(t *testing.T) {
	if hostWithdrawn != browserhost.Withdrawn || hostGone != browserhost.Gone {
		t.Fatal("the gateway's texts")
	}
	for _, c := range []struct{ text, said string }{{browserhost.Withdrawn, saidWithdrawn}, {browserhost.Gone, saidGone}} {
		var said syncBuffer
		g, l, _ := linked(t, time.Hour, slog.New(slog.NewJSONHandler(&said, nil)))
		g.Refusing(c.text)
		for range 3 {
			if err := l.renewOnce(t.Context()); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Fatalf("a renewal: %v", err)
			}
			if err := carry(t.Context(), l); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Fatalf("a stream: %v", err)
			}
		}
		if n := strings.Count(said.String(), c.said[:40]); n != 1 {
			t.Errorf("%q said %d times: %s", c.text, n, said.String())
		}
	}
	var said syncBuffer
	_, l, _ := linked(t, time.Hour, slog.New(slog.NewJSONHandler(&said, nil)))
	l.heard(connect.NewError(connect.CodeUnavailable, errors.Join(gatewaydial.ErrCertificateRefused, errors.New("remote error"))))
	l.heard(gatewaydial.ErrCertificateRefused)
	if n := strings.Count(said.String(), saidCA[:40]); n != 1 {
		t.Errorf("a refused certificate said %d times: %s", n, said.String())
	}
}

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
