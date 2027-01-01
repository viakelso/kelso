package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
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
	// A gateway that refuses before it reads ends the send with io.EOF; the refusal comes with Receive.
	if err := s.Send(&v1.CarryUp{Frame: &v1.CarryUp_Attach{Attach: &v1.Attach{StreamId: 1}}}); err != nil && !errors.Is(err, io.EOF) {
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
	if n := strings.Count(said.String(), "clock seems wrong"); n != 1 {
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
}

// A renewal that the gateway refuses as unauthenticated, as after the workspace's CA was replaced, says to enrol again:
// a renewal takes an expired certificate too, so nothing else is wrong.
func TestARenewalAfterANewCAIsSaid(t *testing.T) {
	was := caAfter
	caAfter = 0
	t.Cleanup(func() { caAfter = was })
	var said syncBuffer
	g, l, _ := linked(t, time.Hour, slog.New(slog.NewJSONHandler(&said, nil)))
	if err := carry(t.Context(), l); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("a connection before: %v", err)
	}
	g.ReplaceCA()
	if err := l.renewOnce(t.Context()); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("a renewal: %v", err)
	}
	if !strings.Contains(said.String(), saidCA[:40]) {
		t.Errorf("nothing said: %s", said.String())
	}
}

// A refused certificate is said only once it has lasted caAfter, as a gateway whose database is away refuses in the same
// way for a while, and it is forgotten once a Connect is let in: a later refusal waits its time again.
func TestARefusedCertificateIsSaidWhenItLasts(t *testing.T) {
	was := caAfter
	caAfter = 100 * time.Millisecond
	t.Cleanup(func() { caAfter = was })
	var said syncBuffer
	_, l, _ := linked(t, time.Hour, slog.New(slog.NewJSONHandler(&said, nil)))
	refused := connect.NewError(connect.CodeUnavailable, errors.Join(gatewaydial.ErrCertificateRefused, errors.New("remote error")))
	count := func() int { return strings.Count(said.String(), saidCA[:40]) }
	l.heard(refused, false)
	if count() != 0 {
		t.Fatal("said at once")
	}
	time.Sleep(caAfter)
	l.heard(refused, false)
	l.heard(refused, false)
	if count() != 1 {
		t.Fatalf("said %d times once it lasted", count())
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := l.linkClient().Connect(ctx)
	if err := s.Send(&v1.HostFrame{Frame: &v1.HostFrame_Hello{Hello: &v1.Hello{}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Receive(); err != nil {
		t.Fatal(err)
	}
	l.heard(refused, false)
	if count() != 1 {
		t.Fatal("said again at once after a Connect was let in")
	}
	time.Sleep(caAfter)
	l.heard(refused, false)
	if count() != 2 {
		t.Errorf("said %d times, want a second time once it lasted again", count())
	}
}

// framing is a stream whose every Receive brings a frame.
type framing struct{ connect.StreamingClientConn }

func (framing) Receive(any) error { return nil }

// Only the first frame of a Connect forgets a refusal. The answers to the renewals of running browsers come more often
// than caAfter; if each one forgot it, a worker with a browser running would never say that the CA was replaced.
func TestOnlyTheFirstFrameOfAConnectForgets(t *testing.T) {
	was := caAfter
	caAfter = 100 * time.Millisecond
	t.Cleanup(func() { caAfter = was })
	var said syncBuffer
	_, l, _ := linked(t, time.Hour, slog.New(slog.NewJSONHandler(&said, nil)))
	refused := connect.NewError(connect.CodeUnauthenticated, errors.New("test-refused"))
	c := &heardConn{StreamingClientConn: framing{}, k: l, connect: true}
	if err := c.Receive(nil); err != nil { // the Settings
		t.Fatal(err)
	}
	l.heard(refused, true)
	time.Sleep(caAfter)
	if err := c.Receive(nil); err != nil { // an answer to a renewal of a browser
		t.Fatal(err)
	}
	l.heard(refused, true)
	if n := strings.Count(said.String(), saidCA[:40]); n != 1 {
		t.Errorf("said %d times, want once", n)
	}
}

// A good renewal forgets an earlier refusal: it proves the CA right. A short refusal long after it waits its own time.
func TestARenewalForgetsARefusal(t *testing.T) {
	was := caAfter
	caAfter = 100 * time.Millisecond
	t.Cleanup(func() { caAfter = was })
	var said syncBuffer
	_, l, _ := linked(t, time.Hour, slog.New(slog.NewJSONHandler(&said, nil)))
	refused := connect.NewError(connect.CodeUnavailable, errors.Join(gatewaydial.ErrCertificateRefused, errors.New("remote error")))
	l.heard(refused, false)
	if err := l.renewOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(caAfter)
	l.heard(refused, false)
	if strings.Contains(said.String(), saidCA[:40]) {
		t.Errorf("said at once: %s", said.String())
	}
}

// Each kind of error is said once, though the own end of a connection differs with each try.
func TestAnErrorOfTheOwnPortIsOneKind(t *testing.T) {
	a := errors.New(`Get "https://127.0.0.1:443/": read tcp 127.0.0.1:41234->127.0.0.1:443: read: connection reset by peer`)
	b := errors.New(`Get "https://127.0.0.1:443/": read tcp 127.0.0.1:41299->127.0.0.1:443: read: connection reset by peer`)
	if errorKind(a) != errorKind(b) || errorKind(a) == errorKind(errors.New("another")) {
		t.Errorf("%q and %q", errorKind(a), errorKind(b))
	}
}

// Only a terminal gets the prompt for the token: /dev/null, as in a container without -i, is a character device too.
func TestDevNullIsNoTerminal(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if terminal(f) {
		t.Error("/dev/null counts as a terminal")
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
