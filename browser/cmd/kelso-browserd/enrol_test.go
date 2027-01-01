package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/browser/internal/memory"
	"viakelso.com/kelso/conformance/browserhost"
	"viakelso.com/kelso/pkg/clock"
	"viakelso.com/kelso/pkg/gatewaydial"
	"viakelso.com/kelso/pkg/sas"
)

// syncBuffer is what a command printed, read while it runs.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// newState is a worker's state folder that trusts the fake gateway's TLS certificate.
func newState(t *testing.T, g *browserhost.FakeGateway) string {
	t.Helper()
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, rootsFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: g.CA().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return state
}

// keyOf runs -key and returns what it printed.
func keyOf(t *testing.T, state string) string {
	t.Helper()
	var out bytes.Buffer
	if err := run(options{key: true, state: state}, quiet(), nil, &out); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out.String())
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func enrolWith(ctx context.Context, state string, tok browserhost.HostToken, token string, out io.Writer) error {
	return enrol(ctx, state, enrolOptions{gateway: tok.Gateway, gatewayIdentity: tok.GatewayIdentity, trustBundleHash: tok.TrustBundleHash},
		strings.NewReader(token), out)
}

// enrolNow enrols a worker in state with a local token of g, as setup does.
func enrolNow(t *testing.T, g *browserhost.FakeGateway, state string) {
	t.Helper()
	tok := g.HostToken(keyOf(t, state))
	if err := enrolWith(t.Context(), state, tok, tok.Token+"\n", io.Discard); err != nil {
		t.Fatal(err)
	}
}

// A local token enrols the worker at once: it keeps its certificate, the gateway it pins and a new memory, and nothing
// of the join. Its key is made once: asking again gives the same one.
func TestALocalTokenEnrolsAtOnce(t *testing.T) {
	g := browserhost.NewFakeGateway(t, clock.NewFake(time.Now()))
	state := newState(t, g)
	id := keyOf(t, state)
	if !strings.HasPrefix(id, "brk_") || keyOf(t, state) != id {
		t.Fatalf("the key %q, then %q", id, keyOf(t, state))
	}
	tok := g.HostToken(id)
	var out bytes.Buffer
	if err := enrolWith(t.Context(), state, tok, tok.Token+"\n", &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "enrolled as "+g.Host()) || strings.Contains(out.String(), tok.Token) {
		t.Errorf("it said %q", out.String())
	}
	for _, f := range []string{certFile, gatewayFile, memoryDir} {
		if !exists(filepath.Join(state, f)) {
			t.Errorf("no %s", f)
		}
	}
	if exists(filepath.Join(state, joinFile)) {
		t.Error("the join is still written down, with its token")
	}
	l, err := openLink(state, limits{streams, window, window})
	if err != nil || l.enrolled.Host != g.Host() || keyID(l.key) != id {
		t.Fatalf("the link: %+v, %v", l, err)
	}
}

// A pasted token makes the worker wait, showing its code, until a person types it. A restart meanwhile goes on with the
// same token, without it given again, and shows the same code.
func TestAPastedTokenWaitsForItsCode(t *testing.T) {
	was := registerPoll
	registerPoll = 20 * time.Millisecond
	t.Cleanup(func() { registerPoll = was })
	g := browserhost.NewFakeGateway(t, clock.NewFake(time.Now()))
	state := newState(t, g)
	key, err := identity(state, true)
	if err != nil {
		t.Fatal(err)
	}
	tok := g.HostToken("")
	gid, _ := base64.RawURLEncoding.DecodeString(tok.GatewayIdentity)
	tokenID, _ := gatewaydial.JoinTokenID(tok.Token)
	code, _ := sas.DeriveHost(key.Public().(ed25519.PublicKey), gid, tokenID)

	waits := func(token string) (stop func() error, out *syncBuffer) {
		ctx, cancel := context.WithCancel(t.Context())
		out = &syncBuffer{}
		done := make(chan error, 1)
		go func() { done <- enrolWith(ctx, state, tok, token, out) }()
		for end := time.Now().Add(10 * time.Second); !strings.Contains(out.String(), code); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("no code shown: %q", out.String())
			}
		}
		return func() error { cancel(); return <-done }, out
	}
	stop, _ := waits(tok.Token + "\n")
	if err := stop(); !errors.Is(err, context.Canceled) || !exists(filepath.Join(state, joinFile)) {
		t.Fatalf("a restart while it waits: %v", err)
	}
	stop, out := waits("")
	g.Approve(tok.Token)
	for end := time.Now().Add(10 * time.Second); !strings.Contains(out.String(), "enrolled as"); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not enrolled once approved: %q", out.String())
		}
	}
	if err := stop(); err != nil || exists(filepath.Join(state, joinFile)) || !exists(filepath.Join(state, memoryDir)) {
		t.Fatalf("after the approval: %v", err)
	}
}

// A token the gateway refuses ends the enrolment at once with one sentence: it isn't tried again, and isn't kept.
func TestARefusedTokenEndsAtOnce(t *testing.T) {
	g := browserhost.NewFakeGateway(t, clock.NewFake(time.Now()))
	state := newState(t, g)
	tok := g.HostToken(keyOf(t, state))
	g.Refuse(tok.Token)
	err := enrolWith(t.Context(), state, tok, tok.Token+"\n", io.Discard)
	if !errors.Is(err, errRefused) || g.Registrations() != 1 || exists(filepath.Join(state, joinFile)) || exists(filepath.Join(state, memoryDir)) {
		t.Fatalf("%v after %d registrations", err, g.Registrations())
	}
	if err := enrolWith(t.Context(), state, tok, "", io.Discard); err == nil || g.Registrations() != 1 {
		t.Errorf("again without a token: %v after %d registrations", err, g.Registrations())
	}
}

// A gateway whose identity doesn't vouch for its TLS key never gets the token.
func TestATokenGoesOnlyToItsGateway(t *testing.T) {
	g := browserhost.NewFakeGateway(t, clock.NewFake(time.Now()))
	state := newState(t, g)
	tok := g.HostToken(keyOf(t, state))
	g.Unbind(true)
	err := enrolWith(t.Context(), state, tok, tok.Token+"\n", io.Discard)
	if !errors.Is(err, gatewaydial.ErrBindingMissing) || g.Registrations() != 0 {
		t.Fatalf("%v after %d registrations", err, g.Registrations())
	}
	g.Unbind(false)
	if err := enrolWith(t.Context(), state, tok, "", io.Discard); err != nil {
		t.Errorf("once it proves to be the gateway: %v", err)
	}
}

// A worker that was enrolled and has lost its memory doesn't go on as a new one: it says so, spends no token and makes
// no memory. Its key stays.
func TestAWorkerThatLostItsMemorySaysSo(t *testing.T) {
	g := browserhost.NewFakeGateway(t, clock.NewFake(time.Now()))
	state := newState(t, g)
	enrolNow(t, g, state)
	id := keyOf(t, state)
	if err := os.RemoveAll(filepath.Join(state, memoryDir)); err != nil {
		t.Fatal(err)
	}
	n := g.Registrations()
	tok := g.HostToken(id)
	err := enrolWith(t.Context(), state, tok, tok.Token+"\n", io.Discard)
	if err == nil || !strings.Contains(err.Error(), "memory is missing") || g.Registrations() != n || exists(filepath.Join(state, memoryDir)) {
		t.Fatalf("%v after %d registrations", err, g.Registrations()-n)
	}
	if keyOf(t, state) != id {
		t.Error("the key was replaced")
	}
	if _, err := memory.Open(filepath.Join(state, memoryDir)); !errors.Is(err, memory.ErrLost) {
		t.Errorf("the memory: %v", err)
	}
}

// The certificate renews itself before it ends, over the link that checks the gateway, and the new one is written down.
func TestTheCertificateRenews(t *testing.T) {
	wasBefore, wasRetry := renewBefore, renewRetry
	renewBefore, renewRetry = time.Hour-200*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { renewBefore, renewRetry = wasBefore, wasRetry })
	g := browserhost.NewFakeGateway(t, clock.NewFake(time.Now()))
	g.CertLife(time.Hour)
	state := newState(t, g)
	enrolNow(t, g, state)
	l, err := openLink(state, limits{streams, window, window})
	if err != nil {
		t.Fatal(err)
	}
	first := l.certs.get().Leaf
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	renewing := make(chan struct{})
	go func() { defer close(renewing); l.renew(ctx, state, quiet()) }()
	defer func() { cancel(); <-renewing }()
	for end := time.Now().Add(20 * time.Second); l.certs.get().Leaf.SerialNumber.Cmp(first.SerialNumber) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not renewed")
		}
	}
	again, err := openLink(state, limits{streams, window, window})
	if err != nil || again.certs.get().Leaf.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Errorf("the renewed certificate isn't written down: %v", err)
	}
}
