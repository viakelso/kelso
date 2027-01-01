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
	"net"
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
	if !strings.Contains(out.String(), "enrolled as "+g.Host()+" in wsp_") || strings.Contains(out.String(), tok.Token) {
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
	l, err := openLink(state, limits{streams, window, window}, quiet())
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

// Each check of what the gateway gives an active worker refuses that answer on its own: the bundle is the token's and
// names the pinned gateway, the id is a browser host's, the certificate is for this key and name and from the bundle's CA.
// A worker refused keeps nothing of the answer, so a later start can't use it.
func TestAWrongAnswerIsKeptNowhere(t *testing.T) {
	for _, wrong := range []string{browserhost.WrongBundle, browserhost.WrongGateway, browserhost.WrongID, browserhost.WrongKey,
		browserhost.WrongName, browserhost.WrongIssuer} {
		t.Run(wrong, func(t *testing.T) {
			g := browserhost.NewFakeGateway(t, clock.NewFake(time.Now()))
			state := newState(t, g)
			g.Wrong(wrong)
			tok := g.HostToken(keyOf(t, state))
			if err := enrolWith(t.Context(), state, tok, tok.Token+"\n", io.Discard); err == nil {
				t.Fatal("enrolled")
			}
			for _, f := range []string{certFile, gatewayFile, memoryDir} {
				if exists(filepath.Join(state, f)) {
					t.Errorf("%s is there", f)
				}
			}
		})
	}
}

// A name that another worker has ends the enrolment at once with a sentence that says so, not after ten minutes as a
// gateway that doesn't answer.
func TestATakenNameEndsAtOnce(t *testing.T) {
	g := browserhost.NewFakeGateway(t, clock.NewFake(time.Now()))
	state := newState(t, g)
	g.Wrong(browserhost.WrongTaken)
	tok := g.HostToken(keyOf(t, state))
	err := enrolWith(t.Context(), state, tok, tok.Token+"\n", io.Discard)
	if !errors.Is(err, errNameTaken) || g.Registrations() != 1 || exists(filepath.Join(state, joinFile)) {
		t.Fatalf("%v after %d registrations", err, g.Registrations())
	}
}

// While the gateway doesn't answer, each new error is said once, and the end says where the token stays.
func TestAGatewayThatDoesntAnswerIsSaidOnce(t *testing.T) {
	wasPoll, wasFor := registerPoll, retryFor
	registerPoll, retryFor = 10*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { registerPoll, retryFor = wasPoll, wasFor })
	g := browserhost.NewFakeGateway(t, clock.NewFake(time.Now()))
	state := newState(t, g)
	tok := g.HostToken(keyOf(t, state))
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tok.Gateway = "https://" + closed.Addr().String()
	_ = closed.Close()
	var out bytes.Buffer
	err = enrolWith(t.Context(), state, tok, tok.Token+"\n", &out)
	if err == nil || !strings.Contains(err.Error(), joinFile) || strings.Contains(err.Error(), tok.Token) {
		t.Fatalf("the end: %v", err)
	}
	if n := strings.Count(out.String(), "doesn't answer yet"); n != 1 {
		t.Errorf("said %d times: %q", n, out.String())
	}
}

// A worker that was enrolled and has lost its key makes no new one, with -enrol or with -key: that would be another worker
// with this one's memory.
func TestAWorkerThatLostItsKeySaysSo(t *testing.T) {
	g := browserhost.NewFakeGateway(t, clock.NewFake(time.Now()))
	state := newState(t, g)
	enrolNow(t, g, state)
	if err := os.Remove(filepath.Join(state, keyFile)); err != nil {
		t.Fatal(err)
	}
	n := g.Registrations()
	tok := g.HostToken("")
	err := enrolWith(t.Context(), state, tok, tok.Token+"\n", io.Discard)
	if err == nil || !strings.Contains(err.Error(), "key is missing") || g.Registrations() != n || exists(filepath.Join(state, keyFile)) {
		t.Fatalf("%v after %d registrations", err, g.Registrations()-n)
	}
	// -key first, as setup runs it: it makes none either.
	if err := run(options{key: true, state: state}, quiet(), nil, io.Discard); err == nil || !strings.Contains(err.Error(), "key is missing") ||
		exists(filepath.Join(state, keyFile)) {
		t.Fatalf("-key: %v", err)
	}
}
