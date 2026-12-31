package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

func TestControlSocketPeer(t *testing.T) {
	dir := t.TempDir()
	ln, err := listenControl(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	fi, err := os.Stat(filepath.Join(dir, socketFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v %v", fi.Mode().Perm(), err)
	}
	if _, err := listenControl(context.Background(), dir); err == nil {
		t.Fatal("a second broker listened on the same state directory")
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	var d net.Dialer
	c, err := d.DialContext(context.Background(), "unix", filepath.Join(dir, socketFile))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	srv := <-accepted
	defer func() { _ = srv.Close() }()
	if !samePeer(srv) {
		t.Fatal("this process's own user was refused")
	}
	if peerCheckSupported {
		a, b := net.Pipe()
		defer func() { _ = a.Close(); _ = b.Close() }()
		if samePeer(a) {
			t.Fatal("a connection with no peer credentials was accepted")
		}
	}
}

// TestRefusalMessage: a refused command names its code once, then the reason, without the error's own
// prefix and code again ("refused (endpoint_unreachable): state: refused: endpoint_unreachable: …").
func TestRefusalMessage(t *testing.T) {
	reason := "imap://imap.example.com:993: connect timeout (no answer in 8s)" + state.UnreachableHint
	for _, c := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("credential set: %w", &state.ChangeError{Code: brokerlocal.CodeEndpointUnreachable, Reason: reason}),
			"refused (endpoint_unreachable): " + reason},
		{&state.ChangeError{Code: brokerlocal.CodeAccountProbeFailed}, "refused (account_probe_failed)"},
		{&grant.Error{Code: grant.RefusalLocalOnly, Reason: "credential op not allowed over the tunnel"},
			"refused (local_only): credential op not allowed over the tunnel"},
		{errors.New("no running broker"), "no running broker"},
	} {
		got := refusedError(controlResponse{Error: errMessage(c.err), Code: errCode(c.err)}).Error()
		if got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
		if strings.Count(got, "endpoint_unreachable") > 1 || strings.Contains(got, "state:") {
			t.Errorf("%q repeats the code or names the package", got)
		}
	}
}

// Whoever stops a broker may copy its folder next, so the control socket ends with the last command. A connection that never sends one
// holds nothing up.
func TestTheControlSocketEndsWithItsLastCommand(t *testing.T) {
	dir, err := os.MkdirTemp("", "kc") // a short path, as the socket's must be
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	ln, err := listenControl(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	begun, goOn, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		serveControl(ctx, ln, func(controlRequest) controlResponse { close(begun); <-goOn; return controlResponse{OK: true} })
	}()
	silent, err := dialControl(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	answer := make(chan error, 1)
	go func() {
		res, err := callControl(context.Background(), dir, controlRequest{Cmd: "status"})
		if err == nil && !res.OK {
			err = errors.New(res.Error)
		}
		answer <- err
	}()
	<-begun
	stop()
	select {
	case <-ended:
		t.Error("it ended before the command")
	case <-time.After(200 * time.Millisecond):
	}
	close(goOn)
	if err := <-answer; err != nil {
		t.Errorf("the command's answer: %v", err)
	}
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Error("a silent connection holds it up")
	}
}

// A command that is done holds nothing up either: its client may have stopped reading in the middle of a large answer.
func TestAnAnswerNobodyReadsDoesNotHoldTheStop(t *testing.T) {
	dir, err := os.MkdirTemp("", "kc") // a short path, as the socket's must be
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	ln, err := listenControl(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	large, err := json.Marshal(strings.Repeat("x", 4<<20)) // more than the socket's buffers take
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		serveControl(ctx, ln, func(controlRequest) controlResponse { return controlResponse{OK: true, Result: large} })
	}()
	c, err := dialControl(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := json.NewEncoder(c).Encode(controlRequest{Cmd: "receipts.export"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err != nil { // the answer is on its way
		t.Fatal(err)
	}
	stop()
	select {
	case <-ended:
	case <-time.After(controlTimeout / 2):
		t.Error("an answer that nobody reads holds the stop up")
	}
}
