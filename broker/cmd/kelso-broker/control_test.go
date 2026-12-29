package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
