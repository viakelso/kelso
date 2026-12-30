package testkit

import (
	"net"
	"strconv"
	"testing"
)

// ReserveAddr picks a port below the ephemeral range that a listener can take after release.
func TestReserveAddrBelowTheEphemeralRange(t *testing.T) {
	top := ephemeralStart()
	for range 20 {
		a, release, err := ReserveAddr("127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		release()
		host, port, err := net.SplitHostPort(a)
		if err != nil || host != "127.0.0.1" {
			t.Fatalf("ReserveAddr = %q", a)
		}
		p, _ := strconv.Atoi(port)
		if top-portFloor >= 1000 && (p < portFloor || p >= top) {
			t.Fatalf("port %d outside [%d, %d)", p, portFloor, top)
		}
		ln, err := net.Listen("tcp", a)
		if err != nil {
			t.Fatalf("the port isn't free: %v", err)
		}
		_ = ln.Close()
	}
}

// ReserveAddr holds its port until release: nothing else can bind it meanwhile, and the caller's process can after.
func TestReserveAddr(t *testing.T) {
	a, release, err := ReserveAddr("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if ln, err := net.Listen("tcp", a); err == nil {
		_ = ln.Close()
		release()
		t.Fatalf("%s could be bound while reserved", a)
	}
	release()
	release() // a second release is harmless
	ln, err := net.Listen("tcp", a)
	if err != nil {
		t.Fatalf("%s isn't free after release: %v", a, err)
	}
	_ = ln.Close()
}

func TestListenAvoidsBadPorts(t *testing.T) {
	for _, p := range []int{6667, 10080, 5060} {
		if !badPort[p] {
			t.Errorf("port %d browsers refuse is not in badPort", p)
		}
	}
	ln, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if p := ln.Addr().(*net.TCPAddr).Port; badPort[p] {
		t.Errorf("Listen gave bad port %d", p)
	}
	addr, release, err := ReserveAddr("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, p, _ := net.SplitHostPort(addr); p == "" {
		t.Errorf("ReserveAddr gave %q", addr)
	}
}
