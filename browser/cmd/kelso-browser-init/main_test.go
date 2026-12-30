package main

import (
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/browser/internal/deadline"
)

type unread struct{ t *testing.T }

func (u unread) Read([]byte) (int, error) {
	u.t.Error("went on to wait for the lease")
	return 0, errors.New("unread")
}

// A browser under root could end or replace the process that keeps its deadline. What the walls hold back is tried with
// real containers in browser/internal/containers.
func TestRefuses(t *testing.T) {
	for _, args := range []string{
		"-- true",
		"-user 0 -- true",
		"-user 4294967296 -- true", // 0, if it were cut to 32 bits
		"-user -1 -- true",
		"-user 10001",
		"-user 10001 -- /no/such/command",
		"-user 10001 -relay a.sock -- true",
		"-user 10001 -relay a.sock=0 -- true",
		"-user 10001 -relay a.sock=65536 -- true",
		"-user 10001 -relay =9222 -- true",
		"-user 10001 -relay a.sock=example.com:80 -- true",
		"-user 10001 -relay a.sock=:80 -- true",
		"-user 10001 -relay a.sock=own:0 -- true",
	} {
		if err := run(strings.Fields(args), unread{t}); err == nil {
			t.Errorf("accepted: %s", args)
		}
	}
}

// The secret has a line of its own: without it, the first answer of the lease must not be taken for one.
func TestSecretComesFirst(t *testing.T) {
	in := strings.NewReader("s3cret\nnot an answer\n")
	if err := run([]string{"-user", "10001", "-secret", "X", "--", "true"}, in); !errors.Is(err, deadline.ErrAnswer) {
		t.Errorf("%v, not the refusal of the second line", err)
	}
	if err := run([]string{"-user", "10001", "-secret", "X", "--", "true"}, strings.NewReader("")); err == nil || strings.Contains(err.Error(), "lease") {
		t.Errorf("no secret: %v", err)
	}
}

func TestRelay(t *testing.T) {
	to, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer to.Close()
	go func() {
		c, err := to.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("hello"))
		_ = c.Close()
	}()
	socket := filepath.Join(t.TempDir(), "s")
	if err := relay(socket, to.Addr().String()); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b := make([]byte, 5)
	if _, err := c.Read(b); err != nil || string(b) != "hello" {
		t.Errorf("%q, %v", b, err)
	}
}
