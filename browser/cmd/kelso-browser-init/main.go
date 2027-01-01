// Command kelso-browser-init is the first process of a browser container (38 Leases). It runs the browser under another
// user and ends the container with the lease: when it exits, the kernel kills everything else in the container. The
// answers to the lease renewals come over standard input, which the browser's user can't reach. With -secret, a line
// before them is the value of an environment variable of the command, so that it is on no command line and `docker
// inspect` doesn't show it. The browser's user can read it.
//
//	kelso-browser-init -user 10001 -relay /run/kelso/cdp.sock=9222 -- /usr/bin/start-browser
//
// The container's network has no address of the machine in it, so kelso-browserd reaches the browser over sockets in a
// shared directory: each -relay passes one on to a port on loopback, or on the container's own address ("own"). Neko's
// picture needs the latter: its WebRTC library assigns a connection by the address it arrives on, and leaves out
// loopback.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"viakelso.com/kelso/browser/internal/deadline"
)

func main() {
	if err := run(os.Args[1:], os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, "kelso-browser-init:", err)
		os.Exit(1)
	}
}

func run(args []string, in io.Reader) error {
	fs := flag.NewFlagSet("kelso-browser-init", flag.ContinueOnError)
	user := fs.Uint("user", 0, "user and group id of the command; not 0")
	secret := fs.String("secret", "", "environment variable of the command whose value is the first line of the input")
	relays := map[string]string{}
	fs.Func("relay", "socket=port on loopback, or socket=own:port on the container's address; can be repeated", func(s string) error {
		path, to, _ := strings.Cut(s, "=")
		port, own := strings.CutPrefix(to, "own:")
		if n, err := strconv.ParseUint(port, 10, 16); path == "" || err != nil || n == 0 {
			return errors.New("not socket=port or socket=own:port")
		}
		host := "127.0.0.1"
		if own {
			var err error
			if host, err = ownAddress(); err != nil {
				return err
			}
		}
		relays[path] = net.JoinHostPort(host, port)
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return err
	}
	id := uint32(*user) //nolint:gosec // checked in the next line
	if *user == 0 || uint(id) != *user || fs.NArg() == 0 {
		return errors.New("needs a -user that isn't root and a command")
	}
	path, err := exec.LookPath(fs.Arg(0))
	if err != nil {
		return err
	}
	r := bufio.NewReader(in)
	env := os.Environ()
	if *secret != "" {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return errors.New("no line with the secret")
		}
		env = append(env, *secret+"="+strings.TrimSuffix(string(line), "\n"))
	}
	lease, err := deadline.Follow(r)
	if err != nil {
		return err
	}
	for path, to := range relays {
		if err := relay(path, to); err != nil {
			return err
		}
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		return err
	}
	pid, err := syscall.ForkExec(path, fs.Args(), &syscall.ProcAttr{ //nolint:gosec // the command line of the container
		Env:   env,
		Files: []uintptr{null.Fd(), os.Stdout.Fd(), os.Stderr.Fd()}, // never the standard input
		Sys:   &syscall.SysProcAttr{Setsid: true, Credential: &syscall.Credential{Uid: id, Gid: id}},
	})
	if err != nil {
		return err
	}
	gone := make(chan bool, 1)
	go func() {
		for { // the first process also has to collect the processes nobody waits for
			var status syscall.WaitStatus
			p, err := syscall.Wait4(-1, &status, 0, nil)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if err != nil || p == pid && (status.Exited() || status.Signaled()) {
				gone <- err == nil && p == pid && status.Exited() && status.ExitStatus() == 0
				return
			}
		}
	}()
	select {
	case <-lease.Done():
		return errors.New("the browser lease ended")
	case clean := <-gone:
		if clean {
			return nil
		}
		return errors.New("the browser ended")
	}
}

// ownAddress is the container's address in the one network it has.
func ownAddress() (string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() {
			return p.Addr().String(), nil
		}
	}
	return "", errors.New("the container has no address")
}

// relay passes connections to a socket on to an address in the container.
func relay(path, to string) error {
	ln, err := net.Listen("unix", path) //nolint:noctx // for as long as the process runs
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o660); err != nil { //nolint:gosec // the group is kelso-browserd's
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r, err := net.Dial("tcp", to) //nolint:noctx // loopback
				if err != nil {
					return
				}
				defer r.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(r, c); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, r); done <- struct{}{} }()
				<-done
			}()
		}
	}()
	return nil
}
