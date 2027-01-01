package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/grant"
)

// The control socket lets local commands reach the running broker, which holds the store's lock: a unix socket in
// the 0700 state directory, mode 0600, one JSON request and one JSON response per connection.

const (
	maxControlRequest = 1 << 20
	// maxControlResponse bounds a response the running broker sends: a log export, base64 in JSON.
	maxControlResponse = brokerlog.MaxExportBytes/3*4 + 1<<20
	controlTimeout     = time.Minute
	lastAnswer         = 3 * time.Second // how long a client has to read its answer once the broker stops
)

type controlRequest struct {
	Cmd  string          `json:"cmd"`
	Args json.RawMessage `json:"args,omitempty"`
}

type controlResponse struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
	Code   string          `json:"code,omitempty"`
}

// listenControl opens the control socket, replacing a stale one left by a broker that died.
func listenControl(ctx context.Context, dir string) (net.Listener, error) {
	path := filepath.Join(dir, socketFile)
	d := net.Dialer{Timeout: time.Second}
	if c, err := d.DialContext(ctx, "unix", path); err == nil {
		_ = c.Close()
		return nil, errDaemonRunning
	}
	_ = os.Remove(path)
	var lc net.ListenConfig
	// Until the mode is set, others are kept out by the folder (checkDir) and by samePeer. An umask would do it too, but it is the
	// whole process's: what other stores of a pool make meanwhile would get the wrong mode.
	ln, err := lc.Listen(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// serveControl answers control requests until ctx ends. It returns when the last command is done: whoever stopped the broker may
// copy or move its folder next. A command gets the same ctx. A connection that hasn't sent one is given up,
// and one that doesn't read its answer soon after.
func serveControl(ctx context.Context, ln net.Listener, answer func(controlRequest) controlResponse) {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	var commands sync.WaitGroup
	defer commands.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if !samePeer(c) {
			_ = c.Close()
			continue
		}
		commands.Go(func() {
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(controlTimeout))
			defer context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(time.Now()) })()
			var req controlRequest
			dec := json.NewDecoder(io.LimitReader(c, maxControlRequest))
			if err := dec.Decode(&req); err != nil {
				_ = json.NewEncoder(c).Encode(controlResponse{Error: "malformed request"})
				return
			}
			res := answer(req)
			defer context.AfterFunc(ctx, func() { _ = c.SetWriteDeadline(time.Now().Add(lastAnswer)) })()
			_ = json.NewEncoder(c).Encode(res)
			clear(req.Args)
		})
	}
}

// samePeer reports whether the connecting process runs as this process's user (SO_PEERCRED / LOCAL_PEERCRED). It
// is defence in depth behind the 0700 state directory and the 0600 socket; where the platform can't tell, those are
// the protection.
func samePeer(c net.Conn) bool {
	if !peerCheckSupported {
		return true
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	uid, ok := peerUID(uc)
	return ok && uid == os.Geteuid()
}

// dispatch runs a command and wraps its result or error.
func dispatch(ctx context.Context, a *app, req controlRequest, running bool) controlResponse {
	h, ok := handlers[req.Cmd]
	if !ok {
		return controlResponse{Error: "unknown command " + req.Cmd}
	}
	if h.daemon && !running {
		return controlResponse{Error: "this command needs the running broker (kelso-broker run)"}
	}
	return respond(h.run(ctx, a, req.Args))
}

func respond(res any, err error) controlResponse {
	if err != nil {
		return controlResponse{Error: errMessage(err), Code: errCode(err)}
	}
	b, err := json.Marshal(res)
	if err != nil {
		return controlResponse{Error: "result: " + err.Error()}
	}
	return controlResponse{OK: true, Result: b}
}

// errCode returns the refusal code of a state or grant error.
func errCode(err error) string {
	if c := state.Code(err); c != "" {
		return c
	}
	var ge *grant.Error
	if errors.As(err, &ge) {
		return ge.Code
	}
	return ""
}

// errMessage is the message of a failed command. A refusal (errCode) is printed as "refused (<code>): <reason>", so its
// message is the reason alone, without the code or the error's package prefix again ("state: refused: <code>: ").
func errMessage(err error) string {
	var ce *state.ChangeError
	var ge *grant.Error
	switch {
	case errors.As(err, &ce):
		return ce.Reason
	case errors.As(err, &ge):
		return ge.Reason
	}
	return err.Error()
}

// refusedError is how the commands report a failed control response: a refusal names its code once, then its
// reason when it has one.
func refusedError(resp controlResponse) error {
	switch {
	case resp.Code != "" && resp.Error != "":
		return fmt.Errorf("refused (%s): %s", resp.Code, resp.Error)
	case resp.Code != "":
		return fmt.Errorf("refused (%s)", resp.Code)
	}
	return errors.New(resp.Error)
}

// errNoDaemon: no broker listens on the control socket.
var errNoDaemon = errors.New("no running broker")

// errDaemonRunning: a broker already runs on the state directory, and has its state file open.
var errDaemonRunning = errors.New("another kelso-broker is running on this state directory")

// dialControl connects to the running broker. It returns errNoDaemon when none listens.
func dialControl(ctx context.Context, dir string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", filepath.Join(dir, socketFile))
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil, errNoDaemon
	}
	return c, err
}

// callControl sends a request to the running broker. It returns errNoDaemon when none listens.
func callControl(ctx context.Context, dir string, req controlRequest) (controlResponse, error) {
	c, err := dialControl(ctx, dir)
	if err != nil {
		return controlResponse{}, err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(controlTimeout))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return controlResponse{}, err
	}
	var resp controlResponse
	if err := json.NewDecoder(io.LimitReader(c, maxControlResponse)).Decode(&resp); err != nil {
		return controlResponse{}, fmt.Errorf("control socket: %w", err)
	}
	return resp, nil
}

// execute runs a command on the running broker if there is one, otherwise against the state directory directly. status
// is the exception: without a running broker it is answered without the state file (offlineStatus), so asking whether a
// broker is up never holds up one that is starting.
func execute(ctx context.Context, dir string, opts options, cmd string, args any) (controlResponse, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return controlResponse{}, err
	}
	defer clear(raw)
	req := controlRequest{Cmd: cmd, Args: raw}
	for {
		resp, err := callControl(ctx, dir, req)
		if !errors.Is(err, errNoDaemon) {
			return resp, err
		}
		if cmd == "status" {
			return offlineStatus(dir)
		}
		a, err := openApp(ctx, dir, opts)
		if errors.Is(err, errDaemonRunning) {
			continue // it began to listen meanwhile: it answers
		}
		if err != nil {
			return controlResponse{}, err
		}
		defer a.close()
		return dispatch(ctx, a, req, false), nil
	}
}

// offlineStatus is status without a running broker: who the broker is, and that it isn't running.
func offlineStatus(dir string) (controlResponse, error) {
	cfg, id, err := loadBroker(dir)
	if err != nil {
		return controlResponse{}, err
	}
	if cfg.Pool {
		return controlResponse{}, errIsPool
	}
	b, err := json.Marshal(statusOf(cfg, id))
	if err != nil {
		return controlResponse{}, err
	}
	return controlResponse{OK: true, Result: b}, nil
}
