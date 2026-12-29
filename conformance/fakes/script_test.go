package fakes_test

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
)

// watcher is the minimal client the change scripts are tested with: it polls the feed with ETag and sync token,
// restarts on 410, honours Retry-After on the fake clock, retries 5xx and dropped connections, and dedupes by seq.
type watcher struct {
	t       *testing.T
	env     *fakes.Env
	script  *fakes.Script
	host    string
	token   string
	sync    string
	etag    string
	seen    map[uint64]fakes.Change
	retries int // 5xx, 429 and transport failures absorbed
	restart int // 410s
	waited  time.Duration
}

func (w *watcher) get(path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(w.t.Context(), http.MethodGet, w.env.URL(w.host)+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+w.token)
	if w.etag != "" {
		req.Header.Set("If-None-Match", w.etag)
	}
	return w.env.Client().Do(req)
}

// poll reads the feed once, absorbing up to 5 faults; it returns the new changes.
func (w *watcher) poll(wait int) []fakes.Change {
	w.t.Helper()
	for attempt := 0; attempt < 6; attempt++ {
		path := fakes.ScriptPrefix + "changes?sync=" + w.sync
		if wait > 0 {
			path += "&wait=" + strconv.Itoa(wait)
		}
		resp, err := w.get(path)
		if err != nil {
			w.retries++
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusOK:
			var f fakes.Feed
			if err := json.Unmarshal(body, &f); err != nil {
				w.t.Fatalf("feed: %v", err)
			}
			w.sync, w.etag = f.Sync, resp.Header.Get("ETag")
			var fresh []fakes.Change
			for _, c := range f.Changes {
				if _, dup := w.seen[c.Seq]; !dup {
					w.seen[c.Seq] = c
					fresh = append(fresh, c)
				}
			}
			return fresh
		case resp.StatusCode == http.StatusNotModified:
			return nil
		case resp.StatusCode == http.StatusGone:
			w.restart++
			w.sync, w.etag = "", ""
		case resp.StatusCode == http.StatusTooManyRequests:
			w.retries++
			s, err := strconv.Atoi(resp.Header.Get("Retry-After"))
			if err != nil || s <= 0 {
				w.t.Fatalf("429 without Retry-After: %q", resp.Header.Get("Retry-After"))
			}
			d := time.Duration(s) * time.Second
			w.waited += d
			w.script.Advance(d)
		case resp.StatusCode >= 500:
			w.retries++
		default:
			w.t.Fatalf("feed: %d %s", resp.StatusCode, body)
		}
	}
	w.t.Fatal("feed: too many faults")
	return nil
}

type socket struct {
	c        net.Conn
	r        *bufio.Reader
	deadline time.Time // reads give up here: shortly before the test binary's -timeout, so a lost frame fails cleanly
}

func (w *watcher) dial() *socket {
	w.t.Helper()
	c, err := tls.Dial("tcp", w.env.Addr, &tls.Config{RootCAs: w.env.CA.Pool, ServerName: w.host,
		NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	if err != nil {
		w.t.Fatal(err)
	}
	_, err = fmt.Fprintf(c, "GET %ssocket HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer %s\r\n\r\n",
		fakes.ScriptPrefix, w.host, w.token)
	if err != nil {
		w.t.Fatal(err)
	}
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, nil)
	if err == nil {
		_ = resp.Body.Close() // a 101 has no body; the connection stays open
	}
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols ||
		resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		w.t.Fatalf("upgrade: %v %v", resp, err)
	}
	deadline := time.Now().Add(time.Minute)
	if d, ok := w.t.Deadline(); ok {
		deadline = time.Now().Add(time.Until(d) * 9 / 10)
	}
	return &socket{c: c, r: r, deadline: deadline}
}

// next reads one text frame; io.EOF (or another error) when the socket dropped.
func (s *socket) next() (fakes.Change, error) {
	_ = s.c.SetReadDeadline(s.deadline)
	var h [2]byte
	if _, err := io.ReadFull(s.r, h[:]); err != nil {
		return fakes.Change{}, err
	}
	if h[0] != 0x81 || h[1]&0x80 != 0 {
		return fakes.Change{}, errors.New("not an unmasked text frame")
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(s.r, b[:]); err != nil {
			return fakes.Change{}, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(s.r, b[:]); err != nil {
			return fakes.Change{}, err
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if n > 1<<20 {
		return fakes.Change{}, errors.New("frame too large")
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(s.r, p); err != nil {
		return fakes.Change{}, err
	}
	var c fakes.Change
	return c, json.Unmarshal(p, &c)
}

func TestChangeScripts(t *testing.T) {
	for _, tc := range []struct {
		name, host, token, target, other string
		script                           func(*fakes.Env) *fakes.Script
	}{
		{"github", fakes.HostGitHubAPI, fakes.GitHubToken, "octo/api", "octo/web", func(e *fakes.Env) *fakes.Script { return e.GitHub.Script }},
		{"slack", fakes.HostSlack, fakes.SlackUserToken, fakes.SlackGeneral, fakes.SlackFinance, func(e *fakes.Env) *fakes.Script { return e.Slack.Script }},
		{"gmail", fakes.HostGmail, fakes.GmailToken, "INBOX", "SPAM", func(e *fakes.Env) *fakes.Script { return e.Gmail.Script }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := fakes.Start(t)
			s := tc.script(env)
			var applied []fakes.Change
			s.Apply = func(c fakes.Change) { applied = append(applied, c) }
			w := &watcher{t: t, env: env, script: s, host: tc.host, token: tc.token, seen: map[uint64]fakes.Change{}}
			at := func(d time.Duration, kind fakes.ChangeKind, target, id string) fakes.Change {
				return fakes.Change{At: env.Clock.Now().Add(d), Kind: kind, Target: target, ID: id}
			}

			// Unauthenticated reads are refused.
			anon := *w
			anon.token = "nope"
			if resp, err := anon.get(fakes.ScriptPrefix + "changes"); err != nil || resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("anonymous: %v %v", resp, err)
			} else {
				_ = resp.Body.Close()
			}

			// Scripted changes appear when their time comes; ETag gives 304 while nothing changed.
			s.At(at(10*time.Second, fakes.ChangeCreate, tc.target, "1"), at(20*time.Second, fakes.ChangeComment, tc.target, "1"))
			if got := w.poll(0); len(got) != 0 {
				t.Fatalf("early: %v", got)
			}
			if got := w.poll(0); got != nil || w.etag == "" {
				t.Fatal("no 304 on an unchanged feed")
			}
			s.Advance(10 * time.Second)
			if got := w.poll(0); len(got) != 1 || got[0].Kind != fakes.ChangeCreate || got[0].Seq != 1 {
				t.Fatalf("create: %v", got)
			}
			s.Advance(10 * time.Second)
			if got := w.poll(0); len(got) != 1 || got[0].Kind != fakes.ChangeComment {
				t.Fatalf("comment: %v", got)
			}

			// An expired sync token is 410; the client reads from the start and dedupes.
			s.At(at(0, fakes.ChangeUpdate, tc.target, "1"))
			s.ExpireSync()
			if got := w.poll(0); w.restart != 1 || len(got) != 1 || got[0].Kind != fakes.ChangeUpdate {
				t.Fatalf("after 410: %v (restarts %d)", got, w.restart)
			}

			// 429 with Retry-After: the client waits on the fake clock; a change due meanwhile is read.
			s.Fail(fakes.ScriptFault{Status: http.StatusTooManyRequests, RetryAfter: 7 * time.Second})
			s.At(at(5*time.Second, fakes.ChangeDelete, tc.target, "1"))
			if got := w.poll(0); w.waited != 7*time.Second || len(got) != 1 || got[0].Kind != fakes.ChangeDelete {
				t.Fatalf("after 429: %v (waited %v)", got, w.waited)
			}

			// A 5xx burst and a dropped connection are retried.
			before := w.retries
			s.Fail(fakes.ScriptFault{Status: http.StatusBadGateway, Count: 3}, fakes.ScriptFault{Drop: true})
			s.At(at(0, fakes.ChangeMessage, tc.target, "2"))
			if got := w.poll(0); w.retries-before != 4 || len(got) != 1 {
				t.Fatalf("after faults: %v (retries %d)", got, w.retries-before)
			}

			// A long poll holds until a scripted change, and ends empty when its wait passes.
			done := make(chan []fakes.Change, 1)
			go func() { done <- w.poll(30) }()
			if !env.Clock.WaitPending(1, t.Context().Done()) {
				t.Fatal("long poll never waited")
			}
			s.At(at(3*time.Second, fakes.ChangeMessage, tc.target, "3"))
			select {
			case got := <-done:
				t.Fatalf("long poll returned before the change: %v", got)
			case <-time.After(20 * time.Millisecond):
			}
			s.Advance(3 * time.Second)
			if got := <-done; len(got) != 1 || got[0].ID != "3" {
				t.Fatalf("long poll: %v", got)
			}
			go func() { done <- w.poll(30) }()
			if !env.Clock.WaitPending(1, t.Context().Done()) {
				t.Fatal("long poll never waited")
			}
			s.Advance(30 * time.Second)
			if got := <-done; len(got) != 0 {
				t.Fatalf("idle long poll: %v", got)
			}

			// WebSocket push: changes for unwatched targets are mixed in and filtered by the client.
			sock := w.dial()
			s.At(at(0, fakes.ChangeMessage, tc.other, "4"), at(0, fakes.ChangeMessage, tc.target, "5"))
			var mine []fakes.Change
			for range 2 {
				c, err := sock.next()
				if err != nil {
					t.Fatal(err)
				}
				w.seen[c.Seq] = c
				if c.Target == tc.target {
					mine = append(mine, c)
				}
			}
			if len(mine) != 1 || mine[0].ID != "5" {
				t.Fatalf("pushed: %v", mine)
			}
			// A dropped socket: the client sees it, reconciles by polling what it missed, and reconnects.
			s.DropSockets()
			if _, err := sock.next(); err == nil {
				t.Fatal("a dropped socket still delivers")
			}
			s.At(at(0, fakes.ChangeMessage, tc.target, "6"))
			if got := w.poll(0); len(got) != 1 || got[0].ID != "6" {
				t.Fatalf("reconcile: %v", got)
			}
			sock = w.dial()
			s.At(at(time.Second, fakes.ChangeMessage, tc.target, "7"))
			s.Advance(time.Second)
			if c, err := sock.next(); err != nil || c.ID != "7" {
				t.Fatalf("after reconnect: %v %v", c, err)
			}
			_ = sock.c.Close()

			// The fake's hook saw every change once, in order.
			if len(applied) != len(s.Applied()) {
				t.Fatalf("apply hook %d, applied %d", len(applied), len(s.Applied()))
			}
			for i, c := range applied {
				if c.Seq != uint64(i)+1 {
					t.Fatalf("apply order: %v", applied)
				}
			}
		})
	}
}

// The real API answers through the hook as before, and script faults apply to it too.
func TestScriptFaultsReachTheAPI(t *testing.T) {
	env := fakes.Start(t)
	env.GitHub.Script.Fail(fakes.ScriptFault{Status: http.StatusServiceUnavailable, RetryAfter: 1500 * time.Millisecond})
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, env.URL(fakes.HostGitHubAPI)+"/user", nil)
	req.Header.Set("Authorization", "Bearer "+fakes.GitHubToken)
	resp, err := env.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "2" {
		t.Fatalf("fault: %v %v", resp, err)
	}
	_ = resp.Body.Close()
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, env.URL(fakes.HostGitHubAPI)+"/user", nil)
	req.Header.Set("Authorization", "Bearer "+fakes.GitHubToken)
	if resp, err = env.Client().Do(req); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("after: %v %v", resp, err)
	}
	_ = resp.Body.Close()
}

// A Hold keeps the one request it matches until Release, while other requests are answered meanwhile.
func TestScriptHold(t *testing.T) {
	env := fakes.Start(t)
	get := func(path string) (*http.Response, error) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, env.URL(fakes.HostGitHubAPI)+path, nil)
		req.Header.Set("Authorization", "Bearer "+fakes.GitHubToken)
		return env.Client().Do(req)
	}
	h := env.GitHub.Script.Hold(func(r *http.Request) bool { return r.URL.Path == "/user" })
	done := make(chan int, 1)
	go func() {
		resp, err := get("/user")
		if err != nil {
			done <- 0
			return
		}
		_ = resp.Body.Close()
		done <- resp.StatusCode
	}()
	select {
	case <-h.Held():
	case <-time.After(10 * time.Second):
		t.Fatal("the request was never held")
	}
	resp, err := get("/repos/" + fakes.GitHubOrg + "/" + fakes.GitHubRepo)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("another request while one is held: %v %v", resp, err)
	}
	_ = resp.Body.Close()
	select {
	case st := <-done:
		t.Fatalf("the held request was answered (%d) before Release", st)
	case <-time.After(200 * time.Millisecond):
	}
	h.Release()
	if st := <-done; st != http.StatusOK {
		t.Fatalf("the held request after Release: %d", st)
	}
	// Disarmed: the next one passes.
	if resp, err = get("/user"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("after the hold: %v %v", resp, err)
	}
	_ = resp.Body.Close()
}
