package fakes_test

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
)

const slackAPI = "https://" + fakes.HostSlack + "/api/"

// history returns the ts of a channel's history (newest first) with the given query.
func history(c *caller, channel, query string) []string {
	c.t.Helper()
	_, _, b := c.do("GET", slackAPI+"conversations.history?channel="+channel+"&"+query, fakes.SlackBotToken, nil)
	var out struct {
		OK       bool `json:"ok"`
		Messages []struct {
			TS   string `json:"ts"`
			Text string `json:"text"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(b, &out); err != nil || !out.OK {
		c.t.Fatalf("history: %s", b)
	}
	var ts []string
	for _, m := range out.Messages {
		ts = append(ts, m.TS)
	}
	return ts
}

// TestSlackScript: scripted messages appear in conversations.history when the clock reaches them, with their ts
// from the change time; oldest and latest bound the history (exclusive unless inclusive); a scripted reply stays in
// its thread and raises the parent's reply count; an edit and a deletion apply.
func TestSlackScript(t *testing.T) {
	c := newCaller(t)
	sc := c.env.Slack.Script
	at := c.env.Clock.Now().Add(10 * time.Second)
	sc.At(
		fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, Data: map[string]any{"text": "one"}},
		fakes.Change{At: at, Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, Data: map[string]any{"text": "two"}},
		fakes.Change{At: at.Add(time.Second), Kind: fakes.ChangeComment, Target: fakes.SlackGeneral, ID: "1768469400.000100", Data: map[string]any{"text": "reply"}},
	)
	before := history(c, fakes.SlackGeneral, "")
	if len(before) != 3 {
		t.Fatalf("history before the change: %v", before)
	}
	sc.Advance(11 * time.Second)
	one, two := fakes.SlackTS(at), fakes.SlackTS(at.Add(time.Microsecond))
	// The fixtures are 09:30 to 09:33; the scripted messages at 09:30:10 sit between them.
	window := "&latest=1768469500"
	got := history(c, fakes.SlackGeneral, "oldest="+one+window)
	if strings.Join(got, ",") != two {
		t.Errorf("oldest exclusive: %v, want [%s]", got, two)
	}
	if got := history(c, fakes.SlackGeneral, "oldest="+one+window+"&inclusive=true"); strings.Join(got, ",") != two+","+one {
		t.Errorf("inclusive: %v, want [%s %s]", got, two, one)
	}
	if got := history(c, fakes.SlackGeneral, "oldest=1768469400&latest="+one); strings.Join(got, ",") != "1768469400.000100" {
		t.Errorf("latest exclusive: %v", got)
	}
	_, _, b := c.do("GET", slackAPI+"conversations.replies?channel="+fakes.SlackGeneral+"&ts=1768469400.000100", fakes.SlackBotToken, nil)
	if !strings.Contains(string(b), `"reply"`) || !strings.Contains(string(b), `"reply_count":2`) {
		t.Errorf("replies: %s", b)
	}

	sc.At(fakes.Change{At: c.env.Clock.Now(), Kind: fakes.ChangeUpdate, Target: fakes.SlackGeneral, ID: one, Data: map[string]any{"text": "uno"}},
		fakes.Change{At: c.env.Clock.Now(), Kind: fakes.ChangeDelete, Target: fakes.SlackGeneral, ID: two})
	_, _, b = c.do("GET", slackAPI+"conversations.history?channel="+fakes.SlackGeneral+"&oldest=1768469400.000100"+window, fakes.SlackBotToken, nil)
	if !strings.Contains(string(b), `"uno"`) || strings.Contains(string(b), two) || !strings.Contains(string(b), `"edited"`) {
		t.Errorf("after edit and delete: %s", b)
	}
}

// slackSocket opens a socket-mode connection with the app-level token and returns it after the hello.
func slackSocket(t *testing.T, c *caller) (*tls.Conn, *bufio.Reader, string) {
	t.Helper()
	_, _, b := c.do("POST", slackAPI+"apps.connections.open", fakes.SlackAppToken, nil)
	wss, _ := decode(t, b)["url"].(string)
	u, err := url.Parse(wss)
	if err != nil || u.Scheme != "wss" || u.Host != fakes.HostSlackSocket {
		t.Fatalf("url %q", wss)
	}
	conn, r, status := dialWS(t, c.env, u)
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %d", status)
	}
	if hello := readFrame(t, conn, r); !strings.Contains(string(hello), `"hello"`) {
		t.Fatalf("hello: %s", hello)
	}
	return conn, r, wss
}

func dialWS(t *testing.T, env *fakes.Env, u *url.URL) (*tls.Conn, *bufio.Reader, int) {
	t.Helper()
	conn, err := tls.Dial("tcp", env.Addr, &tls.Config{RootCAs: env.CA.Pool, ServerName: u.Host,
		NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", u.RequestURI(), u.Host)
	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return conn, r, resp.StatusCode
}

// readFrame reads one unmasked server text frame (small: the fake's envelopes are under 64 KiB).
func readFrame(t *testing.T, conn *tls.Conn, r *bufio.Reader) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil
	}
	n := int(h[1] & 0x7f)
	if n == 126 {
		var b [2]byte
		_, _ = io.ReadFull(r, b[:])
		n = int(b[0])<<8 | int(b[1])
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return nil
	}
	return p
}

func writeAck(t *testing.T, conn *tls.Conn, id string) {
	t.Helper()
	p, _ := json.Marshal(map[string]string{"envelope_id": id})
	mask := [4]byte{9, 8, 7, 6}
	f := append([]byte{0x81, 0x80 | byte(len(p))}, mask[:]...)
	for i, b := range p {
		f = append(f, b^mask[i%4])
	}
	if _, err := conn.Write(f); err != nil {
		t.Fatal(err)
	}
}

// TestSlackSocketMode: apps.connections.open needs the app-level token; its ticket opens one socket, once; the
// socket pushes an events_api envelope per change in a channel the bot is in (not #finance), records the client's
// acks, and closes on Disconnect after Slack's disconnect message.
func TestSlackSocketMode(t *testing.T) {
	c := newCaller(t)
	if _, _, b := c.do("POST", slackAPI+"apps.connections.open", fakes.SlackBotToken, nil); !strings.Contains(string(b), "not_allowed_token_type") {
		t.Errorf("bot token: %s", b)
	}
	conn, r, wss := slackSocket(t, c)
	u, _ := url.Parse(wss)
	if _, _, status := dialWS(t, c.env, u); status != http.StatusUnauthorized {
		t.Errorf("a ticket used twice: %d", status)
	}
	if c.env.Slack.Sockets() != 1 {
		t.Errorf("%d sockets", c.env.Slack.Sockets())
	}
	now := c.env.Clock.Now()
	c.env.Slack.Script.At(
		fakes.Change{At: now, Kind: fakes.ChangeMessage, Target: fakes.SlackFinance, Data: map[string]any{"text": "private"}},
		fakes.Change{At: now, Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, Data: map[string]any{"text": "public"}},
	)
	env := readFrame(t, conn, r)
	var e struct {
		EnvelopeID string `json:"envelope_id"`
		Type       string `json:"type"`
		Payload    struct {
			Event struct {
				Type, Channel, Text, TS string
			} `json:"event"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(env, &e); err != nil || e.Type != "events_api" || e.Payload.Event.Channel != fakes.SlackGeneral ||
		e.Payload.Event.Text != "public" || e.Payload.Event.TS != fakes.SlackTS(now) {
		t.Fatalf("envelope %s", env)
	}
	writeAck(t, conn, e.EnvelopeID)
	deadline := time.Now().Add(5 * time.Second)
	for len(c.env.Slack.SocketAcks()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if acks := c.env.Slack.SocketAcks(); len(acks) != 1 || acks[0] != e.EnvelopeID {
		t.Errorf("acks %v", acks)
	}
	c.env.Slack.Disconnect("refresh_requested")
	if msg := readFrame(t, conn, r); !strings.Contains(string(msg), `"refresh_requested"`) {
		t.Errorf("disconnect: %s", msg)
	}
	if msg := readFrame(t, conn, r); msg != nil {
		t.Errorf("socket open after disconnect: %s", msg)
	}
}

// TestSlackSocketOnly: a socket_only message is pushed on the socket and never stored, so conversations.history
// doesn't list it; a message scripted at the same instant still gets a ts of its own.
func TestSlackSocketOnly(t *testing.T) {
	c := newCaller(t)
	conn, r, _ := slackSocket(t, c)
	now := c.env.Clock.Now()
	c.env.Slack.Script.At(
		fakes.Change{At: now, Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral,
			Data: map[string]any{"text": "only on the socket", "socket_only": true}},
		fakes.Change{At: now, Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral, Data: map[string]any{"text": "stored"}},
	)
	var ts []string
	for range 2 {
		var e struct {
			Payload struct {
				Event struct{ Text, TS string } `json:"event"`
			} `json:"payload"`
		}
		if err := json.Unmarshal(readFrame(t, conn, r), &e); err != nil {
			t.Fatal(err)
		}
		ts = append(ts, e.Payload.Event.TS)
	}
	if ts[0] == ts[1] {
		t.Errorf("both messages pushed with ts %s", ts[0])
	}
	listed := history(c, fakes.SlackGeneral, "limit=100")
	if slices.Contains(listed, ts[0]) || !slices.Contains(listed, ts[1]) {
		t.Errorf("history %v: want %s and not %s", listed, ts[1], ts[0])
	}
}

// TestSlackSocketHelloFirst: a socket's first frame is its hello even while changes are applied as it opens; an
// envelope ahead of the hello would make a client drop the session (socket mode's order). It is a stress check: with
// the socket registered before its hello was written, about one run in five failed.
func TestSlackSocketHelloFirst(t *testing.T) {
	c := newCaller(t)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				c.env.Slack.Script.At(fakes.Change{At: c.env.Clock.Now(), Kind: fakes.ChangeMessage, Target: fakes.SlackGeneral,
					Data: map[string]any{"text": fmt.Sprintf("racing %d.%d", g, i)}})
			}
		}()
	}
	defer func() { close(stop); wg.Wait() }()
	for range 60 {
		// The new socket is the app's only one, so every envelope applied as it opens is for it.
		deadline := time.Now().Add(5 * time.Second)
		for c.env.Slack.Sockets() != 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		conn, _, _ := slackSocket(t, c) // fails unless the first frame is the hello
		_ = conn.Close()
	}
}

// TestSlackSocketURL: SetSocketURL makes apps.connections.open return another URL with a fresh ticket in place of
// {ticket}, and "" restores the fake host's.
func TestSlackSocketURL(t *testing.T) {
	c := newCaller(t)
	for _, tc := range []struct{ set, prefix string }{
		{"wss://evil.example/link/?ticket={ticket}", "wss://evil.example/link/?ticket="},
		{"ws://" + fakes.HostSlackSocket + "/link/?ticket={ticket}", "ws://" + fakes.HostSlackSocket + "/link/?ticket="},
		{"", "wss://" + fakes.HostSlackSocket + "/link/?ticket="},
	} {
		c.env.Slack.SetSocketURL(tc.set)
		_, _, b := c.do("POST", slackAPI+"apps.connections.open", fakes.SlackAppToken, nil)
		got, _ := decode(t, b)["url"].(string)
		if !strings.HasPrefix(got, tc.prefix) || strings.Contains(got, "{ticket}") || len(got) <= len(tc.prefix) {
			t.Errorf("set %q: url %q", tc.set, got)
		}
	}
}
