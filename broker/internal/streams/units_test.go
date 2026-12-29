package streams

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
	"viakelso.com/kelso/pkg/pollspec"
)

// rw is an in-memory connection: reads come from in, writes go to out.
type rw struct {
	in     *bytes.Reader
	out    bytes.Buffer
	closed bool
}

func (c *rw) Read(p []byte) (int, error)  { return c.in.Read(p) }
func (c *rw) Write(p []byte) (int, error) { return c.out.Write(p) }
func (c *rw) Close() error                { c.closed = true; return nil }

// frame encodes one unmasked server frame.
func frame(fin bool, op byte, payload []byte) []byte {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	out := []byte{b0}
	switch n := len(payload); {
	case n < 126:
		out = append(out, byte(n))
	case n < 1<<16:
		out = append(out, 126, byte(n>>8), byte(n))
	default:
		out = append(out, 127)
		out = binary.BigEndian.AppendUint64(out, uint64(n))
	}
	return append(out, payload...)
}

func cat(frames ...[]byte) []byte { return bytes.Join(frames, nil) }

func TestWSNext(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 70000)
	for _, tc := range []struct {
		name string
		in   []byte
		max  int
		op   byte
		msg  string
		err  error
	}{
		{"text", frame(true, opText, []byte(`{"a":1}`)), 1 << 20, opText, `{"a":1}`, nil},
		{"fragments with a ping between", cat(frame(false, opText, []byte("ab")), frame(true, opPing, []byte("p")),
			frame(true, opContinuation, []byte("cd"))), 1 << 20, opText, "abcd", nil},
		{"pong skipped", cat(frame(true, opPong, nil), frame(true, opBinary, []byte{1})), 1 << 20, opBinary, "\x01", nil},
		{"64-bit length", frame(true, opText, big), 1 << 20, opText, string(big), nil},
		{"close", frame(true, opClose, nil), 1 << 20, 0, "", errClosed},
		{"too large", frame(true, opText, big), 1000, 0, "", errTooLarge},
		{"too large over fragments", cat(frame(false, opText, big[:600]), frame(true, opContinuation, big[:600])), 1000, 0, "", errTooLarge},
		{"masked", []byte{0x81, 0x81, 1, 2, 3, 4, 'a'}, 1 << 20, 0, "", errFrame},
		{"reserved bit", []byte{0xC1, 0x01, 'a'}, 1 << 20, 0, "", errFrame},
		{"unknown opcode", []byte{0x83, 0x00}, 1 << 20, 0, "", errFrame},
		{"fragmented control", []byte{0x09, 0x00}, 1 << 20, 0, "", errFrame},
		{"long control", frame(true, opPing, big[:126]), 1 << 20, 0, "", errFrame},
		{"non-minimal 16-bit", []byte{0x81, 126, 0, 5, 'a', 'b', 'c', 'd', 'e'}, 1 << 20, 0, "", errFrame},
		{"non-minimal 64-bit", append([]byte{0x81, 127, 0, 0, 0, 0, 0, 0, 0, 5}, "abcde"...), 1 << 20, 0, "", errFrame},
		{"continuation first", frame(true, opContinuation, []byte("a")), 1 << 20, 0, "", errFrame},
		{"new message inside one", cat(frame(false, opText, []byte("a")), frame(true, opText, []byte("b"))), 1 << 20, 0, "", errFrame},
		{"invalid utf-8", frame(true, opText, []byte{0xff, 0xfe}), 1 << 20, 0, "", errFrame},
		{"truncated", frame(true, opText, []byte("abc"))[:3], 1 << 20, 0, "", io.ErrUnexpectedEOF},
	} {
		c := &rw{in: bytes.NewReader(tc.in)}
		ws := newWSConn(c, tc.max)
		op, msg, err := ws.next()
		if !errors.Is(err, tc.err) || op != tc.op || string(msg) != tc.msg {
			t.Errorf("%s: %d %.20q %v", tc.name, op, msg, err)
		}
	}
}

// TestWSWrite: client frames are masked; a ping is answered with a pong carrying its payload.
func TestWSWrite(t *testing.T) {
	c := &rw{in: bytes.NewReader(cat(frame(true, opPing, []byte("hi")), frame(true, opText, []byte("x"))))}
	ws := newWSConn(c, 1<<20)
	if _, _, err := ws.next(); err != nil {
		t.Fatal(err)
	}
	if err := ws.writeText([]byte(`{"envelope_id":"e1"}`)); err != nil {
		t.Fatal(err)
	}
	out := c.out.Bytes()
	for _, want := range []struct {
		op      byte
		payload string
	}{{opPong, "hi"}, {opText, `{"envelope_id":"e1"}`}} {
		if len(out) < 6 || out[0] != 0x80|want.op || out[1]&0x80 == 0 {
			t.Fatalf("frame header % x", out[:min(len(out), 6)])
		}
		n := int(out[1] & 0x7f)
		key := out[2:6]
		got := make([]byte, n)
		for i := range n {
			got[i] = out[6+i] ^ key[i%4]
		}
		if string(got) != want.payload {
			t.Errorf("payload %q, want %q", got, want.payload)
		}
		out = out[6+n:]
	}
	ws.close()
	if !c.closed || ws.writeText([]byte("x")) == nil {
		t.Error("write after close")
	}
}

// FuzzWSNext: no byte stream makes the reader panic or return a message over its limit.
func FuzzWSNext(f *testing.F) {
	f.Add(frame(true, opText, []byte(`{"type":"hello"}`)))
	f.Add(cat(frame(false, opText, []byte("a")), frame(true, opPing, nil), frame(true, opContinuation, []byte("b"))))
	f.Add([]byte{0x81, 127, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		ws := newWSConn(&rw{in: bytes.NewReader(b)}, 4096)
		for range 8 {
			_, msg, err := ws.next()
			if err != nil {
				return
			}
			if len(msg) > 4096 {
				t.Fatalf("message of %d bytes", len(msg))
			}
		}
	})
}

func TestCheckSocketURL(t *testing.T) {
	fence := []brokerlocal.FenceEntry{
		{Scheme: "https", Host: "slack.com", PathPrefix: "/api/apps.connections.open"},
		{Scheme: "https", Host: "wss-primary.slack.com", PathPrefix: "/link/"},
		{Scheme: "https", Host: "wss-backup.slack.com", PathPrefix: "/link/"},
	}
	connect, err := netguard.ParseURL("https://slack.com/api/apps.connections.open")
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]string{
		"wss://wss-primary.slack.com/link/?ticket=abc&app_id=A1": "https://wss-primary.slack.com/link/?ticket=abc&app_id=A1",
		"wss://wss-backup.slack.com/link/?ticket=abc":            "https://wss-backup.slack.com/link/?ticket=abc",
		"wss://wss-primary.slack.com/link/x?ticket=abc":          "https://wss-primary.slack.com/link/x?ticket=abc",
		"ws://wss-primary.slack.com/link/?ticket=abc":            "",
		"https://wss-primary.slack.com/link/?ticket=abc":         "",
		"wss://evil.example/link/?ticket=abc":                    "",
		"wss://wss-primary.slack.com/other/?ticket=abc":          "",
		"wss://wss-primary.slack.com/link/../api/?ticket=abc":    "",
		"wss://slack.com/api/apps.connections.open?ticket=abc":   "",
		"wss://user:pw@wss-primary.slack.com/link/?ticket=abc":   "",
		"wss://wss-primary.slack.com/link/#frag":                 "",
		"wss://wss-primary.slack.com:8443/link/?ticket=abc":      "",
		"wss:wss-primary.slack.com/link/":                        "",
		"":                                                       "",
		"wss://wss-primary.slack.com\x00/link/":                  "",
	} {
		got, ok := checkSocketURL(raw, fence, connect)
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", raw, got, ok, want)
		}
	}
}

func TestHoldQuery(t *testing.T) {
	q := map[string]string{"offset": offsetPlaceholder, "timeout": "50", "allowed_updates": `["message"]`}
	if got, ok := holdQuery(q, "", 0); !ok || strings.Contains(got, "offset") || !strings.Contains(got, "timeout=50") {
		t.Errorf("first: %q", got)
	}
	if got, ok := holdQuery(q, "880000013", 0); !ok || !strings.Contains(got, "offset=880000013") {
		t.Errorf("offset: %q", got)
	}
	if _, ok := holdQuery(map[string]string{"x": "{args.chat_id}"}, "", 0); ok {
		t.Error("another placeholder rendered")
	}
	if got, _ := holdQuery(map[string]string{"limit": "100", "timeout": "50"}, "", 25); !strings.Contains(got, "limit=25") {
		t.Errorf("limit override: %q", got)
	}
}

func TestResultList(t *testing.T) {
	if l, ok := resultList([]byte(`{"ok":true,"result":[{"update_id":1},{"update_id":2}]}`)); !ok || len(l) != 2 {
		t.Errorf("%d %v", len(l), ok)
	}
	for _, b := range []string{`{"ok":false,"error_code":409}`, `[]`, `{"ok":true,"result":{}}`, `not json`} {
		if _, ok := resultList([]byte(b)); ok {
			t.Errorf("%s accepted", b)
		}
	}
}

// TestRegistry: an app's socket is held by one runner at a time and the runners of other connections attach to it;
// a newer runner of the holder's connection takes it over; a runner releases only its own session, which tells the
// attached runners; a bot streams for one connection at a time; an op request during a hold marks the hold
// interfered.
func TestRegistry(t *testing.T) {
	r := newRegistry()
	a1, a2, b1 := owner{"con_a", 1}, owner{"con_a", 2}, owner{"con_b", 3}
	ra1, ra2, rb1 := &runner{key: streamKey{con: "con_a"}, owner: a1}, &runner{key: streamKey{con: "con_a"}, owner: a2},
		&runner{key: streamKey{con: "con_b"}, owner: b1}
	own, gone := r.joinApp("slack", "A1", ra1)
	if !own {
		t.Fatal("the first runner doesn't hold the socket")
	}
	if own, g := r.joinApp("slack", "A1", rb1); own || g != gone {
		t.Fatal("another connection's runner isn't attached")
	}
	if own, _ := r.joinApp("slack", "A2", rb1); !own {
		t.Error("another app's socket")
	}
	if ps := r.peers("slack", "A1", ra1); len(ps) != 2 || ps[0] != ra1 || ps[1] != rb1 {
		t.Errorf("peers %v", ps)
	}
	if ps := r.peers("slack", "A1", rb1); len(ps) != 1 || ps[0] != rb1 {
		t.Errorf("an attached runner's peers %v", ps)
	}
	if own, _ := r.joinApp("slack", "A1", ra2); !own { // a newer runner of the same connection
		t.Error("same connection refused")
	}
	// Until the old runner's socket closes, what it reads still reaches the attached runners.
	if ps := r.peers("slack", "A1", ra1); len(ps) != 2 || ps[0] != ra1 || ps[1] != rb1 {
		t.Errorf("the old runner's peers during the takeover %v", ps)
	}
	r.releaseApp("slack", "A1", a1) // the old runner's release leaves the new session
	select {
	case <-gone:
		t.Fatal("released by a runner that didn't hold it")
	default:
	}
	if ps := r.peers("slack", "A1", ra2); len(ps) != 2 || ps[1] != rb1 {
		t.Errorf("peers after the takeover %v", ps)
	}
	r.releaseApp("slack", "A1", a2)
	select {
	case <-gone:
	default:
		t.Fatal("the attached runner isn't told")
	}
	r.leaveApp("slack", "A1", rb1)
	if own, _ := r.joinApp("slack", "A1", rb1); !own {
		t.Error("not released")
	}

	if !r.claimBot("telegram", "7", a1) || r.claimBot("telegram", "7", b1) {
		t.Error("bot claims")
	}
	if !r.streaming("telegram", "7", "con_x") || !r.streaming("telegram", "", "con_a") || r.streaming("telegram", "8", "con_b") {
		t.Error("streaming")
	}
	r.beginHold("telegram", "7")
	if r.endHold("telegram", "7") {
		t.Error("interfered without an op")
	}
	r.beginHold("telegram", "7")
	r.opStart("telegram", "7")
	r.opEnd("telegram", "7")
	if !r.endHold("telegram", "7") {
		t.Error("op during the hold not seen")
	}
	r.releaseBot("telegram", "7", a1)
	if r.streaming("telegram", "7", "con_x") || !r.claimBot("telegram", "7", b1) {
		t.Error("bot not released")
	}
}

// TestRegistryInterference: an op request on a long-poll route interferes with the hold of its own
// bot; one of a connection whose account isn't pinned may be any bot's, so it interferes with every hold of the
// connector, whether it started before the hold or during it; other connectors are untouched.
func TestRegistryInterference(t *testing.T) {
	for _, tc := range []struct {
		name  string
		run   func(r *registry)
		a, b  bool // bot a's and bot b's holds interfered
		other bool // a hold of another connector interfered
	}{
		{"none", func(*registry) {}, false, false, false},
		{"own bot during", func(r *registry) { r.opStart("tg", "a"); r.opEnd("tg", "a") }, true, false, false},
		{"unpinned during", func(r *registry) { r.opStart("tg", ""); r.opEnd("tg", "") }, true, true, false},
		{"unpinned in flight", func(r *registry) { r.opStart("tg", "") }, true, true, false},
		{"other connector", func(r *registry) { r.opStart("xx", ""); r.opEnd("xx", "") }, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRegistry()
			r.beginHold("tg", "a")
			r.beginHold("tg", "b")
			r.beginHold("yy", "c")
			tc.run(r)
			if got := r.endHold("tg", "a"); got != tc.a {
				t.Errorf("bot a interfered %v", got)
			}
			if got := r.endHold("tg", "b"); got != tc.b {
				t.Errorf("bot b interfered %v", got)
			}
			if got := r.endHold("yy", "c"); got != tc.other {
				t.Errorf("another connector interfered %v", got)
			}
		})
	}
	// An unpinned request in flight when a hold begins interferes with it; once it ended, the next hold is clean.
	r := newRegistry()
	r.opStart("tg", "")
	r.beginHold("tg", "a")
	r.opEnd("tg", "")
	if !r.endHold("tg", "a") {
		t.Error("an unpinned request in flight at the hold's start didn't interfere")
	}
	r.beginHold("tg", "a")
	if r.endHold("tg", "a") {
		t.Error("an ended unpinned request interfered with a later hold")
	}
	r.opEnd("tg", "") // unbalanced: no underflow
	r.beginHold("tg", "a")
	if r.endHold("tg", "a") {
		t.Error("an unbalanced opEnd left interference")
	}
}

// TestAccountAt: the account a socket message names is read from the object at the pointer with the manifest's
// account id pointers, as the identity probe reads auth.test (Slack: team_id and user_id joined with ":"); a missing
// object, a missing part or a value that isn't text names none.
func TestAccountAt(t *testing.T) {
	acct := &manifest.Account{ID: manifest.Pointers{"/team_id", "/user_id"}}
	doc := func(s string) any {
		v, err := pollspec.DecodeMessage([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct{ msg, want string }{
		{`{"payload":{"authorizations":[{"team_id":"T1","user_id":"U1","is_bot":false}]}}`, "T1:U1"},
		{`{"payload":{"authorizations":[{"team_id":"T1","user_id":"U:1"}]}}`, "T1:U%3A1"},
		{`{"payload":{"authorizations":[{"team_id":"T1"}]}}`, ""},
		{`{"payload":{"authorizations":[{"team_id":"T1","user_id":7}]}}`, "T1:7"},
		{`{"payload":{"authorizations":[{"team_id":"T1","user_id":true}]}}`, ""},
		{`{"payload":{"authorizations":[]}}`, ""},
		{`{"payload":{"authorizations":["T1:U1"]}}`, ""},
		{`{"payload":{}}`, ""},
	} {
		if got := accountAt(doc(c.msg), "/payload/authorizations/0", acct); got != c.want {
			t.Errorf("%s: %q, want %q", c.msg, got, c.want)
		}
	}
	if got := accountAt(doc(`{"payload":{"authorizations":[{"team_id":"T1","user_id":"U1"}]}}`), "/payload/authorizations/0", nil); got != "" {
		t.Errorf("without account pointers: %q", got)
	}
}

// TestWSWriteTimeout: a peer that stops reading doesn't hold a write: the connection is closed.
func TestWSWriteTimeout(t *testing.T) {
	cli, srv := net.Pipe()
	defer srv.Close()
	ws := newWSConn(cli, 1<<20)
	ws.writeTimeout = 20 * time.Millisecond
	done := make(chan error, 1)
	go func() { done <- ws.ping() }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a write nobody read succeeded")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the write is held")
	}
}
