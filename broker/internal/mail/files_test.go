package mail

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/mailwire"
)

// part runs a part download and reads it whole.
func (e *env) part(a mailwire.Args) (*verify.MailPart, []byte, error) {
	e.t.Helper()
	if err := mailwire.Validate(mailwire.VerbFetchPart, a); err != nil {
		e.t.Fatalf("invalid args: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p, err := e.tr.Part(ctx, verify.MailCall{Manifest: e.m, Record: e.rec, Slot: brokerlocal.SlotDefault,
		Verb: mailwire.VerbFetchPart, Args: a, MaxResponseBytes: 1 << 20})
	if err != nil || p.Body == nil {
		return p, nil, err
	}
	b, err := io.ReadAll(p.Body)
	_ = p.Body.Close()
	return p, b, err
}

// attachMsg has a base64 attachment over several lines and a quoted-printable one.
var attachBytes = bytes.Repeat([]byte{0, 1, 2, 0xfe, 0xff, '\r', '\n', '='}, 40)

func attachMsg() string {
	enc := base64.StdEncoding.EncodeToString(attachBytes)
	var lines []string
	for len(enc) > 76 {
		lines = append(lines, enc[:76])
		enc = enc[76:]
	}
	lines = append(lines, enc)
	return "From: Alice <alice@example.org>\r\nTo: agent@example.test\r\nSubject: Files\r\nMessage-ID: <f@example.org>\r\n" +
		"Date: Mon, 07 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
		"--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSee attached\r\n" +
		"--b\r\nContent-Type: application/octet-stream; name=\"../../x.bin\"\r\nContent-Disposition: attachment; filename=\"../../x.bin\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + strings.Join(lines, "\r\n") + "\r\n" +
		"--b\r\nContent-Type: text/plain; name=q.txt\r\nContent-Disposition: attachment; filename=q.txt\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n\r\ncaf=C3=A9 =3D soft=\r\n break\r\n--b--\r\n"
}

func TestPartDownload(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{}, nil)
	uid := e.deliver("INBOX", attachMsg())
	uv := e.uidValidity("INBOX")
	a := mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid}, Part: "2"}
	if _, b, err := e.part(a); err != nil || !bytes.Equal(b, attachBytes) {
		t.Fatalf("base64 part: %v %q", err, b)
	}
	a.Part = "3"
	if _, b, err := e.part(a); err != nil || string(b) != "café = soft break" {
		t.Fatalf("quoted-printable part: %v %q", err, b)
	}
	// A part that isn't there, a message that isn't there and a stale UIDVALIDITY answer without a stream.
	for name, args := range map[string]mailwire.Args{
		"part":        {Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid}, Part: "9"},
		"message":     {Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid + 5}, Part: "2"},
		"uidvalidity": {Folder: "INBOX", UIDValidity: uv + 1, UIDs: []uint32{uid}, Part: "2"},
	} {
		p, b, err := e.part(args)
		if err != nil || p == nil || p.Body != nil || b != nil || p.Result.Code == "" {
			t.Errorf("%s: %+v %q %v", name, p, b, err)
		}
	}
	// The download never set \Seen, and a stream closed early leaves the transport usable.
	m := e.ok(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid}}, nil)
	if slices.Contains(m.Messages[0].Flags, `\Seen`) {
		t.Fatal("a part download set \\Seen")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a.Part = "2"
	p, err := e.tr.Part(ctx, verify.MailCall{Manifest: e.m, Record: e.rec, Slot: brokerlocal.SlotDefault,
		Verb: mailwire.VerbFetchPart, Args: a, MaxResponseBytes: 1 << 20})
	if err != nil || p.Body == nil {
		t.Fatalf("part: %v", err)
	}
	_, _ = p.Body.Read(make([]byte, 4))
	if err := p.Body.Close(); err != nil {
		t.Fatal(err)
	}
	e.ok(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil)
}

// send streams head then rest (size bytes) through Send.
func (e *env) send(verb string, a mailwire.Args, head []byte, rest io.Reader, size int64) (*verify.MailResponse, error) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return e.tr.Send(ctx, verify.MailCall{Manifest: e.m, Record: e.rec, Slot: brokerlocal.SlotDefault, Verb: verb,
		Args: a, Body: head, Write: true, MaxResponseBytes: 1 << 20}, rest, size)
}

// cutReader returns its bytes, then fails.
type cutReader struct{ r io.Reader }

func (c cutReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if errors.Is(err, io.EOF) {
		return n, errors.New("upload mismatch")
	}
	return n, err
}

func TestSendStreams(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{Folders: []string{"Drafts"}}, map[string]string{"smtp_host": "localhost"})
	head := []byte("From: agent@example.test\r\nTo: carol@example.org\r\nSubject: hi\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=z\r\n\r\n--z\r\nContent-Type: text/plain\r\n\r\nhello\r\n" +
		"--z\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	rest := []byte("AAECAw==\r\n--z--\r\n")
	whole := append(slices.Clone(head), rest...)

	r, err := e.send(mailwire.VerbAppend, mailwire.Args{Folder: "Drafts", Flags: []string{`\Draft`}}, head, bytes.NewReader(rest), int64(len(rest)))
	if err != nil || r.Result.Appended == nil {
		t.Fatalf("append: %+v %v", r, err)
	}
	raw := e.ok(mailwire.VerbFetchRaw, mailwire.Args{Folder: "Drafts", UIDValidity: r.Result.Appended.UIDValidity, UIDs: []uint32{r.Result.Appended.UID}}, nil)
	if !bytes.Equal(raw.Raw, whole) {
		t.Fatalf("stored %q", raw.Raw)
	}
	// A stream that fails before its end stores nothing: the literal is never finished.
	n0 := len(e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "Drafts"}, nil).UIDs)
	if _, err := e.send(mailwire.VerbAppend, mailwire.Args{Folder: "Drafts"}, head, cutReader{bytes.NewReader(rest[:4])}, int64(len(rest))); code(err) != grant.RefusalUploadMismatch {
		t.Fatalf("cut append: %v", err)
	}
	if n := len(e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "Drafts"}, nil).UIDs); n != n0 {
		t.Fatalf("a cut append stored a message: %d → %d", n0, n)
	}
	// More bytes than the grant's size are a mismatch too.
	if _, err := e.send(mailwire.VerbAppend, mailwire.Args{Folder: "Drafts"}, head, bytes.NewReader(append(slices.Clone(rest), 'x')), int64(len(rest))); code(err) != grant.RefusalUploadMismatch {
		t.Fatalf("long append: %v", err)
	}

	a := mailwire.Args{From: "agent@example.test", Rcpt: []string{"carol@example.org"}}
	s, err := e.send(mailwire.VerbSubmit, a, head, bytes.NewReader(rest), int64(len(rest)))
	if err != nil || s.Result.SMTP != 250 {
		t.Fatalf("submit: %+v %v", s, err)
	}
	sent := e.srv.Sent()
	if len(sent) != 1 || !bytes.Equal(sent[0].Data, whole) {
		t.Fatalf("sent %+v", sent)
	}
	if _, err := e.send(mailwire.VerbSubmit, a, head, cutReader{bytes.NewReader(rest[:4])}, int64(len(rest))); code(err) != grant.RefusalUploadMismatch {
		t.Fatalf("cut submit: %v", err)
	}
	if _, err := e.send(mailwire.VerbSubmit, a, head, bytes.NewReader([]byte("AA\rECAw==\r\n--z--\r\n")), int64(len(rest))); err == nil {
		t.Fatal("a bare CR was submitted")
	}
	if n := len(e.srv.Sent()); n != 1 {
		t.Fatalf("a cut or bad submission was delivered: %d", n)
	}
}

func testStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "keyring")
	if err := localfile.Create(p); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(p)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(context.Background(), store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kr,
		Workspace: "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", BrokerGroup: "grp_aaaaaaaaaaaaaaaaaaaaaaaaaa"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// forwarded passes the forwarder check of the intake config below (a DKIM pass of the forwarder with its envelope
// sender verified).
const forwarded = "Authentication-Results: mx.example.test; dkim=pass header.d=fwd.example; spf=pass smtp.mailfrom=bounce@fwd.example\r\n" +
	"From: Gmail Team <noreply@fwd.example>\r\nTo: agent@example.test\r\nSubject: Your code is 123456\r\n" +
	"Date: Mon, 07 Dec 2026 10:00:00 +0000\r\n\r\ncode 123456\r\n"

func TestHeldMail(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{}, map[string]string{mailwire.ConfigTrustedAuthserv: "mx.example.test",
		mailwire.ConfigForwarders: "fwd.example", mailwire.ConfigUnverified: mailwire.UnverifiedHold})
	e.tr.c.Store = testStore(t)
	held, pass, held2 := e.deliver("INBOX", msg1), e.deliver("INBOX", forwarded), e.deliver("INBOX", msg2)
	uv := e.uidValidity("INBOX")
	owner := func(verb string, a mailwire.Args) mailwire.Result {
		t.Helper()
		r, err := e.run(verb, a, nil)
		if err != nil {
			t.Fatalf("%s: %v", verb, err)
		}
		return r.Result
	}
	// Agents see only the forwarded message.
	if s := e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "INBOX"}, nil); !slices.Equal(s.UIDs, []uint32{pass}) {
		t.Fatalf("search %v", s.UIDs)
	}
	// A part download of a held message is refused held, with no stream; one of a missing message is not
	// found.
	for uid, want := range map[uint32]string{held: mailwire.CodeHeld, held2 + 9: mailwire.CodeNotFound} {
		p, b, err := e.part(mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid}, Part: "1"})
		if err != nil || p == nil || p.Body != nil || b != nil || p.Result.Code != want {
			t.Errorf("part of uid %d: %+v %q %v, want %s", uid, p, b, err, want)
		}
	}
	l := owner(mailwire.VerbHeld, mailwire.Args{Folder: "INBOX", Limit: 10})
	if len(l.Held) != 3 || l.Held[0].UID != held || l.Held[0].Reason != mailwire.HeldNoTrusted || l.Held[1].Reason != "" ||
		l.Held[1].Envelope == nil || l.Held[1].Envelope.Subject != "Your code is 123456" {
		t.Fatalf("held list %+v", l.Held)
	}
	if l := owner(mailwire.VerbHeld, mailwire.Args{Folder: "INBOX", Limit: 1}); len(l.Held) != 1 || l.Held[0].UID != held2 {
		t.Fatalf("limit 1: %+v", l.Held)
	}
	one := owner(mailwire.VerbHeld, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{pass}})
	if !bytes.Equal(one.Raw, []byte(forwarded)) || len(one.Held) != 1 {
		t.Fatalf("one: %+v", one)
	}
	// Release and drop take held messages only.
	if r := owner(mailwire.VerbRelease, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{pass}}); r.Code != "not_held" {
		t.Fatalf("release of a passing message: %+v", r)
	}
	if r := owner(mailwire.VerbDrop, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{held2 + 9}}); r.Code != mailwire.CodeNotFound {
		t.Fatalf("drop of a missing message: %+v", r)
	}
	if r := owner(mailwire.VerbRelease, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{held}}); !slices.Equal(r.Decided, []uint32{held}) {
		t.Fatalf("release: %+v", r)
	}
	if r := owner(mailwire.VerbDrop, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{held2}}); !slices.Equal(r.Decided, []uint32{held2}) {
		t.Fatalf("drop: %+v", r)
	}
	// The released message passes from now on; the dropped one stays withheld and leaves the list.
	if s := e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "INBOX"}, nil); !slices.Equal(s.UIDs, []uint32{held, pass}) {
		t.Fatalf("search after release %v", s.UIDs)
	}
	if m := e.ok(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{held}}, nil); len(m.Messages) != 1 {
		t.Fatalf("released message not readable: %+v", m)
	}
	l = owner(mailwire.VerbHeld, mailwire.Args{Folder: "INBOX", Limit: 10})
	if len(l.Held) != 2 || l.Held[0].Decision != mailwire.DecisionReleased || l.Held[1].UID != pass {
		t.Fatalf("held list after decisions %+v", l.Held)
	}
	// A connection that doesn't withhold has no owner view.
	e.rec.Config[mailwire.ConfigUnverified] = mailwire.UnverifiedMark
	if _, err := e.run(mailwire.VerbHeld, mailwire.Args{Folder: "INBOX"}, nil); code(err) != grant.RefusalRouteMismatch {
		t.Fatalf("mark connection: %v", err)
	}
}

// fakeHooks is the scheduler as the idler sees it.
type fakeHooks struct {
	folders []IdleFolder
	mu      sync.Mutex
	polls   chan []string
	status  []string
}

func (h *fakeHooks) IdleFolders() []IdleFolder { return h.folders }
func (h *fakeHooks) PollNow(ids []string)      { h.polls <- ids }
func (h *fakeHooks) IdleStatus(_ []string, reason string, _ time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.status = append(h.status, reason)
}

// idleState serves one record with the embedded mail manifest.
type idleState struct {
	rec brokerlocal.ConnectionRecord
	ms  *state.Manifests
}

func (s idleState) Record(id string) (brokerlocal.ConnectionRecord, bool, error) {
	return s.rec, id == s.rec.ID, nil
}
func (s idleState) Manifests() *state.Manifests { return s.ms }

func TestIdle(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{}, map[string]string{"max_sessions": "2"})
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	e.rec.Connector, e.rec.Major, e.rec.Status = "mail", 1, brokerlocal.StatusActive
	h := &fakeHooks{polls: make(chan []string, 16),
		folders: []IdleFolder{{Con: e.rec.ID, Slot: brokerlocal.SlotDefault, Folder: "INBOX", Sources: []string{"src_1"}, Cap: time.Minute}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = e.tr.Idle(ctx, IdleConfig{State: idleState{rec: e.rec, ms: ms}, Hooks: h})
	}()
	t.Cleanup(func() { cancel(); <-done })
	poll := func(what string) {
		t.Helper()
		select {
		case ids := <-h.polls:
			if !slices.Equal(ids, []string{"src_1"}) {
				t.Fatalf("%s: polled %v", what, ids)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: no poll", what)
		}
	}
	// go-imap's in-memory server reports a change only once its IDLE handler runs, which can be a moment after the
	// client sent IDLE (and poked); RFC 2177 servers report what changed since the last report (TestDovecotIdle).
	// A message in that moment waits for the poll at the cadence, which the test doesn't wait for.
	settle := func() { time.Sleep(200 * time.Millisecond) }
	poll("connect")
	settle()
	t0 := time.Now()
	e.deliver("INBOX", msg2)
	poll("new mail")
	if d := time.Since(t0); d > 5*time.Second {
		t.Fatalf("new mail polled after %v", d)
	}
	// The IDLE session holds one of the two sessions: verbs still run.
	e.ok(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil)
	// A dropped session reconnects (after the backoff's first step) and polls again.
	e.srv.DropIMAP()
	poll("reconnect")
	settle()
	t0 = time.Now()
	e.deliver("INBOX", msg1)
	poll("new mail after the reconnect")
	if d := time.Since(t0); d > 5*time.Second {
		t.Fatalf("new mail polled after %v", d)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if slices.Contains(h.status, ReasonSessions) {
		t.Fatalf("degraded: %v", h.status)
	}
}

// A changed max_sessions (or credential, or server) that a verb reads first replaces the connection's pool; the IDLE
// session opened with the old pool ends at once and reconnects with the new one, rather than sit beside it until the
// idler's check a minute later.
func TestIdleEndsWithItsPool(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{}, map[string]string{"max_sessions": "2"})
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	e.rec.Connector, e.rec.Major, e.rec.Status = "mail", 1, brokerlocal.StatusActive
	h := &fakeHooks{polls: make(chan []string, 16),
		folders: []IdleFolder{{Con: e.rec.ID, Slot: brokerlocal.SlotDefault, Folder: "INBOX", Sources: []string{"src_1"}, Cap: time.Minute}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = e.tr.Idle(ctx, IdleConfig{State: idleState{rec: e.rec, ms: ms}, Hooks: h})
	}()
	t.Cleanup(func() { cancel(); <-done })
	poll := func(what string, within time.Duration) {
		t.Helper()
		select {
		case <-h.polls:
		case <-time.After(within):
			t.Fatalf("%s: no poll within %v", what, within)
		}
	}
	poll("connect", 10*time.Second)
	e.rec.Config["max_sessions"] = "3" // the idler's state shares the record's config
	t0 := time.Now()
	e.ok(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil) // the verb makes the new pool
	// The reconnect waits the backoff's first step (up to a second): far below the idler's minute.
	poll("reconnect with the new pool", 10*time.Second)
	if d := time.Since(t0); d >= idleRescan/2 {
		t.Fatalf("the old IDLE session ended after %v", d)
	}
	// The transport closing ends the IDLE session too: it reconnects with a fresh pool.
	e.tr.Close()
	poll("reconnect after Close", 10*time.Second)
}

// A watched folder outside the connection's folder limit gets no IDLE session: nothing opens it, nothing pokes.
func TestIdleFolderLimit(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{}, map[string]string{"max_sessions": "2", mailwire.ConfigFolders: "Archive"})
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	e.rec.Connector, e.rec.Major, e.rec.Status = "mail", 1, brokerlocal.StatusActive
	h := &fakeHooks{polls: make(chan []string, 16),
		folders: []IdleFolder{{Con: e.rec.ID, Slot: brokerlocal.SlotDefault, Folder: "INBOX", Sources: []string{"src_1"}, Cap: time.Minute}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = e.tr.Idle(ctx, IdleConfig{State: idleState{rec: e.rec, ms: ms}, Hooks: h})
	}()
	t.Cleanup(func() { cancel(); <-done })
	select {
	case ids := <-h.polls:
		t.Fatalf("a folder outside the limit was opened and polled %v", ids)
	case <-time.After(2 * time.Second):
	}
}
