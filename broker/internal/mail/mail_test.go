package mail

import (
	"context"
	"crypto/x509"
	"errors"
	"math"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

const msg1 = "From: Alice <alice@example.org>\r\nTo: agent@example.test\r\nSubject: Hello\r\nMessage-ID: <1@example.org>\r\n" +
	"Date: Mon, 07 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
	"--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHi there\r\n" +
	"--b\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=a.bin\r\n" +
	"Content-Transfer-Encoding: base64\r\n\r\nAAECAw==\r\n--b--\r\n"

const msg2 = "From: Bob <bob@example.org>\r\nTo: agent@example.test\r\nSubject: Second\r\nMessage-ID: <2@example.org>\r\n" +
	"Date: Tue, 08 Dec 2026 10:00:00 +0000\r\n\r\nplain body\r\n"

type env struct {
	t   testing.TB
	srv *fakes.MailServer
	tr  *Transport
	m   *state.Manifest
	rec brokerlocal.ConnectionRecord
}

func mailManifest() manifest.Manifest {
	return manifest.Manifest{Config: []manifest.ConfigField{
		{Name: "imap_host"}, {Name: "imap_port", Default: "993"}, {Name: "imap_tls", Default: "implicit"},
		{Name: "smtp_host", Optional: true}, {Name: "smtp_port", Default: "465"}, {Name: "smtp_tls", Default: "implicit"},
		{Name: "tls_pin", Optional: true}, {Name: "login"}, {Name: "from", Optional: true},
		{Name: "folders", Optional: true}, {Name: "max_sessions", Default: "4"},
	}}
}

func port(addr string) uint16 {
	_, p, _ := net.SplitHostPort(addr)
	n, _ := strconv.Atoi(p)
	return uint16(n)
}

func newEnv(t testing.TB, o fakes.MailOptions, config map[string]string) *env {
	t.Helper()
	srv, err := fakes.NewMailServer(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	ip, sp := port(srv.IMAPAddr), port(srv.SMTPAddr)
	rec := brokerlocal.ConnectionRecord{ID: "con_mail", Slots: []string{brokerlocal.SlotDefault},
		Config: map[string]string{"imap_host": "localhost", "login": srv.Login},
		Fence: map[string][]brokerlocal.FenceEntry{brokerlocal.SlotDefault: {
			{Scheme: brokerlocal.SchemeIMAP, Host: "localhost", Port: &ip},
			{Scheme: brokerlocal.SchemeSubmission, Host: "localhost", Port: &sp},
		}}}
	if o.StartTLS {
		rec.Config["imap_tls"], rec.Config["smtp_tls"] = TLSStartTLS, TLSStartTLS
	}
	for k, v := range config {
		rec.Config[k] = v
	}
	pw := srv.Password
	e := &env{t: t, srv: srv, m: &state.Manifest{Manifest: mailManifest()}, rec: rec}
	tr, err := New(Config{
		Dialer: &netguard.Dialer{AllowPrivate: []string{"localhost"},
			Resolver: netguard.StaticResolver{"localhost": {netip127()}}},
		RootCAs: srv.CA.Pool,
		Credentials: func(_ context.Context, con, slot string) (store.Credential, error) {
			if con != "con_mail" || slot != brokerlocal.SlotDefault {
				return store.Credential{}, store.ErrNotFound
			}
			return store.Credential{Kind: store.KindToken, Slot: slot, Version: 1, Secret: store.NewSecret([]byte(pw)), Servers: e.rec.Servers(slot, nil)}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tr.SetPermit(anybody)
	t.Cleanup(tr.Close)
	e.tr = tr
	return e
}

func (e *env) run(verb string, a mailwire.Args, body []byte) (*verify.MailResponse, error) {
	e.t.Helper()
	if err := mailwire.Validate(verb, a); err != nil {
		e.t.Fatalf("%s: invalid args: %v", verb, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return e.tr.Exec(ctx, verify.MailCall{Manifest: e.m, Record: e.rec, Slot: brokerlocal.SlotDefault, Verb: verb,
		Args: a, Body: body, MaxResponseBytes: 1 << 20})
}

func (e *env) ok(verb string, a mailwire.Args, body []byte) mailwire.Result {
	e.t.Helper()
	r, err := e.run(verb, a, body)
	if err != nil {
		e.t.Fatalf("%s: %v", verb, err)
	}
	if r.Result.Status != mailwire.StatusOK {
		e.t.Fatalf("%s: status %q code %q", verb, r.Result.Status, r.Result.Code)
	}
	return r.Result
}

func code(err error) string {
	var oe *verify.OutboundError
	if errors.As(err, &oe) {
		return oe.Code
	}
	return ""
}

func (e *env) deliver(folder, m string) uint32 {
	e.t.Helper()
	uid, err := e.srv.Deliver(folder, []byte(m))
	if err != nil {
		e.t.Fatal(err)
	}
	return uid
}

func (e *env) uidValidity(folder string) uint32 {
	_, v, err := e.srv.Status(folder)
	if err != nil {
		e.t.Fatal(err)
	}
	return v
}

func TestReads(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{Folders: []string{"Archive", "Private"}}, map[string]string{"folders": "INBOX,Archive"})
	u1, u2 := e.deliver("INBOX", msg1), e.deliver("INBOX", msg2)
	uv := e.uidValidity("INBOX")

	l := e.ok(mailwire.VerbList, mailwire.Args{}, nil)
	var names []string
	for _, f := range l.Folders {
		names = append(names, f.Name)
	}
	if strings.Join(names, ",") != "Archive,INBOX" {
		t.Fatalf("list outside the folder limit: %v", names)
	}

	s := e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "INBOX", Criteria: &mailwire.Criteria{From: "bob"}}, nil)
	if len(s.UIDs) != 1 || s.UIDs[0] != u2 {
		t.Fatalf("search: %v", s.UIDs)
	}
	s = e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "INBOX", Limit: 1}, nil)
	if len(s.UIDs) != 1 || s.UIDs[0] != u2 {
		t.Fatalf("search limit keeps the newest: %v", s.UIDs)
	}

	fm := e.ok(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{u1, u2}}, nil)
	if len(fm.Messages) != 2 || fm.Messages[0].Envelope == nil || fm.Messages[0].Envelope.Subject != "Hello" ||
		fm.Messages[0].Structure == nil || len(fm.Messages[0].Structure.Parts) != 2 {
		t.Fatalf("fetch_meta: %+v", fm.Messages)
	}
	if att := fm.Messages[0].Structure.Parts[1]; att.Section != "2" || att.Filename != "a.bin" || att.Encoding != "base64" {
		t.Fatalf("attachment part: %+v", att)
	}
	for _, m := range fm.Messages {
		for _, f := range m.Flags {
			if f == string(imap.FlagSeen) {
				t.Fatal("a read set \\Seen")
			}
		}
	}

	ft := e.ok(mailwire.VerbFetchText, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{u1},
		Sections: []mailwire.Section{{Part: "1", Max: 4}}}, nil)
	if len(ft.Texts) != 1 || string(ft.Texts[0].Data) != "Hi t" || !ft.Texts[0].Truncated {
		t.Fatalf("fetch_text: %+v", ft.Texts)
	}

	fr := e.ok(mailwire.VerbFetchRaw, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{u2}}, nil)
	if string(fr.Raw) != msg2 {
		t.Fatalf("fetch_raw: %q", fr.Raw)
	}

	fp := e.ok(mailwire.VerbFetchPart, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{u1}, Part: "2"}, nil)
	if string(fp.Data) != "\x00\x01\x02\x03" {
		t.Fatalf("fetch_part decoded: %q", fp.Data)
	}

	ch := e.ok(mailwire.VerbChanges, mailwire.Args{Folder: "INBOX", UIDValidity: uv, SinceUID: u2 + 1}, nil)
	if len(ch.UIDs) != 0 {
		t.Fatalf("changes past the newest: %v", ch.UIDs)
	}
	ch = e.ok(mailwire.VerbChanges, mailwire.Args{Folder: "INBOX", UIDValidity: uv, SinceUID: u2}, nil)
	if len(ch.UIDs) != 1 || ch.UIDs[0] != u2 || ch.Mailbox.UIDValidity != uv {
		t.Fatalf("changes: %+v", ch)
	}
	stale := e.ok(mailwire.VerbFetchRaw, mailwire.Args{Folder: "INBOX", UIDValidity: uv + 1, UIDs: []uint32{u2}}, nil)
	if stale.Code != mailwire.CodeUIDValidity || stale.Raw != nil {
		t.Fatalf("stale uidvalidity: %+v", stale)
	}
	nf := e.ok(mailwire.VerbFetchRaw, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{999}}, nil)
	if nf.Code != mailwire.CodeNotFound {
		t.Fatalf("missing uid: %+v", nf)
	}

	r, err := e.run(mailwire.VerbStatus, mailwire.Args{Folder: "Nope"}, nil)
	if err != nil || r.Result.Status != mailwire.StatusNo {
		t.Fatalf("status of a missing folder: %+v %v", r, err)
	}

	// The response limit: a literal above it fails the call (and closes the session).
	ctx := context.Background()
	_, err = e.tr.Exec(ctx, verify.MailCall{Manifest: e.m, Record: e.rec, Slot: brokerlocal.SlotDefault,
		Verb: mailwire.VerbFetchRaw, Args: mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{u1}},
		MaxResponseBytes: 10})
	if code(err) != grant.RefusalResponseTooLarge {
		t.Fatalf("too large: %v", err)
	}
	e.ok(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil) // the pool still works
}

func TestWrites(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{Folders: []string{"Archive"}}, nil)
	u1, u2 := e.deliver("INBOX", msg1), e.deliver("INBOX", msg2)
	uv := e.uidValidity("INBOX")

	sf := e.ok(mailwire.VerbStoreFlags, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{u1},
		Add: []string{`\Flagged`, `\Seen`}}, nil)
	if len(sf.Flags) != 1 || strings.Join(sf.Flags[0].Flags, " ") != `\Flagged \Seen` {
		t.Fatalf("store_flags: %+v", sf.Flags)
	}

	mv := e.ok(mailwire.VerbMove, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{u2}, To: "Archive"}, nil)
	if n, _, _ := e.srv.Status("Archive"); n != 1 || len(mv.Expunged) != 1 {
		t.Fatalf("move: archive has %d, %+v", n, mv)
	}
	ap := e.ok(mailwire.VerbAppend, mailwire.Args{Folder: "Archive", Flags: []string{`\Draft`}}, []byte(msg2))
	if ap.Appended == nil || ap.Appended.UID == 0 {
		t.Fatalf("append: %+v", ap)
	}
	ex := e.ok(mailwire.VerbExpunge, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{u1}}, nil)
	if n, _, _ := e.srv.Status("INBOX"); n != 0 || len(ex.Expunged) != 1 {
		t.Fatalf("expunge: inbox has %d", n)
	}
}

// TestExpungeKept: a server that answers UID EXPUNGE OK and keeps the message (Gmail keeps a draft that is also a
// sent message) gets the UID out of Expunged: the transport checks the folder again and lists only what is gone.
func TestExpungeKept(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{KeepExpunged: true}, nil)
	u1, u2 := e.deliver("INBOX", msg1), e.deliver("INBOX", msg2)
	uv := e.uidValidity("INBOX")
	ex := e.ok(mailwire.VerbExpunge, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{u1, u2}}, nil)
	if n, _, _ := e.srv.Status("INBOX"); n != 2 || len(ex.Expunged) != 0 {
		t.Fatalf("kept expunge: inbox has %d, expunged %v", n, ex.Expunged)
	}
}

func TestMoveWithoutMove(t *testing.T) {
	// UIDPLUS but no MOVE: copy, flag and UID EXPUNGE exactly the moved message; another message marked \Deleted
	// stays.
	e := newEnv(t, fakes.MailOptions{NoMove: true, Folders: []string{"Archive"}}, nil)
	u1 := e.deliver("INBOX", msg1)
	other, err := e.srv.Deliver("INBOX", []byte(msg2), imap.FlagDeleted)
	if err != nil {
		t.Fatal(err)
	}
	uv := e.uidValidity("INBOX")
	e.ok(mailwire.VerbMove, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{u1}, To: "Archive"}, nil)
	if n, _, _ := e.srv.Status("INBOX"); n != 1 {
		t.Fatalf("inbox has %d, want the other \\Deleted message %d kept", n, other)
	}
	if n, _, _ := e.srv.Status("Archive"); n != 1 {
		t.Fatalf("archive has %d", n)
	}
}

func TestNoUIDPlus(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{NoMove: true, NoUIDPlus: true, Folders: []string{"Archive"}}, nil)
	u1 := e.deliver("INBOX", msg1)
	uv := e.uidValidity("INBOX")
	for _, verb := range []string{mailwire.VerbMove, mailwire.VerbExpunge} {
		a := mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{u1}}
		if verb == mailwire.VerbMove {
			a.To = "Archive"
		}
		r, err := e.run(verb, a, nil)
		if err != nil || r.Result.Code != mailwire.CodeUnsupported || r.Result.Missing != "UIDPLUS" {
			t.Fatalf("%s without UIDPLUS: %+v %v", verb, r, err)
		}
	}
	if n, _, _ := e.srv.Status("INBOX"); n != 1 {
		t.Fatal("a verb without UIDPLUS changed the folder")
	}
}

func TestSubmit(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{}, map[string]string{"smtp_host": "localhost"})
	body := []byte("From: agent@example.test\r\nTo: carol@example.org\r\nSubject: hi\r\n\r\nhello\r\n")
	a := mailwire.Args{From: "agent@example.test", Rcpt: []string{"carol@example.org", "dave@example.org"}}
	r := e.ok(mailwire.VerbSubmit, a, body)
	if r.SMTP != 250 {
		t.Fatalf("smtp code %d", r.SMTP)
	}
	sent := e.srv.Sent()
	if len(sent) != 1 || sent[0].From != a.From || strings.Join(sent[0].Rcpt, ",") != "carol@example.org,dave@example.org" {
		t.Fatalf("sent: %+v", sent)
	}

	e.srv.RejectRcpt = "dave@example.org"
	res, err := e.run(mailwire.VerbSubmit, a, body)
	if err != nil || res.Result.Code != mailwire.CodeRejected || res.Result.SMTP != 550 {
		t.Fatalf("rejected rcpt: %+v %v", res, err)
	}
	e.srv.RejectRcpt = ""

	bcc := []byte("From: agent@example.test\r\nBcc: dave@example.org\r\nSubject: hi\r\n\r\nhello\r\n")
	if _, err := e.run(mailwire.VerbSubmit, a, bcc); code(err) != grant.RefusalRequestMismatch {
		t.Fatalf("bcc header: %v", err)
	}
	other := []byte("From: someone@else.example\r\nSubject: hi\r\n\r\nhello\r\n")
	if _, err := e.run(mailwire.VerbSubmit, a, other); code(err) != RefusalSenderNotAllowed {
		t.Fatalf("foreign from: %v", err)
	}
	if len(e.srv.Sent()) != 1 {
		t.Fatal("a refused submission was sent")
	}
}

func TestTLS(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{StartTLS: true}, nil)
	e.ok(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil)
	e.rec.Config["smtp_host"] = "localhost"
	e.ok(mailwire.VerbSubmit, mailwire.Args{From: "agent@example.test", Rcpt: []string{"x@example.org"}},
		[]byte("From: agent@example.test\r\n\r\nx\r\n"))

	plain := newEnv(t, fakes.MailOptions{StartTLS: true, NoStartTLS: true}, nil)
	if _, err := plain.run(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil); code(err) != RefusalTLSRequired {
		t.Fatalf("no STARTTLS: %v", err)
	}
	if _, err := plain.run(mailwire.VerbSubmit, mailwire.Args{From: "agent@example.test", Rcpt: []string{"x@example.org"}},
		[]byte("From: agent@example.test\r\n\r\nx\r\n")); code(err) != RefusalTLSRequired {
		t.Fatalf("no STARTTLS (smtp): %v", err)
	}

	// An unknown CA without a pin fails; with the leaf's pin and no roots it passes; with another pin it fails.
	u := newEnv(t, fakes.MailOptions{}, nil)
	u.tr.c.RootCAs = x509.NewCertPool()
	if _, err := u.run(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil); code(err) != RefusalTLSRequired {
		t.Fatalf("unknown CA: %v", err)
	}
	leaf := u.leaf(t)
	u.rec.Config["tls_pin"] = Pin(leaf)
	u.ok(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil)
	u.rec.Config["tls_pin"] = "sha256/" + strings.Repeat("A", 43) + "="
	if _, err := u.run(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil); code(err) != RefusalTLSPinMismatch {
		t.Fatalf("wrong pin: %v", err)
	}
}

func (e *env) leaf(t *testing.T) *x509.Certificate {
	t.Helper()
	conn, err := tlsDialInsecure(e.srv.IMAPAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	return conn.ConnectionState().PeerCertificates[0]
}

func TestSSRFAndAuth(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{}, nil)
	e.tr.c.Dialer = &netguard.Dialer{Resolver: netguard.StaticResolver{"localhost": {netip127()}}}
	if _, err := e.run(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil); code(err) != grant.RefusalSSRFBlocked {
		t.Fatalf("loopback without allow: %v", err)
	}
	b := newEnv(t, fakes.MailOptions{}, nil)
	b.tr.c.Credentials = func(context.Context, string, string) (store.Credential, error) {
		return store.Credential{Kind: store.KindToken, Version: 2, Secret: store.NewSecret([]byte("wrong")), Servers: b.rec.Servers(brokerlocal.SlotDefault, nil)}, nil
	}
	if _, err := b.run(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil); code(err) != RefusalAuthFailed {
		t.Fatalf("wrong password: %v", err)
	}
}

// A password is for the servers it was entered for: once the connection names another one, neither gets it, and the
// refusal says which are meant.
func TestPasswordStaysOnItsServers(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{}, map[string]string{"smtp_host": "localhost"})
	e.ok(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil)
	entered := e.rec.Servers(brokerlocal.SlotDefault, nil)
	e.tr.c.Credentials = func(_ context.Context, _, slot string) (store.Credential, error) {
		return store.Credential{Kind: store.KindToken, Slot: slot, Version: 1, Secret: store.NewSecret([]byte(e.srv.Password)), Servers: entered}, nil
	}
	var dialled []string
	e.tr.c.Dialer.Dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialled = append(dialled, addr)
		return nil, errors.New("no")
	}
	other := uint16(2525)
	e.rec.Fence[brokerlocal.SlotDefault] = []brokerlocal.FenceEntry{e.rec.Fence[brokerlocal.SlotDefault][0],
		{Scheme: brokerlocal.SchemeSubmission, Host: "smtp.example.org", Port: &other}}
	_, err := e.run(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil)
	var oe *verify.OutboundError
	if !errors.As(err, &oe) || oe.Code != grant.RefusalCredentialMoved || oe.Sent ||
		!strings.Contains(oe.Detail, "submission://smtp.example.org:2525") {
		t.Fatalf("got %+v", err)
	}
	if len(dialled) != 0 {
		t.Errorf("connected to %v", dialled)
	}
}

// typed is a password typed for the servers of rec, not stored yet.
func typed(rec brokerlocal.ConnectionRecord, password string) store.Credential {
	return store.Credential{Kind: store.KindToken, Slot: brokerlocal.SlotDefault, Secret: store.NewSecret([]byte(password)),
		Servers: rec.Servers(brokerlocal.SlotDefault, nil)}
}

func TestProbe(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{}, map[string]string{"smtp_host": "localhost"})
	req := state.ProbeRequest{Record: e.rec, Manifest: e.m.Manifest, Slot: brokerlocal.SlotDefault,
		Credential: typed(e.rec, e.srv.Password)}
	acct, err := e.tr.Probe(context.Background(), req)
	if err != nil || acct.ID != "agent@example.test@localhost" {
		t.Fatalf("probe: %+v %v", acct, err)
	}
	req.Credential = typed(e.rec, "wrong")
	if _, err := e.tr.Probe(context.Background(), req); err == nil || errors.As(err, new(*state.Unreachable)) {
		t.Fatalf("a wrong password probed, or was called unreachable: %v", err)
	}
}

// TestProbeUnreachable: a server the broker can't reach is a *state.Unreachable naming the endpoint as the
// fence has it and how it failed, within the probe's bounds, not a bare failure (or a control socket timing out):
// a port with nothing listening (refused), a host that never answers the SYN (connect timeout), a server that
// accepts and says nothing (no sign-in answer).
func TestProbeUnreachable(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{}, map[string]string{"smtp_host": "localhost"})
	req := state.ProbeRequest{Record: e.rec, Manifest: e.m.Manifest, Slot: brokerlocal.SlotDefault,
		Credential: typed(e.rec, e.srv.Password)}
	withSubmissionPort := func(p uint16) {
		f := slices.Clone(e.rec.Fence[brokerlocal.SlotDefault])
		f[1].Port = &p
		req.Record.Fence = map[string][]brokerlocal.FenceEntry{brokerlocal.SlotDefault: f}
		req.Credential = typed(req.Record, e.srv.Password)
	}
	unreachable := func(tr *Transport, want string) {
		t.Helper()
		_, err := tr.Probe(context.Background(), req)
		u, ok := errors.AsType[*state.Unreachable](err)
		if !ok || !strings.HasPrefix(u.Target, "submission://localhost:") || !strings.Contains(u.Cause, want) {
			t.Fatalf("probe: %v, want unreachable submission (%s)", err, want)
		}
	}

	// Nothing listens: refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := port(ln.Addr().String())
	_ = ln.Close()
	withSubmissionPort(closed)
	unreachable(e.tr, "connection refused")

	// Accepts and says nothing: no sign-in answer within ProbeTimeout.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	withSubmissionPort(port(silent.Addr().String()))
	quick := func(d *netguard.Dialer) *Transport {
		tr, err := New(Config{Dialer: d, RootCAs: e.srv.CA.Pool, Credentials: e.tr.c.Credentials,
			ConnectTimeout: 200 * time.Millisecond, ProbeTimeout: 500 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		tr.SetPermit(anybody)
		t.Cleanup(tr.Close)
		return tr
	}
	unreachable(quick(e.tr.c.Dialer), "no sign-in answer")

	// The SYN goes unanswered (a port the network drops): connect timeout. The IMAP server still answers.
	imapAddr := e.srv.IMAPAddr
	drops := &netguard.Dialer{AllowPrivate: []string{"localhost"}, Resolver: netguard.StaticResolver{"localhost": {netip127()}},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == imapAddr {
				return new(net.Dialer).DialContext(ctx, network, addr)
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	start := time.Now()
	unreachable(quick(drops), "connect timeout")
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the probe took %s", d)
	}
}

// TestVerbUnreachable: a verb whose server the broker can't reach is refused endpoint_unreachable before any byte of
// it left (Sent false), its detail naming the endpoint and how, never the login or the password; the connection's
// connect_timeout and sign_in_timeout bound the connect and the probe's sign-in, and a value that isn't a whole
// number of seconds reads as the transport's default.
func TestVerbUnreachable(t *testing.T) {
	e := newEnv(t, fakes.MailOptions{}, map[string]string{"smtp_host": "localhost"})
	// Only once the fake has its ports, or it could be given the freed one and answer there.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := port(ln.Addr().String())
	_ = ln.Close()
	unreachable := func(err error, scheme, want string) {
		t.Helper()
		var oe *verify.OutboundError
		if !errors.As(err, &oe) || oe.Code != grant.RefusalEndpointUnreachable || oe.Sent {
			t.Fatalf("%v, want endpoint_unreachable, not sent", err)
		}
		if !strings.HasPrefix(oe.Detail, scheme+"://localhost:") || !strings.Contains(oe.Detail, want) ||
			!strings.HasSuffix(oe.Detail, state.UnreachableHint) {
			t.Fatalf("detail %q, want %s://localhost:…: %s", oe.Detail, scheme, want)
		}
		if strings.Contains(oe.Detail, e.srv.Password) || strings.Contains(oe.Detail, e.srv.Login) {
			t.Fatalf("detail %q names the credential", oe.Detail)
		}
		if u, ok := errors.AsType[*state.Unreachable](err); !ok || oe.Detail != u.Error()+state.UnreachableHint {
			t.Fatalf("cause %v", err)
		}
	}
	withPort := func(i int, p uint16) {
		f := slices.Clone(e.rec.Fence[brokerlocal.SlotDefault])
		f[i].Port = &p
		e.rec.Fence = map[string][]brokerlocal.FenceEntry{brokerlocal.SlotDefault: f}
	}
	body := []byte("From: " + e.srv.Login + "\r\nTo: a@example.org\r\nSubject: s\r\n\r\nhi\r\n")
	submit := mailwire.Args{From: e.srv.Login, Rcpt: []string{"a@example.org"}}

	// Nothing listens on the submission port: the send is refused, nothing was submitted.
	withPort(1, closed)
	_, err = e.run(mailwire.VerbSubmit, submit, body)
	unreachable(err, "submission", "connection refused")
	if n := len(e.srv.Sent()); n != 0 {
		t.Fatalf("%d submitted", n)
	}
	// Nor on the IMAP port: an append (a sent copy, a draft) is refused the same way.
	withPort(0, closed)
	_, err = e.run(mailwire.VerbAppend, mailwire.Args{Folder: "INBOX"}, body)
	unreachable(err, "imap", "connection refused")

	// connect_timeout bounds the connect: a port the network drops answers within the connection's 1 s.
	drops := &netguard.Dialer{AllowPrivate: []string{"localhost"}, Resolver: netguard.StaticResolver{"localhost": {netip127()}},
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	e.tr.c.Dialer = drops
	e.rec.Config["connect_timeout"] = "1"
	start := time.Now()
	_, err = e.run(mailwire.VerbSubmit, submit, body)
	unreachable(err, "submission", "connect timeout (no answer in 1s)")
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the connect took %s", d)
	}
	// One too large for a Duration reads as the largest, not the default: the request's deadline ends the connect,
	// not the transport's 100 ms.
	e.tr.c.ConnectTimeout = 100 * time.Millisecond
	e.rec.Config["connect_timeout"] = "99999999999999999999"
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	_, err = e.tr.Exec(ctx, verify.MailCall{Manifest: e.m, Record: e.rec, Slot: brokerlocal.SlotDefault,
		Verb: mailwire.VerbSubmit, Args: submit, Body: body, MaxResponseBytes: 1 << 20})
	cancel()
	unreachable(err, "submission", "no answer before the request's deadline")
	// A value that isn't a whole number of seconds reads as the transport's default.
	e.tr.c.ConnectTimeout = 300 * time.Millisecond
	for _, v := range []string{"0", "-1", "1.5", "soon"} {
		e.rec.Config["connect_timeout"] = v
		_, err = e.run(mailwire.VerbSubmit, submit, body)
		unreachable(err, "submission", "connect timeout (no answer in 300ms)")
	}
}

// TestSignInTimeout: the connection's sign_in_timeout bounds the probe's sign-in at one server, its connect
// included: a SYN the network drops, under a longer connect_timeout, ends as no sign-in answer in sign_in_timeout.
func TestSignInTimeout(t *testing.T) {
	t.Run("connect", func(t *testing.T) {
		e := newEnv(t, fakes.MailOptions{}, map[string]string{"sign_in_timeout": "1", "connect_timeout": "5"})
		e.tr.c.Dialer = &netguard.Dialer{AllowPrivate: []string{"localhost"}, Resolver: netguard.StaticResolver{"localhost": {netip127()}},
			Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}}
		req := state.ProbeRequest{Record: e.rec, Manifest: e.m.Manifest, Slot: brokerlocal.SlotDefault,
			Credential: typed(e.rec, e.srv.Password)}
		start := time.Now()
		_, err := e.tr.Probe(context.Background(), req)
		if u, ok := errors.AsType[*state.Unreachable](err); !ok || u.Cause != "no sign-in answer in 1s" {
			t.Fatalf("probe: %v", err)
		}
		if d := time.Since(start); d > 4*time.Second {
			t.Fatalf("the probe took %s", d)
		}
	})
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	e := newEnv(t, fakes.MailOptions{}, map[string]string{"sign_in_timeout": "1"})
	p := port(silent.Addr().String())
	f := slices.Clone(e.rec.Fence[brokerlocal.SlotDefault])
	f[0].Port = &p
	e.rec.Fence = map[string][]brokerlocal.FenceEntry{brokerlocal.SlotDefault: f}
	req := state.ProbeRequest{Record: e.rec, Manifest: e.m.Manifest, Slot: brokerlocal.SlotDefault,
		Credential: typed(e.rec, e.srv.Password)}
	start := time.Now()
	_, err = e.tr.Probe(context.Background(), req)
	if u, ok := errors.AsType[*state.Unreachable](err); !ok || u.Cause != "no sign-in answer in 1s" {
		t.Fatalf("probe: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the probe took %s", d)
	}
	// The request's deadline (the gateway's wait, the grant's lim.tmo) ends the sign-in before sign_in_timeout: the
	// server didn't answer in time, which says nothing about the credential, so it is not account_probe_failed.
	e.rec.Config["sign_in_timeout"] = "30"
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err = e.tr.Probe(ctx, req)
	if u, ok := errors.AsType[*state.Unreachable](err); !ok || u.Cause != "no sign-in answer before the request's deadline" {
		t.Fatalf("probe past the request's deadline: %v", err)
	}
}

// TestUIDFromBounded: "from n on" is rendered n:4294967295, never n:*: RFC 3501 6.4.8 makes "*" the largest UID in
// use and n:m the same as m:n, so n:* with n past the largest matches the largest message, and a page below an
// expunged tail (NOT UID n:*) would lose the newest message left. (go-imap's in-memory server reads "*" as no bound,
// so the search itself can't show it; TestDovecot does.)
func TestUIDFromBounded(t *testing.T) {
	sc := criteria(mailwire.Criteria{UIDFrom: 7})
	want := []imap.UIDSet{{imap.UIDRange{Start: 7, Stop: imap.UID(math.MaxUint32)}}}
	if !reflect.DeepEqual(sc.UID, want) {
		t.Errorf("UID %v, want %v", sc.UID, want)
	}
}

// anybody lets everybody use every credential.
func anybody(store.Credential, []string, appuse.Use) error { return nil }
