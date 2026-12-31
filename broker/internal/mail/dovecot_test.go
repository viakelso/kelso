package mail

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/netguard"
)

// The Dovecot conformance test (32 Build state): the transport against a real IMAP server in a container,
// over implicit TLS and STARTTLS, and against a profile that advertises neither UIDPLUS nor MOVE. It needs Docker and
// the pinned image, already pulled (the test pulls nothing):
//
//	docker pull dovecot/dovecot@sha256:547d28f9a893c93a1d2f6dc164880cd7bfa74009106dfa46b36a6a2ee636d921
//	KELSO_TEST_DOVECOT=1 go test ./broker/internal/mail -run Dovecot
const (
	envDovecot   = "KELSO_TEST_DOVECOT"
	dovecotImage = "dovecot/dovecot@sha256:547d28f9a893c93a1d2f6dc164880cd7bfa74009106dfa46b36a6a2ee636d921" // 2.3.21.1
)

const dovecotConf = `protocols = imap
listen = *
mail_home = /srv/mail/%Lu
mail_location = sdbox:~/Mail
mail_uid = 1000
mail_gid = 1000
first_valid_uid = 1000
last_valid_uid = 1000
passdb {
  driver = static
  args = password=dovecot-test-pass
}
userdb {
  driver = static
  args = uid=1000 gid=1000 home=/srv/mail/%Lu
}
ssl = required
ssl_cert = </etc/dovecot/cert.pem
ssl_key = </etc/dovecot/key.pem
namespace inbox {
  inbox = yes
  separator = /
  mailbox Drafts {
    special_use = \Drafts
    auto = create
  }
  mailbox Sent {
    special_use = \Sent
    auto = create
  }
  mailbox Trash {
    special_use = \Trash
    auto = create
  }
  mailbox Archive {
    auto = create
  }
}
service imap-login {
  inet_listener imap {
    port = 143
  }
  inet_listener imaps {
    port = 993
    ssl = yes
  }
}
log_path = /dev/stdout
`

// noUIDPlus is the profile without UIDPLUS and MOVE: the capabilities Dovecot announces after login.
const noUIDPlus = "imap_capability = IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ SPECIAL-USE\n"

type dovecot struct {
	id          string // the container
	imaps, imap uint16
	pool        *x509.CertPool
}

// startDovecot runs a Dovecot container with a fresh certificate for localhost, published on loopback only.
func startDovecot(t *testing.T, extra string) dovecot {
	t.Helper()
	if os.Getenv(envDovecot) != "1" {
		t.Skip(envDovecot + "=1 runs the transport against Dovecot in Docker")
	}
	if exec.Command("docker", "image", "inspect", dovecotImage).Run() != nil {
		t.Fatalf("%s is not pulled; this test pulls nothing", dovecotImage)
	}
	dir := t.TempDir()
	certPEM, keyPEM, pool := selfSigned(t, "localhost")
	for name, b := range map[string][]byte{"dovecot.conf": []byte(dovecotConf + extra), "cert.pem": certPEM, "key.pem": keyPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil { //nolint:gosec // G306: read by the container
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // G302: read by the container
		t.Fatal(err)
	}
	id := dockerOut(t, "run", "-d", "--rm", "-v", dir+":/etc/dovecot:ro", "-p", "127.0.0.1::993", "-p", "127.0.0.1::143", dovecotImage)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() }) //nolint:gosec // G204: the test's own container
	d := dovecot{id: id, pool: pool, imaps: publishedPort(t, id, "993"), imap: publishedPort(t, id, "143")}
	deadline := time.Now().Add(30 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(int(d.imap)), time.Second)
		if err == nil {
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 64)
			n, _ := c.Read(buf)
			_ = c.Close()
			if bytes.HasPrefix(buf[:n], []byte("* OK")) {
				return d
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("dovecot didn't start:\n%s", dockerOut(t, "logs", id))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func dockerOut(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput() //nolint:gosec // G204: docker with the test's own arguments
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func publishedPort(t *testing.T, id, p string) uint16 {
	t.Helper()
	out := dockerOut(t, "port", id, p+"/tcp")
	_, ps, err := net.SplitHostPort(strings.Fields(out)[0])
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(ps)
	return uint16(n)
}

func selfSigned(t *testing.T, host string) (certPEM, keyPEM []byte, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), pool
}

// dovecotEnv is an env whose transport talks to the container.
func dovecotEnv(t *testing.T, d dovecot, starttls bool) *env {
	t.Helper()
	p := d.imaps
	rec := brokerlocal.ConnectionRecord{ID: "con_mail", Slots: []string{brokerlocal.SlotDefault},
		Config: map[string]string{"imap_host": "localhost", "login": "agent@example.test", "imap_tls": TLSImplicit},
		Fence:  map[string][]brokerlocal.FenceEntry{brokerlocal.SlotDefault: {{Scheme: brokerlocal.SchemeIMAP, Host: "localhost", Port: &p}}}}
	if starttls {
		p = d.imap
		rec.Fence[brokerlocal.SlotDefault][0].Port = &p
		rec.Config["imap_tls"] = TLSStartTLS
	}
	tr, err := New(Config{
		Dialer:  &netguard.Dialer{AllowPrivate: []string{"localhost"}, Resolver: netguard.StaticResolver{"localhost": {netip127()}}},
		RootCAs: d.pool,
		Credentials: func(context.Context, string, string) (store.Credential, error) {
			return store.Credential{Kind: store.KindToken, Version: 1, Secret: store.NewSecret([]byte("dovecot-test-pass")),
				Servers: rec.Servers(brokerlocal.SlotDefault, nil)}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tr.SetPermit(anybody)
	t.Cleanup(tr.Close)
	return &env{t: t, tr: tr, m: &state.Manifest{Manifest: mailManifest()}, rec: rec}
}

func TestDovecot(t *testing.T) {
	d := startDovecot(t, "")
	for _, starttls := range []bool{false, true} {
		t.Run("starttls="+strconv.FormatBool(starttls), func(t *testing.T) {
			e := dovecotEnv(t, d, starttls)
			l := e.ok(mailwire.VerbList, mailwire.Args{}, nil)
			roles := map[string]string{}
			for _, f := range l.Folders {
				for _, a := range f.Attrs {
					if strings.HasPrefix(a, `\`) && a != `\HasNoChildren` && a != `\HasChildren` {
						roles[a] = f.Name
					}
				}
			}
			if roles[`\Drafts`] != "Drafts" || roles[`\Sent`] != "Sent" || roles[`\Trash`] != "Trash" {
				t.Fatalf("special use: %v", roles)
			}
			st := e.ok(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil)
			if !slices.Contains(st.Caps, mailwire.CapUIDPlus) || !slices.Contains(st.Caps, mailwire.CapMove) {
				t.Fatalf("caps %v", st.Caps)
			}
		})
	}

	e := dovecotEnv(t, d, false)
	app := e.ok(mailwire.VerbAppend, mailwire.Args{Folder: "INBOX"}, []byte(msg1))
	if app.Appended == nil || app.Appended.UID == 0 {
		t.Fatalf("append: %+v", app)
	}
	uv, uid := app.Appended.UIDValidity, app.Appended.UID
	s := e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "INBOX", Criteria: &mailwire.Criteria{From: "alice"}}, nil)
	if !slices.Equal(s.UIDs, []uint32{uid}) {
		t.Fatalf("search %v", s.UIDs)
	}
	m := e.ok(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid}}, nil)
	if len(m.Messages) != 1 || m.Messages[0].Envelope.Subject != "Hello" || len(m.Messages[0].Structure.Parts) != 2 ||
		slices.Contains(m.Messages[0].Flags, `\Seen`) {
		t.Fatalf("meta %+v", m.Messages)
	}
	txt := e.ok(mailwire.VerbFetchText, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid}, Sections: []mailwire.Section{{Part: "1"}}}, nil)
	if len(txt.Texts) != 1 || len(txt.Texts[0].Data) == 0 {
		t.Fatalf("text %+v", txt)
	}
	m = e.ok(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid}}, nil)
	if slices.Contains(m.Messages[0].Flags, `\Seen`) {
		t.Fatal("reading set \\Seen")
	}
	c := e.ok(mailwire.VerbChanges, mailwire.Args{Folder: "INBOX", UIDValidity: uv, SinceUID: uid + 1}, nil)
	if len(c.UIDs) != 0 {
		t.Fatalf("changes past the newest: %v", c.UIDs)
	}
	e.ok(mailwire.VerbStoreFlags, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid}, Add: []string{`\Flagged`}}, nil)
	mv := e.ok(mailwire.VerbMove, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid}, To: "Archive"}, nil)
	if len(mv.Moved) != 1 || mv.Appended == nil || mv.Appended.UIDValidity == 0 {
		t.Fatalf("move %+v", mv)
	}
	dr := e.ok(mailwire.VerbAppend, mailwire.Args{Folder: "Drafts", Flags: []string{`\Draft`}}, []byte(msg2))
	keep := e.ok(mailwire.VerbAppend, mailwire.Args{Folder: "Drafts", Flags: []string{`\Draft`}}, []byte(msg2))
	// UID EXPUNGE removes the named draft only, even with another message flagged \Deleted.
	e.ok(mailwire.VerbStoreFlags, mailwire.Args{Folder: "Drafts", UIDValidity: keep.Appended.UIDValidity, UIDs: []uint32{keep.Appended.UID}, Add: []string{`\Seen`}}, nil)
	x := e.ok(mailwire.VerbExpunge, mailwire.Args{Folder: "Drafts", UIDValidity: dr.Appended.UIDValidity, UIDs: []uint32{dr.Appended.UID}}, nil)
	if !slices.Equal(x.Expunged, []uint32{dr.Appended.UID}) {
		t.Fatalf("expunge %+v", x)
	}
	left := e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "Drafts"}, nil)
	if !slices.Equal(left.UIDs, []uint32{keep.Appended.UID}) {
		t.Fatalf("drafts left %v", left.UIDs)
	}
	// Below a UID past the largest left (the page under an expunged tail), the largest is still there: n:* would
	// match it (RFC 3501 6.4.8), so UIDFrom never says "*" (TestUIDFromBounded).
	under := e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "Drafts", Criteria: &mailwire.Criteria{Not: &mailwire.Criteria{UIDFrom: keep.Appended.UID + 1}}}, nil)
	if !slices.Equal(under.UIDs, []uint32{keep.Appended.UID}) {
		t.Fatalf("below past the largest: %v", under.UIDs)
	}
	// A stale UIDVALIDITY names nothing.
	r := e.ok(mailwire.VerbFetchMeta, mailwire.Args{Folder: "Drafts", UIDValidity: dr.Appended.UIDValidity + 1, UIDs: []uint32{keep.Appended.UID}}, nil)
	if r.Code != mailwire.CodeUIDValidity || len(r.Messages) != 0 {
		t.Fatalf("stale: %+v", r)
	}
	// A wrong password is refused at sign-in.
	bad := dovecotEnv(t, d, false)
	bad.tr.c.Credentials = func(context.Context, string, string) (store.Credential, error) {
		return store.Credential{Kind: store.KindToken, Version: 1, Secret: store.NewSecret([]byte("wrong")),
			Servers: bad.rec.Servers(brokerlocal.SlotDefault, nil)}, nil
	}
	if _, err := bad.run(mailwire.VerbList, mailwire.Args{}, nil); code(err) != "auth_failed" {
		t.Fatalf("wrong password: %v", err)
	}
}

// TestDovecotNoUIDPlus: without UIDPLUS (and MOVE) the transport refuses a move and an expunge rather than expunge
// more than the named messages.
func TestDovecotNoUIDPlus(t *testing.T) {
	d := startDovecot(t, noUIDPlus)
	e := dovecotEnv(t, d, false)
	st := e.ok(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil)
	if slices.Contains(st.Caps, mailwire.CapUIDPlus) || slices.Contains(st.Caps, mailwire.CapMove) {
		t.Fatalf("caps %v", st.Caps)
	}
	e.ok(mailwire.VerbAppend, mailwire.Args{Folder: "INBOX"}, []byte(msg1))
	s := e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "INBOX"}, nil)
	a := mailwire.Args{Folder: "INBOX", UIDValidity: s.Mailbox.UIDValidity, UIDs: s.UIDs}
	for _, verb := range []string{mailwire.VerbMove, mailwire.VerbExpunge} {
		args := a
		if verb == mailwire.VerbMove {
			args.To = "Archive"
		}
		r, err := e.run(verb, args, nil)
		if err != nil || r.Result.Code != mailwire.CodeUnsupported || r.Result.Missing != "UIDPLUS" {
			t.Errorf("%s: %+v %v", verb, r, err)
		}
	}
	if left := e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "INBOX"}, nil); len(left.UIDs) != 1 {
		t.Errorf("messages left %v", left.UIDs)
	}
}

// TestDovecotAttachments: a message with a real MIME structure (text, a binary attachment over many base64 lines,
// a quoted-printable one, a nested message) is streamed in with the staged bytes after the envelope, as a mail upload
// sends it, and each part comes back decoded byte for byte from BODY.PEEK[part] (32 Attachments).
func TestDovecotAttachments(t *testing.T) {
	d := startDovecot(t, "")
	e := dovecotEnv(t, d, false)
	file := make([]byte, 300_000)
	if _, err := rand.Read(file); err != nil {
		t.Fatal(err)
	}
	enc := base64.StdEncoding.EncodeToString(file)
	var lines strings.Builder
	for len(enc) > 76 {
		lines.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	lines.WriteString(enc + "\r\n")
	head := "From: agent@example.test\r\nTo: bob@example.org\r\nSubject: Report\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"=_k1\"\r\n\r\n--=_k1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nAttached.\r\n" +
		"--=_k1\r\nContent-Type: application/octet-stream; name=\"r.bin\"\r\nContent-Disposition: attachment; filename=\"r.bin\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n"
	rest := lines.String() + "--=_k1\r\nContent-Type: text/plain; name=n.txt\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
		"na=C3=AFve =3D ok\r\n--=_k1\r\nContent-Type: message/rfc822\r\n\r\n" + msg2 + "\r\n--=_k1--\r\n"
	r, err := e.send(mailwire.VerbAppend, mailwire.Args{Folder: "INBOX"}, []byte(head), strings.NewReader(rest), int64(len(rest)))
	if err != nil || r.Result.Appended == nil {
		t.Fatalf("append: %+v %v", r, err)
	}
	uv, uid := r.Result.Appended.UIDValidity, r.Result.Appended.UID
	raw := e.ok(mailwire.VerbFetchRaw, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid}}, nil)
	if string(raw.Raw) != head+rest {
		t.Fatal("the stored message differs from the streamed bytes")
	}
	m := e.ok(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid}}, nil)
	if st := m.Messages[0].Structure; st == nil || len(st.Parts) != 4 {
		t.Fatalf("structure %+v", m.Messages[0].Structure)
	}
	st := m.Messages[0].Structure
	for part, want := range map[string][]byte{"2": file, "3": []byte("naïve = ok"), "1": []byte("Attached.")} {
		_, b, err := e.part(mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid}, Part: part})
		if err != nil || !bytes.Equal(b, want) {
			t.Errorf("part %s: %v (%d bytes, want %d)", part, err, len(b), len(want))
		}
		// The size the server lists is the encoded part's, and bounds the decoded bytes as the mail connector's
		// inline download assumes (decodedAtMost: base64 3 bytes for 4, any other encoding no more than it holds).
		p := st.Parts[part[0]-'1']
		bound := int64(p.Size)
		if p.Encoding == "base64" {
			bound = bound/4*3 + bound%4
		}
		if bound < int64(len(b)) {
			t.Errorf("part %s (%s): listed %d bytes, bound %d below the %d decoded", part, p.Encoding, p.Size, bound, len(b))
		}
	}
	// The nested message is a part like any other, its bytes as the server stores them.
	if _, b, err := e.part(mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{uid}, Part: "4"}); err != nil ||
		!strings.Contains(string(b), "Subject: Second") {
		t.Errorf("nested message: %v %q", err, b)
	}
	// A stream cut before its end stores nothing.
	before := len(e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "INBOX"}, nil).UIDs)
	if _, err := e.send(mailwire.VerbAppend, mailwire.Args{Folder: "INBOX"}, []byte(head), cutReader{strings.NewReader(rest[:1000])}, int64(len(rest))); code(err) != grant.RefusalUploadMismatch {
		t.Fatalf("cut append: %v", err)
	}
	if n := len(e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "INBOX"}, nil).UIDs); n != before {
		t.Fatalf("a cut append stored a message: %d → %d", before, n)
	}
}

// TestDovecotIntakeBatch: on an intake connection, the batch read behind a list (imap.fetch_meta of many UIDs)
// reads the messages that pass and leaves out the withheld ones and the ones gone since the search; it is not
// refused whole for one of them.
func TestDovecotIntakeBatch(t *testing.T) {
	d := startDovecot(t, "")
	e := dovecotEnv(t, d, false)
	var all, want []uint32
	var uv uint32
	for i := range 40 {
		raw := forwardedMsg
		if i%7 == 3 {
			raw = directMsg
		}
		app := e.ok(mailwire.VerbAppend, mailwire.Args{Folder: "INBOX"}, []byte(raw))
		uv = app.Appended.UIDValidity
		all = append(all, app.Appended.UID)
		if raw == forwardedMsg {
			want = append(want, app.Appended.UID)
		}
	}
	// Two that pass leave the folder before the batch read.
	gone := []uint32{want[2], want[len(want)-1]}
	e.ok(mailwire.VerbMove, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: gone, To: "Archive"}, nil)
	want = slices.DeleteFunc(want, func(u uint32) bool { return slices.Contains(gone, u) })

	for k, v := range map[string]string{"trusted_authserv_id": "mx.intake.example", "forwarders": "google.com", "folders": "INBOX"} {
		e.rec.Config[k] = v
	}
	m := e.ok(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: all}, nil)
	var got []uint32
	for _, msg := range m.Messages {
		got = append(got, msg.UID)
		if msg.Envelope == nil || msg.Envelope.Subject != "Order" {
			t.Errorf("uid %d: %+v", msg.UID, msg.Envelope)
		}
	}
	if m.Code != "" || !slices.Equal(got, want) {
		t.Fatalf("batch: code %q, got %v, want %v", m.Code, got, want)
	}
	s := e.ok(mailwire.VerbSearch, mailwire.Args{Folder: "INBOX"}, nil)
	if !slices.Equal(s.UIDs, want) {
		t.Fatalf("search %v, want %v", s.UIDs, want)
	}
	// One withheld message alone is still refused held.
	r, err := e.run(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: uv, UIDs: []uint32{all[3]}}, nil)
	if err != nil || r.Result.Code != mailwire.CodeHeld {
		t.Fatalf("withheld alone: %+v %v", r, err)
	}
}

// logBuf is a log sink the idler's goroutines write to while the test reads it.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestDovecotIdle: new mail reaches the watch through IDLE within seconds, not at the poll cadence, and after the
// server drops every session (doveadm kick) the idler reconnects and IDLEs again (32 IDLE). The idler logs the
// session's start, the wake and the reconnect with the connection and source ids only: never the folder, the login,
// the secret or anything of a message.
func TestDovecotIdle(t *testing.T) {
	d := startDovecot(t, "")
	e := dovecotEnv(t, d, false)
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	e.rec.Connector, e.rec.Major, e.rec.Status = "mail", 1, brokerlocal.StatusActive
	h := &fakeHooks{polls: make(chan []string, 16),
		folders: []IdleFolder{{Con: e.rec.ID, Slot: brokerlocal.SlotDefault, Folder: "INBOX", Sources: []string{"src_1"}, Cap: time.Minute}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	logs := &logBuf{}
	go func() {
		defer close(done)
		_ = e.tr.Idle(ctx, IdleConfig{State: idleState{rec: e.rec, ms: ms}, Hooks: h, Log: slog.New(slog.NewTextHandler(logs, nil))})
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
	poll("connect", 15*time.Second)
	for i := range 3 {
		t0 := time.Now()
		e.ok(mailwire.VerbAppend, mailwire.Args{Folder: "INBOX"}, []byte(msg2))
		poll("new mail", 10*time.Second)
		t.Logf("IDLE latency %d: %v", i, time.Since(t0))
	}
	dockerOut(t, "exec", d.id, "doveadm", "kick", "agent@example.test")
	poll("reconnect", 30*time.Second)
	t0 := time.Now()
	e.ok(mailwire.VerbAppend, mailwire.Args{Folder: "INBOX"}, []byte(msg1))
	poll("new mail after the reconnect", 10*time.Second)
	t.Logf("IDLE latency after the reconnect: %v", time.Since(t0))
	out := logs.String()
	for _, want := range []string{"IDLE session started", "the server reported new mail", "IDLE session ended",
		"connection=" + e.rec.ID, "src_1"} {
		if !strings.Contains(out, want) {
			t.Errorf("the log lacks %q:\n%s", want, out)
		}
	}
	for _, leak := range []string{"INBOX", "example.test", "example.org", "dovecot-test-pass", "Hello", "Second", "@"} {
		if strings.Contains(out, leak) {
			t.Errorf("the log carries %q:\n%s", leak, out)
		}
	}
}
