package e2e

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/approvalstate"
)

// The mail test runs the mail connector's writes through the real gateway, broker and approvals against Dovecot
// (IMAP, in Docker) and a submission fake. It needs Docker and the pinned image, already pulled (the test pulls
// nothing), as broker/internal/mail's Dovecot test:
//
//	docker pull dovecot/dovecot@sha256:547d28f9a893c93a1d2f6dc164880cd7bfa74009106dfa46b36a6a2ee636d921
//	KELSO_TEST_DOVECOT=1 go test ./conformance/e2e -run TestMailApprovedWrites
const (
	envMailDovecot   = "KELSO_TEST_DOVECOT"
	mailDovecotImage = "dovecot/dovecot@sha256:547d28f9a893c93a1d2f6dc164880cd7bfa74009106dfa46b36a6a2ee636d921" // 2.3.21.1
	mailLogin        = "agent@example.test"                                                                      // the "mail" connection's; "mail-auto" signs in as auto@example.test
	mailPassword     = "dovecot-test-pass"
	mailIMAPHost     = "imap.mail.test"
	mailSMTPHost     = "smtp.mail.test" // "mail-auto" submits to smtp2.mail.test
	// The broker's end-to-end hook sends every connection to an address to one port, so the IMAP and submission
	// servers each get a loopback address of their own (front's fakes are on 127.0.0.1).
	mailIMAPAddr = "127.0.0.2"
)

// mailAccounts are the test's two connections: one account each (a broker pins an account to one connection), one
// submission fake each (the fake takes one login), on loopback addresses of their own.
var mailAccounts = []struct{ label, login, smtpHost, smtpAddr string }{
	{"mail", mailLogin, mailSMTPHost, "127.0.0.3"},
	{"mail-auto", "auto@example.test", "smtp2.mail.test", "127.0.0.4"},
}

const mailDovecotConf = `protocols = imap
listen = *
mail_home = /srv/mail/%Lu
mail_location = sdbox:~/Mail
mail_uid = 1000
mail_gid = 1000
first_valid_uid = 1000
last_valid_uid = 1000
passdb {
  driver = static
  args = password=` + mailPassword + `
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
  inet_listener imaps {
    port = 993
    ssl = yes
  }
}
log_path = /dev/stdout
`

// mailCert is the mail servers' one certificate, self-signed for both hosts: the connections pin it (tls_pin), as
// a home server or a Bridge is pinned, since the world's CA vouches only for front's hosts.
type mailCert struct {
	certPEM, keyPEM []byte
	tls             tls.Certificate
	pool            *x509.CertPool
	pin             string // sha256/<base64 of the SHA-256 of the SPKI>
}

func newMailCert(t *testing.T) mailCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: mailIMAPHost},
		DNSNames: []string{mailIMAPHost, mailAccounts[0].smtpHost, mailAccounts[1].smtpHost}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	c := mailCert{certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), pool: x509.NewCertPool()}
	if c.tls, err = tls.X509KeyPair(c.certPEM, c.keyPEM); err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	c.pool.AddCert(leaf)
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	c.pin = "sha256/" + base64.StdEncoding.EncodeToString(sum[:])
	return c
}

// startMailDovecot runs Dovecot with the mail certificate, published on its own loopback address, and returns that
// address with the published port.
func startMailDovecot(t *testing.T, mc mailCert) string {
	t.Helper()
	if exec.Command("docker", "image", "inspect", mailDovecotImage).Run() != nil {
		t.Fatalf("%s is not pulled; this test pulls nothing", mailDovecotImage)
	}
	dir := t.TempDir()
	for name, b := range map[string][]byte{"dovecot.conf": []byte(mailDovecotConf), "cert.pem": mc.certPEM, "key.pem": mc.keyPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil { //nolint:gosec // G306: read by the container
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // G302: read by the container
		t.Fatal(err)
	}
	id := mailDocker(t, "run", "-d", "--rm", "-v", dir+":/etc/dovecot:ro", "-p", mailIMAPAddr+"::993", mailDovecotImage)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() }) //nolint:gosec // G204: the test's own container
	out := mailDocker(t, "port", id, "993/tcp")
	addr := strings.Fields(out)[0]
	var last error
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("Dovecot at %s (last dial: %v):\n%s", addr, last, tail(mailDocker(t, "logs", id), 4000))
		}
	})
	waitFor(t, "Dovecot to answer", 30*time.Second, func() bool {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr,
			&tls.Config{ServerName: mailIMAPHost, RootCAs: mc.pool, MinVersion: tls.VersionTLS12})
		if err != nil {
			last = err
			return false
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		return bytes.HasPrefix(buf[:n], []byte("* OK"))
	})
	return addr
}

func mailDocker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput() //nolint:gosec // G204: docker with the test's own arguments
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// mailWorld is an installation with one broker that reaches Dovecot and the submission fake.
type mailWorld struct {
	uploadWorld
	smtp map[string]*fakes.MailServer // each connection's submission server, by label
	pin  string                       // the mail servers' tls_pin
	ag   *agent
	cli  *cliUser
	// rps and burst are the connections' ceiling rate, which the imap rate group runs at; 0: 100 a second, a burst
	// of 400.
	rps, burst int
	files      bool // the ceiling allows files (attachment reads and writes)
}

// connectMail adds a mail connection at the broker as its local operator does, with the password put in there, a
// read_write ceiling, and adopts it with approve-writes, so every write asks.
func (m mailWorld) connectMail(label, login, smtpHost string, config map[string]string) string {
	t := m.w.t
	t.Helper()
	args := []string{"connection", "add", "--connector", "mail", "--label", label, "--preset", "approve-writes",
		"--config", "imap_host=" + mailIMAPHost, "--config", "imap_port=993",
		"--config", "smtp_host=" + smtpHost, "--config", "smtp_port=465", "--config", "login=" + login, "--config", "tls_pin=" + m.pin}
	for k, v := range config {
		args = append(args, "--config", k+"="+v)
	}
	var rec struct {
		ID string `json:"id"`
	}
	if out := m.h.cmd("", args...); json.Unmarshal([]byte(out), &rec) != nil || rec.ID == "" {
		t.Fatalf("connection add mail: %q", out)
	}
	m.h.cmd(mailPassword, "credential", "set", "--connection", rec.ID, "--slot", "default")
	// The imap rate group runs at the ceiling's rate. The test reads every folder it checks, many verbs a second: by
	// default a rate the reads can't drain.
	c := readWriteCeiling()
	c.Rate.RPS, c.Rate.Burst = 100, 400
	if m.rps > 0 {
		c.Rate.RPS, c.Rate.Burst = m.rps, m.burst
	}
	files := ""
	if m.files {
		files = "allow"
	}
	cj, _ := json.Marshal(struct {
		ceiling
		Files string `json:"files,omitempty"`
	}{c, files})
	m.h.cmd(string(cj), "ceiling", "apply", "--connection", rec.ID)
	m.w.waitConnection(m.b, rec.ID, "the read_write ceiling and the account pin", func(c connection) bool {
		return c.StoredCeiling != nil && c.StoredCeiling.Access == "read_write" && c.AccountID != nil
	})
	m.w.adopt(m.b, rec.ID, label, "approve-writes")
	return rec.ID
}

// approved calls a write, checks that it is held, approves it and returns what the requester's wait answers. A
// write's preview, plan and run read the message they change (declared reads, DefaultReadRate a second per chain
// root): the test waits a second before each, as a person approving does, so the reads never run dry.
func (m mailWorld) approved(con, op string, input map[string]any) map[string]any {
	t := m.w.t
	t.Helper()
	time.Sleep(time.Second)
	r := m.ag.op(con, op, input)
	if r.status != http.StatusAccepted {
		t.Fatalf("%s on %s: %d %s, want 202 (held)", op, con, r.status, r.body)
	}
	var held heldCall
	r.decode(t, &held)
	m.b.approve(held.Approval.ID, op)
	return m.ag.wait(held.Approval.ID)
}

// executed approves a write and returns its output, failing unless it executed.
func (m mailWorld) executed(con, op string, input map[string]any) map[string]any {
	t := m.w.t
	t.Helper()
	done := m.approved(con, op, input)
	if st := status(done); st != "executed" {
		t.Fatalf("approved %s on %s: %s %v", op, con, st, done["problem"])
	}
	res, _ := done["result"].(map[string]any)
	data, _ := res["data"].(map[string]any)
	return data
}

// read runs a read op, which approve-writes allows, and decodes its data into out.
func (m mailWorld) read(con, op string, input map[string]any, out any) {
	t := m.w.t
	t.Helper()
	r := m.ag.op(con, op, input)
	if r.status != http.StatusOK {
		t.Fatalf("%s on %s: %d %s", op, con, r.status, r.body)
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	r.decode(t, &env)
	if err := json.Unmarshal(env.Data, out); err != nil {
		t.Fatalf("%s: %v in %s", op, err, env.Data)
	}
}

type mailItem struct {
	ID      string   `json:"id"`
	Subject string   `json:"subject"`
	Labels  []string `json:"labels"`
}

// folder lists a folder's messages.
func (m mailWorld) folder(con, folder string) []mailItem {
	m.w.t.Helper()
	var page struct {
		Items []mailItem `json:"items"`
	}
	m.read(con, "mail.message.list", map[string]any{"folder": folder}, &page)
	return page.Items
}

// bySubject returns the message of a folder with a subject, if any. The subject comes between untrusted-content
// markers (the screening's).
func (m mailWorld) bySubject(con, folder, subject string) (mailItem, bool) {
	m.w.t.Helper()
	for _, it := range m.folder(con, folder) {
		if strings.Contains(it.Subject, "⟧"+subject+"⟦") || it.Subject == subject {
			return it, true
		}
	}
	return mailItem{}, false
}

// submission returns the one submission of a connection whose data carries a subject, and how many there are.
func (m mailWorld) submission(con, subject string) (fakes.Submission, int) {
	var found fakes.Submission
	n := 0
	for _, s := range m.smtp[con].Sent() {
		if bytes.Contains(s.Data, []byte("Subject: "+subject+"\r\n")) {
			found = s
			n++
		}
	}
	return found, n
}

// messageIDLine returns a raw message's Message-ID line (with its CRLF), from the first "Message-ID:" on; the
// raw may come between untrusted-content markers.
func messageIDLine(raw string) string {
	_, rest, ok := strings.Cut(raw, "Message-ID: ")
	if !ok {
		return ""
	}
	id, _, _ := strings.Cut(rest, "\r\n")
	return "Message-ID: " + id + "\r\n"
}

// stringOf returns a string field of an output, without the screening's untrusted-content markers around it.
func stringOf(m map[string]any, k string) string {
	s, _ := m[k].(string)
	if _, rest, ok := strings.Cut(s, "⟧"); ok && strings.HasPrefix(s, "⟦untrusted:") {
		s, _, _ = strings.Cut(rest, "⟦")
	}
	return s
}

// startMailWorld runs Dovecot, a submission fake for each account and a gateway with one broker, and connects the
// named accounts of mailAccounts at a ceiling rate of rps with burst (0: the default of connectMail). "mail" names its
// drafts, sent and trash folders, so its writes list none; "mail-auto" names none, so its writes find them by the
// server's special-use marks (an imap.list in the approved run).
func startMailWorld(t *testing.T, rps, burst int, labels ...string) mailWorld {
	t.Helper()
	return startMailWorldFiles(t, rps, burst, false, labels...)
}

// startMailWorldFiles is startMailWorld whose connections' ceilings allow files when files is set.
func startMailWorldFiles(t *testing.T, rps, burst int, files bool, labels ...string) mailWorld {
	t.Helper()
	w := newWorld(t)
	mc := newMailCert(t)
	imapAddr := startMailDovecot(t, mc)
	w.services = []string{mailIMAPHost + "=" + imapAddr}
	smtp := map[string]*fakes.MailServer{}
	for _, a := range mailAccounts {
		s, err := fakes.NewMailServer(fakes.MailOptions{Login: a.login, Password: mailPassword, Host: a.smtpAddr, Cert: &mc.tls})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		smtp[a.label] = s
		w.services = append(w.services, a.smtpHost+"="+s.SMTPAddr)
	}
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	m := mailWorld{uploadWorld: uploadWorld{w: w, b: b, h: w.joinBroker(b, "broker-a")}, smtp: smtp, pin: mc.pin, rps: rps, burst: burst, files: files}
	for _, a := range mailAccounts {
		switch {
		case !slices.Contains(labels, a.label):
		case a.label == "mail":
			m.connectMail(a.label, a.login, a.smtpHost, map[string]string{"drafts_folder": "Drafts", "sent_folder": "Sent", "trash_folder": "Trash"})
		default:
			m.connectMail(a.label, a.login, a.smtpHost, nil)
		}
	}
	m.cli = w.newCLI("owner-cli")
	m.cli.login(b)
	m.ag, _ = m.cli.newAgent("mailer", "--connections", strings.Join(labels, ","), "--ttl", "1h", "--resource", "api")
	return m
}

// TestMailApprovedWrites: every mail write runs approved through the real gateway,
// broker and statement, each with the grants its verbs need. An approved send submits and saves its sent copy; an
// approved draft send reads and checks the draft, submits it with Bcc only in the envelope, saves the sent copy and
// expunges the draft; a draft send whose sha256 isn't the draft's sends nothing; the other writes (draft create,
// update and delete, move, trash, untrash, flags) run whole; and reconciliation of the broker's receipts with the
// gateway's log finds nothing, the failed send included.
func TestMailApprovedWrites(t *testing.T) {
	if os.Getenv(envMailDovecot) != "1" {
		t.Skip(envMailDovecot + "=1 runs the mail writes against Dovecot in Docker")
	}
	t.Parallel()
	m := startMailWorld(t, 0, 0, "mail", "mail-auto")
	smtp := m.smtp

	// An approved send, with the sent folder set and found: submitted with the Bcc in the envelope only, and a copy
	// in Sent.
	for _, a := range mailAccounts {
		con := a.label
		subject := "Weekly status from " + con
		out := m.executed(con, "mail.message.send", map[string]any{"to": []string{"ann@example.com"},
			"bcc": []string{"bob@example.com"}, "subject": subject, "body": "All green."})
		if out["saved"] != true || out["notes"] != nil {
			t.Fatalf("%s: send %v, want saved without notes", con, out)
		}
		sub, n := m.submission(con, subject)
		if n != 1 || !slices.Equal(sub.Rcpt, []string{"ann@example.com", "bob@example.com"}) ||
			bytes.Contains(sub.Data, []byte("Bcc:")) || sub.From != a.login {
			t.Fatalf("%s: %d submissions, from %s to %v, data %q", con, n, sub.From, sub.Rcpt, sub.Data)
		}
		copySent, ok := m.bySubject(con, "Sent", subject)
		if !ok || stringOf(out, "saved_id") != copySent.ID {
			t.Fatalf("%s: the Sent copy %v (found %v), the send saved %q; Sent lists %+v", con, copySent, ok, stringOf(out, "saved_id"), m.folder(con, "Sent"))
		}
	}

	// An approved draft send: the draft is created (approved), sent as it reads with Bcc only in RCPT TO, saved to
	// Sent and expunged from Drafts.
	for _, con := range []string{"mail", "mail-auto"} {
		subject := "Draft for review from " + con
		draft := m.executed(con, "mail.draft.create", map[string]any{"to": []string{"ann@example.com"},
			"bcc": []string{"carol@example.com"}, "subject": subject, "body": "Please review."})
		id, sum := stringOf(draft, "id"), stringOf(draft, "sha256")
		if id == "" || len(sum) != 64 {
			t.Fatalf("%s: draft.create %v", con, draft)
		}
		var raw struct {
			Raw string `json:"raw"`
		}
		m.read(con, "mail.draft.raw.get", map[string]any{"id": id}, &raw)
		out := m.executed(con, "mail.draft.send", map[string]any{"id": id, "sha256": sum,
			"to": []string{"ann@example.com"}, "bcc": []string{"carol@example.com"}})
		if out["saved"] != true || out["notes"] != nil {
			t.Fatalf("%s: draft.send %v, want saved without notes", con, out)
		}
		sub, n := m.submission(con, subject)
		if n != 1 || !slices.Equal(sub.Rcpt, []string{"ann@example.com", "carol@example.com"}) || bytes.Contains(sub.Data, []byte("Bcc:")) {
			t.Fatalf("%s: %d submissions to %v, data %q", con, n, sub.Rcpt, sub.Data)
		}
		// The sent message has a new Message-ID (the one the result names), not the draft's: a server that keeps one
		// message per Message-ID (Gmail) would merge it into the draft and keep the draft.
		newID, draftID := "Message-ID: "+stringOf(out, "message_id")+"\r\n", messageIDLine(raw.Raw)
		if !bytes.Contains(sub.Data, []byte(newID)) || draftID == "" || bytes.Contains(sub.Data, []byte(draftID)) {
			t.Fatalf("%s: submitted %q, result's id %q, draft's %q", con, sub.Data, newID, draftID)
		}
		if _, ok := m.bySubject(con, "Drafts", subject); ok {
			t.Fatalf("%s: the draft is still in Drafts after the send", con)
		}
		if _, ok := m.bySubject(con, "Sent", subject); !ok {
			t.Fatalf("%s: no Sent copy of the draft", con)
		}
	}

	// A draft send whose sha256 isn't the draft's is refused while it is planned, before it is held: no approval,
	// nothing sent, and the draft stays.
	subject := "A draft that changed"
	draft := m.executed("mail-auto", "mail.draft.create", map[string]any{"to": []string{"ann@example.com"},
		"subject": subject, "body": "First version."})
	before := len(smtp["mail-auto"].Sent())
	r := m.ag.op("mail-auto", "mail.draft.send", map[string]any{"id": stringOf(draft, "id"),
		"sha256": strings.Repeat("0", 64), "to": []string{"ann@example.com"}})
	if after := len(smtp["mail-auto"].Sent()); r.status != http.StatusConflict || after != before {
		t.Fatalf("a draft send with another sha256: %d %s, %d submissions (was %d)", r.status, r.body, after, before)
	}
	if _, ok := m.bySubject("mail-auto", "Drafts", subject); !ok {
		t.Fatal("the draft is gone after a refused send")
	}

	// The other writes, each approved: draft update (status, append, expunge) and delete; move; trash and untrash
	// (an imap.list for the trash folder on mail-auto); flags.
	upd := m.executed("mail-auto", "mail.draft.update", map[string]any{"id": stringOf(draft, "id"),
		"to": []string{"ann@example.com"}, "subject": subject, "body": "Second version."})
	if upd["old_removed"] != true || stringOf(upd, "id") == "" || stringOf(upd, "id") == stringOf(draft, "id") {
		t.Fatalf("draft.update: %v", upd)
	}
	if del := m.executed("mail-auto", "mail.draft.delete", map[string]any{"id": stringOf(upd, "id")}); del["deleted"] != true {
		t.Fatalf("draft.delete: %v", del)
	}
	if _, ok := m.bySubject("mail-auto", "Drafts", subject); ok {
		t.Fatal("the deleted draft is still in Drafts")
	}
	sent, ok := m.bySubject("mail-auto", "Sent", "Weekly status from mail-auto")
	if !ok {
		t.Fatal("no Sent copy to move")
	}
	moved := m.executed("mail-auto", "mail.message.move", map[string]any{"id": sent.ID, "to": "Archive"})
	trashed := m.executed("mail-auto", "mail.message.trash", map[string]any{"id": stringOf(moved, "id")})
	if stringOf(trashed, "folder") != "Trash" || stringOf(trashed, "id") == "" {
		t.Fatalf("trash: %v (moved %v)", trashed, moved)
	}
	restored := m.executed("mail-auto", "mail.message.untrash", map[string]any{"id": stringOf(trashed, "id")})
	flagged := m.executed("mail-auto", "mail.message.flags.update", map[string]any{"id": stringOf(restored, "id"),
		"add": []string{`\Flagged`}})
	if labels, _ := flagged["labels"].([]any); !slices.Contains(labels, any(`\Flagged`)) {
		t.Fatalf("flags.update: %v", flagged)
	}
	if in, ok := m.bySubject("mail-auto", "INBOX", "Weekly status from mail-auto"); !ok || !slices.Contains(in.Labels, `\Flagged`) {
		t.Fatalf("the restored message in INBOX: %v (found %v)", in, ok)
	}
	// A write the server answers NO fails on that answer: an untrash to a folder that doesn't exist, after the
	// imap.list that found the trash folder (mail-auto), and a move there, the call's only verb (mail). The entry
	// says the verb was answered, so it reconciles with the verb's receipt.
	inbox, ok := m.bySubject("mail-auto", "INBOX", "Weekly status from mail-auto")
	if !ok {
		t.Fatal("mail-auto: no message to trash")
	}
	trashed = m.executed("mail-auto", "mail.message.trash", map[string]any{"id": inbox.ID})
	for _, c := range []struct{ con, op, id string }{
		{"mail-auto", "mail.message.untrash", stringOf(trashed, "id")},
		{"mail", "mail.message.move", ""},
	} {
		if c.id == "" {
			msg, ok := m.bySubject(c.con, "Sent", "Weekly status from "+c.con)
			if !ok {
				t.Fatalf("%s: no message to move", c.con)
			}
			c.id = msg.ID
		}
		done := m.approved(c.con, c.op, map[string]any{"id": c.id, "to": "Nowhere"})
		if p, _ := done["problem"].(map[string]any); status(done) != "failed" || p["code"] != "not_found" {
			t.Fatalf("%s: %s to a folder that doesn't exist: %s %v", c.con, c.op, status(done), p)
		}
	}

	m.reconcile()
}

// TestMailAttachReconcile: a mail write with staged files runs approved through the real gateway and broker (a draft
// with files, one IMAP append step; a message with files, a submission step and the sent copy's append step), and
// reconciliation of the broker's receipts with the gateway's log finds nothing: each upload step's receipt v3 names
// the host:port of the slot's endpoint for its verb, and the call entry's file object lists the same hosts.
func TestMailAttachReconcile(t *testing.T) {
	if os.Getenv(envMailDovecot) != "1" {
		t.Skip(envMailDovecot + "=1 runs the mail writes against Dovecot in Docker")
	}
	t.Parallel()
	m := startMailWorldFiles(t, 0, 0, true, "mail")
	report := stagedFile{name: "report.pdf", typ: "application/pdf", body: append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte("report "), 3000)...)}
	files := []stagedFile{report, pngFile("chart.png", 9000)}

	subject := "Draft with files"
	draft := m.executed("mail", "mail.draft.attach.create", map[string]any{"to": []string{"ann@example.com"},
		"subject": subject, "body": "Draft with files.", "files": stageAll(t, m.ag, files)})
	if stringOf(draft, "id") == "" {
		t.Fatalf("draft.attach.create: %v", draft)
	}
	if _, ok := m.bySubject("mail", "Drafts", subject); !ok {
		t.Fatal("no draft in Drafts")
	}

	subject = "Message with files"
	out := m.executed("mail", "mail.message.attach.send", map[string]any{"to": []string{"ann@example.com"},
		"subject": subject, "body": "Attached.", "files": stageAll(t, m.ag, files)})
	if out["saved"] != true {
		t.Fatalf("message.attach.send: %v, want saved", out)
	}
	sub, n := m.submission("mail", subject)
	if n != 1 || !bytes.Contains(sub.Data, []byte("report.pdf")) || !bytes.Contains(sub.Data, []byte("chart.png")) {
		t.Fatalf("%d submissions, data lacks the files", n)
	}
	if _, ok := m.bySubject("mail", "Sent", subject); !ok {
		t.Fatal("no Sent copy")
	}

	m.reconcile()
}

// reconcile reconciles the broker's receipts with the gateway's log over the last hour once a checkpoint covers
// every call, and fails on anything but ok: a read after the grace makes the last write due.
func (m mailWorld) reconcile() {
	t, w := m.w.t, m.w
	t.Helper()
	time.Sleep(1100 * time.Millisecond)
	m.folder("mail", "INBOX")
	n := 0
	var rep reconcileReport
	var code int
	waitFor(t, "a checkpoint covering the mail writes", 150*time.Second, func() bool {
		n++
		file := filepath.Join(w.dir, fmt.Sprintf("mail-receipts-%d.cbor", n))
		m.h.cmd("", "receipts", "export", "--out", file)
		out, stderr, err := m.cli.run("", "audit", "reconcile", "--broker", m.h.id, "--receipts", file, "--since", "1h", "--grace", "1s", "--json")
		rep = reconcileReport{}
		if jerr := json.Unmarshal([]byte(out), &rep); jerr != nil {
			t.Fatalf("kelso audit reconcile: %v (exit %d)\n%s\n%s", jerr, exitCode(err), tail(out, 2000), tail(stderr, 2000))
		}
		if !rep.Audit.OK {
			t.Fatalf("the audit log does not verify: %+v", rep)
		}
		code = exitCode(err)
		if rep.Pending == 0 {
			return true
		}
		time.Sleep(3 * time.Second)
		return false
	})
	if rep.Status != "ok" || code != 0 || len(rep.Findings) != 0 {
		for _, f := range rep.Findings {
			t.Logf("finding %s: %s", f.Kind, w.entriesOf(f.Grant))
		}
		t.Fatalf("kelso audit reconcile after the mail writes exited %d: %+v", code, rep)
	}
}

// TestMailApprovedSendOnABusyConnection (32 Drafts item 9, 06 Held requests): an approved send on a connection whose
// imap rate group other calls keep drained. The connection runs at 1 verb a second with a burst of 2, and agents
// list INBOX without pause while the send is approved and runs (the gateway paces their refused verbs). The broker holds each verb of the approved run
// (submission, then the sent copy's append) until its token is due instead of refusing it, so the mail is sent once
// and its sent copy saved, with no notes; the broker's log shows a verb held; and reconciliation of the receipts with
// the gateway's log, the readers' refused calls included, finds nothing.
func TestMailApprovedSendOnABusyConnection(t *testing.T) {
	if os.Getenv(envMailDovecot) != "1" {
		t.Skip(envMailDovecot + "=1 runs the mail writes against Dovecot in Docker")
	}
	t.Parallel()
	m := startMailWorld(t, 1, 2, "mail")
	stop := make(chan struct{})
	var readers sync.WaitGroup
	var reads atomic.Int32
	for range 3 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				callWith(m.w, m.ag.c, "POST", "/v1/connections/mail/ops/mail.message.list", map[string]any{"folder": "INBOX"}, nil)
				reads.Add(1)
			}
		})
	}
	subject := "Sent while the connection is busy"
	out := m.executed("mail", "mail.message.send", map[string]any{"to": []string{"ann@example.com"},
		"subject": subject, "body": "Held, not refused."})
	close(stop)
	readers.Wait()
	if out["saved"] != true || out["notes"] != nil {
		t.Fatalf("send on a busy connection: %v, want saved without notes", out)
	}
	if _, n := m.submission("mail", subject); n != 1 {
		t.Fatalf("%d submissions, want 1", n)
	}
	if _, ok := m.bySubject("mail", "Sent", subject); !ok {
		t.Fatal("no Sent copy of the send")
	}
	// The readers' verbs found the group drained (refused, not held: an unapproved run asks for no hold, and the
	// gateway paces them), and a verb of the send was held.
	logs := m.h.run.Out.String()
	if !strings.Contains(logs, `msg="request refused: rate_limited"`) || !strings.Contains(logs, "hold=0s") {
		t.Fatalf("no read was refused rate_limited (%d reads): the connection wasn't busy\n%s", reads.Load(), tail(logs, 4000))
	}
	if !strings.Contains(logs, `msg="request held for its rate"`) {
		t.Fatalf("the broker held no verb of the approved send (%d reads):\n%s", reads.Load(), tail(logs, 4000))
	}
	m.reconcile()
}

// TestMailApprovedSendUnreachable: an approved send to a submission server the broker
// can't reach fails endpoint_unreachable, naming the endpoint and how, with nothing submitted; its grant ran nothing,
// so the statement counts none of its three, and the receipts still reconcile.
func TestMailApprovedSendUnreachable(t *testing.T) {
	if os.Getenv(envMailDovecot) != "1" {
		t.Skip(envMailDovecot + "=1 runs the mail writes against Dovecot in Docker")
	}
	t.Parallel()
	m := startMailWorld(t, 0, 0, "mail")
	m.smtp["mail"].Close() // nothing listens on the submission port any more: refused
	done := m.approved("mail", "mail.message.send", map[string]any{"to": []string{"ann@example.com"},
		"subject": "Never sent", "body": "The server is down."})
	p, _ := done["problem"].(map[string]any)
	detail, _ := p["detail"].(string)
	if status(done) != "failed" || p["code"] != "broker_refused" || p["refusal"] != "endpoint_unreachable" ||
		!strings.Contains(detail, "submission://"+mailSMTPHost+":465: connection refused") ||
		strings.Contains(detail, mailPassword) {
		t.Fatalf("send to an unreachable server: %s %v", status(done), p)
	}
	if _, n := m.submission("mail", "Never sent"); n != 0 {
		t.Fatalf("%d submissions", n)
	}
	a, _ := done["approval"].(map[string]any)
	id, _ := a["id"].(string)
	if used, n, err := approvalstate.GrantsUsed(t.Context(), m.w.db, id); err != nil || used != 0 || n != 3 {
		t.Fatalf("statement of %s: %d of %d grants used (%v), want 0 of 3", id, used, n, err)
	}
	m.reconcile()
}
