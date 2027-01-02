package fakes

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"viakelso.com/kelso/conformance/testkit/canary"
)

// MailOptions configures a MailServer: which IMAP capabilities it lacks and how its ports speak TLS.
type MailOptions struct {
	Login    string // default "agent@example.test"
	Password string // default "app-password-1"
	// NoMove and NoUIDPlus take MOVE and UIDPLUS out of the IMAP capabilities (an IMAP4rev1 server without them).
	NoMove    bool
	NoUIDPlus bool
	// StartTLS makes both ports plain with a required STARTTLS (143/587 style) instead of implicit TLS.
	StartTLS bool
	// NoStartTLS, with StartTLS, offers no STARTTLS at all (a server that must be refused).
	NoStartTLS bool
	// SMTPMaxBytes is the submission server's SIZE (0: none).
	SMTPMaxBytes int64
	// NoIdle takes IDLE out of the IMAP capabilities (a server whose mail arrives by polling only).
	NoIdle bool
	// RejectSMTPAuth refuses submission authentication even when IMAP accepts the shared password.
	RejectSMTPAuth bool
	// Folders are created besides INBOX.
	Folders []string
	// Host is the loopback address both servers listen on (default 127.0.0.1).
	Host string
	// Cert is the servers' certificate (default one for localhost and mail.example.test from the server's own CA).
	Cert *tls.Certificate
	// KeepExpunged answers EXPUNGE and UID EXPUNGE OK and removes nothing: the message stays, flagged \Deleted, as
	// Gmail keeps a draft whose message is also a sent one.
	KeepExpunged bool
}

// HostMail is a mail server's host for a stack, and MailPassword a password there, with what only passwords may have.
const HostMail = "mail.example.test"

var MailPassword = canary.New("pässwörd with blanks")

// Submission is one message the submission server accepted.
type Submission struct {
	From string
	Rcpt []string
	Data []byte
}

// MailServer is an IMAP server (go-imap's in-memory backend) and a submission server (go-smtp) on loopback, with
// certificates from the test CA.
type MailServer struct {
	CA             *CA
	IMAPAddr       string // 127.0.0.1:port
	SMTPAddr       string
	Login          string
	Password       string
	rejectSMTPAuth bool
	user           *imapmemserver.User
	imap           *imapserver.Server
	smtp           *smtp.Server
	mu             sync.Mutex
	sent           []Submission
	// RejectRcpt makes RCPT TO of this address fail with 550.
	RejectRcpt string
	conns      map[net.Conn]struct{} // the IMAP connections open now (DropIMAP)
}

// NewMailServer starts a mail server. Close stops it.
func NewMailServer(o MailOptions) (*MailServer, error) {
	ca, err := newCA()
	if err != nil {
		return nil, err
	}
	cert, err := ca.Issue("localhost", "mail.example.test")
	if err != nil {
		return nil, err
	}
	if o.Cert != nil {
		cert = *o.Cert
	}
	addr := "127.0.0.1:0"
	if o.Host != "" {
		addr = net.JoinHostPort(o.Host, "0")
	}
	tlsc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if o.Login == "" {
		o.Login = "agent@example.test"
	}
	if o.Password == "" {
		o.Password = "app-password-1"
	}
	s := &MailServer{CA: ca, Login: o.Login, Password: o.Password, rejectSMTPAuth: o.RejectSMTPAuth}

	mem := imapmemserver.New()
	s.user = imapmemserver.NewUser(o.Login, o.Password)
	if err := s.user.Create("INBOX", nil); err != nil {
		return nil, err
	}
	for _, f := range o.Folders {
		if err := s.user.Create(f, nil); err != nil {
			return nil, err
		}
	}
	mem.AddUser(s.user)
	caps := imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapNamespace: {}, imap.CapListStatus: {}, imap.CapListExtended: {},
		imap.CapSpecialUse: {}}
	if !o.NoUIDPlus {
		caps[imap.CapUIDPlus] = struct{}{}
	}
	if !o.NoMove {
		caps[imap.CapMove] = struct{}{}
	}
	if !o.NoIdle {
		caps[imap.CapIdle] = struct{}{}
	}
	iopts := &imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			if o.KeepExpunged {
				return &keepExpunged{user: s.user}, nil, nil
			}
			return mem.NewSession(), nil, nil
		},
		Caps:   caps,
		Logger: discardLogger{},
	}
	sopts := smtp.NewServer(smtp.BackendFunc(func(*smtp.Conn) (smtp.Session, error) { return &smtpSession{s: s}, nil }))
	sopts.Domain, sopts.MaxMessageBytes, sopts.ErrorLog = "mail.example.test", o.SMTPMaxBytes, discardLogger{}
	sopts.ReadTimeout, sopts.WriteTimeout = 30*time.Second, 30*time.Second
	var iln, sln net.Listener
	if o.StartTLS {
		if !o.NoStartTLS {
			iopts.TLSConfig = tlsc
			sopts.TLSConfig = tlsc
		} else {
			iopts.InsecureAuth = true
			sopts.AllowInsecureAuth = true
		}
		if iln, err = new(net.ListenConfig).Listen(context.Background(), "tcp", addr); err != nil {
			return nil, err
		}
		if sln, err = new(net.ListenConfig).Listen(context.Background(), "tcp", addr); err != nil {
			return nil, err
		}
	} else {
		iopts.InsecureAuth = true // the listener is TLS already
		sopts.AllowInsecureAuth = true
		if iln, err = tls.Listen("tcp", addr, tlsc); err != nil {
			return nil, err
		}
		if sln, err = tls.Listen("tcp", addr, tlsc); err != nil {
			return nil, err
		}
	}
	s.conns = map[net.Conn]struct{}{}
	iln = &trackedListener{Listener: iln, s: s}
	s.imap = imapserver.New(iopts)
	s.smtp = sopts
	s.IMAPAddr, s.SMTPAddr = iln.Addr().String(), sln.Addr().String()
	go func() { _ = s.imap.Serve(iln) }()
	go func() { _ = s.smtp.Serve(sln) }()
	return s, nil
}

// keepExpunged is the server's one user's session whose expunge answers OK and removes nothing.
type keepExpunged struct {
	*imapmemserver.UserSession // nil until Login; its optional methods (MOVE, NAMESPACE) stay

	user *imapmemserver.User
}

func (k *keepExpunged) Login(username, password string) error {
	if err := k.user.Login(username, password); err != nil {
		return err
	}
	k.UserSession = imapmemserver.NewUserSession(k.user)
	return nil
}

func (k *keepExpunged) Close() error {
	if k.UserSession == nil {
		return nil
	}
	return k.UserSession.Close()
}

func (*keepExpunged) Expunge(*imapserver.ExpungeWriter, *imap.UIDSet) error { return nil }

// DropIMAP closes every IMAP connection open now, as a server restart or a network failure would.
func (s *MailServer) DropIMAP() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		_ = c.Close()
		delete(s.conns, c)
	}
}

// trackedListener records the IMAP connections it accepts (DropIMAP).
type trackedListener struct {
	net.Listener
	s *MailServer
}

func (l *trackedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.s.mu.Lock()
		l.s.conns[c] = struct{}{}
		l.s.mu.Unlock()
	}
	return c, err
}

// Close stops both servers.
func (s *MailServer) Close() {
	_ = s.imap.Close()
	_ = s.smtp.Close()
}

type literal struct {
	*bytes.Reader
}

func (l literal) Size() int64 { return l.Reader.Size() }

// Deliver appends a message to a folder and returns its UID.
func (s *MailServer) Deliver(folder string, msg []byte, flags ...imap.Flag) (uint32, error) {
	ad, err := s.user.Append(folder, literal{bytes.NewReader(msg)}, &imap.AppendOptions{Flags: flags, Time: time.Now()})
	if err != nil {
		return 0, err
	}
	return uint32(ad.UID), nil
}

// Status returns a folder's message count and UIDVALIDITY.
func (s *MailServer) Status(folder string) (messages, uidValidity uint32, err error) {
	st, err := s.user.Status(folder, &imap.StatusOptions{NumMessages: true, UIDValidity: true})
	if err != nil {
		return 0, 0, err
	}
	return *st.NumMessages, st.UIDValidity, nil
}

// Sent returns the accepted submissions.
func (s *MailServer) Sent() []Submission {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Submission(nil), s.sent...)
}

type smtpSession struct {
	s      *MailServer
	authed bool
	cur    Submission
}

func (x *smtpSession) AuthMechanisms() []string { return []string{sasl.Plain} }

func (x *smtpSession) Auth(mech string) (sasl.Server, error) {
	if mech != sasl.Plain {
		return nil, smtp.ErrAuthUnknownMechanism
	}
	return sasl.NewPlainServer(func(identity, username, password string) error {
		if x.s.rejectSMTPAuth || username != x.s.Login || password != x.s.Password {
			return smtp.ErrAuthFailed
		}
		x.authed = true
		return nil
	}), nil
}

func (x *smtpSession) Mail(from string, _ *smtp.MailOptions) error {
	if !x.authed {
		return smtp.ErrAuthRequired
	}
	x.cur = Submission{From: from}
	return nil
}

func (x *smtpSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if x.s.RejectRcpt != "" && strings.EqualFold(to, x.s.RejectRcpt) {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "no such user"}
	}
	x.cur.Rcpt = append(x.cur.Rcpt, to)
	return nil
}

func (x *smtpSession) Data(r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if len(x.cur.Rcpt) == 0 {
		return errors.New("no recipients")
	}
	x.cur.Data = b
	x.s.mu.Lock()
	x.s.sent = append(x.s.sent, x.cur)
	x.s.mu.Unlock()
	return nil
}

func (x *smtpSession) Reset()        { x.cur = Submission{} }
func (x *smtpSession) Logout() error { return nil }

type discardLogger struct{}

func (discardLogger) Printf(string, ...any) {}
func (discardLogger) Println(...any)        {}
