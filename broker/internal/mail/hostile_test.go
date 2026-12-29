package mail

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/mailwire"
)

// newHostile is newEnv with its IMAP and submission servers replaced by serve, which gets each connection: over TLS
// already, or in plaintext with the TLS settings of its STARTTLS.
func newHostile(t *testing.T, startTLS bool, serve func(conn net.Conn, tc *tls.Config)) *env {
	t.Helper()
	e := newEnv(t, fakes.MailOptions{StartTLS: startTLS}, map[string]string{"smtp_host": "localhost"})
	cert, err := e.srv.CA.Issue("localhost")
	if err != nil {
		t.Fatal(err)
	}
	tc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				if startTLS {
					serve(conn, tc)
				} else {
					serve(tls.Server(conn, tc), nil)
				}
			}()
		}
	}()
	p := port(ln.Addr().String())
	f := slices.Clone(e.rec.Fence[brokerlocal.SlotDefault])
	f[0].Port, f[1].Port = &p, &p
	e.rec.Fence = map[string][]brokerlocal.FenceEntry{brokerlocal.SlotDefault: f}
	return e
}

// hostileIMAP is newHostile with an IMAP server that answers like scripted.
func hostileIMAP(t *testing.T, startTLS bool, answer func(cmd string) string) *env {
	return newHostile(t, startTLS, func(conn net.Conn, tc *tls.Config) {
		if tc != nil {
			_, _ = fmt.Fprint(conn, "* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n")
			line, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil {
				return
			}
			tag, _, _ := strings.Cut(line, " ")
			_, _ = fmt.Fprintf(conn, "* OK (one moment\r\n%s OK begin\r\n", tag)
			conn = tls.Server(conn, tc)
		} else if _, err := fmt.Fprint(conn, scriptedGreeting); err != nil {
			return
		}
		serveScript(conn, func(cmd string) string {
			if cmd == "CAPABILITY" {
				return "* CAPABILITY IMAP4rev1 UIDPLUS\r\n"
			}
			return answer(cmd)
		})
	})
}

// nested is a body structure of depth multiparts, one inside the other; wrapped, of as many forwarded messages.
func nested(depth int) string {
	return strings.Repeat("(", depth) + leafPart + strings.Repeat(` "MIXED")`, depth)
}

func wrapped(depth int) string {
	return strings.Repeat(`("MESSAGE" "RFC822" NIL NIL NIL "7BIT" 1 (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL) `, depth) +
		leafPart + strings.Repeat(" 1)", depth)
}

const leafPart = `("TEXT" "PLAIN" NIL NIL NIL "7BIT" 1 1)`

// TestAnswerNesting: a body structure nested deeper than the setting is refused while the library still reads it,
// over TLS and after STARTTLS, whatever the bytes around its brackets look like; one within it is read.
func TestAnswerNesting(t *testing.T) {
	const quoted = `"` + `)))))))))))))))))))))))` + `"`
	for name, tc := range map[string]struct {
		body    string
		refused bool
	}{
		"within":          {nested(DefaultMaxNesting - 1), false},
		"siblings":        {"(" + strings.Repeat(leafPart, 5000) + ` "MIXED")`, false},
		"multiparts":      {nested(2*DefaultMaxNesting + 1), true},
		"messages":        {wrapped(2*DefaultMaxNesting + 1), true},
		"millions":        {strings.Repeat("(", 4<<20), true},
		"closing in text": {strings.Repeat(`(("TEXT" `+quoted+` NIL NIL NIL "7BIT" 1 1)`, 2*DefaultMaxNesting+1), true},
	} {
		for _, startTLS := range []bool{false, true} {
			e := hostileIMAP(t, startTLS, folderOf(func(cmd string) string {
				if cmd != "UID FETCH" {
					return ""
				}
				return "* 1 FETCH (UID 4 BODYSTRUCTURE " + tc.body + ")\r\n"
			}))
			_, err := e.run(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: 7, UIDs: []uint32{4}}, nil)
			if tc.refused && !tooLarge(err) || !tc.refused && err != nil {
				t.Errorf("%s, STARTTLS %v: %v", name, startTLS, err)
			}
		}
	}
}

// hostileSMTP is newHostile with a submission server that puts lines more reply lines into its answer to the
// command at ("." is the end of the message).
func hostileSMTP(t *testing.T, startTLS bool, at string, lines int) *env {
	return newHostile(t, startTLS, func(conn net.Conn, tc *tls.Config) {
		_, _ = fmt.Fprint(conn, "220 ready\r\n")
		r := bufio.NewReader(conn)
		data := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.ToUpper(strings.TrimRight(line, "\r\n"))
			if data && cmd != "." {
				continue
			}
			cmd, _, _ = strings.Cut(cmd, " ")
			code, last := "250", "ok"
			switch cmd {
			case "EHLO":
				last = "AUTH PLAIN"
				if tc != nil {
					last = "STARTTLS"
				}
			case "STARTTLS":
				_, _ = fmt.Fprint(conn, "220 go\r\n")
				conn = tls.Server(conn, tc)
				r, tc = bufio.NewReader(conn), nil
				continue
			case "AUTH":
				code = "235"
			case "DATA":
				code, data = "354", true
			case ".":
				data = false
			}
			more := ""
			if cmd == at && tc == nil {
				more = strings.Repeat(code+"-"+strings.Repeat("x", 100)+"\r\n", lines)
			}
			if _, err := fmt.Fprintf(conn, "%s-hello\r\n%s%s %s\r\n", code, more, code, last); err != nil {
				return
			}
		}
	})
}

// TestSMTPReplySize: a reply longer than the setting ends the session as response_too_large; to the end of the
// message its outcome is unknown. A long reply within the setting passes, and each command has its own allowance.
func TestSMTPReplySize(t *testing.T) {
	long := int(DefaultMaxReply/100) * 4
	submit := func(e *env) error {
		_, err := e.run(mailwire.VerbSubmit, mailwire.Args{From: "agent@example.test",
			Rcpt: []string{"x@example.org", "y@example.org", "z@example.org"}}, []byte("From: agent@example.test\r\n\r\nx\r\n"))
		return err
	}
	for _, startTLS := range []bool{false, true} {
		for _, at := range []string{"EHLO", "AUTH", "MAIL", "RCPT", "DATA", "."} {
			err := submit(hostileSMTP(t, startTLS, at, long))
			var oe *verify.OutboundError
			if !tooLarge(err) || !errors.As(err, &oe) || oe.Sent != (at == ".") {
				t.Errorf("%s, STARTTLS %v: %v", at, startTLS, err)
			}
		}
		if err := submit(hostileSMTP(t, startTLS, "RCPT", int(DefaultMaxReply/200))); err != nil {
			t.Errorf("replies within the setting, STARTTLS %v: %v", startTLS, err)
		}
	}
}

// TestAnswerSettings: the bounds are the ones the transport is given.
func TestAnswerSettings(t *testing.T) {
	fetch := func(depth, setting int) error {
		e := hostileIMAP(t, false, folderOf(func(cmd string) string {
			if cmd != "UID FETCH" {
				return ""
			}
			return "* 1 FETCH (UID 4 BODYSTRUCTURE " + nested(depth) + ")\r\n"
		}))
		e.tr.c.MaxNesting = setting
		_, err := e.run(mailwire.VerbFetchMeta, mailwire.Args{Folder: "INBOX", UIDValidity: 7, UIDs: []uint32{4}}, nil)
		return err
	}
	if err := fetch(8, 3); !tooLarge(err) {
		t.Errorf("8 levels at 3: %v", err)
	}
	if err := fetch(500, 1000); err != nil {
		t.Errorf("500 levels at 1000: %v", err)
	}
	e := hostileSMTP(t, false, "MAIL", 2*DefaultMaxReply/100)
	e.tr.c.MaxReply = 4 * DefaultMaxReply
	if _, err := e.run(mailwire.VerbSubmit, mailwire.Args{From: "agent@example.test", Rcpt: []string{"x@example.org"}},
		[]byte("From: agent@example.test\r\n\r\nx\r\n")); err != nil {
		t.Errorf("a reply within a larger setting: %v", err)
	}
}

// TestStartTLSRefused: nothing but an OK greeting and an OK to STARTTLS, with no bytes behind it, leads to TLS.
func TestStartTLSRefused(t *testing.T) {
	for name, tc := range map[string]struct{ greeting, answer string }{
		"PREAUTH":         {"* PREAUTH hello\r\n", "S1 OK go\r\n"},
		"BYE":             {"* BYE\r\n", "S1 OK go\r\n"},
		"refused":         {"* OK hello\r\n", "S1 NO\r\n"},
		"not a status":    {"* OK hello\r\n", "S1 OKAY? no\r\n"},
		"bytes behind OK": {"* OK hello\r\n", "S1 OK go\r\n* CAPABILITY IMAP4rev1\r\n"},
		"endless line":    {"* OK hello\r\n", "* " + strings.Repeat("x", 1<<16)},
	} {
		e := newHostile(t, true, func(conn net.Conn, _ *tls.Config) {
			_, _ = fmt.Fprint(conn, tc.greeting)
			r := bufio.NewReader(conn)
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			_, _ = fmt.Fprint(conn, tc.answer)
			_, _ = r.ReadString('\n')
		})
		if _, err := e.run(mailwire.VerbStatus, mailwire.Args{Folder: "INBOX"}, nil); code(err) != RefusalTLSRequired {
			t.Errorf("%s: %v", name, err)
		}
	}
}
