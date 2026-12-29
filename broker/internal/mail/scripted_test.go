package mail

import (
	"bufio"
	"fmt"
	"math"
	"net"
	"strings"
	"testing"

	"github.com/emersion/go-imap/v2/imapclient"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/mailwire"
)

// scriptedLimit is the response size a scripted client works with.
const scriptedLimit = 1 << 20

const scriptedGreeting = "* OK [CAPABILITY IMAP4rev1 UIDPLUS] ready\r\n"

// scripted serves one IMAP client over a pipe, for answers the fake server never gives: a greeting, then
// serveScript.
func scripted(t *testing.T, answer func(cmd string) string) *client {
	t.Helper()
	cli, srv := net.Pipe()
	t.Cleanup(func() { _ = cli.Close(); _ = srv.Close() })
	go func() {
		if _, err := fmt.Fprint(srv, scriptedGreeting); err == nil {
			serveScript(srv, answer)
		}
	}()
	m := &meter{limit: func() int64 { return scriptedLimit }}
	c := &client{Client: imapclient.New(&nestedConn{meteredConn: meteredConn{cli, m}, max: DefaultMaxNesting}, nil), answer: m}
	if err := c.WaitGreeting(); err != nil {
		t.Fatal(err)
	}
	return c
}

// serveScript answers each command with the untagged lines answer returns for its name ("EXAMINE", "UID SEARCH",
// "FETCH" …; $TAG is the command's tag), then "<tag> OK".
func serveScript(conn net.Conn, answer func(cmd string) string) {
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		tag, rest, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
		f := strings.Fields(strings.ToUpper(rest))
		name := f[0]
		if name == "UID" && len(f) > 1 {
			name += " " + f[1]
		}
		if _, err := fmt.Fprint(conn, strings.ReplaceAll(answer(name), "$TAG", tag)+tag+" OK done\r\n"); err != nil {
			return
		}
	}
}

// TestChangesWithoutUIDNext: a server that leaves UIDNEXT out of EXAMINE still gives a watch its start: one past
// the newest message's UID, never 1 (which would report the whole folder as new mail).
func TestChangesWithoutUIDNext(t *testing.T) {
	c := scripted(t, func(cmd string) string {
		switch cmd {
		case "EXAMINE":
			return "* 3 EXISTS\r\n* OK [UIDVALIDITY 7] v\r\n"
		case "FETCH":
			return "* 3 FETCH (UID 41)\r\n"
		}
		return ""
	})
	res, _, err := runVerb(c, mailwire.VerbChanges, mailwire.Args{Folder: "INBOX"}, nil, 1<<20, mailwire.Limit{}, nil, false)
	if err != nil || res.Mailbox == nil || res.Mailbox.UIDNext != 42 || res.Mailbox.UIDValidity != 7 {
		t.Fatalf("changes: %v %+v", err, res.Mailbox)
	}
}

// TestMaxSessions: the setting is the owner's, without a cap of the transport's own.
func TestMaxSessions(t *testing.T) {
	m := mailManifest()
	for v, want := range map[string]int{"": DefaultMaxSessions, "1": 1, "4000": 4000, "0": DefaultMaxSessions, "x": DefaultMaxSessions,
		"99999999999999999999": math.MaxInt, "-99999999999999999999": DefaultMaxSessions} {
		rec := brokerlocal.ConnectionRecord{Config: map[string]string{}}
		if v != "" {
			rec.Config[ConfigMaxSessions] = v
		}
		if got := maxSessions(&m, rec); got != want {
			t.Errorf("max_sessions %q: %d, want %d", v, got, want)
		}
	}
	// The largest count still makes a pool: its semaphore holds no memory per token.
	tr := &Transport{pools: map[string]*pool{}}
	if p := tr.poolFor("con_1", "default", "k", math.MaxInt); cap(p.sem) != math.MaxInt {
		t.Errorf("pool of %d", cap(p.sem))
	}
}
