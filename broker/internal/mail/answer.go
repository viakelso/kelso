package mail

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
)

// What a server's answer may make the broker hold (32 Response size). The IMAP and SMTP libraries keep everything a
// command's answer carries (names, envelopes, body structures, number sets, reply lines) before the transport sees
// any of it, so the bounds sit below them, on the connection: past one the connection fails and the verb
// is refused response_too_large. Body sections don't count: the transport reads them itself, against the verb's own
// budget, or streams them.

// client is an IMAP client with the meter of its connection.
type client struct {
	*imapclient.Client
	answer    *meter
	admission func() error
}

// meter counts the bytes a server sent since the last fresh, less the body section bytes the transport took.
type meter struct {
	limit func() int64
	n     atomic.Int64
	over  atomic.Bool
}

// fresh starts a new allowance. A step that doesn't call it shares the allowance of the one before.
func (m *meter) fresh() { m.n.Store(0) }

// refusal is the error of a command that failed: response_too_large when the answer ran past a limit, else err.
func (m *meter) refusal(err error, sent bool) error {
	if err != nil && m.over.Load() {
		return fail(grant.RefusalResponseTooLarge, sent, "the server's answer is above the limit of its size or nesting")
	}
	return err
}

// refuse ends the connection's reads.
func (m *meter) refuse() (int, error) {
	m.over.Store(true)
	return 0, errTooLarge
}

// meteredConn is a connection whose reads count against m.
type meteredConn struct {
	net.Conn
	m *meter
}

// Read checks what came before: whether the transport takes the bytes of this read shows only after it.
func (c meteredConn) Read(p []byte) (int, error) {
	if c.m.n.Load() > c.m.limit() {
		return c.m.refuse()
	}
	n, err := c.Conn.Read(p)
	c.m.n.Add(int64(n))
	return n, err
}

// nestedConn is a meteredConn that also bounds how deep the body structures of an answer nest. The library reads a
// structure by recursion, without a bound: millions of brackets overflow the stack, which ends the process, and a few
// thousand take gigabytes, since each level wraps the error of the one inside it. Its decoder calls Read from inside
// that recursion, so the depth is the number of its frames on the stack: what it really reads as nesting, where a
// count of the brackets would need its own idea of which ones stand in a text. A level takes a bracket, so Read hands
// out at most max of them at a time: no answer gets deeper than twice max.
type nestedConn struct {
	meteredConn
	max  int
	rest []byte    // read, not handed out
	pcs  []uintptr // the stack, reused
}

// bodyReader is the library function that reads one body structure, and calls itself for each inside it.
const bodyReader = "github.com/emersion/go-imap/v2/imapclient.readBody"

func (c *nestedConn) Read(p []byte) (int, error) {
	if c.depth() > c.max {
		return c.m.refuse()
	}
	var n int
	var err error
	held := len(c.rest) > 0
	if held {
		n = copy(p, c.rest)
	} else {
		n, err = c.meteredConn.Read(p)
	}
	give := n
	for i, open := 0, 0; i < n; i++ {
		if p[i] == '(' {
			if open++; open == c.max {
				give = i + 1
				break
			}
		}
	}
	switch {
	case held:
		c.rest = c.rest[give:]
	case give < n:
		c.rest, err = append(c.rest[:0], p[give:n]...), nil // the next read of the connection repeats its error
	}
	return give, err
}

// depth is how many body structures the caller is inside of.
func (c *nestedConn) depth() int {
	if c.pcs == nil {
		c.pcs = make([]uintptr, 64)
	}
	n := runtime.Callers(1, c.pcs)
	for n == len(c.pcs) {
		c.pcs = make([]uintptr, 2*n)
		n = runtime.Callers(1, c.pcs)
	}
	d := 0
	frames := runtime.CallersFrames(c.pcs[:n])
	for {
		f, more := frames.Next()
		if f.Function == bodyReader {
			d++
		}
		if !more {
			return d
		}
	}
}

// upgradedConn is a connection after STARTTLS as the IMAP library's New expects one: with a greeting, which the
// server gave before the upgrade.
type upgradedConn struct {
	*tls.Conn
	r io.Reader
}

func (c upgradedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// startTLS takes an IMAP connection from its greeting through STARTTLS and the handshake. The library's own upgrade
// would read the answers from the TLS connection it makes, out of the meter's sight. There is no plaintext fallback:
// anything but an OK is an error, as are a PREAUTH greeting (RFC 9051 7.1.4) and bytes sent ahead of the handshake,
// which anyone on the path could have put there.
func startTLS(ctx context.Context, conn net.Conn, tc *tls.Config) (net.Conn, error) {
	r := bufio.NewReader(conn) // a line longer than its buffer is an error
	line, err := r.ReadSlice('\n')
	if err != nil {
		return nil, err
	}
	if !hasFold(line, "* OK") {
		return nil, errors.New("mail: no OK greeting")
	}
	if _, err := io.WriteString(conn, "S1 STARTTLS\r\n"); err != nil {
		return nil, err
	}
	for !hasFold(line, "S1 ") {
		if line, err = r.ReadSlice('\n'); err != nil {
			return nil, err
		}
	}
	if f := bytes.Fields(line); len(f) < 2 || !bytes.EqualFold(f[1], []byte("OK")) || r.Buffered() > 0 {
		return nil, errors.New("mail: STARTTLS refused")
	}
	c := tls.Client(conn, tc)
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return upgradedConn{Conn: c, r: io.MultiReader(strings.NewReader("* OK upgraded\r\n"), c)}, nil
}

// hasFold reports whether line begins with prefix, in any case.
func hasFold(line []byte, prefix string) bool {
	return len(line) >= len(prefix) && strings.EqualFold(string(line[:len(prefix)]), prefix)
}

// takenLiteral gives the bytes the transport reads of a body section back to the meter.
type takenLiteral struct {
	imap.LiteralReader
	m *meter
}

func (l takenLiteral) Read(p []byte) (int, error) {
	n, err := l.LiteralReader.Read(p)
	l.m.n.Add(-int64(n))
	return n, err
}

// errDynamic is a set with "*" where the server must name UIDs.
var errDynamic = errors.New("mail: the server answered with a dynamic set")

// staticSet returns the UID set the server sent (sorted, its ranges apart), nil for none.
func staticSet(s imap.NumSet) (imap.UIDSet, error) {
	if s == nil {
		return nil, nil
	}
	us, ok := s.(imap.UIDSet)
	if !ok || us.Dynamic() {
		return nil, errDynamic
	}
	return us, nil
}

// size is how many UIDs a static set names. A range of a few bytes names up to 2^32.
func size(s imap.UIDSet) uint64 {
	var n uint64
	for _, r := range s {
		n += uint64(r.Stop) - uint64(r.Start) + 1
	}
	return n
}

// newest returns the n largest UIDs of a static set, ascending.
func newest(s imap.UIDSet, n uint64) []uint32 {
	n = min(n, size(s))
	out := make([]uint32, 0, n)
	for i := len(s) - 1; i >= 0 && n > 0; i-- {
		for u := uint64(s[i].Stop); u >= uint64(s[i].Start) && n > 0; u-- {
			out = append(out, uint32(u)) //nolint:gosec // G115: from a UID range
			n--
		}
	}
	slices.Reverse(out)
	return out
}

// nums returns the UIDs of a set the server sent, ascending; one whose UIDs take more than limit bytes is refused
// before it is expanded.
func nums(s imap.NumSet, limit int64) ([]uint32, error) {
	us, err := staticSet(s)
	if err != nil {
		return nil, err
	}
	n := size(us)
	if n*4 > uint64(max(limit, 0)) {
		return nil, errTooLarge
	}
	return newest(us, n), nil
}

// pairs matches the source and target UIDs of a COPYUID answer about asked messages; nil when the sets don't match
// or name more than that.
func pairs(src, dst imap.NumSet, asked int) []mailwire.UIDPair {
	s, err1 := staticSet(src)
	d, err2 := staticSet(dst)
	n := size(s)
	if err1 != nil || err2 != nil || n != size(d) || n > uint64(asked) { //nolint:gosec // G115: a length
		return nil
	}
	from, to := newest(s, n), newest(d, n)
	out := make([]mailwire.UIDPair, len(from))
	for i := range from {
		out[i] = mailwire.UIDPair{From: from[i], To: to[i]}
	}
	return out
}
