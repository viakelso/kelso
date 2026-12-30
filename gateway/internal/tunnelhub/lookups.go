package tunnelhub

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// Looking a broker CA or a join token up takes connections of the pools every workspace's requests share, and a client
// asks for it before it is authenticated. So the lookups that run at once are bounded, below the smallest default pool
// (4), and a stranger's don't take the place of a broker's:
//
//   - knownLookups are for a certificate that a CA known here signed, and for the sessions' own checks. Each CA waits
//     once, however many brokers ask, so a gateway that restarts under all its brokers makes one lookup per CA.
//   - strangerLookups are for a CA not known here, and for the join token of a broker that has no certificate yet.
//     strangerQueue of them may wait, and networks take turns.
const (
	knownLookups    = 2
	strangerLookups = 1
	strangerQueue   = 64
)

// lookupTime bounds one lookup, and how long a handshake or a session's check waits for its answer.
const lookupTime = 5 * time.Second

// learnTime bounds how long a start waits for the CAs registered so far.
const learnTime = 30 * time.Second

// errBusy refuses a lookup there is no room for.
var errBusy = errors.New("tunnelhub: too many lookups of strangers")

// foundCA is a registered broker CA and its workspace; of a join token, the workspace alone.
type foundCA struct {
	wsp  core.WorkspaceID
	cert *x509.Certificate
}

// lookups runs lookups of broker CAs, at most slots at once. The others wait in line, each source's in a line of its own,
// and the sources take turns.
type lookups struct {
	slots int
	room  int // how many may wait; 0: any number
	run   func(ctx context.Context, key string) (foundCA, error)

	mu      sync.Mutex
	running int
	waiting int
	byKey   map[string]*lookup // the waiting ones
	lines   map[string][]*lookup
	turns   []string // the sources with a line, the next first
}

// lookup is one lookup and those who share its answer.
type lookup struct {
	key     string
	callers int // who still waits for it
	done    chan struct{}
	ca      foundCA
	err     error
}

func newLookups(slots, room int, run func(context.Context, string) (foundCA, error)) *lookups {
	return &lookups{slots: slots, room: room, run: run, byKey: map[string]*lookup{}, lines: map[string][]*lookup{}}
}

// get looks key up for source. It shares a lookup of the key that hasn't started, never one that has: that one may have
// read the store before a change this caller must see.
func (l *lookups) get(ctx context.Context, key, source string) (foundCA, error) {
	l.mu.Lock()
	k := l.byKey[key]
	if k == nil {
		if !l.admit(source) {
			l.mu.Unlock()
			return foundCA{}, errBusy
		}
		k = &lookup{key: key, done: make(chan struct{})}
		l.byKey[key] = k
		if len(l.lines[source]) == 0 {
			l.turns = append(l.turns, source)
		}
		l.lines[source] = append(l.lines[source], k)
		l.waiting++
	}
	k.callers++
	l.start()
	l.mu.Unlock()
	select {
	case <-k.done:
		return k.ca, k.err
	case <-ctx.Done():
		l.mu.Lock()
		k.callers--
		l.mu.Unlock()
		return foundCA{}, ctx.Err()
	}
}

// admit reports whether another lookup of source may wait. When there is no room, the last one of the longest line makes
// some, unless source's own would then be as long: a network that floods displaces its own lookups.
func (l *lookups) admit(source string) bool {
	if l.room == 0 || l.waiting < l.room {
		return true
	}
	longest := source
	for s, line := range l.lines {
		if len(line) > len(l.lines[longest]) {
			longest = s
		}
	}
	line := l.lines[longest]
	if len(line) <= len(l.lines[source])+1 {
		return false
	}
	last := line[len(line)-1]
	l.lines[longest] = line[:len(line)-1] // it had at least two
	delete(l.byKey, last.key)
	l.waiting--
	last.err = errBusy
	close(last.done)
	return true
}

// start runs waiting lookups while there is a slot, with l.mu held.
func (l *lookups) start() {
	for l.running < l.slots && l.waiting > 0 {
		source := l.turns[0]
		l.turns = slices.Delete(l.turns, 0, 1)
		k := l.lines[source][0]
		if l.lines[source] = l.lines[source][1:]; len(l.lines[source]) > 0 {
			l.turns = append(l.turns, source)
		} else {
			delete(l.lines, source)
		}
		delete(l.byKey, k.key)
		l.waiting--
		if k.callers == 0 {
			continue // everybody gave up
		}
		l.running++
		go func() {
			// Its own time, not a caller's: the others who share it may have more left.
			ctx, cancel := context.WithTimeout(context.Background(), lookupTime)
			defer cancel()
			k.ca, k.err = l.run(ctx, k.key)
			close(k.done)
			l.mu.Lock()
			defer l.mu.Unlock()
			l.running--
			l.start()
		}()
	}
}
