package mail

// IMAP IDLE (RFC 2177) for mail watches (32 IDLE). The scheduler polls every mail source at its cadence; the
// idler makes that poll come at once when the server says a watched folder changed. For each folder that live
// mail sources watch (connection, slot, folder), it holds one IMAP session that EXAMINEs the folder and IDLEs in
// it. An EXISTS from the server, and every (re)connect, asks the scheduler to poll the folder's sources now
// (Hooks.PollNow). The poll reads from the sources' committed cursor (the folder's UIDVALIDITY and next UID), so
// no IDLE event is trusted for content: a missed or doubled EXISTS, a dropped session or a reconnect never loses or
// repeats a message, it only changes when the poll comes.
//
//   - The IDLE is ended and sent again every idle_renew minutes (connection setting, default 25), below the 30
//     minutes after which RFC 2177 lets a server drop an idle client.
//   - A session that fails reconnects with full-jitter backoff from 1 s up to 5 min; a session that IDLEd for a
//     minute resets it, so a server that takes IDLE and drops it at once is not reconnected (and polled) every
//     second.
//   - IDLE sessions hold tokens of the connection's max_sessions, at most max_sessions - 1 of them, so a verb
//     always has a session. A folder that gets none is polled at its cadence and reported degraded, reason
//     sessions, until it gets one.
//   - A session belongs to the pool it took its token from: when a changed credential, server or max_sessions
//     replaces that pool (a verb reads the change first), the session ends at once and reconnects with the new
//     pool; a change no verb has read yet is found by the idler's check each minute.
//   - A server without IDLE (neither the IDLE capability nor IMAP4rev2) gets no IDLE session: the poll at the
//     cadence is how its mail arrives, as before (not degraded). It is asked again after idleRetry.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
)

// ConfigIdleRenew is the connection setting of the IDLE renewal, in whole minutes from 1 up.
const ConfigIdleRenew = "idle_renew"

// DefaultIdleRenew is idle_renew's default (the manifest's): RFC 2177 has a server end an IDLE after at least 30
// minutes without a command.
const DefaultIdleRenew = 25 * time.Minute

// Protocol bounds of the idler, fixed: the reconnect backoff, how often a server without IDLE or a folder without a
// session is tried again, and how often the watched folders are listed when nothing pokes the idler.
const (
	idleBackoffMin = time.Second
	idleBackoffMax = 5 * time.Minute
	idleRetry      = 30 * time.Minute
	idleNoSession  = 30 * time.Second
	idleRescan     = time.Minute
	idleStable     = time.Minute // a session that IDLEd this long resets the backoff
)

// IdleStop bounds the wait for the idler to end at shutdown: its sessions end as their context does (each closes its
// connection), so it ends at once unless a server or a hook hangs, and the broker then stops without it rather than
// hang. A protocol bound, fixed, as the others.
const IdleStop = 5 * time.Second

// IdleFolder is one folder that mail sources watch: the connection, the slot of its poll verb and the folder, and
// the sources reading it with their latency cap.
type IdleFolder struct {
	Con, Slot, Folder string
	Sources           []string
	For               []string // the sources' consumers
	Cap               time.Duration
}

func (f IdleFolder) key() string { return f.Con + "\x00" + f.Slot + "\x00" + f.Folder }

// IdleHooks is the scheduler as the idler sees it (*watch.PollScheduler).
type IdleHooks interface {
	// IdleFolders lists the folders live mail sources watch.
	IdleFolders() []IdleFolder
	// PollNow makes the sources due at once.
	PollNow(ids []string)
	// IdleStatus reports the sources degraded for reason with the latency they meet; "" clears it.
	IdleStatus(ids []string, reason string, expected time.Duration)
}

// ReasonSessions is the degraded reason of a watched folder without an IDLE session: max_sessions leaves none.
const ReasonSessions = "sessions"

// IdleState is where the idler reads a connection as it is now (*state.State).
type IdleState interface {
	Record(id string) (brokerlocal.ConnectionRecord, bool, error)
	Manifests() *state.Manifests
}

// IdleConfig configures Transport.Idle.
type IdleConfig struct {
	State IdleState
	Hooks IdleHooks
	Log   *slog.Logger
	// Changed, when set, wakes the idler to list the folders again (a source added or removed).
	Changed <-chan struct{}
}

// Idle runs the idler until ctx ends (see the comment at the top of this file).
func (t *Transport) Idle(ctx context.Context, c IdleConfig) error {
	if c.State == nil || c.Hooks == nil {
		return errors.New("mail: idle needs the state and the scheduler")
	}
	if c.Log == nil {
		c.Log = t.c.Log
	}
	type watcher struct {
		cancel context.CancelFunc
		done   chan struct{}
	}
	var mu sync.Mutex
	folders := map[string]IdleFolder{}
	running := map[string]watcher{}
	current := func(key string) (IdleFolder, bool) {
		mu.Lock()
		defer mu.Unlock()
		f, ok := folders[key]
		return f, ok
	}
	defer func() {
		for _, w := range running {
			w.cancel()
			<-w.done
		}
	}()
	tick := time.NewTicker(idleRescan)
	defer tick.Stop()
	for {
		want := map[string]IdleFolder{}
		for _, f := range c.Hooks.IdleFolders() {
			if g, ok := want[f.key()]; ok {
				f.Sources = append(g.Sources, f.Sources...)
				f.For = append(g.For, f.For...)
				f.Cap = min(f.Cap, g.Cap)
			}
			want[f.key()] = f
		}
		mu.Lock()
		folders = want
		mu.Unlock()
		for k, w := range running {
			if _, ok := want[k]; !ok {
				w.cancel()
				<-w.done
				delete(running, k)
			}
		}
		for k := range want {
			if _, ok := running[k]; ok {
				continue
			}
			wctx, cancel := context.WithCancel(ctx)
			w := watcher{cancel: cancel, done: make(chan struct{})}
			running[k] = w
			go func(key string) {
				defer close(w.done)
				t.watchFolder(wctx, c, key, current)
			}(k)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		case <-c.Changed:
		}
	}
}

// errNoIdle is a server without IDLE.
var errNoIdle = errors.New("mail: the server has no IDLE")

// watchFolder keeps one folder's IDLE session until ctx ends.
func (t *Transport) watchFolder(ctx context.Context, c IdleConfig, key string, current func(string) (IdleFolder, bool)) {
	backoff := time.Duration(0)
	wait := func(d time.Duration) bool {
		tm := time.NewTimer(d)
		defer tm.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-tm.C:
			return true
		}
	}
	degraded := ""
	report := func(f IdleFolder, reason string) {
		if reason != degraded {
			degraded = reason
			c.Hooks.IdleStatus(f.Sources, reason, f.Cap)
		}
	}
	// quiet is why the folder has no IDLE session without a failure (no session left, a server without IDLE), logged
	// when it starts, so an operator sees why new mail comes with the cadence poll.
	quiet := ""
	why := func(f IdleFolder, err error) {
		if err.Error() == quiet {
			return
		}
		quiet = err.Error()
		switch {
		case errors.Is(err, errNoSession):
			c.Log.Warn("mail: no session left for IDLE (max_sessions); the watched folder is polled at its cadence",
				"connection", f.Con, "sources", f.Sources)
		case errors.Is(err, errNoIdle):
			c.Log.Info("mail: the server has no IDLE; the watched folder is polled at its cadence",
				"connection", f.Con, "sources", f.Sources, "retry_in", idleRetry)
		}
	}
	defer func() {
		if f, ok := current(key); ok && degraded != "" {
			c.Hooks.IdleStatus(f.Sources, "", 0)
		}
	}()
	for ctx.Err() == nil {
		f, ok := current(key)
		if !ok {
			return
		}
		var up time.Time // when the session first IDLEd
		err := t.idleOnce(ctx, c, f, func() {
			if up.IsZero() {
				up = time.Now()
			}
			report(f, "")
			if cur, ok := current(key); ok {
				c.Hooks.PollNow(cur.Sources)
			}
		})
		switch {
		case ctx.Err() != nil:
			return
		case errors.Is(err, errNoSession):
			why(f, err)
			report(f, ReasonSessions)
			if !wait(idleNoSession) {
				return
			}
			continue
		case errors.Is(err, errConnectionGone):
			report(f, "")
			if !wait(idleNoSession) {
				return
			}
			continue
		case errors.Is(err, errNoIdle):
			why(f, err)
			report(f, "")
			if !wait(idleRetry) {
				return
			}
			continue
		}
		quiet = ""
		if !up.IsZero() && time.Since(up) >= idleStable {
			backoff = 0 // a session that held: the next failure starts the backoff again from its first step
		}
		backoff = min(max(backoff*2, idleBackoffMin), idleBackoffMax)
		c.Log.Info("mail: IDLE session ended; reconnecting", "connection", f.Con, "after", backoff,
			"error", errorKind(err))
		if !wait(jitter(backoff)) {
			return
		}
	}
}

// jitter is a uniform wait in (0, d], full jitter, from crypto/rand (17 Coding rules: no math/rand).
func jitter(d time.Duration) time.Duration {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return time.Duration(binary.BigEndian.Uint64(b[:])%uint64(d)) + 1 //nolint:gosec // G115: below d, a duration
}

// errorKind names an error for the log without its text (a server's text never reaches a log).
func errorKind(err error) string {
	var ie *imap.Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &ie):
		return "server " + string(ie.Type)
	}
	return "session"
}

// errConnectionGone is a watched folder whose connection is no longer active (disabled, removed), lacks the slot, may not be
// used by any of the folder's sources or whose folder limit leaves the folder out: no session is opened for it, and the folder waits for the idler's next listing to drop it.
var errConnectionGone = errors.New("mail: the connection is not active")

// errNoSession is a folder whose connection has no session token for IDLE now.
var errNoSession = errors.New("mail: no session for IDLE")

// idleRenewOf is the connection's idle_renew.
func idleRenewOf(m *manifest.Manifest, rec brokerlocal.ConnectionRecord) time.Duration {
	if v, ok := manifest.ConfigValue(*m, rec.Config, ConfigIdleRenew); ok {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 1 {
			return time.Duration(min(n, int64(time.Duration(1<<62)/time.Minute))) * time.Minute
		}
	}
	return DefaultIdleRenew
}

// idleOnce runs one IDLE session of a folder until it fails or ctx ends. connected is called once the session
// EXAMINEd the folder (and IDLEs), and after every EXISTS.
func (t *Transport) idleOnce(ctx context.Context, c IdleConfig, f IdleFolder, changed func()) error {
	p, m, rec, ep, login, cred, err := t.idlePool(ctx, c, f)
	if err != nil {
		return err
	}
	defer cred.Secret.Clear()
	if !p.tryIdle() {
		return errNoSession
	}
	defer p.endIdle()
	exists := make(chan struct{}, 1)
	h := &imapclient.UnilateralDataHandler{Mailbox: func(d *imapclient.UnilateralDataMailbox) {
		if d.NumMessages != nil {
			select {
			case exists <- struct{}{}:
			default:
			}
		}
	}}
	cl, err := t.openIMAPWith(ctx, ep, login, cred, h)
	if err != nil {
		return err
	}
	defer func() { _ = cl.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = cl.Close() })
	defer stop()
	if caps := cl.Caps(); !caps.Has(imap.CapIdle) && !caps.Has(imap.CapIMAP4rev2) {
		_ = cl.Logout().Wait()
		return errNoIdle
	}
	if _, err := cl.Select(f.Folder, &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
		return err
	}
	renew := idleRenewOf(m, rec)
	first := true
	checkAdmission := func() error {
		if stagedPassword(cred) {
			return checkConnectionAdmission(cl.admission)
		}
		return nil
	}
	for {
		if err := checkAdmission(); err != nil {
			return err
		}
		cl.answer.fresh()
		cmd, err := cl.Idle()
		if err != nil {
			return err
		}
		if first {
			// A (re)connect: whatever arrived while no session idled is read now.
			first = false
			c.Log.Info("mail: IDLE session started; new mail makes the watched folder poll at once",
				"connection", f.Con, "sources", f.Sources, "renew", renew)
			changed()
		}
		tm := time.NewTimer(renew)
		check := time.NewTicker(idleRescan)
		fired, stale, renewed := false, false, false
	wait:
		for {
			select {
			case <-exists:
				fired = true
			case <-tm.C:
				renewed = true
			case <-ctx.Done():
			case <-cl.Closed(): // the server or the network dropped the session
			case <-p.retired:
				// Another pool replaced this one (a changed credential, server or max_sessions a verb read first):
				// end the session now and reconnect with the new pool, rather than hold a session beside it.
				stale = true
			case <-check.C:
				if err := checkAdmission(); err != nil {
					stale = true
					break wait
				}
				// A changed credential, server or setting (or a disabled connection) that no verb has read yet ends
				// the session within a minute, not at the next renewal; reading it here replaces the pool.
				q, _, _, _, _, qc, err := t.idlePool(ctx, c, f)
				qc.Secret.Clear()
				if err == nil && q == p {
					continue
				}
				stale = true
			}
			break wait
		}
		check.Stop()
		tm.Stop()
		cerr := cmd.Close()
		if werr := cmd.Wait(); cerr == nil {
			cerr = werr
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if cerr != nil {
			if fired {
				changed()
			}
			return cerr
		}
		if err := checkAdmission(); err != nil {
			return err
		}
		switch {
		case fired:
			c.Log.Info("mail: IDLE: the server reported new mail; polling the watched folder now",
				"connection", f.Con, "sources", f.Sources)
			changed()
		case renewed && !stale:
			c.Log.Info("mail: IDLE renewed", "connection", f.Con, "sources", f.Sources, "renew", renew)
		}
		if stale {
			return errors.New("mail: the connection changed")
		}
		// A changed credential, server or setting makes another pool: reconnect with it.
		q, m2, rec2, _, _, qc, err := t.idlePool(ctx, c, f)
		qc.Secret.Clear()
		if err != nil || q != p {
			return errors.New("mail: the connection changed")
		}
		m, rec = m2, rec2
		renew = idleRenewOf(m, rec)
	}
}

// idlePool reads a watched folder's connection as it is now: its record and manifest, the IMAP endpoint of the
// slot, and the pool of sessions opened with its credential, the login and the credential.
func (t *Transport) idlePool(ctx context.Context, c IdleConfig, f IdleFolder) (*pool, *manifest.Manifest,
	brokerlocal.ConnectionRecord, endpoint, string, store.Credential, error) {
	fail := func(err error) (*pool, *manifest.Manifest, brokerlocal.ConnectionRecord, endpoint, string, store.Credential, error) {
		return nil, nil, brokerlocal.ConnectionRecord{}, endpoint{}, "", store.Credential{}, err
	}
	rec, ok, err := c.State.Record(f.Con)
	if err != nil || !ok || rec.Status != brokerlocal.StatusActive || !slices.Contains(rec.Slots, f.Slot) {
		return fail(errConnectionGone)
	}
	// A folder outside the folder limit is never opened, as no verb opens one (a limit narrowed since the watch
	// began ends the session within a minute).
	if limit, err := mailwire.ParseLimit(rec.Config[mailwire.ConfigFolders]); err != nil || !limit.Allows(f.Folder) {
		return fail(errConnectionGone)
	}
	sm, ok := c.State.Manifests().Get(rec.Connector, rec.Major)
	if !ok {
		return fail(errors.New("mail: no manifest"))
	}
	m := &sm.Manifest
	ep, err := endpointOf(m, rec, f.Slot, mailwire.VerbChanges)
	if err != nil {
		return fail(err)
	}
	p, login, cred, err := t.poolOf(ctx, m, rec, f.Slot, ep, f.For)
	if oe, ok := errors.AsType[*verify.OutboundError](err); ok && oe.Code == grant.RefusalUseNotPermitted {
		return fail(errConnectionGone) // the sources' polls say why
	}
	if err != nil {
		return fail(err)
	}
	return p, m, rec, ep, login, cred, nil
}
