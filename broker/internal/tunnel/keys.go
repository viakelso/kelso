package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

// Store meta keys this package owns.
const (
	metaKeyset  = "tunnel.keyset"        // the accepted keyset document (COSE_Sign1)
	metaRevoked = "tunnel.revoked_kids"  // JSON list of kids the local operator revoked
	metaAlerts  = "tunnel.keyset_alerts" // JSON list of KeysetAlert, the newest last
)

// maxLocalAlerts bounds the keyset alerts kept in the store; rejectedEvery bounds how often a rejected keyset is
// recorded and logged (a gateway can send many).
const (
	maxLocalAlerts = 32
	rejectedEvery  = time.Minute
)

// KeysetAlert is a keyset alert as the broker keeps it locally (kelso-broker status), not only in the Health frame
// that goes to the gateway, which is the party that would be rolling the keyset.
type KeysetAlert struct {
	Alert string `json:"alert"`
	At    int64  `json:"at"`            // ms
	Seq   uint64 `json:"seq,omitempty"` // the keyset's seq (accepted keysets)
}

// KeysetEvent is a keyset the gateway sent, accepted or rejected: Prev and Next are the SHA-256 of the keyset
// document before and after (Prev is nil when the keyset came from the trust bundle; Next is nil when rejected), and
// Alert is AlertRotationEarly, AlertKeysetRejected or "".
type KeysetEvent struct {
	Prev, Next []byte
	Seq        uint64
	Alert      string
}

// Keyset policy (06 Gateway keys).
const (
	// MinRotation is the shortest regular interval between keyset rotations; an earlier one is accepted but raises
	// AlertRotationEarly.
	MinRotation = 25 * 24 * time.Hour
	// RefreshWait bounds how long a grant with an unknown kid waits for the gateway's keyset.
	RefreshWait = 5 * time.Second
	// RefreshInterval is the least time between two keyset requests for the same unknown kid.
	RefreshInterval = 10 * time.Second
)

// Alerts reported in Health frames.
const (
	AlertRotationEarly  = "keyset_rotation_early"
	AlertKeysetRejected = "keyset_rejected"
)

// ErrNoKeyset: the broker has not joined (no trust bundle is pinned).
var ErrNoKeyset = errors.New("tunnel: no keyset pinned; run kelso-broker join")

// Keys is the broker's pinned grant keyset (verify.Keys). It starts from the trust bundle pinned at join and moves
// forward only through keysets a pinned key signed (grant.VerifyKeyset). Keys the local operator revoked are
// removed and can't come back through a later keyset. It is safe for concurrent use.
type Keys struct {
	st  *store.Store
	now func() time.Time

	mu      sync.Mutex
	ks      grant.Keyset
	revoked []string
	alerts  []string
	send    func(*brokerv1.KeysetRequest) bool // the live tunnel session, or nil
	changed chan struct{}                      // closed and replaced when a new keyset is accepted
	asked   map[string]time.Time               // kid → last request
	lastRej time.Time                          // when a rejected keyset was last recorded

	// Log receives a line for every keyset accepted or rejected (warn for an alert). Nil logs nothing.
	Log *slog.Logger
	// LogAccepted is called inside the transaction that pins an accepted keyset (its change log entry, 06 Gateway
	// keys), so the pin and its trace commit together: an error leaves the old keyset pinned.
	LogAccepted func(*store.Tx, KeysetEvent) error
	// OnKeyset is called after every keyset accepted, and after a rejected one at most once per minute, outside
	// the lock (a rejected keyset's change log entry). Set both before the tunnel starts.
	OnKeyset func(KeysetEvent)
}

// NewKeys loads the keyset: the last accepted one from the store, or the one in the pinned trust bundle.
func NewKeys(st *store.Store, trustBundle []byte, now func() time.Time) (*Keys, error) {
	if now == nil {
		now = time.Now
	}
	k := &Keys{st: st, now: now, changed: make(chan struct{}), asked: map[string]time.Time{}}
	var doc, rev []byte
	if err := st.View(func(tx *store.Tx) error {
		doc, rev = tx.Meta(metaKeyset), tx.Meta(metaRevoked)
		return nil
	}); err != nil {
		return nil, err
	}
	if rev != nil {
		if err := json.Unmarshal(rev, &k.revoked); err != nil {
			return nil, errors.New("tunnel: revoked key list is malformed")
		}
	}
	if len(trustBundle) == 0 {
		return nil, ErrNoKeyset
	}
	// The trust bundle was authenticated by its hash at join (or by the local operator at repin).
	tb, bundled, err := grant.DecodeTrustBundle(trustBundle, hashOf(trustBundle))
	if err != nil {
		return nil, err
	}
	k.ks = bundled
	if len(doc) > 0 {
		// A stored keyset was verified when it was accepted; decoding it again checks only its shape. It is used
		// only if it belongs to the pinned bundle's workspace and is not older than the bundle's keyset (a repin
		// replaces the bundle and so resets the chain).
		if ks, err := grant.DecodeKeyset(doc); err == nil && ks.Wsp == tb.Wsp && ks.Seq > bundled.Seq {
			k.ks = ks
		}
	}
	return k, nil
}

func hashOf(b []byte) []byte { return grant.TrustBundleHash(b) }

// Keyset returns the pinned keyset without revoked keys.
func (k *Keys) Keyset() grant.Keyset {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.filtered()
}

func (k *Keys) filtered() grant.Keyset {
	ks := k.ks
	ks.Keys = slices.DeleteFunc(slices.Clone(ks.Keys), func(kk grant.KeysetKey) bool {
		return slices.Contains(k.revoked, kk.Kid)
	})
	return ks
}

// Accept verifies a keyset the gateway sent and pins it if a pinned, unrevoked key signed it and it is newer. A
// rotation earlier than MinRotation after the pinned one is accepted and raises AlertRotationEarly. Every accepted
// keyset, and rejected ones at most once a minute, is logged, kept in the store's local alerts when it raised one,
// and passed to OnKeyset.
func (k *Keys) Accept(doc []byte) error {
	ev, record, err := k.accept(doc)
	if record {
		k.report(ev)
	}
	return err
}

func (k *Keys) accept(doc []byte) (KeysetEvent, bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	cur := k.filtered()
	var prev []byte
	if err := k.st.View(func(tx *store.Tx) error {
		if old := tx.Meta(metaKeyset); old != nil {
			h := sha256.Sum256(old)
			prev = h[:]
		}
		return nil
	}); err != nil {
		return KeysetEvent{}, false, err
	}
	ks, err := grant.VerifyKeyset(doc, cur, k.now())
	if err != nil {
		k.alert(AlertKeysetRejected)
		ev := KeysetEvent{Prev: prev, Seq: cur.Seq, Alert: AlertKeysetRejected}
		if now := k.now(); now.Sub(k.lastRej) >= rejectedEvery {
			k.lastRej = now
			k.keep(ev)
			return ev, true, err
		}
		return ev, false, err
	}
	next := sha256.Sum256(doc)
	ev := KeysetEvent{Prev: prev, Next: next[:], Seq: ks.Seq}
	// Only a keyset that brings a new key is a rotation: the one that drops a rotated-out key after its overlap
	// (seven days after each scheduled grant key rotation, ADR-0047) adds nothing a thief could use.
	if ks.Iat < cur.Iat+uint64(MinRotation/time.Second) && addsKey(cur, ks) {
		k.alert(AlertRotationEarly)
		ev.Alert = AlertRotationEarly
	}
	if err := k.st.Update(func(tx *store.Tx) error {
		if err := tx.PutMeta(metaKeyset, doc); err != nil {
			return err
		}
		if k.LogAccepted != nil {
			if err := k.LogAccepted(tx, ev); err != nil {
				return err
			}
		}
		if ev.Alert != "" {
			return k.keepTx(tx, ev)
		}
		return nil
	}); err != nil {
		return KeysetEvent{}, false, err
	}
	k.ks = ks
	close(k.changed)
	k.changed = make(chan struct{})
	return ev, true, nil
}

// keep stores an alert in the local list (best effort: the alert also goes to the log and the Health frame).
func (k *Keys) keep(ev KeysetEvent) {
	_ = k.st.Update(func(tx *store.Tx) error { return k.keepTx(tx, ev) })
}

func (k *Keys) keepTx(tx *store.Tx, ev KeysetEvent) error {
	var list []KeysetAlert
	if b := tx.Meta(metaAlerts); b != nil {
		_ = json.Unmarshal(b, &list) // a malformed list starts over
	}
	list = append(list, KeysetAlert{Alert: ev.Alert, At: k.now().UnixMilli(), Seq: ev.Seq})
	// Rejected keysets go first: a gateway can send them at will, and must not push an early rotation out.
	for len(list) > maxLocalAlerts {
		i := slices.IndexFunc(list, func(a KeysetAlert) bool { return a.Alert == AlertKeysetRejected })
		if i < 0 {
			i = 0
		}
		list = slices.Delete(list, i, i+1)
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return tx.PutMeta(metaAlerts, b)
}

func (k *Keys) report(ev KeysetEvent) {
	if k.Log != nil {
		switch ev.Alert {
		case AlertKeysetRejected:
			k.Log.Error("the gateway sent a grant keyset that does not verify against the pinned keys; it was rejected",
				"alert", ev.Alert, "pinned_seq", ev.Seq)
		case AlertRotationEarly:
			k.Log.Warn("the gateway rotated the grant keyset earlier than the regular schedule; accepted. "+
				"If no rotation was planned, treat the gateway as compromised and repin locally (kelso-broker trust repin)",
				"alert", ev.Alert, "seq", ev.Seq, "keyset", hex.EncodeToString(ev.Next))
		default:
			k.Log.Info("grant keyset rotated", "seq", ev.Seq, "keyset", hex.EncodeToString(ev.Next))
		}
	}
	if k.OnKeyset != nil {
		k.OnKeyset(ev)
	}
}

// LocalAlerts returns the keyset alerts kept in the store, oldest first.
func (k *Keys) LocalAlerts() []KeysetAlert {
	var list []KeysetAlert
	_ = k.st.View(func(tx *store.Tx) error {
		if b := tx.Meta(metaAlerts); b != nil {
			_ = json.Unmarshal(b, &list)
		}
		return nil
	})
	return list
}

func (k *Keys) alert(a string) {
	if !slices.Contains(k.alerts, a) {
		k.alerts = append(k.alerts, a)
	}
}

// Alerts returns the alerts raised since the last call and clears them.
func (k *Keys) Alerts() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	a := k.alerts
	k.alerts = nil
	return a
}

// Revoke removes kid locally (`kelso-broker trust revoke-key`); a later keyset can't bring it back.
func (k *Keys) Revoke(kid string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if slices.Contains(k.revoked, kid) {
		return nil
	}
	next := append(slices.Clone(k.revoked), kid)
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := k.st.Update(func(tx *store.Tx) error { return tx.PutMeta(metaRevoked, b) }); err != nil {
		return err
	}
	k.revoked = next
	return nil
}

// RevokeKey records a revoked kid in the store without a running broker (the local command).
func RevokeKey(st *store.Store, kid string) error {
	return st.Update(func(tx *store.Tx) error {
		var list []string
		if b := tx.Meta(metaRevoked); b != nil {
			if err := json.Unmarshal(b, &list); err != nil {
				return errors.New("tunnel: revoked key list is malformed")
			}
		}
		if slices.Contains(list, kid) {
			return nil
		}
		b, err := json.Marshal(append(list, kid))
		if err != nil {
			return err
		}
		return tx.PutMeta(metaRevoked, b)
	})
}

// ResetKeyset forgets the accepted keyset so the next start uses the trust bundle's (after a repin).
func ResetKeyset(st *store.Store) error {
	return st.Update(func(tx *store.Tx) error { return tx.PutMeta(metaKeyset, nil) })
}

// Repin replaces the keyset with the one in a trust bundle the local operator pinned (`kelso-broker trust repin
// --bundle-hash`), dropping the keyset accepted over the tunnel. Revoked keys stay revoked.
func (k *Keys) Repin(trustBundle []byte) error {
	_, ks, err := grant.DecodeTrustBundle(trustBundle, hashOf(trustBundle))
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := ResetKeyset(k.st); err != nil {
		return err
	}
	k.ks = ks
	close(k.changed)
	k.changed = make(chan struct{})
	return nil
}

// attach sets the function that sends a KeysetRequest on the live session (nil when the tunnel is down).
func (k *Keys) attach(send func(*brokerv1.KeysetRequest) bool) {
	k.mu.Lock()
	k.send = send
	k.mu.Unlock()
}

// Refresh asks the gateway for its keyset once after a grant named an unknown kid and waits up to RefreshWait for
// a keyset with it: a broker that was away for long gets several, each signed by a key of the one before. It reports whether kid is now pinned. Requests for one kid are sent at most once per
// RefreshInterval, so a flood of grants with a made-up kid costs one request.
func (k *Keys) Refresh(ctx context.Context, kid string) bool {
	k.mu.Lock()
	if hasKid(k.filtered(), kid) {
		k.mu.Unlock()
		return true
	}
	if slices.Contains(k.revoked, kid) || k.send == nil {
		k.mu.Unlock()
		return false
	}
	send, seq := k.send, k.ks.Seq
	now := k.now()
	ask := false
	if last, ok := k.asked[kid]; !ok || now.Sub(last) >= RefreshInterval {
		if len(k.asked) > 1024 {
			clear(k.asked)
		}
		k.asked[kid] = now
		ask = true
	}
	k.mu.Unlock()
	// Sent without the lock: the session's writer may be slow, and Accept must not wait for it.
	if ask && !send(&brokerv1.KeysetRequest{UnknownKid: kid, PinnedSeq: seq}) {
		return false
	}
	t := time.NewTimer(RefreshWait)
	defer t.Stop()
	for waiting := true; ; {
		k.mu.Lock()
		found, changed := hasKid(k.filtered(), kid), k.changed
		k.mu.Unlock()
		if found || !waiting {
			return found
		}
		select {
		case <-changed:
		case <-t.C:
			waiting = false
		case <-ctx.Done():
			waiting = false
		}
	}
}

func hasKid(ks grant.Keyset, kid string) bool {
	return slices.ContainsFunc(ks.Keys, func(kk grant.KeysetKey) bool { return kk.Kid == kid })
}

// addsKey reports whether next holds a kid that cur does not.
func addsKey(cur, next grant.Keyset) bool {
	for _, n := range next.Keys {
		if !slices.ContainsFunc(cur.Keys, func(c grant.KeysetKey) bool { return c.Kid == n.Kid }) {
			return true
		}
	}
	return false
}
