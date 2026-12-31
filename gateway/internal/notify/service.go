package notify

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
)

// Defaults (ADR-0054 §4).
const (
	DefaultCoalesce    = 5 * time.Second // a burst of new requests within this window is one message
	DefaultMinInterval = time.Minute     // never two messages to one user closer than this
	MinReminder        = 5 * time.Minute
	MaxReminder        = 24 * time.Hour
	leaseFor           = 30 * time.Second // > SendTimeout × the two sends of one dispatch, with slack
	minBackoff         = 5 * time.Second
	maxBackoff         = 10 * time.Minute
)

// Audit events of this package (12 What is logged). Their fields name the channel kind and the settings, never the
// destination.
const (
	EventSettingsChanged = "notify.settings.changed"
	EventSettingsRemoved = "notify.settings.removed"
)

// DataKeys wraps and unwraps the destination's DEK under the workspace data key. *keys.Manager implements it.
type DataKeys interface {
	NewDEK(ctx context.Context, wsp core.WorkspaceID, aad []byte) ([]byte, keys.Wrapped, error)
	OpenDEK(ctx context.Context, wsp core.WorkspaceID, w keys.Wrapped, aad []byte) ([]byte, error)
}

// PendingSource lists the pending approvals a user may decide. *approvals.Service implements it.
type PendingSource interface {
	PendingFor(ctx context.Context, wsp core.WorkspaceID, u core.UserID, roles []string) ([]approvals.Pending, error)
}

// Accesses are the accesses that a person gave, for telling them before one ends. *tokens.Service implements it.
type Accesses interface {
	// NearEnds lists those whose end is near, the nearest first, and which of the ends the person was told of.
	NearEnds(ctx context.Context, wsp core.WorkspaceID, u core.UserID) ([]core.NearEnd, error)
	// ToldEnds records that the person was told of these ends.
	ToldEnds(ctx context.Context, wsp core.WorkspaceID, ends []core.NearEnd) error
}

// Config wires a Service.
type Config struct {
	Store    *store.Store
	Keys     DataKeys
	Pending  PendingSource
	Accesses Accesses      // optional: without it nobody is told before an access ends
	Notifier Notifier      // nil: &Channels{}
	Audit    core.AuditLog // optional: settings changes are logged when set
	Origin   string        // the gateway's public origin; the link is Origin + "/approvals", or "/" for an end
	Clock    core.Clock    // default: the system clock
	Log      *slog.Logger  // optional
	// Coalesce and MinInterval override the defaults (0: the default).
	Coalesce, MinInterval time.Duration
	// Wake, optional: told that Dispatch may have something to do in a workspace now, because settings changed or a
	// failing destination works again. It must not block.
	Wake func(core.WorkspaceID)
}

// Service keeps the users' notification settings and dispatches their notifications.
type Service struct {
	cfg Config
}

// New checks cfg and returns a Service.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Keys == nil || cfg.Pending == nil || cfg.Origin == "" {
		return nil, errors.New("notify: Store, Keys, Pending and Origin are required")
	}
	if cfg.Notifier == nil {
		cfg.Notifier = &Channels{}
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Coalesce <= 0 {
		cfg.Coalesce = DefaultCoalesce
	}
	if cfg.MinInterval <= 0 {
		cfg.MinInterval = DefaultMinInterval
	}
	cfg.Origin = strings.TrimSuffix(cfg.Origin, "/")
	return &Service{cfg: cfg}, nil
}

func (s *Service) now() time.Time { return s.cfg.Clock.Now().UTC().Truncate(time.Microsecond) }

// Link is the approvals page every notification points to. It carries no approval id and no token.
func (s *Service) Link() string { return s.cfg.Origin + "/approvals" }

// Settings is what a user sees of their notification settings. The destination itself is never shown.
type Settings struct {
	Kind       string
	Hint       string
	Enabled    bool
	Detail     string
	Reminder   time.Duration // 0: no reminder
	FollowUp   bool
	LastSentAt *time.Time // the last approval notification (the minimum interval runs from it); a test isn't one
	LastTestAt *time.Time // the last test notification
	LastOKAt   *time.Time // the last delivery that succeeded, the test's included
	LastError  string
	Failures   int
	// Failing: the destination refused delivery more than once in a row (unauthorized or not_found), so nothing is
	// sent to it until the user changes it or a test gets through.
	Failing bool
}

// Update changes a user's settings. Nil fields keep their value; with neither Dest nor Staged the destination is
// kept. Staged is the id of a destination Stage sealed for the same user (the API's way, so that no secret travels
// in the stepped-up request); Dest is the in-process way.
type Update struct {
	Staged   string
	Dest     *Destination
	Enabled  *bool
	Detail   *string
	Reminder *time.Duration
	FollowUp *bool
}

func settingsOf(r store.NotifySetting) Settings {
	return Settings{Kind: r.Kind, Hint: r.Hint, Enabled: r.Enabled, Detail: r.Detail,
		Reminder: time.Duration(r.ReminderSecs) * time.Second, FollowUp: r.FollowUp, LastSentAt: r.LastSentAt,
		LastTestAt: r.LastTestAt, LastOKAt: r.LastOkAt, LastError: r.LastError, Failures: int(r.Failures),
		Failing: r.Failing}
}

func invalid(detail string) error { return kelso.New(problem.InvalidInput, detail) }

func (s *Service) tx(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
	err := s.cfg.Store.WithWorkspace(ctx, wsp, fn)
	var ke *kelso.Error
	if err == nil || errors.As(err, &ke) {
		return err
	}
	return kelso.Wrap(problem.Internal, err, "")
}

// Get returns u's settings; ok is false when u has none.
func (s *Service) Get(ctx context.Context, wsp core.WorkspaceID, u core.UserID) (st Settings, ok bool, err error) {
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		r, err := q.NotifyGet(ctx, string(wsp), string(u))
		if store.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		st, ok = settingsOf(r), true
		return nil
	})
	return st, ok, err
}

// Put applies up to u's settings and returns them, with the webhook secret when a new webhook destination got one
// (shown once). by is who changed them, for the audit entry. A first Put needs a destination.
func (s *Service) Put(ctx context.Context, wsp core.WorkspaceID, u core.UserID, by core.PrincipalID, up Update) (Settings, string, error) {
	var dest Destination
	var secret string
	if up.Dest != nil && up.Staged != "" {
		return Settings{}, "", invalid("give a destination or a staged destination id, not both")
	}
	if up.Staged != "" && ids.Check(ids.PrefixNotifyDest, up.Staged) != nil {
		return Settings{}, "", invalid(errStaged)
	}
	if up.Dest != nil {
		d, err := up.Dest.Normalize()
		if err != nil {
			return Settings{}, "", invalid(err.Error())
		}
		if d.Webhook != nil && (up.Dest.Webhook == nil || up.Dest.Webhook.Secret == "") {
			secret = d.Webhook.Secret
		}
		dest = d
	}
	if up.Detail != nil && *up.Detail != DetailMinimal && *up.Detail != DetailNames {
		return Settings{}, "", invalid("detail must be minimal or names")
	}
	if up.Reminder != nil && *up.Reminder != 0 && (*up.Reminder < MinReminder || *up.Reminder > MaxReminder) {
		return Settings{}, "", invalid("reminder must be 0 (off) or between 5m and 24h")
	}
	now := s.now()
	var out Settings
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		cur, err := q.NotifyGet(ctx, string(wsp), string(u))
		exists := err == nil
		if err != nil && !store.IsNotFound(err) {
			return err
		}
		if !exists {
			cur = store.NotifySetting{Enabled: true, Detail: DetailMinimal}
		}
		enabled, detail, rem, follow := cur.Enabled, cur.Detail, cur.ReminderSecs, cur.FollowUp
		if up.Enabled != nil {
			enabled = *up.Enabled
		}
		if up.Detail != nil {
			detail = *up.Detail
		}
		if up.Reminder != nil {
			rem = int32(up.Reminder.Seconds())
		}
		if up.FollowUp != nil {
			follow = *up.FollowUp
		}
		if up.Staged != "" {
			sr, err := q.NotifyStagedTake(ctx, string(wsp), string(u), up.Staged, now)
			if store.IsNotFound(err) {
				return invalid(errStaged)
			}
			if err != nil {
				return err
			}
			if dest, err = s.openStaged(store.Join(ctx, q), wsp, u, sr); err != nil {
				return err
			}
		}
		changed := up.Dest != nil || up.Staged != ""
		switch {
		case changed:
			ct, w, err := s.seal(store.Join(ctx, q), wsp, destAAD(wsp, u), dest)
			if err != nil {
				return err
			}
			if err := q.NotifyPut(ctx, store.NotifyPutParams{WorkspaceID: string(wsp), UserID: string(u), Kind: dest.Kind,
				Enabled: enabled, Detail: detail, ReminderSecs: rem, FollowUp: follow, Hint: dest.Hint(), DestEnc: ct,
				DestWdek: w.DEK, DestKref: w.KeyRef, Now: now}); err != nil {
				return err
			}
		case !exists:
			return invalid("a destination is required (telegram, ntfy or webhook)")
		default:
			if _, err := q.NotifyPrefs(ctx, store.NotifyPrefsParams{Enabled: enabled, Detail: detail, ReminderSecs: rem,
				FollowUp: follow, Now: now, WorkspaceID: string(wsp), UserID: string(u)}); err != nil {
				return err
			}
		}
		r, err := q.NotifyGet(ctx, string(wsp), string(u))
		if err != nil {
			return err
		}
		out = settingsOf(r)
		return s.audit(ctx, q, wsp, EventSettingsChanged, u, by, map[string]any{"channel": r.Kind,
			"destination_changed": changed, "enabled": r.Enabled, "detail": r.Detail,
			"reminder_secs": r.ReminderSecs, "follow_up": r.FollowUp})
	})
	if err != nil {
		return Settings{}, "", err
	}
	s.wake(wsp)
	return out, secret, nil
}

// errStaged is the answer for a staged destination id that is not (or no longer) the user's to use.
const errStaged = "the staged destination is unknown, used or expired; enter it again"

// StagedTTL is how long a staged destination waits to be put in use.
const StagedTTL = 15 * time.Minute

// Staged is a destination Stage sealed for a user, waiting to be named by a Put. WebhookSecret is set when kelso
// made the webhook's signing secret; it is shown this once.
type Staged struct {
	ID            string
	Kind          string
	Hint          string
	ExpiresAt     time.Time
	WebhookSecret string
}

// Stage validates d and seals it for u, inert until a Put names its id (within StagedTTL; one per user, staging
// again replaces it). It changes nothing the dispatcher reads, so it needs no step-up; the stepped-up Put that puts
// it in use carries only the id and the step-up shows the hint (ADR-0054 §7).
func (s *Service) Stage(ctx context.Context, wsp core.WorkspaceID, u core.UserID, d Destination) (Staged, error) {
	n, err := d.Normalize()
	if err != nil {
		return Staged{}, invalid(err.Error())
	}
	out := Staged{ID: ids.New(ids.PrefixNotifyDest), Kind: n.Kind, Hint: n.Hint()}
	if n.Webhook != nil && (d.Webhook == nil || d.Webhook.Secret == "") {
		out.WebhookSecret = n.Webhook.Secret
	}
	now := s.now()
	out.ExpiresAt = now.Add(StagedTTL)
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		if _, err := q.NotifyStagedSweep(ctx, string(wsp), now); err != nil {
			return err
		}
		ct, w, err := s.seal(store.Join(ctx, q), wsp, stagedAAD(wsp, u, out.ID), n)
		if err != nil {
			return err
		}
		return q.NotifyStage(ctx, store.NotifyStageParams{WorkspaceID: string(wsp), UserID: string(u), ID: out.ID,
			Kind: out.Kind, Hint: out.Hint, DestEnc: ct, DestWdek: w.DEK, DestKref: w.KeyRef, Now: now,
			ExpiresAt: out.ExpiresAt})
	})
	if err != nil {
		return Staged{}, err
	}
	return out, nil
}

// StagedHint returns the kind and hint of u's staged destination id, for the step-up summary; ok is false when
// there is none (unknown, used or expired).
func (s *Service) StagedHint(ctx context.Context, wsp core.WorkspaceID, u core.UserID, id string) (kind, hint string, ok bool, err error) {
	if ids.Check(ids.PrefixNotifyDest, id) != nil {
		return "", "", false, nil
	}
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		r, err := q.NotifyStagedGet(ctx, string(wsp), string(u), id, s.now())
		if store.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		kind, hint, ok = r.Kind, r.Hint, true
		return nil
	})
	return kind, hint, ok, err
}

// Delete removes u's settings and destination; not_found when there are none.
func (s *Service) Delete(ctx context.Context, wsp core.WorkspaceID, u core.UserID, by core.PrincipalID) error {
	return s.tx(ctx, wsp, func(q *store.Queries) error {
		r, err := q.NotifyGet(ctx, string(wsp), string(u))
		if store.IsNotFound(err) {
			return kelso.New(problem.NotFound, "notification settings")
		}
		if err != nil {
			return err
		}
		if _, err := q.NotifyDelete(ctx, string(wsp), string(u)); err != nil {
			return err
		}
		return s.audit(ctx, q, wsp, EventSettingsRemoved, u, by, map[string]any{"channel": r.Kind})
	})
}

func (s *Service) audit(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, event string, u core.UserID, by core.PrincipalID, f map[string]any) error {
	if s.cfg.Audit == nil {
		return nil
	}
	f["user"], f["actor"] = string(u), string(by)
	return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAuth, Event: event, Time: s.now(),
		Fields: f})
}

// Test sends a test notification to u's destination now, whenever the user asks (checking a destination is never
// held back). A delivery failure is upstream_error with the failure code as its detail; it is also kept as the last
// error. One that gets through clears a failing destination, and the dispatcher sends to it again.
func (s *Service) Test(ctx context.Context, wsp core.WorkspaceID, u core.UserID) error {
	now := s.now()
	var row store.NotifySetting
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		r, err := q.NotifyGet(ctx, string(wsp), string(u))
		if store.IsNotFound(err) {
			return kelso.New(problem.NotFound, "notification settings")
		}
		if err != nil {
			return err
		}
		if _, err := q.NotifyTestMark(ctx, now, string(wsp), string(u)); err != nil {
			return err
		}
		row = r
		return nil
	})
	if err != nil {
		return err
	}
	dest, err := s.open(ctx, wsp, u, row)
	if err == nil {
		sctx, cancel := context.WithTimeout(ctx, SendTimeout)
		_, err = s.cfg.Notifier.Notify(sctx, Notification{Workspace: wsp, User: u, Kind: KindTest, Link: s.Link(),
			Time: now, Dest: dest})
		cancel()
	}
	code := ""
	if err != nil {
		code = CodeOf(err)
		s.cfg.Log.Warn("test notification failed", "user", string(u), "code", code)
	}
	if rerr := s.tx(ctx, wsp, func(q *store.Queries) error {
		return q.NotifyTestResult(ctx, store.NotifyTestResultParams{Ok: err == nil, Now: now, LastError: code,
			WorkspaceID: string(wsp), UserID: string(u)})
	}); rerr != nil {
		return rerr
	}
	if err != nil {
		return kelso.New(problem.UpstreamError, "the test notification failed: "+code)
	}
	if row.Failing {
		s.wake(wsp) // it works again: what waits goes out now
	}
	return nil
}

// Keep tells u at once that kelso can't renew an item it keeps alive, released one, or left some at the service (keeper.Notifier). Nothing is sent
// without settings, with notifications off or to a failing destination; the keeper paces these notices itself
// (keeper: at most daily per item), so the approvals' coalescing and minimum interval don't apply. A delivery
// failure is returned for the keeper's log; it doesn't count against the destination.
func (s *Service) Keep(ctx context.Context, wsp core.WorkspaceID, u core.UserID, k core.KeepNotice) error {
	var row store.NotifySetting
	found := false
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		r, err := q.NotifyGet(ctx, string(wsp), string(u))
		if store.IsNotFound(err) {
			return nil
		}
		row, found = r, err == nil
		return err
	})
	if err != nil || !found || !row.Enabled || row.Failing {
		return err
	}
	dest, err := s.open(ctx, wsp, u, row)
	if err != nil {
		return err
	}
	sctx, cancel := context.WithTimeout(ctx, SendTimeout)
	defer cancel()
	kind := KindKeepFailing
	switch {
	case k.Released:
		kind = KindKeepReleased
	case len(k.Left) > 0:
		kind = KindKeepLeft
	}
	_, err = s.cfg.Notifier.Notify(sctx, Notification{Workspace: wsp, User: u, Kind: kind, Link: s.cfg.Origin,
		Time: s.now(), Keep: &k, Dest: dest})
	return err
}

// --- sealing (ADR-0054 §2) ---

// destAAD binds a sealed destination to its row: workspace, table, user and field, under the data purpose.
func destAAD(wsp core.WorkspaceID, u core.UserID) []byte {
	return aead.Frame(string(keywrap.PurposeData), string(wsp), "notify_settings", string(u), "dest", "1")
}

// stagedAAD binds a staged destination to its row and id, so that it opens only as the one staged.
func stagedAAD(wsp core.WorkspaceID, u core.UserID, id string) []byte {
	return aead.Frame(string(keywrap.PurposeData), string(wsp), "notify_staged", string(u), id, "dest", "1")
}

func (s *Service) seal(ctx context.Context, wsp core.WorkspaceID, aad []byte, d Destination) ([]byte, keys.Wrapped, error) {
	pt, err := json.Marshal(d)
	if err != nil {
		return nil, keys.Wrapped{}, err
	}
	defer clear(pt)
	dek, w, err := s.cfg.Keys.NewDEK(ctx, wsp, aad)
	if err != nil {
		return nil, keys.Wrapped{}, err
	}
	defer clear(dek)
	ct, err := aead.SealWithKey(dek, pt, aad)
	return ct, w, err
}

func (s *Service) open(ctx context.Context, wsp core.WorkspaceID, u core.UserID, r store.NotifySetting) (Destination, error) {
	return s.unseal(ctx, wsp, destAAD(wsp, u), r.DestEnc, keys.Wrapped{DEK: r.DestWdek, KeyRef: r.DestKref})
}

func (s *Service) openStaged(ctx context.Context, wsp core.WorkspaceID, u core.UserID, r store.NotifyStaged) (Destination, error) {
	d, err := s.unseal(ctx, wsp, stagedAAD(wsp, u, r.ID), r.DestEnc, keys.Wrapped{DEK: r.DestWdek, KeyRef: r.DestKref})
	if err != nil {
		return Destination{}, kelso.Wrap(problem.Internal, err, "")
	}
	return d, nil
}

func (s *Service) unseal(ctx context.Context, wsp core.WorkspaceID, aad, ct []byte, w keys.Wrapped) (Destination, error) {
	dek, err := s.cfg.Keys.OpenDEK(ctx, wsp, w, aad)
	if err != nil {
		return Destination{}, &Error{Code: CodeInvalid, err: err}
	}
	defer clear(dek)
	pt, err := aead.OpenWithKey(dek, ct, aad)
	if err != nil {
		return Destination{}, &Error{Code: CodeInvalid, err: err}
	}
	defer clear(pt)
	var d Destination
	if err := json.Unmarshal(pt, &d); err != nil {
		return Destination{}, &Error{Code: CodeInvalid, err: errors.New("destination does not decode")}
	}
	return d, nil
}

// --- the dispatcher (ADR-0054 §4) ---

func (s *Service) wake(wsp core.WorkspaceID) {
	if s.cfg.Wake != nil {
		s.cfg.Wake(wsp)
	}
}

// pass is what one Dispatch learns: the earliest time work falls due (a coalescing window or the minimum interval ending, a
// reminder, a retry); zero when none does.
type pass struct{ next time.Time }

func (p *pass) due(t time.Time) {
	if p.next.IsZero() || t.Before(p.next) {
		p.next = t
	}
}

// Dispatch runs one pass over wsp's users with notifications on. It returns how many messages it sent and when work falls
// due next in what it looked at, zero when nothing does. Dispatches may run side by side: each user has a lease.
func (s *Service) Dispatch(ctx context.Context, wsp core.WorkspaceID) (int, time.Time, error) {
	var users []string
	if err := s.tx(ctx, wsp, func(q *store.Queries) (err error) {
		users, err = q.NotifyDue(ctx, string(wsp), s.now())
		return err
	}); err != nil {
		return 0, time.Time{}, err
	}
	sent, ps := 0, &pass{}
	var errs []error
	for _, u := range users {
		n, err := s.dispatchUser(ctx, wsp, core.UserID(u), ps)
		sent += n
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", u, err))
		}
	}
	return sent, ps.next, errors.Join(errs...)
}

// Waiting returns those of wsps where Dispatch has something to do that nobody may have told this gateway of.
func (s *Service) Waiting(ctx context.Context, wsps []core.WorkspaceID) ([]core.WorkspaceID, error) {
	return s.cfg.Store.NotifyWork(ctx, wsps, s.now())
}

// dispatchUser takes u's lease, decides what to send, sends it and records the outcome.
func (s *Service) dispatchUser(ctx context.Context, wsp core.WorkspaceID, u core.UserID, ps *pass) (int, error) {
	now := s.now()
	var row store.NotifySetting
	var roles []string
	leased := false
	if err := s.tx(ctx, wsp, func(q *store.Queries) error {
		r, err := q.NotifyLease(ctx, now.Add(leaseFor), string(wsp), string(u), now)
		if store.IsNotFound(err) {
			return nil // another instance holds it, or it was turned off
		}
		if err != nil {
			return err
		}
		rs, err := q.ListUserRoles(ctx, string(wsp), string(u))
		if err != nil {
			return err
		}
		for _, x := range rs {
			if x.Scope == "workspace" {
				roles = append(roles, x.Name)
			}
		}
		row, leased = r, true
		return nil
	}); err != nil || !leased {
		return 0, err
	}
	st := recordOf(row)
	sent, err := s.decide(ctx, wsp, u, roles, row, &st, ps, now)
	if err == nil {
		var n int
		n, err = s.tellEnds(ctx, wsp, u, row, &st, ps, now)
		sent += n
	}
	if rerr := s.tx(ctx, wsp, func(q *store.Queries) error {
		st.WorkspaceID, st.UserID, st.Lease, st.DestEnc = string(wsp), string(u), *row.LeaseUntil, row.DestEnc
		n, err := q.NotifyRecord(ctx, st)
		if err != nil || n == 1 {
			return err
		}
		// The destination changed while this dispatch ran, or its lease ran out: what it learnt is about another
		// destination or already stale, so it only lets go of its lease.
		return q.NotifyRelease(ctx, string(wsp), string(u), *row.LeaseUntil)
	}); rerr != nil {
		return sent, errors.Join(err, rerr)
	}
	return sent, err
}

func recordOf(r store.NotifySetting) store.NotifyRecordParams {
	return store.NotifyRecordParams{NotifiedIds: r.NotifiedIds, Receipt: r.Receipt, LastSentAt: r.LastSentAt,
		ReminderDue: r.ReminderDue, LastOkAt: r.LastOkAt, LastError: r.LastError, Failures: r.Failures, RetryAt: r.RetryAt,
		Failing: r.Failing}
}

func ptr(t time.Time) *time.Time { return &t }

// decide computes and sends what u should get now, updating st. It returns the messages sent.
func (s *Service) decide(ctx context.Context, wsp core.WorkspaceID, u core.UserID, roles []string, row store.NotifySetting, st *store.NotifyRecordParams, ps *pass, now time.Time) (int, error) {
	pend, err := s.cfg.Pending.PendingFor(ctx, wsp, u, roles)
	if err != nil {
		return 0, err
	}
	live := map[string]bool{}
	for _, p := range pend {
		live[string(p.ID)] = true
	}
	covered := slices.DeleteFunc(slices.Clone(row.NotifiedIds), func(id string) bool { return !live[id] })
	var fresh []approvals.Pending
	for _, p := range pend {
		if !slices.Contains(covered, string(p.ID)) {
			fresh = append(fresh, p)
		}
	}
	st.NotifiedIds = nonNil(covered)
	st.RetryAt = nil

	// Nothing waits: close the open notification (the follow-up, when on) and start over.
	if len(pend) == 0 {
		hadOpen := len(row.NotifiedIds) > 0
		receipt := row.Receipt
		st.Receipt, st.ReminderDue = "", nil
		if !hadOpen || !row.FollowUp {
			return 0, nil
		}
		dest, err := s.open(ctx, wsp, u, row)
		if err != nil {
			return 0, s.failed(st, ps, now, err)
		}
		sctx, cancel := context.WithTimeout(ctx, SendTimeout)
		defer cancel()
		// The follow-up is best effort: one try, its failure only shown.
		if err := s.cfg.Notifier.Retract(sctx, DeliveryID(receipt), Notification{Workspace: wsp, User: u,
			Kind: KindResolved, Time: now, Dest: dest}); err != nil {
			st.LastError = CodeOf(err)
			return 0, nil
		}
		st.LastOkAt, st.LastError, st.Failures = ptr(now), "", 0
		return 1, nil
	}

	kind := Kind("")
	switch {
	case len(fresh) > 0:
		oldest := fresh[0].CreatedAt
		for _, p := range fresh {
			if p.CreatedAt.Before(oldest) {
				oldest = p.CreatedAt
			}
		}
		due := oldest.Add(s.cfg.Coalesce)
		if row.LastSentAt != nil && row.LastSentAt.Add(s.cfg.MinInterval).After(due) {
			due = row.LastSentAt.Add(s.cfg.MinInterval)
		}
		if now.Before(due) {
			ps.due(due)
			return 0, nil // coalescing a burst, or inside the minimum interval
		}
		kind = KindPending
	case row.ReminderDue != nil && !now.Before(*row.ReminderDue):
		kind = KindReminder
	default:
		if row.ReminderDue != nil {
			ps.due(*row.ReminderDue)
		}
		return 0, nil
	}

	dest, err := s.open(ctx, wsp, u, row)
	if err != nil {
		return 0, s.failed(st, ps, now, err)
	}
	n := Notification{Workspace: wsp, User: u, Kind: kind, Count: len(pend), More: len(pend) >= approvals.MaxPendingScan,
		Link: s.Link(), Time: now, Dest: dest}
	if row.Detail == DetailNames {
		if n.Lines, err = s.lines(ctx, wsp, pend); err != nil {
			return 0, err
		}
		n.Others = len(pend) - len(n.Lines)
	}
	sctx, cancel := context.WithTimeout(ctx, SendTimeout)
	defer cancel()
	id, err := s.cfg.Notifier.Notify(sctx, n)
	if err != nil {
		return 0, s.failed(st, ps, now, err)
	}
	ids := make([]string, 0, len(pend))
	for _, p := range pend {
		ids = append(ids, string(p.ID))
	}
	if len(ids) > 1000 {
		ids = ids[len(ids)-1000:]
	}
	st.NotifiedIds, st.Receipt, st.LastSentAt = ids, string(id), ptr(now)
	st.LastOkAt, st.LastError, st.Failures = ptr(now), "", 0
	st.ReminderDue = nil
	if kind == KindPending && row.ReminderSecs > 0 {
		st.ReminderDue = ptr(now.Add(time.Duration(row.ReminderSecs) * time.Second))
		ps.due(*st.ReminderDue)
	}
	return 1, nil
}

// tellEnds tells u which of their accesses end soon, once for each end. One message names all of them, so accesses that were
// given on one day don't make a row of messages. It leaves LastSentAt and the receipt alone: those are about approvals, which
// no other message may delay.
func (s *Service) tellEnds(ctx context.Context, wsp core.WorkspaceID, u core.UserID, row store.NotifySetting, st *store.NotifyRecordParams, ps *pass, now time.Time) (int, error) {
	if s.cfg.Accesses == nil {
		return 0, nil
	}
	ends, err := s.cfg.Accesses.NearEnds(ctx, wsp, u)
	if err != nil || !slices.ContainsFunc(ends, func(e core.NearEnd) bool { return !e.Told }) {
		return 0, err
	}
	dest, err := s.open(ctx, wsp, u, row)
	if err != nil {
		return 0, s.failed(st, ps, now, err)
	}
	n := Notification{Workspace: wsp, User: u, Kind: KindEnding, Count: len(ends), Ends: ends[0].End.At, Link: s.cfg.Origin + "/",
		Time: now, Dest: dest}
	if row.Detail == DetailNames {
		for _, e := range ends[:min(len(ends), MaxLines)] {
			n.Lines = append(n.Lines, Line{Who: cmp.Or(CleanName(e.Name), CleanName(e.Holder)), Ends: e.End.At})
		}
		n.Others = len(ends) - len(n.Lines)
	}
	sctx, cancel := context.WithTimeout(ctx, SendTimeout)
	defer cancel()
	if _, err := s.cfg.Notifier.Notify(sctx, n); err != nil {
		return 0, s.failed(st, ps, now, err)
	}
	st.LastOkAt, st.LastError, st.Failures = ptr(now), "", 0
	return 1, s.cfg.Accesses.ToldEnds(ctx, wsp, ends)
}

// failed records a failed delivery with its backoff; the error is logged by the caller, never shown with a cause.
// The same refusal twice in a row (unauthorized: the token was revoked; not_found: the bot, chat or topic is gone)
// won't heal by retrying: the destination is failing, and the dispatcher stops sending to it until the user changes
// it or a test gets through.
func (s *Service) failed(st *store.NotifyRecordParams, ps *pass, now time.Time, err error) error {
	code := CodeOf(err)
	if (code == CodeUnauthorized || code == CodeNotFound) && st.LastError == code && st.Failures > 0 {
		st.Failing = true
	}
	st.Failures++
	back := minBackoff << min(st.Failures-1, 20)
	if back > maxBackoff || back <= 0 {
		back = maxBackoff
	}
	st.RetryAt, st.LastError = ptr(now.Add(back)), code
	if st.Failing {
		st.RetryAt = nil // nothing is retried until the user changes the destination or a test gets through
	} else {
		ps.due(*st.RetryAt)
	}
	return &Error{Code: code, err: err}
}

// lines builds the names-level lines: who asked (the app's name when an app asked, else the requester's), the
// categories and the service, all cleaned.
func (s *Service) lines(ctx context.Context, wsp core.WorkspaceID, pend []approvals.Pending) ([]Line, error) {
	pend = pend[:min(len(pend), MaxLines)]
	var ids []string
	for _, p := range pend {
		ids = append(ids, string(p.Requester))
		if p.App != "" {
			ids = append(ids, string(p.App))
		}
	}
	names := map[string]string{}
	if err := s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.NotifyNames(ctx, string(wsp), ids)
		for _, r := range rows {
			names[r.ID] = CleanName(r.Name)
		}
		return err
	}); err != nil {
		return nil, err
	}
	out := make([]Line, 0, len(pend))
	for _, p := range pend {
		who := names[string(p.Requester)]
		if p.App != "" {
			who = names[string(p.App)]
		}
		if who == "" {
			who = unnamed(p)
		}
		l := Line{Who: who, Service: cleanWord(p.Service)}
		for _, c := range p.Categories {
			if w := cleanWord(c); w != "" {
				l.Categories = append(l.Categories, w)
			}
		}
		out = append(out, l)
	}
	return out, nil
}

// unnamed is who asked when they have no registered name: what kind of requester it is, so a person is never shown
// as an agent.
func unnamed(p approvals.Pending) string {
	if p.App != "" {
		return "an app"
	}
	switch {
	case ids.Check(ids.PrefixUser, string(p.Requester)) == nil:
		return "a person"
	case ids.Check(ids.PrefixDevice, string(p.Requester)) == nil:
		return "a device"
	}
	return "an agent"
}

func nonNil(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}
