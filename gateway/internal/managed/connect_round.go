package managed

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/hpke"
)

const connectRoundTime = time.Minute
const connectParallel = 8

// Round enforces all local endings before retrying broker orders, oldest due first, with eight concurrent calls.
// Returning failures keeps persistent cleanup visible through the ordinary job failure counter and operator log.
func (s *ConnectSessions) Round(ctx context.Context, wsp core.WorkspaceID) error {
	ctx, cancel := context.WithTimeout(ctx, connectRoundTime)
	defer cancel()
	var all []error
	// Enforce every local ending before a slow remote order can take any of the round's time.
	for after := ""; ; {
		var rows []store.ConnectSession
		err := s.cfg.Workspaces.st.WithWorkspace(ctx, wsp, func(q *store.Queries) (e error) { rows, e = q.ConnectSessionPage(ctx, string(wsp), after, 100); return })
		if err != nil {
			return errors.Join(append(all, err)...)
		}
		for _, r := range rows {
			if err = s.enforceLocal(ctx, wsp, r); err != nil {
				all = append(all, err)
			}
		}
		if len(rows) < 100 {
			break
		}
		after = rows[len(rows)-1].ID
	}
	var due []string
	err := s.cfg.Workspaces.st.WithWorkspace(ctx, wsp, func(q *store.Queries) (e error) {
		before := s.now().Add(-connectRetention)
		if _, e = q.ConnectSessionPrune(ctx, string(wsp), &before, s.now()); e != nil {
			return
		}
		due, e = q.ConnectSessionDue(ctx, string(wsp), s.now())
		return
	})
	if err != nil {
		return errors.Join(append(all, err)...)
	}
	// A failed attempt moves retry_at forward. Unstarted work keeps its original place, across rounds and replicas.
	work := make(chan string)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for range min(connectParallel, len(due)) {
		wg.Go(func() {
			for id := range work {
				e := s.Run(ctx, wsp, id)
				if e != nil {
					mu.Lock()
					all = append(all, fmt.Errorf("managed: connect session %s: %w", id, e))
					mu.Unlock()
				}
			}
		})
	}
dispatch:
	for _, id := range due {
		select {
		case work <- id:
		case <-ctx.Done():
			break dispatch
		}
	}
	close(work)
	wg.Wait()
	if ctx.Err() != nil {
		all = append(all, ctx.Err())
	}
	if ctx.Err() == nil {
		var failing bool
		err = s.cfg.Workspaces.st.WithWorkspace(ctx, wsp, func(q *store.Queries) (e error) {
			before := s.now().Add(-connectRetention)
			if _, e = q.ConnectSessionPrune(ctx, string(wsp), &before, s.now()); e != nil {
				return
			}
			failing, e = q.ConnectSessionFailing(ctx, string(wsp))
			return
		})
		if failing {
			all = append(all, errors.New("managed: connect broker actions still failing"))
		}
		all = append(all, err)
	}
	return errors.Join(all...)
}

// Local enforcement opens no private material. An unclaimed proposal is locked before its session, so expiry can
// abandon it without a broker round. The page already carries the immutable binding and monotonic attempt count.
func (s *ConnectSessions) enforceLocal(ctx context.Context, wsp core.WorkspaceID, beforeLock store.ConnectSession) error {
	st := s.cfg.Standings.Standing(ctx, wsp)
	if st.Refusal != nil && st.Refusal.Code == problem.CheckUnavailable {
		return st.Refusal
	}
	return s.cfg.Workspaces.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		neverSent := beforeLock.Attempt == 0 && beforeLock.Generation == "0"
		if neverSent {
			b, e := connectBinding(beforeLock)
			if e != nil {
				return e
			}
			if _, e = q.ConnectionLockAll(ctx, string(wsp), []string{string(b.Connection)}); e != nil {
				return e
			}
		}
		r, err := q.ConnectSessionLock(ctx, string(wsp), beforeLock.ID)
		if store.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		before := r
		if err = s.enforce(ctx, q, st, &r); err != nil {
			return err
		}
		if neverSent {
			if err = s.abandonProposal(ctx, q, &r); err != nil {
				return err
			}
		}
		connectScrub(&r)
		if reflect.DeepEqual(before, r) {
			return nil
		}
		if err = connectSave(ctx, q, r); err != nil {
			return err
		}
		if before.State != r.State || before.Reason != r.Reason {
			return s.audit(ctx, q, r, "connect_session.state")
		}
		return nil
	})
}

// Run attempts at most one broker action, with a durable lease. Repeats use fresh grants over identical binding inputs.
// No database transaction is held while the broker answers, so a cancellation or restore needn't wait for it.
func (s *ConnectSessions) Run(ctx context.Context, wsp core.WorkspaceID, id string) error {
	var a StagingAction
	var attempt int64
	var waitingFailure bool
	err := s.change(ctx, wsp, id, true, "", func(_ *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
		now := s.now()
		if r.Action == "" {
			return nil
		}
		if now.Before(r.RetryAt) || now.Before(r.LeaseUntil) {
			waitingFailure = r.Failures > 0
			return nil
		}
		b, err := connectBinding(*r)
		if err != nil {
			return err
		}
		generation, err := strconv.ParseUint(r.Generation, 10, 64)
		if err != nil {
			return errors.New("managed: invalid stored connect generation")
		}
		if r.Action == "begin" {
			generation = 0 // also for a later try of the same session, whose number the broker keeps
		}
		a = StagingAction{Op: "staging." + r.Action, Binding: b, Generation: generation}
		if in := p.Input; in != nil && (r.Action == "begin" || r.Action == "stage") {
			a.Input = &StagingInput{Try: in.Try, Config: in.Config}
			if r.Action == "stage" {
				a.Input.Number, a.Input.Sealed = in.Number, in.Sealed
			}
		} else if r.Action == "stage" {
			a.State, a.Code, a.Issuer = p.OAuthState, p.CallbackCode, p.CallbackIssuer
		}
		r.Attempt++
		attempt = r.Attempt
		r.LeaseUntil = now.Add(connectLease)
		// Even when this round expires before its answer can be saved, unstarted older work goes first next time.
		r.RetryAt = now
		return nil
	})
	if err != nil {
		return err
	}
	if attempt == 0 {
		if waitingFailure {
			return errors.New("managed: connect broker action still failing")
		}
		return nil
	}
	call, cancel := context.WithTimeout(ctx, connectTryTime)
	result, callErr := s.cfg.Port.Action(call, wsp, a)
	cancel()
	// Broker/provider errors may contain protocol input. Only the bounded failure class or this static diagnostic escapes.
	failed := callErr != nil
	if !failed {
		failed = !connectResultMatches(a, result)
	}
	save := func(q *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
		if r.Attempt != attempt {
			return nil
		}
		r.LeaseUntil = time.Unix(0, 0).UTC()
		if result.Generation != 0 && r.Generation != "0" && r.Generation != strconv.FormatUint(result.Generation, 10) {
			failed = true
		}
		if failed {
			r.Failures++
			r.RetryAt = s.now().Add(min(time.Minute, 5*time.Second*time.Duration(1<<min(r.Failures-1, 4))))
			return nil
		}
		r.Failures = 0
		r.RetryAt = s.now()
		return s.result(ctx, q, wsp, a, result, r, p)
	}
	err = s.change(ctx, wsp, id, true, string(result.Connection), save)
	for until := time.Now().Add(connectReportTime); errors.Is(err, ErrUnreported) && time.Now().Before(until) && ctx.Err() == nil; {
		time.Sleep(50 * time.Millisecond)
		err = s.change(ctx, wsp, id, true, string(result.Connection), save)
	}
	if failed {
		return errors.Join(err, errors.New("managed: connect broker action unavailable or invalid"))
	}
	return err
}

func connectResultMatches(a StagingAction, r StagingResult) bool {
	if r.Session != a.Binding.Session {
		return false
	}
	if r.Status == StagingRefused {
		return a.Input != nil && connectInputCode(r.Status, r.Code)
	}
	if r.Generation <= 0 {
		return false
	}
	if a.Generation > 0 && a.Generation != r.Generation {
		return false
	}
	switch r.Status {
	case "begun":
		if a.Input != nil {
			return a.Op == "staging.begin" && r.Input != nil && r.Input.Try == a.Input.Try && len(r.Input.Number) == hpke.NumberSize && len(r.Input.Destination) > 0
		}
		return a.Op == "staging.begin" && r.AuthorizeURL != "" && r.OAuthState != ""
	case StagingRetry:
		return a.Input != nil && r.Input != nil && r.Input.Try == a.Input.Try && connectInputCode(r.Status, r.Code)
	case "failed":
		return r.Code != ""
	case "staged":
		return a.Op == "staging.stage" && (r.AccessEnded && r.Account == nil || !r.AccessEnded && r.Account != nil && r.Account.ID != "" && !r.Deadline.IsZero())
	case "activated", "already_activated":
		live := !r.AccessEnded && r.Connection != "" && r.Account != nil && r.Account.ID != ""
		ended := r.AccessEnded && r.Account == nil
		return (live || ended) && (r.Status == "activated" && a.Op == "staging.activate" || r.Status == "already_activated" && a.Op == "staging.drop")
	case "dropped":
		return a.Op == "staging.drop" || r.Code != ""
	case "expired":
		return true
	}
	return false
}

func (s *ConnectSessions) result(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, a StagingAction, v StagingResult, r *store.ConnectSession, p *connectPrivate) error {
	if a.Generation == 0 && v.Generation != 0 {
		r.Generation = strconv.FormatUint(v.Generation, 10)
	}
	// The request may have ended while its signed action was in flight. Its final state is immutable.
	if connectFinal(r) {
		switch v.Status {
		case "activated", "already_activated":
			if err := s.cfg.Port.RetireActivated(ctx, q, wsp, a.Binding, v); err != nil {
				return err
			}
			r.Action = ""
		case "dropped", "expired", "failed":
			r.Action = ""
		default:
			r.Action = "drop"
		}
		p.Account = nil
		p.Input = nil
		p.AuthorizeURL = ""
		p.OAuthState = ""
		p.CallbackCode = ""
		p.CallbackIssuer = ""
		return nil
	}
	// A cancelling completion stays open until drop reports which transaction won at the broker.
	if a.Op == "staging.activate" && r.Action == "drop" && v.Status != "activated" {
		return nil
	}
	if v.Status == StagingRetry || v.Status == StagingRefused {
		s.inputFailed(a, v, r, p)
		return nil
	}
	if v.Code != "" && v.Code != "cancelled" && v.Code != "expired" {
		state, reason := connectFailure(a.Binding, v)
		connectEnd(r, state, reason, s.now())
		r.Action = ""
		p.Account = nil
		return nil
	}
	switch v.Status {
	case "begun":
		r.Action = ""
		if in := p.Input; in != nil {
			in.Number, in.NumberDeadline, in.Destination, in.TriesLeft, in.Unverified = v.Input.Number, v.Input.NumberDeadline, v.Input.Destination, v.Input.TriesLeft, v.Input.Unverified
			r.Deadline = earlierConnectDeadline(r.Deadline, v.Deadline, s.now().Add(connectInputTime))
			return nil
		}
		p.AuthorizeURL, p.OAuthState = v.AuthorizeURL, v.OAuthState
		r.Deadline = earlierConnectDeadline(r.Deadline, v.Deadline, s.now().Add(connectSignInTime))
	case "staged":
		if v.AccessEnded {
			connectEnd(r, "cancelled", "access_ended", s.now())
			p.Account = nil
			return nil
		}
		p.CallbackCode, p.CallbackIssuer, p.AuthorizeURL = "", "", ""
		if p.Input != nil {
			p.Input.Number, p.Input.Sealed, p.Input.Code = nil, nil, ""
		}
		p.Account = v.Account
		if v.Wider {
			p.Notice = NoticeWiderRights
		}
		r.State, r.Action = "awaiting_completion", ""
		r.Canonical = string(v.Connection)
		if v.Account != nil {
			r.AccountHash = store.ConnectAccountHash(r.Connector, v.Account.Host, v.Account.ID)
		}
		r.Deadline = earlierConnectDeadline(time.Time{}, v.Deadline, s.now().Add(connectCodeTime))
	case "activated", "already_activated":
		if v.AccessEnded || v.Account == nil {
			connectEnd(r, "cancelled", "access_ended", s.now())
			r.Action = ""
			return nil
		}
		if v.Connection == "" {
			return errors.New("managed: activation has no connection")
		}
		if err := s.cfg.Port.Activated(ctx, q, wsp, a.Binding, v); err != nil {
			return err
		}
		p.Account, p.Reconnected, p.Limited = v.Account, v.Reconnected, v.Limited
		p.CallbackCode, p.CallbackIssuer, p.OAuthState, p.AuthorizeURL = "", "", "", ""
		r.Canonical = string(v.Connection)
		connectEnd(r, "completed", "", s.now())
		r.Action = ""
	case "dropped":
		reason := p.CancelReason
		if reason == "" {
			reason = "by_app"
		}
		connectEnd(r, "cancelled", reason, s.now())
		r.Action = ""
		p.Account = nil
	case "expired":
		connectEnd(r, "expired", "", s.now())
		r.Action = ""
		p.Account = nil
	}
	return nil
}
func earlierConnectDeadline(current, reported, bound time.Time) time.Time {
	if !current.IsZero() && current.Before(bound) {
		bound = current
	}
	if !reported.IsZero() && reported.Before(bound) {
		bound = reported
	}
	return bound
}
func connectFailure(b StagingBinding, v StagingResult) (state, reason string) {
	switch v.Code {
	case "already_connected":
		// The same person can still connect an account of their own, so the product has to know that it was the bot's.
		if way, _ := ConnectWay(b.Connector, b.Authorization); way.Bot && !way.Sealed() {
			return "failed", NoticeBotTaken
		}
		return "failed", v.Code
	case "superseded", "access_ended":
		return "cancelled", v.Code
	case "other_account", "account_busy", "account_limited", "refresh_required", "tries_exhausted":
		return "failed", v.Code
	case "oauth_failed", "probe_failed":
		switch v.FailureClass {
		case "configuration":
			return "failed", "setup_error"
		case "rejected":
			return "failed", "service_refused"
		default:
			return "failed", "service_unavailable"
		}
	}
	return "failed", "kelso_error"
}

// Next is when a local deadline, broker retry, or readable-result retention needs another round. Zero means no work.
func (s *ConnectSessions) Next(ctx context.Context, wsp core.WorkspaceID) (next time.Duration, err error) {
	err = s.cfg.Workspaces.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		rows, e := q.ConnectSessionNext(ctx, string(wsp))
		if e != nil {
			return e
		}
		if len(rows) > 0 {
			next = rows[0].Sub(s.now())
			if next <= 0 {
				next = -1
			}
		}
		return nil
	})
	return
}
