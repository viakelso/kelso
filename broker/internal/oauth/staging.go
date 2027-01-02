package oauth

import (
	"context"
	"errors"
	"slices"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/stagingwire"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// errRefreshRequired ends a staged sign-in whose service gave no refresh token although it was asked for one.
var errRefreshRequired = errors.New("oauth: the service gave access that can't be renewed")

type stagingAttempt struct {
	binding    store.StageBinding
	generation uint64
	deadline   time.Time
	room       *reservation
}

// StagingSupported is announced only for the managed pool store using its host-selected OAuth apps.
func (m *Manager) StagingSupported() bool {
	return m.c.Apps != nil && m.c.State.Store().TakesOrders() && m.c.State.Store().ManagingApp() != ""
}

func (m *Manager) SealedStagingSupported() bool {
	return m.StagingSupported() && m.c.State.SealedStagingSupported()
}

func stagingBinding(fields grant.StagingAction) store.StageBinding {
	return store.StageBinding{Session: fields.Session, Connection: fields.Connection, Slot: fields.Slot, Owner: fields.Owner, Reconnect: fields.Reconnect, Authorization: fields.Authorization, Scopes: slices.Clone(fields.Scopes)}
}

// StagingTerminal recognizes a bound read-only retry before an original connection is looked up again.
func (m *Manager) StagingTerminal(g grant.Grant, a *brokerv1.CredentialAction) bool {
	if !m.StagingSupported() {
		return false
	}
	fields, err := stagingwire.Match(g, a)
	if err != nil {
		return false
	}
	binding := stagingBinding(fields)
	terminal := false
	_ = m.c.State.Store().View(func(tx *store.Tx) error {
		generation := fields.Generation
		if fields.Op == grant.OpStagingBegin {
			out, exists, err := tx.StageOutcome(fields.Session)
			if err != nil || !exists {
				return err
			}
			generation = out.Generation
		}
		details, err := tx.StagingDetails(binding, generation)
		if err != nil {
			return err
		}
		terminal = details.Outcome.Status != "begun" && (fields.Op != grant.OpStagingActivate || details.Outcome.Status != "staged")
		return nil
	})
	return terminal
}

// ExecStaging handles only staging_v1. Ordinary OAuth completion never consumes these authorizations.
func (m *Manager) ExecStaging(ctx context.Context, g grant.Grant, a *brokerv1.CredentialAction) (*brokerv1.StagingResult, error) {
	if !m.StagingSupported() {
		return nil, refusal(grant.RefusalStagingUnsupported, "")
	}
	fields, err := stagingwire.Match(g, a)
	if err != nil {
		return nil, stagingError(err)
	}
	binding := stagingBinding(fields)
	validUntil := time.Unix(int64(min(g.Exp, uint64(253402300799)))+grant.ClockSkewSeconds+1, 0) // inclusive grant-time allowance
	if fields.Input != nil {
		if !m.SealedStagingSupported() {
			return nil, refusal(grant.RefusalStagingUnsupported, "")
		}
		release, err := m.stageFlight(ctx, binding.Session)
		if err != nil {
			return nil, err
		}
		defer release()
		var result *brokerv1.StagingResult
		if fields.Op == grant.OpStagingBegin {
			result, err = m.c.State.PrepareStagedInput(ctx, binding, a.StagingInput, validUntil)
		} else {
			result, err = m.c.State.SubmitStagedInput(ctx, binding, fields.Generation, a.StagingInput)
		}
		return result, stagingError(err)
	}
	switch fields.Op {
	case grant.OpStagingBegin:
		return m.beginStaging(ctx, binding, validUntil)
	case grant.OpStagingStage:
		return m.stage(ctx, binding, fields.Generation, a)
	case grant.OpStagingActivate:
		outcome, activateErr := m.c.State.ActivateStaging(ctx, binding, fields.Generation, func(rec brokerlocal.ConnectionRecord, c store.Credential) (bool, error) {
			return m.checkStagingApp(ctx, rec, c)
		})
		err = activateErr
		if err == nil && outcome.Status == "begun" {
			return nil, refusal(grant.RefusalRequestMismatch, "")
		}
	case grant.OpStagingDrop:
		outcome, dropErr := m.c.State.DropStaging(ctx, binding, fields.Generation)
		err = dropErr
		if err == nil {
			fields.Generation = outcome.Generation
			m.forgetStaging(binding.Session, fields.Generation)
		}
	default:
		return nil, refusal(grant.RefusalStagingUnsupported, "")
	}
	if err != nil {
		if fields.Op == grant.OpStagingActivate {
			if errors.Is(err, state.ErrOtherConsumer) {
				return m.failStaging(ctx, binding, fields.Generation, "access_ended", fields.Op)
			}
			if grant.RefusalCode(err) == grant.RefusalOAuthClientRejected || state.Code(err) == grant.RefusalCredentialMoved {
				return m.failStaging(ctx, binding, fields.Generation, "oauth_failed:configuration", fields.Op)
			}
		}
		return nil, stagingError(err)
	}
	return m.c.State.StagingResult(ctx, binding, fields.Generation, fields.Op)
}

func (m *Manager) beginStaging(ctx context.Context, binding store.StageBinding, validUntil time.Time) (*brokerv1.StagingResult, error) {
	release, err := m.stageFlight(ctx, binding.Session)
	if err != nil {
		return nil, err
	}
	defer release()
	exists := false
	if err := m.c.State.Store().View(func(tx *store.Tx) error { _, ok, err := tx.StageOutcome(binding.Session); exists = ok; return err }); err != nil {
		return nil, stagingError(err)
	}
	var room *reservation
	if !exists {
		room, err = m.reserve(binding.Connection)
		if err != nil {
			return nil, err
		}
		defer room.release()
	}
	out, created, err := m.c.State.BeginStaging(binding, validUntil)
	if err != nil {
		return nil, stagingError(err)
	}
	if !created {
		if out.Status != "begun" {
			return m.c.State.StagingResult(ctx, binding, out.Generation, grant.OpStagingBegin)
		}
		st, p, ok := m.pendingStaging(binding.Session, out.Generation)
		if ok && m.c.Now().Before(p.expires) {
			result, err := m.c.State.StagingResult(ctx, binding, out.Generation, grant.OpStagingBegin)
			if err != nil {
				return nil, err
			}
			result.Oauth = &brokerv1.CredentialResult{AuthorizeUrl: p.authorizeURL, State: st, ClientId: p.clientID, Scopes: slices.Clone(p.scopes), Variant: p.variant, Generation: out.Generation}
			return result, nil
		}
		return m.failStaging(ctx, binding, out.Generation, "exchange_lost", grant.OpStagingBegin)
	}
	details, err := m.c.State.StagingDetails(binding, out.Generation)
	if err != nil {
		return nil, stagingError(err)
	}
	attempt := &stagingAttempt{binding: binding, generation: out.Generation, deadline: time.UnixMilli(details.Deadline), room: room}
	consumer, err := m.c.State.SignInConsumer(state.SourceTunnel, "")
	if err != nil || !consumer.Known() {
		return m.failStaging(ctx, binding, out.Generation, "oauth_failed:configuration", grant.OpStagingBegin)
	}
	var begun Begun
	variant := binding.Authorization
	if variant == "" && binding.Reconnect != "" {
		variant, err = m.kindAgain(binding.Reconnect, binding.Slot)
	}
	if err == nil {
		begun, err = m.beginFlow(ctx, binding.Connection, binding.Slot, slices.Clone(binding.Scopes), variant, state.SourceTunnel, "", attempt)
	}
	if err != nil {
		return m.failStaging(ctx, binding, out.Generation, "oauth_failed:"+stagingFailureClass(err), grant.OpStagingBegin)
	}
	result, err := m.c.State.StagingResult(ctx, binding, out.Generation, grant.OpStagingBegin)
	if err != nil {
		return nil, stagingError(err)
	}
	if result.Status == "begun" {
		result.Oauth = &brokerv1.CredentialResult{AuthorizeUrl: begun.AuthorizeURL, State: begun.State, ClientId: begun.ClientID, Scopes: begun.Scopes, Variant: begun.Variant, Generation: out.Generation}
	} else {
		m.forgetStaging(binding.Session, out.Generation)
	}
	return result, nil
}

func (m *Manager) stage(ctx context.Context, binding store.StageBinding, generation uint64, a *brokerv1.CredentialAction) (*brokerv1.StagingResult, error) {
	release, err := m.stageFlight(ctx, binding.Session)
	if err != nil {
		return nil, err
	}
	defer release()
	details, err := m.c.State.StagingDetails(binding, generation)
	if err != nil {
		return nil, stagingError(err)
	}
	if details.Outcome.Status != "begun" {
		return m.c.State.StagingResult(ctx, binding, generation, grant.OpStagingStage)
	}
	st, _, ok := m.pendingStaging(binding.Session, generation)
	if !ok {
		return m.failStaging(ctx, binding, generation, "exchange_lost", grant.OpStagingStage)
	}
	if st != a.GetOauthState() {
		return nil, refusal(grant.RefusalBindingMismatch, "")
	}
	_, claimed, err := m.c.State.ClaimStageExchange(binding, generation)
	if err != nil {
		return nil, stagingError(err)
	}
	if !claimed {
		return m.c.State.StagingResult(ctx, binding, generation, grant.OpStagingStage)
	}
	attempt := &stagingAttempt{binding: binding, generation: generation}
	_, err = m.completeFlow(ctx, binding.Connection, binding.Slot, st, a.GetOauthCode(), a.GetOauthIss(), attempt)
	if errors.Is(err, errRefreshRequired) {
		return m.failStaging(ctx, binding, generation, "refresh_required", grant.OpStagingStage)
	}
	if err != nil {
		family := "oauth_failed"
		if code := state.Code(err); code == brokerlocal.CodeAccountProbeFailed || code == brokerlocal.CodeEndpointUnreachable {
			family = "probe_failed"
		}
		if errors.Is(err, state.ErrOtherConsumer) {
			return m.failStaging(ctx, binding, generation, "access_ended", grant.OpStagingStage)
		}
		_, grantError := errors.AsType[*grant.Error](err)
		if state.Code(err) == grant.RefusalStoreUnavailable || !grantError && state.Code(err) == "" {
			return nil, stagingError(err)
		}
		return m.failStaging(ctx, binding, generation, family+":"+stagingFailureClass(err), grant.OpStagingStage)
	}
	return m.c.State.StagingResult(ctx, binding, generation, grant.OpStagingStage)
}

func (m *Manager) failStaging(ctx context.Context, binding store.StageBinding, generation uint64, code, op string) (*brokerv1.StagingResult, error) {
	if _, err := m.c.State.EndStaging(ctx, binding, generation, code); err != nil {
		return nil, stagingError(err)
	}
	m.forgetStaging(binding.Session, generation)
	return m.c.State.StagingResult(ctx, binding, generation, op)
}

func (m *Manager) pendingStaging(session string, generation uint64) (string, pendingAuth, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for st, p := range m.pending {
		if p.staging != nil && p.staging.binding.Session == session && p.generation == generation {
			return st, p, true
		}
	}
	return "", pendingAuth{}, false
}
func (m *Manager) forgetStaging(session string, generation uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for st, p := range m.pending {
		if p.staging != nil && p.staging.binding.Session == session && p.generation == generation {
			if p.client != nil {
				clear(p.client.Secret)
			}
			delete(m.pending, st)
		}
	}
}

func (m *Manager) stageFlight(ctx context.Context, session string) (func(), error) {
	for {
		done := make(chan struct{})
		existing, loaded := m.stageFlights.LoadOrStore(session, done)
		if !loaded {
			return func() { m.stageFlights.Delete(session); close(done) }, nil
		}
		select {
		case <-ctx.Done():
			return nil, refusal(grant.RefusalStoreUnavailable, "")
		case <-existing.(chan struct{}):
		}
	}
}

func (m *Manager) checkStagingApp(ctx context.Context, rec brokerlocal.ConnectionRecord, c store.Credential) (forAgents bool, err error) {
	if c.Kind == store.KindToken {
		return false, nil
	}
	if c.App == nil {
		return false, refusal(grant.RefusalChangeRequired, "")
	}
	if apps, ok := m.c.Apps.(interface {
		CanUse(connector, client string) (forAgents bool, err error)
	}); ok {
		forAgents, err = apps.CanUse(rec.Connector, c.App.Client)
		if err != nil {
			return false, refusal(grant.RefusalOAuthClientRejected, "")
		}
		return forAgents, nil
	}
	apps, err := m.c.Apps.Use(ctx, rec.Connector, c.App.Client)
	for _, app := range apps {
		app.Secret.Clear()
	}
	return false, err
}

func stagingError(err error) error {
	if err == nil {
		return nil
	}
	switch code := state.Code(err); code {
	case brokerlocal.CodeEntryEnded, brokerlocal.CodeSealMismatch, brokerlocal.CodeEndpointUnreachable, grant.RefusalStagingUnsupported, grant.RefusalBindingMismatch, "input_invalid", "destination_not_admitted", "server_changed", "access_ended":
		return refusal(code, "")
	}
	switch {
	case errors.Is(err, store.ErrStageBindingMismatch), errors.Is(err, stagingwire.ErrBindingMismatch):
		return refusal(grant.RefusalBindingMismatch, "")
	case errors.Is(err, store.ErrNoOrders), errors.Is(err, store.ErrNotManaged):
		return refusal(grant.RefusalStagingUnsupported, "")
	case errors.Is(err, store.ErrInvalid), errors.Is(err, stagingwire.ErrInvalid):
		return refusal(grant.RefusalRequestMismatch, "")
	}
	if _, ok := errors.AsType[*grant.Error](err); ok {
		return err
	}
	if state.Code(err) != "" {
		return refusal(grantCode(err), "")
	}
	return refusal(grant.RefusalStoreUnavailable, "")
}
func stagingFailureClass(err error) string {
	code := state.Code(err)
	if code == "" {
		code = grant.RefusalCode(err)
	}
	switch code {
	case grant.RefusalOAuthClientRejected, grant.RefusalOAuthRedirectMismatch, grant.RefusalChangeRequired, grant.RefusalRequestMismatch, grant.RefusalFenceViolation, grant.RefusalCredentialMoved, brokerlocal.CodeManifestUnknown:
		return "configuration"
	case grant.RefusalOAuthCodeRejected, brokerlocal.CodeAccountProbeFailed:
		return "rejected"
	default:
		return "unavailable"
	}
}
