package state

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"maps"
	"slices"
	"time"
	"unicode/utf8"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/manifest"
)

const InputSessionTTL = 30 * time.Minute

type stagedNumber struct {
	try         string
	generation  uint64
	number      []byte
	destination []string
	expires     time.Time
}

func (n stagedNumber) ended(now time.Time) bool {
	return (entryNumber{expires: n.expires}).ended(now)
}

// ProbeFailure carries only broker-defined codes. Sent is conservative when a write's outcome is uncertain.
type ProbeFailure struct {
	Code  string
	Class string
	Part  string
	Sent  bool
}

func (e *ProbeFailure) Error() string { return "state: probe " + e.Code }

func (s *State) SealedStagingSupported() bool {
	return s.sealing != nil && s.st.TakesOrders() && s.st.ManagingApp() != ""
}

// StagedInputAuthorization is shared with offers so no method is promised before its probe and binding are implemented.
func StagedInputAuthorization(m manifest.Manifest, authorization string) bool {
	if authorization == "" {
		authorization = "bot_token"
	}
	return m.ID == "telegram" && m.Account != nil && len(m.Config) == 0 && authorization == "bot_token" && slices.ContainsFunc(m.Auth.Variants, func(v manifest.AuthVariant) bool { return v.ID == authorization && v.Kind == manifest.AuthPath })
}

// inputRecord admits only the fixed-host method implemented here. A config is never an instruction to expand a fence.
func (s *State) inputRecord(binding store.StageBinding, in *brokerv1.StagingInput) (brokerlocal.ConnectionRecord, error) {
	rec, ok, err := s.Record(binding.Connection)
	if err != nil {
		return rec, err
	}
	if !ok || rec.Scope != brokerlocal.ScopePersonal || rec.Owner != binding.Owner || rec.Status != brokerlocal.StatusActive {
		return rec, refuse("access_ended", "")
	}
	m, ok := s.ms.Get(rec.Connector, rec.Major)
	if !ok || !StagedInputAuthorization(m.Manifest, binding.Authorization) || binding.Slot != brokerlocal.SlotDefault || len(binding.Scopes) != 0 {
		return rec, refuse(grant.RefusalStagingUnsupported, "")
	}
	if len(in.Config) != 0 || len(rec.Config) != 0 {
		return rec, refuse("input_invalid", "")
	}
	if binding.Reconnect != "" {
		target, exists, err := s.Record(binding.Reconnect)
		if err != nil {
			return rec, err
		}
		if !exists || target.Owner != binding.Owner || target.Scope != brokerlocal.ScopePersonal || target.Status != brokerlocal.StatusActive || !SameDestination(rec, target) {
			return rec, refuse("access_ended", "")
		}
	}
	if err := s.RemoteCredentialAllowed(rec.ID, binding.Slot); err != nil {
		return rec, err
	}
	return rec, nil
}

// PrepareStagedInput may replace an unspent try, but never changes its session generation or deadline.
func (s *State) PrepareStagedInput(ctx context.Context, binding store.StageBinding, in *brokerv1.StagingInput) (*brokerv1.StagingResult, error) {
	if !s.SealedStagingSupported() {
		return nil, refuse(grant.RefusalStagingUnsupported, "")
	}
	out, _, err := s.beginStaging(binding, InputSessionTTL)
	if err != nil {
		return nil, err
	}
	if out.Status != "begun" {
		return s.StagingResult(ctx, binding, out.Generation, grant.OpStagingBegin)
	}
	rec, err := s.inputRecord(binding, in)
	if err != nil {
		return nil, err
	}
	if consumer, err := s.SignInConsumer(SourceTunnel, ""); err != nil || !consumer.Known() {
		return nil, refuse("access_ended", "")
	}
	s.mu.Lock()
	var receipt store.InputReceipt
	var left uint32
	err = s.st.Update(func(tx *store.Tx) error {
		out, receipt, left, err = tx.PrepareStageInput(binding, out.Generation, in.TryId)
		return err
	})
	if err != nil || out.Status != "begun" || receipt.Code != "" {
		s.mu.Unlock()
		return s.inputResult(ctx, binding, out.Generation, in, out, receipt, left, grant.OpStagingBegin, err)
	}
	now := s.now()
	maps.DeleteFunc(s.stagedNumbers, func(_ string, n stagedNumber) bool { return n.ended(now) })
	n, exists := s.stagedNumbers[binding.Session]
	destination := s.Destination(rec)
	if !exists || n.try != in.TryId || n.generation != out.Generation || !slices.Equal(n.destination, destination) {
		if len(s.stagedNumbers) >= s.numbersMax {
			s.mu.Unlock()
			return nil, refuse(grant.RefusalRateLimited, "")
		}
		if s.stagedNumbers == nil {
			s.stagedNumbers = map[string]stagedNumber{}
		}
		n = stagedNumber{try: in.TryId, generation: out.Generation, number: make([]byte, hpke.NumberSize), destination: destination, expires: now.Add(NumberTTL)}
		_, _ = rand.Read(n.number)
		s.stagedNumbers[binding.Session] = n
	}
	s.mu.Unlock()
	result, err := s.StagingResult(ctx, binding, out.Generation, grant.OpStagingBegin)
	if err != nil || result.Status != "begun" {
		return result, err
	}
	result.Input = inputTarget(binding, in, left)
	result.Input.Number, result.Input.Destination, result.Input.NumberDeadlineMs = slices.Clone(n.number), slices.Clone(n.destination), n.expires.UnixMilli()
	return result, nil
}

// SubmitStagedInput opens only this attempt's number, then claims the external boundary before its identity probe.
func (s *State) SubmitStagedInput(ctx context.Context, binding store.StageBinding, generation uint64, in *brokerv1.StagingInput) (*brokerv1.StagingResult, error) {
	if !s.SealedStagingSupported() {
		return nil, refuse(grant.RefusalStagingUnsupported, "")
	}
	hash, err := grant.StagingHash(grant.StagingAction{Input: &grant.StagingInput{Try: in.TryId, Config: in.Config, Number: in.Number, Sealed: in.Sealed}})
	if err != nil {
		return nil, refuse(grant.RefusalBindingMismatch, "")
	}
	var out store.StageOutcome
	var receipt store.InputReceipt
	var left uint32
	var found bool
	err = s.st.Update(func(tx *store.Tx) error {
		var err error
		out, receipt, left, found, err = tx.StageInputReceipt(binding, generation, in.TryId, hash)
		return err
	})
	if err != nil || found {
		return s.inputResult(ctx, binding, generation, in, out, receipt, left, grant.OpStagingStage, err)
	}
	rec, err := s.inputRecord(binding, in)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	n, exists := s.stagedNumbers[binding.Session]
	usable := exists && n.try == in.TryId && n.generation == generation && !n.ended(s.now()) && bytes.Equal(n.number, in.Number) && slices.Equal(n.destination, s.Destination(rec))
	s.mu.Unlock()
	if !usable {
		return nil, refuse(brokerlocal.CodeEntryEnded, "")
	}
	plain, err := hpke.OpenEntry(s.sealing, in.Number, s.workspace, s.broker, rec.ID, binding.Slot, n.destination, in.Sealed)
	if err != nil {
		return nil, refuse(brokerlocal.CodeSealMismatch, "")
	}
	defer clear(plain)
	if len(plain) == 0 || !utf8.Valid(plain) || bytes.ContainsAny(plain, "\x00\r\n") {
		return nil, refuse("input_invalid", "")
	}
	consumer, err := s.SignInConsumer(SourceTunnel, "")
	if err != nil || !consumer.Known() {
		return nil, refuse("access_ended", "")
	}
	var claimed bool
	err = s.st.Update(func(tx *store.Tx) error {
		out, receipt, claimed, err = tx.ClaimStageInput(binding, generation, in.TryId, hash)
		return err
	})
	if err != nil || !claimed {
		return s.inputResult(ctx, binding, generation, in, out, receipt, left, grant.OpStagingStage, err)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, err = s.StageCredential(probeCtx, binding, generation, Commit{Connection: rec.ID, Slot: binding.Slot, Kind: store.KindToken, Secret: plain, Variant: "bot_token", Consumer: consumer, Consent: &store.Consent{Consumer: consumer, Generation: generation}, Destination: n.destination}, []string{string(plain)})
	if err == nil {
		return s.StagingResult(ctx, binding, generation, grant.OpStagingStage)
	}
	if errors.Is(err, ErrOtherConsumer) {
		_, endErr := s.EndStaging(ctx, binding, generation, "access_ended")
		if endErr != nil {
			return nil, endErr
		}
		return s.StagingResult(ctx, binding, generation, grant.OpStagingStage)
	}
	failure, ok := errors.AsType[*ProbeFailure](err)
	if !ok && Code(err) == brokerlocal.CodeAccountProbeFailed {
		failure, ok = &ProbeFailure{Code: "probe_failed", Class: "rejected", Sent: true}, true
	}
	if !ok {
		return nil, err
	}
	err = s.st.Update(func(tx *store.Tx) error {
		out, left, err = tx.FinishStageInput(binding, generation, in.TryId, failure.Code, failure.Class, failure.Sent)
		return err
	})
	receipt.Code, receipt.Class = failure.Code, failure.Class
	return s.inputResult(ctx, binding, generation, in, out, receipt, left, grant.OpStagingStage, err)
}

func inputTarget(binding store.StageBinding, in *brokerv1.StagingInput, left uint32) *brokerv1.StagingInputResult {
	return &brokerv1.StagingInputResult{Method: "sealed", TryId: in.TryId, Config: maps.Clone(in.Config), TriesLeft: left, Authorization: "bot_token"}
}

func (s *State) inputResult(ctx context.Context, binding store.StageBinding, generation uint64, in *brokerv1.StagingInput, out store.StageOutcome, receipt store.InputReceipt, left uint32, op string, err error) (*brokerv1.StagingResult, error) {
	if err != nil {
		return nil, err
	}
	result, err := s.StagingResult(ctx, binding, generation, op)
	if err != nil || result.Status != "begun" || out.Status != "begun" {
		return result, err
	}
	result.Status, result.Code, result.FailureClass = "retry", receipt.Code, receipt.Class
	result.Input = inputTarget(binding, in, left)
	return result, nil
}
