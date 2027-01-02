package state

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"maps"
	"slices"
	"time"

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
	if m.Account == nil {
		return false
	}
	if m.ID == "mattermost" || m.ID == "gitlab" {
		if authorization == "" && len(m.Auth.Variants) != 0 {
			authorization = m.Auth.Variants[0].ID
		}
		return authorization == "token" && slices.ContainsFunc(m.Auth.Variants, func(v manifest.AuthVariant) bool { return v.ID == "token" && v.Kind == manifest.AuthBearer })
	}
	if m.ID == "mail" && m.IsMail() && m.Account.Probe.Mail {
		if authorization == "" {
			authorization = "password"
		}
		return authorization == "password" && slices.ContainsFunc(m.Auth.Variants, func(v manifest.AuthVariant) bool { return v.ID == authorization && v.Kind == manifest.AuthPassword })
	}
	if authorization == "" {
		authorization = "bot_token"
	}
	return m.ID == "telegram" && len(m.Config) == 0 && authorization == "bot_token" && slices.ContainsFunc(m.Auth.Variants, func(v manifest.AuthVariant) bool { return v.ID == authorization && v.Kind == manifest.AuthPath })
}

func (s *State) inputRecords(binding store.StageBinding, in *brokerv1.StagingInput) (brokerlocal.ConnectionRecord, brokerlocal.ConnectionRecord, error) {
	before, ok, err := s.Record(binding.Connection)
	if err != nil {
		return before, before, err
	}
	if !ok || before.Scope != brokerlocal.ScopePersonal || before.Owner != binding.Owner || before.Status != brokerlocal.StatusActive {
		return before, before, refuse("access_ended", "")
	}
	m, ok := s.ms.Get(before.Connector, before.Major)
	if !ok || !StagedInputAuthorization(m.Manifest, binding.Authorization) || binding.Slot != brokerlocal.SlotDefault || len(binding.Scopes) != 0 {
		return before, before, refuse(grant.RefusalStagingUnsupported, "")
	}
	candidate := before
	switch before.Connector {
	case "mail":
		candidate, err = s.mailInputRecord(before, m.Manifest, binding.Reconnect, in)
		if err != nil {
			return before, candidate, err
		}
	case "mattermost", "gitlab":
		candidate, err = s.serverInputRecord(before, m.Manifest, binding.Reconnect, in)
		if err != nil {
			return before, candidate, err
		}
	default:
		if len(in.Config) != 0 || len(before.Config) != 0 {
			return before, before, refuse("input_invalid", "")
		}
		if binding.Reconnect != "" {
			target, exists, err := s.Record(binding.Reconnect)
			if err != nil {
				return before, before, err
			}
			if !exists || target.Owner != binding.Owner || target.Scope != brokerlocal.ScopePersonal || target.Status != brokerlocal.StatusActive || !SameDestination(before, target) {
				return before, before, refuse("access_ended", "")
			}
		}
	}
	if err := s.RemoteCredentialAllowed(before.ID, binding.Slot); err != nil {
		return before, candidate, err
	}
	return before, candidate, nil
}

// PrepareStagedInput may replace an unspent try, but never changes its session generation or deadline.
func (s *State) PrepareStagedInput(ctx context.Context, binding store.StageBinding, in *brokerv1.StagingInput, validUntil time.Time) (*brokerv1.StagingResult, error) {
	if !s.SealedStagingSupported() {
		return nil, refuse(grant.RefusalStagingUnsupported, "")
	}
	// Validate the method before allocation so another sign-in method keeps its own deadline. Existing outcomes
	// still go through beginStaging, which checks the whole binding even after the original record is gone.
	if err := s.st.View(func(tx *store.Tx) error {
		if _, exists, err := tx.StageOutcome(binding.Session); err != nil || exists {
			return err
		}
		rec, exists, err := tx.Record(binding.Connection)
		if err != nil || !exists || rec.Owner != binding.Owner {
			return err
		}
		if m, ok := s.ms.Get(rec.Connector, rec.Major); ok && !StagedInputAuthorization(m.Manifest, binding.Authorization) {
			return refuse(grant.RefusalStagingUnsupported, "")
		}
		return nil
	}); err != nil {
		return nil, err
	}
	out, _, err := s.beginStaging(binding, InputSessionTTL, validUntil)
	if err != nil {
		return nil, err
	}
	if out.Status != "begun" {
		return s.StagingResult(ctx, binding, out.Generation, grant.OpStagingBegin)
	}
	before, rec, err := s.inputRecords(binding, in)
	if err != nil {
		return nil, err
	}
	admission, err := s.checkInput(ctx, rec)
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
		if admission != nil {
			if err := admission(); err != nil {
				return err
			}
		}
		if keys := inputKeys(rec.Connector); len(keys) != 0 {
			out, receipt, left, err = tx.PrepareStageInputConfig(binding, out.Generation, in.TryId, store.StageInputPreparation{Config: in.Config, Before: before, Candidate: rec, Keys: append(slices.Clone(keys), typedSender(rec.Connector, in.Config)...)})
		} else {
			out, receipt, left, err = tx.PrepareStageInput(binding, out.Generation, in.TryId)
		}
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
	result.Input = s.inputTarget(binding, in, left)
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
	_, rec, err := s.inputRecords(binding, in)
	if err != nil {
		return nil, err
	}
	proof, err := s.checkInput(ctx, rec)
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
	invalid := len(plain) == 0 || bytes.ContainsAny(plain, "\x00\r\n")
	if rec.Connector == "telegram" {
		invalid = !manifest.PathSecretOK(plain)
	} else if rec.Connector != "mail" {
		for _, b := range plain {
			invalid = invalid || b <= 0x20 || b == 0x7f
		}
	}
	if invalid {
		return nil, refuse("input_invalid", "")
	}
	consumer, err := s.SignInConsumer(SourceTunnel, "")
	if err != nil || !consumer.Known() {
		return nil, refuse("access_ended", "")
	}
	var claimed bool
	err = s.st.Update(func(tx *store.Tx) error {
		if len(inputKeys(rec.Connector)) != 0 {
			out, receipt, claimed, err = tx.ClaimStageInputConfig(binding, generation, in.TryId, hash, in.Config)
		} else {
			out, receipt, claimed, err = tx.ClaimStageInput(binding, generation, in.TryId, hash)
		}
		return err
	})
	if err != nil || !claimed {
		return s.inputResult(ctx, binding, generation, in, out, receipt, left, grant.OpStagingStage, err)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, err = s.stageCredential(probeCtx, binding, generation, Commit{Connection: rec.ID, Slot: binding.Slot, Kind: store.KindToken, Secret: plain, Variant: s.inputAuthorization(binding), Consumer: consumer, Consent: &store.Consent{Consumer: consumer, Generation: generation}, Destination: n.destination}, []string{string(plain)}, proof)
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
	if !ok && (Code(err) == "destination_not_admitted" || Code(err) == "server_changed" || Code(err) == grant.RefusalBindingMismatch) {
		failure, ok = &ProbeFailure{Code: Code(err), Class: "configuration", Sent: true}, true
	}
	if !ok {
		return nil, err
	}
	err = s.st.Update(func(tx *store.Tx) error {
		out, left, err = tx.FinishStageInputPart(binding, generation, in.TryId, failure.Code, failure.Class, failure.Part, failure.Sent)
		return err
	})
	receipt.Code, receipt.Class, receipt.Part = failure.Code, failure.Class, failure.Part
	return s.inputResult(ctx, binding, generation, in, out, receipt, left, grant.OpStagingStage, err)
}

func (s *State) inputAuthorization(binding store.StageBinding) string {
	if rec, ok, _ := s.Record(binding.Connection); ok {
		switch rec.Connector {
		case "mail":
			return "password"
		case "mattermost", "gitlab":
			return "token"
		}
	}
	return "bot_token"
}

func (s *State) inputTarget(binding store.StageBinding, in *brokerv1.StagingInput, left uint32) *brokerv1.StagingInputResult {
	out := &brokerv1.StagingInputResult{Method: "sealed", TryId: in.TryId, Config: maps.Clone(in.Config), TriesLeft: left, Authorization: s.inputAuthorization(binding)}
	rec, ok, _ := s.Record(binding.Connection)
	if ok && rec.Connector == "mail" {
		if m, ok := s.ms.Get(rec.Connector, rec.Major); ok {
			out.MailProvider = mailProvider(m.Manifest, in.Config)
		}
		out.SameAccountUnverified = binding.Reconnect != "" || rec.Account != ""
	}
	if ok && rec.Connector == "gitlab" {
		out.SameAccountUnverified = binding.Reconnect != "" || rec.Account != ""
	}
	return out
}

func (s *State) inputResult(ctx context.Context, binding store.StageBinding, generation uint64, in *brokerv1.StagingInput, out store.StageOutcome, receipt store.InputReceipt, left uint32, op string, err error) (*brokerv1.StagingResult, error) {
	if err != nil {
		return nil, err
	}
	result, err := s.StagingResult(ctx, binding, generation, op)
	if err != nil || result.Status != "begun" || out.Status != "begun" {
		return result, err
	}
	result.Status, result.Code, result.FailureClass, result.FailurePart = "retry", receipt.Code, receipt.Class, receipt.Part
	result.Input = s.inputTarget(binding, in, left)
	return result, nil
}
