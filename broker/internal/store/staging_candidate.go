package store

import (
	"bytes"
	"crypto/sha256"
	"maps"
	"slices"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant/dcbor"
)

// StageInputPreparation keeps a try's configuration private until activation. Before is the live record used
// to build Candidate. Keys names only form fields, preserving other settings on a canonical same-user connection;
// its owner, ceiling and other authority never come from Candidate.
type StageInputPreparation struct {
	Config    map[string]string
	Keys      []string
	Before    brokerlocal.ConnectionRecord
	Candidate brokerlocal.ConnectionRecord
}

type stageCandidate struct {
	Config map[string]string                   `cbor:"config"`
	Fence  map[string][]brokerlocal.FenceEntry `cbor:"fence"`
	Before []byte                              `cbor:"before"`
	Keys   []string                            `cbor:"keys"`
}

func inputConfigHash(config map[string]string) ([]byte, error) {
	b, err := dcbor.Marshal(config)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	return h[:], nil
}

func stageDestinationHash(rec brokerlocal.ConnectionRecord) ([]byte, error) {
	b, err := dcbor.Marshal(rec.Destination(nil))
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	return h[:], nil
}

func (t *Tx) prepareStageCandidate(p *stagePending, prepared StageInputPreparation) error {
	before, ok, err := t.Record(p.Binding.Connection)
	if err != nil {
		return err
	}
	if !ok || prepared.Before.ID != before.ID || prepared.Candidate.ID != before.ID || before.Connector != prepared.Candidate.Connector || before.Major != prepared.Candidate.Major {
		return ErrStageBindingMismatch
	}
	hash, err := stageDestinationHash(before)
	if err != nil {
		return err
	}
	expected, err := stageDestinationHash(prepared.Before)
	if err != nil {
		return err
	}
	if !bytes.Equal(hash, expected) {
		return ErrStageBindingMismatch
	}
	if len(prepared.Keys) == 0 {
		return ErrInvalid
	}
	p.Candidate = &stageCandidate{Config: maps.Clone(prepared.Candidate.Config), Keys: slices.Clone(prepared.Keys), Fence: prepared.Candidate.Fence, Before: hash}
	return nil
}

// PrepareStageInputConfig also binds the non-secret form and its private candidate to the prepared try.
func (t *Tx) PrepareStageInputConfig(binding StageBinding, generation uint64, id string, prepared StageInputPreparation) (StageOutcome, InputReceipt, uint32, error) {
	return t.prepareStageInput(binding, generation, id, &prepared)
}

// ClaimStageInputConfig refuses a form different from the one prepared, before recording a possible service request.
func (t *Tx) ClaimStageInputConfig(binding StageBinding, generation uint64, id string, hash []byte, config map[string]string) (StageOutcome, InputReceipt, bool, error) {
	out, p, err := t.inputPending(binding, generation)
	if err != nil || out.Status != "begun" {
		return out, InputReceipt{}, false, err
	}
	configHash, err := inputConfigHash(config)
	if err != nil {
		return out, InputReceipt{}, false, err
	}
	if p.Input == nil || !bytes.Equal(p.Input.ConfigHash, configHash) {
		return out, InputReceipt{}, false, ErrStageBindingMismatch
	}
	if _, err := t.StageRecord(binding, generation); err != nil {
		return out, InputReceipt{}, false, err
	}
	return t.ClaimStageInput(binding, generation, id, hash)
}

// StageRecord returns a private candidate after checking that its live starting point is still the same.
func (t *Tx) StageRecord(binding StageBinding, generation uint64) (brokerlocal.ConnectionRecord, error) {
	if _, err := t.checkedStageOutcome(binding, generation); err != nil {
		return brokerlocal.ConnectionRecord{}, err
	}
	p, ok, err := t.stagePending(binding.Session)
	if err != nil {
		return brokerlocal.ConnectionRecord{}, err
	}
	if !ok {
		return brokerlocal.ConnectionRecord{}, ErrRetired
	}
	rec, ok, err := t.Record(binding.Connection)
	if err != nil {
		return rec, err
	}
	if !ok || rec.Scope != brokerlocal.ScopePersonal || rec.Owner != binding.Owner || rec.Status != brokerlocal.StatusActive {
		return rec, ErrRetired
	}
	return candidateRecord(p, rec)
}

func candidateRecord(p stagePending, rec brokerlocal.ConnectionRecord) (brokerlocal.ConnectionRecord, error) {
	if p.Candidate == nil {
		return rec, nil
	}
	hash, err := stageDestinationHash(rec)
	if err != nil {
		return rec, err
	}
	if !bytes.Equal(hash, p.Candidate.Before) {
		return rec, ErrStageBindingMismatch
	}
	rec.Config, rec.Fence = maps.Clone(p.Candidate.Config), p.Candidate.Fence
	return rec, nil
}

func applyCandidate(p stagePending, rec brokerlocal.ConnectionRecord) brokerlocal.ConnectionRecord {
	if p.Candidate != nil {
		rec.Config = maps.Clone(rec.Config)
		if rec.Config == nil {
			rec.Config = map[string]string{}
		}
		for _, key := range p.Candidate.Keys {
			delete(rec.Config, key)
			if v, ok := p.Candidate.Config[key]; ok {
				rec.Config[key] = v
			}
		}
		rec.Fence = p.Candidate.Fence
	}
	return rec
}
