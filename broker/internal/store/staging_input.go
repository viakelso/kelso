package store

import (
	"bytes"
	"crypto/sha256"
	"slices"
)

// InputTries bounds probes in a typed-secret attempt, including an uncertain send after a crash.
const InputTries = 5

// InputReceipt contains no secret or account metadata. It lives only with the pending attempt.
type InputReceipt struct {
	Try        string `cbor:"try"`
	Hash       []byte `cbor:"hash,omitempty"`
	Code       string `cbor:"code,omitempty"`
	Class      string `cbor:"class,omitempty"`
	Claimed    bool   `cbor:"claimed,omitempty"`
	ConfigHash []byte `cbor:"config_hash,omitempty"`
	Part       string `cbor:"part,omitempty"`
}

type stageInput struct {
	Current    string         `cbor:"current"`
	Uncharged  *InputReceipt  `cbor:"uncharged,omitempty"`
	Receipts   []InputReceipt `cbor:"receipts,omitempty"`
	ConfigHash []byte         `cbor:"config_hash,omitempty"`
}

func (p *stageInput) triesLeft() uint32 {
	left := uint32(InputTries)
	for range p.Receipts {
		if left == 0 {
			return 0
		}
		left--
	}
	return left
}

// PrepareStageInput retains only the current unspent preparation and the five charged probe receipts.
// Telegram has no configuration; configurable methods must additionally bind their per-try configuration here.
func (t *Tx) PrepareStageInput(binding StageBinding, generation uint64, id string) (StageOutcome, InputReceipt, uint32, error) {
	return t.prepareStageInput(binding, generation, id, nil)
}

func (t *Tx) prepareStageInput(binding StageBinding, generation uint64, id string, preparation *StageInputPreparation) (StageOutcome, InputReceipt, uint32, error) {
	out, p, err := t.inputPending(binding, generation)
	if err != nil || out.Status != "begun" {
		return out, InputReceipt{}, 0, err
	}
	if p.Input == nil {
		p.Input = &stageInput{}
	}
	if id == "" || len(id) > 128 {
		return out, InputReceipt{}, 0, ErrInvalid
	}
	var configHash []byte
	if preparation != nil {
		configHash, err = inputConfigHash(preparation.Config)
		if err != nil {
			return out, InputReceipt{}, 0, err
		}
	}
	if p.Input.Current == id && !bytes.Equal(p.Input.ConfigHash, configHash) {
		return out, InputReceipt{}, 0, ErrStageBindingMismatch
	}
	for _, r := range p.Input.Receipts {
		if r.Try == id && !bytes.Equal(r.ConfigHash, configHash) {
			return out, InputReceipt{}, 0, ErrStageBindingMismatch
		}
	}
	for i, r := range p.Input.Receipts {
		if r.Claimed {
			r.Claimed, r.Code, r.Class = false, "submission_lost", "unavailable"
			p.Input.Receipts[i] = r
		}
	}
	left := p.Input.triesLeft()
	if left == 0 {
		out, err = t.EndStage(binding.Session, generation, "tries_exhausted")
		return out, InputReceipt{}, 0, err
	}
	if p.Input.Current == id && p.Input.Uncharged != nil {
		return out, *p.Input.Uncharged, left, t.putStagePending(p)
	}
	if i := slices.IndexFunc(p.Input.Receipts, func(r InputReceipt) bool { return r.Try == id }); i >= 0 {
		return out, p.Input.Receipts[i], left, t.putStagePending(p)
	}
	p.Input.Current = id
	p.Input.ConfigHash = slices.Clone(configHash)
	p.Input.Uncharged = nil
	if preparation != nil {
		if err := t.prepareStageCandidate(&p, *preparation); err != nil {
			return out, InputReceipt{}, 0, err
		}
	}
	return out, InputReceipt{Try: id}, left, t.putStagePending(p)
}

// ClaimStageInput commits before the probe. A duplicate cannot spend another try or send again.
func (t *Tx) ClaimStageInput(binding StageBinding, generation uint64, id string, hash []byte) (StageOutcome, InputReceipt, bool, error) {
	out, p, err := t.inputPending(binding, generation)
	if err != nil || out.Status != "begun" {
		return out, InputReceipt{}, false, err
	}
	if p.Input == nil || len(hash) != sha256.Size {
		return out, InputReceipt{}, false, ErrStageBindingMismatch
	}
	if p.Input.Current == id && p.Input.Uncharged != nil {
		if !bytes.Equal(p.Input.Uncharged.Hash, hash) {
			return out, InputReceipt{}, false, ErrStageBindingMismatch
		}
		return out, *p.Input.Uncharged, false, nil
	}
	for i, r := range p.Input.Receipts {
		if r.Try != id {
			continue
		}
		if !bytes.Equal(r.Hash, hash) {
			return out, InputReceipt{}, false, ErrStageBindingMismatch
		}
		if r.Claimed {
			r.Claimed, r.Code, r.Class = false, "submission_lost", "unavailable"
			p.Input.Receipts[i] = r
			err = t.putStagePending(p)
		}
		return out, r, false, err
	}
	if p.Input.Current != id || len(p.Input.Receipts) >= InputTries {
		return out, InputReceipt{}, false, ErrStageBindingMismatch
	}
	r := InputReceipt{Try: id, Hash: slices.Clone(hash), ConfigHash: slices.Clone(p.Input.ConfigHash), Claimed: true}
	p.Input.Receipts = append(p.Input.Receipts, r)
	p.Input.Current = ""
	p.Input.Uncharged = nil
	return out, r, true, t.putStagePending(p)
}

// FinishStageInput releases a reservation only when the adapter proved nothing could have been sent.
func (t *Tx) FinishStageInput(binding StageBinding, generation uint64, id, code, class string, sent bool) (StageOutcome, uint32, error) {
	return t.FinishStageInputPart(binding, generation, id, code, class, "", sent)
}

// FinishStageInputPart keeps the broker-defined reading/sending distinction with a retry receipt.
func (t *Tx) FinishStageInputPart(binding StageBinding, generation uint64, id, code, class, part string, sent bool) (StageOutcome, uint32, error) {
	out, p, err := t.inputPending(binding, generation)
	if err != nil || out.Status != "begun" {
		return out, 0, err
	}
	if p.Input == nil {
		return out, 0, ErrInvalid
	}
	i := slices.IndexFunc(p.Input.Receipts, func(r InputReceipt) bool { return r.Try == id })
	if i < 0 || !p.Input.Receipts[i].Claimed {
		return out, 0, ErrInvalid
	}
	if sent {
		p.Input.Receipts[i].Claimed = false
		p.Input.Receipts[i].Code, p.Input.Receipts[i].Class = code, class
		p.Input.Receipts[i].Part = part
	} else {
		r := p.Input.Receipts[i]
		r.Claimed, r.Code, r.Class = false, code, class
		r.Part = part
		p.Input.Uncharged = &r
		p.Input.Receipts = slices.Delete(p.Input.Receipts, i, i+1)
		p.Input.Current = id
	}
	left := p.Input.triesLeft()
	if left == 0 {
		out, err = t.EndStage(binding.Session, generation, "tries_exhausted")
		return out, 0, err
	}
	return out, left, t.putStagePending(p)
}

// StageInputReceipt reads an earlier submission before checking an in-memory number that may have ended.
func (t *Tx) StageInputReceipt(binding StageBinding, generation uint64, id string, hash []byte) (StageOutcome, InputReceipt, uint32, bool, error) {
	out, p, err := t.inputPending(binding, generation)
	if err != nil || out.Status != "begun" || p.Input == nil {
		return out, InputReceipt{}, 0, out.Status != "begun", err
	}
	left := p.Input.triesLeft()
	var receipt *InputReceipt
	if p.Input.Current == id && p.Input.Uncharged != nil {
		receipt = p.Input.Uncharged
	}
	for i := range p.Input.Receipts {
		if p.Input.Receipts[i].Try == id {
			receipt = &p.Input.Receipts[i]
		}
	}
	if receipt == nil {
		return out, InputReceipt{}, left, false, nil
	}
	if !bytes.Equal(receipt.Hash, hash) {
		return out, InputReceipt{}, left, false, ErrStageBindingMismatch
	}
	if receipt.Claimed {
		receipt.Claimed, receipt.Code, receipt.Class = false, "submission_lost", "unavailable"
		if left == 0 {
			out, err = t.EndStage(binding.Session, generation, "tries_exhausted")
			return out, *receipt, 0, true, err
		}
		err = t.putStagePending(p)
	}
	return out, *receipt, left, true, err
}

func (t *Tx) inputPending(binding StageBinding, generation uint64) (StageOutcome, stagePending, error) {
	out, err := t.checkedStageOutcome(binding, generation)
	if err != nil || out.Status != "begun" {
		return out, stagePending{}, err
	}
	p, ok, err := t.stagePending(binding.Session)
	if err != nil {
		return out, p, err
	}
	if !ok {
		return out, p, ErrCorrupt
	}
	if p.Input != nil && len(p.Input.Receipts) > InputTries {
		return out, p, ErrCorrupt
	}
	if p.Deadline <= t.s.now().UnixMilli() {
		out, err = t.EndStage(binding.Session, generation, "expired")
	}
	return out, p, err
}
