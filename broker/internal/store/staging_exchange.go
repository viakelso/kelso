package store

import "viakelso.com/kelso/pkg/brokerlocal"

// CredentialIdentity is private sign-in metadata. It is encrypted with the credential, never copied into retry outcomes.
type CredentialIdentity struct {
	ID               string               `cbor:"id"`
	Label            string               `cbor:"label"`
	Host             string               `cbor:"host"`
	Steady           *bool                `cbor:"steady,omitempty"`
	Earlier          string               `cbor:"earlier,omitempty"`
	ActsAs           string               `cbor:"acts_as,omitempty"`
	ActsAsFixed      bool                 `cbor:"acts_as_fixed,omitempty"`
	RequestedCeiling *brokerlocal.Ceiling `cbor:"requested_ceiling,omitempty"`
}

// StagingDetails is available to the staged OAuth handler, not ordinary credential reports.
type StagingDetails struct {
	Outcome     StageOutcome
	Account     StageAccount
	Deadline    int64
	SealedInput bool
}

func (t *Tx) StagingDetails(binding StageBinding, generation uint64) (StagingDetails, error) {
	out, err := t.checkedStageOutcome(binding, generation)
	if err != nil {
		return StagingDetails{}, err
	}
	details := StagingDetails{Outcome: out}
	p, ok, err := t.stagePending(binding.Session)
	if err != nil {
		return details, err
	}
	if ok {
		details.Account, details.Deadline = p.Account, p.Deadline
		details.SealedInput = p.Input != nil
	}
	return details, nil
}

// ClaimStageExchange records the uncertain external boundary before a one-use code is sent.
// A repeat without the in-memory exchange returns exchange_lost; it never sends the code again.
func (t *Tx) ClaimStageExchange(binding StageBinding, generation uint64) (StageOutcome, bool, error) {
	out, err := t.checkedStageOutcome(binding, generation)
	if err != nil {
		return out, false, err
	}
	if out.Status != "begun" {
		return out, false, nil
	}
	p, ok, err := t.stagePending(binding.Session)
	if err != nil {
		return out, false, err
	}
	if !ok {
		return out, false, ErrCorrupt
	}
	code := ""
	if p.Deadline <= t.s.now().UnixMilli() {
		code = "expired"
	} else if out.Code == "exchange_started" {
		code = "exchange_lost"
	}
	if code != "" {
		out, err = t.EndStage(binding.Session, generation, code)
		return out, false, err
	}
	out.Code = "exchange_started"
	return out, true, t.putStageOutcome(out)
}

// RepeatStage returns the original stage decision after its credential has gone; it does not restore metadata.
func (t *Tx) RepeatStage(binding StageBinding, generation uint64) (StageOutcome, error) {
	out, err := t.checkedStageOutcome(binding, generation)
	if err != nil {
		return out, err
	}
	if out.staged {
		out.Status = "staged"
		out.Code = ""
	}
	return out, nil
}
