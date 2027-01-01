package grant

import (
	"crypto/sha256"
	"slices"

	"viakelso.com/kelso/pkg/grant/dcbor"
)

const (
	StagingProtocol       uint32 = 1
	SealedStagingProtocol uint32 = 1
	OpStagingBegin               = "staging.begin"
	OpStagingStage               = "staging.stage"
	OpStagingActivate            = "staging.activate"
	OpStagingDrop                = "staging.drop"
)

// IsStaging names only the orders of staging_v1. Unknown orders are never treated as another action.
func IsStaging(op string) bool {
	return slices.Contains([]string{OpStagingBegin, OpStagingStage, OpStagingActivate, OpStagingDrop}, op)
}

// StagingAction contains the complete immutable begin binding on every order. State and Code are callback inputs only.
type StagingAction struct {
	Op            string        `cbor:"op"`
	Session       string        `cbor:"session"`
	Generation    uint64        `cbor:"generation"`
	Connection    string        `cbor:"connection"`
	Slot          string        `cbor:"slot"`
	Owner         string        `cbor:"owner"`
	Reconnect     string        `cbor:"reconnect,omitempty"`
	Authorization string        `cbor:"authorization,omitempty"`
	Scopes        []string      `cbor:"scopes,omitempty"`
	Issuer        string        `cbor:"issuer,omitempty"`
	State         string        `cbor:"state,omitempty"`
	Code          string        `cbor:"code,omitempty"`
	Input         *StagingInput `cbor:"input,omitempty"`
}

// StagingInput binds one preparation or sealed submission, separately from the fixed session binding.
type StagingInput struct {
	Try    string            `cbor:"try"`
	Config map[string]string `cbor:"config,omitempty"`
	Number []byte            `cbor:"number,omitempty"`
	Sealed []byte            `cbor:"sealed,omitempty"`
}

// StagingHash binds the order and all effect-bearing fields. Callback values are hashed, never returned as diagnostics.
func StagingHash(a StagingAction) ([]byte, error) {
	domain := "kelso.staging.v1"
	if a.Input != nil {
		input := *a.Input
		if len(input.Sealed) != 0 {
			hash := sha256.Sum256(input.Sealed)
			input.Sealed = hash[:]
		}
		a.Input = &input
		domain = "kelso.staging.sealed.v1"
	}
	state, code := sha256.Sum256([]byte(a.State)), sha256.Sum256([]byte(a.Code))
	a.State, a.Code = "", ""
	encoded, err := dcbor.Marshal(struct {
		Domain string        `cbor:"domain"`
		Action StagingAction `cbor:"action"`
		State  []byte        `cbor:"state"`
		Code   []byte        `cbor:"code"`
	}{domain, a, state[:], code[:]})
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(encoded)
	return hash[:], nil
}
