package authn

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// StepUpHeader is the request header that carries a step-up assertion: base64url(JSON StepUpAssertion).
const StepUpHeader = "Kelso-Step-Up"

const maxStepUpHeader = 16 << 10

// ParseStepUpHeader decodes the Kelso-Step-Up header. It checks shape and sizes only; VerifyStepUp checks the
// content. Any malformed header is step_up_required, so the client asks for a new step-up.
func ParseStepUpHeader(h string) (core.StepUpAssertion, error) {
	bad := kelso.New(problem.StepUpRequired, "malformed Kelso-Step-Up header")
	if h == "" || len(h) > maxStepUpHeader {
		return core.StepUpAssertion{}, bad
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(h), "="))
	if err != nil {
		return core.StepUpAssertion{}, bad
	}
	// The wire form uses base64url strings for the byte fields (StepUpAssertion in the OpenAPI document).
	var j struct {
		ChallengeID       string `json:"challenge_id"`
		CredentialID      string `json:"credential_id"`
		AuthenticatorData string `json:"authenticator_data"`
		ClientDataJSON    string `json:"client_data_json"`
		Signature         string `json:"signature"`
		Method            string `json:"method"`
	}
	if err := json.Unmarshal(raw, &j); err != nil || ids.Check(ids.PrefixConfirmChallenge, j.ChallengeID) != nil {
		return core.StepUpAssertion{}, bad
	}
	a := core.StepUpAssertion{ChallengeID: j.ChallengeID}
	switch j.Method {
	case string(core.ConfirmUpstream):
		// StepUpUpstreamAssertion: a challenge the upstream callback confirmed (ADR-0027 §2.6), nothing else.
		if j.CredentialID != "" || j.AuthenticatorData != "" || j.ClientDataJSON != "" || j.Signature != "" {
			return core.StepUpAssertion{}, bad
		}
		a.Method = j.Method
		return a, nil
	case "", string(core.ConfirmPasskey):
	default:
		return core.StepUpAssertion{}, bad
	}
	for _, f := range []struct {
		dst *[]byte
		src string
	}{{&a.CredentialID, j.CredentialID}, {&a.AuthenticatorData, j.AuthenticatorData}, {&a.ClientDataJSON, j.ClientDataJSON}, {&a.Signature, j.Signature}} {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(f.src, "="))
		if err != nil || len(b) == 0 {
			return core.StepUpAssertion{}, bad
		}
		*f.dst = b
	}
	return a, nil
}

// EncodeStepUpHeader is the inverse of ParseStepUpHeader (for clients and tests).
func EncodeStepUpHeader(a core.StepUpAssertion) string {
	e := base64.RawURLEncoding.EncodeToString
	if a.Method == string(core.ConfirmUpstream) {
		b, _ := json.Marshal(map[string]string{"challenge_id": a.ChallengeID, "method": a.Method})
		return e(b)
	}
	b, _ := json.Marshal(map[string]string{
		"challenge_id": a.ChallengeID, "credential_id": e(a.CredentialID), "authenticator_data": e(a.AuthenticatorData),
		"client_data_json": e(a.ClientDataJSON), "signature": e(a.Signature),
	})
	return e(b)
}
