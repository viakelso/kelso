// Package stagingwire binds the staging_v1 protobuf body to the signed credential action.
package stagingwire

import (
	"crypto/sha256"
	"errors"
	"strings"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
)

var ErrBindingMismatch = errors.New("staging: binding_mismatch")

var ErrInvalid = errors.New("staging: invalid request")

// Fields refuses unknown fields and fields belonging to another kind of credential action.
// The result contains only the original binding and this callback; no provider identity is request-selected.
func Fields(a *brokerv1.CredentialAction) (grant.StagingAction, error) {
	if a == nil || !grant.IsStaging(a.GetOp()) || a.GetStaging() == nil || a.GetStagingBegin() == nil || len(a.ProtoReflect().GetUnknown()) != 0 {
		return grant.StagingAction{}, ErrInvalid
	}
	ref, begin := a.GetStaging(), a.GetStagingBegin()
	if len(ref.ProtoReflect().GetUnknown()) != 0 || len(begin.ProtoReflect().GetUnknown()) != 0 {
		return grant.StagingAction{}, ErrInvalid
	}
	slot := a.GetSlot()
	if slot == "" {
		slot = brokerlocal.SlotDefault
	}
	if a.GetGeneration() != 0 || a.GetChangeId() != "" || a.GetVariant() != "" || slot != ref.GetSlot() || !brokerlocal.ValidConnectionID(ref.GetConnection()) || !brokerlocal.ValidSlot(ref.GetSlot()) || !id(ref.GetSession(), "cse_") || !id(begin.GetOwner(), "usr_") || begin.GetReconnect() != "" && !brokerlocal.ValidConnectionID(begin.GetReconnect()) || len(begin.GetAuthorization()) > 128 || len(a.GetScopes()) > 64 {
		return grant.StagingAction{}, ErrInvalid
	}
	if a.GetOp() == grant.OpStagingBegin && ref.GetGeneration() != 0 || a.GetOp() != grant.OpStagingBegin && a.GetOp() != grant.OpStagingDrop && ref.GetGeneration() == 0 {
		return grant.StagingAction{}, ErrInvalid
	}
	if a.GetOp() != grant.OpStagingStage && (a.GetOauthState() != "" || a.GetOauthCode() != "" || a.GetOauthIss() != "") {
		return grant.StagingAction{}, ErrInvalid
	}
	if a.GetStagingInput() == nil && a.GetOp() == grant.OpStagingStage && (a.GetOauthState() == "" || len(a.GetOauthState()) > 512 || a.GetOauthCode() == "" || len(a.GetOauthCode()) > 4096 || len(a.GetOauthIss()) > 2048) {
		return grant.StagingAction{}, ErrInvalid
	}
	var input *grant.StagingInput
	if in := a.GetStagingInput(); in != nil {
		if len(in.ProtoReflect().GetUnknown()) != 0 || a.GetOp() != grant.OpStagingBegin && a.GetOp() != grant.OpStagingStage || a.GetOauthState() != "" || a.GetOauthCode() != "" || a.GetOauthIss() != "" || len(in.TryId) == 0 || len(in.TryId) > 128 || strings.ContainsFunc(in.TryId, func(r rune) bool { return r < 32 || r > 126 }) || len(in.Config) > 32 {
			return grant.StagingAction{}, ErrInvalid
		}
		for key, value := range in.Config {
			if key == "" || len(key) > 128 || len(value) > 2048 || strings.ContainsRune(key+value, 0) {
				return grant.StagingAction{}, ErrInvalid
			}
		}
		if a.GetOp() == grant.OpStagingBegin && (len(in.Number) != 0 || len(in.Sealed) != 0) || a.GetOp() == grant.OpStagingStage && (len(in.Number) != hpke.NumberSize || len(in.Sealed) < hpke.Overhead || len(in.Sealed) > hpke.MaxPlaintext+hpke.Overhead) {
			return grant.StagingAction{}, ErrInvalid
		}
		input = &grant.StagingInput{Try: in.TryId, Config: in.Config, Number: in.Number, Sealed: in.Sealed}
	}
	for _, scope := range a.GetScopes() {
		if scope == "" || len(scope) > 256 || strings.ContainsRune(scope, 0) {
			return grant.StagingAction{}, ErrInvalid
		}
	}
	return grant.StagingAction{Op: a.GetOp(), Session: ref.GetSession(), Generation: ref.GetGeneration(), Connection: ref.GetConnection(), Slot: ref.GetSlot(), Owner: begin.GetOwner(), Reconnect: begin.GetReconnect(), Authorization: begin.GetAuthorization(), Scopes: a.GetScopes(), Issuer: a.GetOauthIss(), State: a.GetOauthState(), Code: a.GetOauthCode(), Input: input}, nil
}

// Hash is used by both the gateway signer and the broker verifier.
func Hash(a *brokerv1.CredentialAction) ([]byte, error) {
	fields, err := Fields(a)
	if err != nil {
		return nil, err
	}
	return grant.StagingHash(fields)
}

func id(value, prefix string) bool {
	return len(value) > len(prefix) && len(value) <= 128 && strings.HasPrefix(value, prefix) && !strings.ContainsRune(value, 0)
}

// Match checks both the signed digest and the fields shared with the enclosing grant.
func Match(g grant.Grant, a *brokerv1.CredentialAction) (grant.StagingAction, error) {
	fields, err := Fields(a)
	if err != nil {
		return fields, err
	}
	hash, err := grant.StagingHash(fields)
	if err != nil {
		return fields, ErrInvalid
	}
	if g.Act.K != grant.ActionCredential || g.Act.Op != fields.Op || g.Con != fields.Connection || g.Act.Slot != fields.Slot || g.Act.Gen != fields.Generation || g.Chain.Root != fields.Owner || !grant.EqualHash(hash, g.Act.StagingHash) {
		return fields, ErrBindingMismatch
	}
	if fields.Op == grant.OpStagingStage && fields.Input == nil {
		sh := sha256.Sum256([]byte(fields.State))
		if !grant.EqualHash(sh[:], g.Act.SH) {
			return fields, ErrBindingMismatch
		}
	} else if g.Act.SH != nil {
		return fields, ErrBindingMismatch
	}
	return fields, nil
}
