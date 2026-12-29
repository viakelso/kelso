package httpapi

import (
	"context"
	"encoding/base64"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// The recovery key (ADR-0045): the web admin generates the pair in the browser, hands the private key to the owner
// and sends only the public half, once. The gateway keeps it as recovery.pub in its state directory; keys export
// seals the keyring to it. Replacing a set key is a host command, never this API.

// RecoveryKeys keeps the recovery key's public half.
type RecoveryKeys interface {
	// Status says whether a recovery key is set.
	Status(ctx context.Context) (core.RecoveryKey, error)
	// Set stores the public half when none is set (conflict otherwise) and records recovery_key.set for by.
	Set(ctx context.Context, by core.Principal, pub []byte) (core.RecoveryKey, error)
}

// ownerOnly refuses anyone but the workspace's owner: the recovery key opens the whole keyring.
func ownerOnly(p core.Principal) error {
	if p.Kind != ids.KindUser || !slices.Contains(p.Roles, "owner") {
		return kelso.New(problem.InsufficientScope, "the workspace owner")
	}
	return nil
}

func genRecoveryKey(k core.RecoveryKey) gen.RecoveryKey {
	out := gen.RecoveryKey{Set: k.Set}
	if k.Set {
		out.Fingerprint = &k.Fingerprint
		t := k.SetAt.UTC()
		out.SetAt = &t
	}
	return out
}

// GetRecoveryKey says whether the gateway has a recovery key.
func (s *Server) GetRecoveryKey(ctx context.Context, _ gen.GetRecoveryKeyRequestObject) (gen.GetRecoveryKeyResponseObject, error) {
	if s.cfg.Recovery == nil {
		return nil, unavailable("recovery key")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := ownerOnly(p); err != nil {
		return nil, err
	}
	k, err := s.cfg.Recovery.Status(ctx)
	if err != nil {
		return nil, err
	}
	return gen.GetRecoveryKey200JSONResponse(genRecoveryKey(k)), nil
}

// SetRecoveryKey stores the recovery key's public half once (step-up).
func (s *Server) SetRecoveryKey(ctx context.Context, req gen.SetRecoveryKeyRequestObject) (gen.SetRecoveryKeyResponseObject, error) {
	if s.cfg.Recovery == nil {
		return nil, unavailable("recovery key")
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := ownerOnly(p); err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	pub, err := base64.RawURLEncoding.DecodeString(b.PublicKey)
	if err != nil || len(pub) != 32 {
		return nil, kelso.New(problem.InvalidInput, "public_key")
	}
	if err := s.verifyStepUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	k, err := s.cfg.Recovery.Set(ctx, p, pub)
	if err != nil {
		return nil, err
	}
	return gen.SetRecoveryKey200JSONResponse(genRecoveryKey(k)), nil
}
