package approvals

import (
	"context"
	"crypto/subtle"
	"fmt"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
)

// The defaults of the confirmation hooks: a statement's challenge comes from Config.Confirmer and a decision's evidence
// goes through Config.Verifier. Without them the service uses the passkey path below, with the challenge stored in
// confirm_challenges. The confirmation service replaces both.

// confirmer returns the configured Confirmer or the passkey default.
func (s *Service) confirmer() core.Confirmer {
	if s.cfg.Confirmer != nil {
		return s.cfg.Confirmer
	}
	return passkeyConfirmer{s}
}

// Confirmer returns the Confirmer the service uses: the configured one, or the passkey default. The gateway's other
// users of the confirmation method (the upstream relying party) share it.
func (s *Service) Confirmer() core.Confirmer { return s.confirmer() }

// verifier returns the configured EvidenceVerifier or the passkey default.
func (s *Service) verifier() core.EvidenceVerifier {
	if s.cfg.Verifier != nil {
		return s.cfg.Verifier
	}
	return passkeyVerifier{s}
}

// passkeyConfirmer is the passkey approval challenge as a Confirmer: the WebAuthn challenge is the bound value itself
// (evidence.Challenge of the statement, which binds the statement), for the user and principal that asked, single
// use, and valid for StatementLifetime (the statement's own exp, checked when it is consumed, may be earlier).
type passkeyConfirmer struct{ s *Service }

// Create implements core.Confirmer for the approval purpose.
func (c passkeyConfirmer) Create(ctx context.Context, p core.Principal, purpose core.ConfirmPurpose, reference string, bound []byte, expires time.Time) (core.ConfirmChallenge, error) {
	if purpose != core.ConfirmApproval || len(bound) == 0 {
		return core.ConfirmChallenge{}, internal("confirm", fmt.Errorf("purpose %q is not a passkey approval", purpose))
	}
	now := c.s.now()
	if !expires.After(now) {
		return core.ConfirmChallenge{}, internal("confirm", fmt.Errorf("challenge expiry %v is not after now", expires))
	}
	user, principal := string(p.Root()), string(p.ID)
	out := core.ConfirmChallenge{ID: core.ConfirmChallengeID(ids.New(ids.PrefixConfirmChallenge)), Purpose: purpose,
		Reference: reference, Method: core.ConfirmPasskey, Bound: bound, ExpiresAt: expires}
	err := c.s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		_, err := q.ConfirmCreate(ctx, store.ConfirmCreateParams{
			WorkspaceID: string(p.Workspace), ID: string(out.ID), Purpose: string(purpose), Reference: reference,
			Method: string(core.ConfirmPasskey), Challenge: bound, UserID: &user, PrincipalID: &principal,
			BoundHash: bound, ExpiresAt: out.ExpiresAt, Now: now,
		})
		if err != nil {
			return internal("insert challenge", err)
		}
		return nil
	})
	return out, err
}

// Prepare implements core.Confirmer: a passkey approval asks nothing but its challenge.
func (passkeyConfirmer) Prepare(ctx context.Context, _ core.Principal, _ core.ConfirmChallengeID, _ core.ConfirmPurpose) context.Context {
	return ctx
}

// Spend implements core.Confirmer: the challenge is spent in q's transaction, and must have been created for p
// (same user and principal) over the same bound value, in the passkey method; otherwise the caller's transaction
// must roll back.
func (c passkeyConfirmer) Spend(ctx context.Context, q *store.Queries, p core.Principal, id core.ConfirmChallengeID, purpose core.ConfirmPurpose, bound []byte) ([]core.ConfirmEvidence, error) {
	if ids.Check(ids.PrefixConfirmChallenge, string(id)) != nil {
		return nil, kelso.New(problem.NotFound, "challenge")
	}
	ch, err := q.ConfirmSpend(ctx, store.ConfirmSpendParams{Now: c.s.now(), WorkspaceID: string(p.Workspace), ID: string(id),
		Purpose: string(purpose), Method: string(core.ConfirmPasskey)})
	if store.IsNotFound(err) {
		return nil, kelso.New(problem.NotFound, "challenge")
	}
	if err != nil {
		return nil, internal("spend challenge", err)
	}
	if subtle.ConstantTimeCompare(ch.BoundHash, bound) != 1 || ch.UserID == nil || *ch.UserID != string(p.Root()) ||
		ch.PrincipalID == nil || *ch.PrincipalID != string(p.ID) {
		return nil, errBadEvidence()
	}
	return []core.ConfirmEvidence{{Kind: evidence.KindWebAuthn, User: core.UserID(p.Root()), At: ch.CreatedAt}}, nil
}

// Method implements core.Confirmer: passkeys only.
func (passkeyConfirmer) Method(context.Context, core.WorkspaceID) (core.ConfirmMethod, error) {
	return core.ConfirmPasskey, nil
}

// MethodFor implements core.Confirmer: passkeys only.
func (passkeyConfirmer) MethodFor(context.Context, core.WorkspaceID, core.UserID) (core.ConfirmMethod, error) {
	return core.ConfirmPasskey, nil
}

// Accepts implements core.Confirmer: passkeys only.
func (passkeyConfirmer) Accepts(_ context.Context, _ core.WorkspaceID, _ core.UserID, m core.ConfirmMethod) error {
	if m != core.ConfirmPasskey {
		return kelso.New(problem.ConfirmationMethodMismatch, "")
	}
	return nil
}

// Required implements core.Confirmer: one WebAuthn evidence.
func (passkeyConfirmer) Required(context.Context, core.Principal, core.ConfirmPurpose, string) ([]evidence.Kind, error) {
	return []evidence.Kind{evidence.KindWebAuthn}, nil
}

// Eligible implements core.Confirmer: whoever may decide may confirm.
func (passkeyConfirmer) Eligible(context.Context, core.WorkspaceID, core.UserID, core.ConfirmPurpose, string) (bool, core.PendingReason, error) {
	return true, "", nil
}

// passkeyVerifier is the passkey evidence check as an EvidenceVerifier: each WebAuthn evidence over st, by a passkey of
// the decider (through the passkey directory when configured), naming the decider; an upstream evidence is refused,
// since only the confirmation service verifies it; and the set must hold exactly the kinds Confirmer.Required names.
type passkeyVerifier struct{ s *Service }

// Verify implements core.EvidenceVerifier.
func (v passkeyVerifier) Verify(ctx context.Context, p core.Principal, st []byte, challenge []byte, set evidence.DecisionEvidence) ([]core.ConfirmEvidence, error) {
	if len(set) == 0 || len(st) == 0 || subtle.ConstantTimeCompare(challenge, evidence.Challenge(st)) != 1 {
		return nil, errBadEvidence()
	}
	need, err := v.s.confirmer().Required(ctx, p, core.ConfirmApproval, "")
	if err != nil {
		return nil, err
	}
	seen := map[evidence.Kind]bool{}
	var out []core.ConfirmEvidence
	for _, item := range set {
		k := item.Kind()
		if k == "" || seen[k] {
			return nil, errBadEvidence()
		}
		seen[k] = true
		switch k {
		case evidence.KindWebAuthn:
			if subtle.ConstantTimeCompare(item.WebAuthn.ST, st) != 1 {
				return nil, errBadEvidence()
			}
			if err := v.s.verifyWebAuthn(ctx, p, *item.WebAuthn); err != nil {
				return nil, err
			}
			out = append(out, core.ConfirmEvidence{Kind: k, User: core.UserID(p.Root()), Credential: item.WebAuthn.Cred,
				At: v.s.now()})
		default:
			return nil, kelso.New(problem.ConfirmationMethodMismatch, "upstream confirmations are not enabled")
		}
	}
	if len(need) != len(seen) {
		return nil, errBadEvidence()
	}
	for _, k := range need {
		if !seen[k] {
			return nil, errBadEvidence()
		}
	}
	return out, nil
}

// verifyWebAuthn checks one WebAuthn evidence: a live passkey of p's user that reaches the workspace, a valid
// assertion over the statement's challenge, and the evidence naming that user (outside the signature).
func (s *Service) verifyWebAuthn(ctx context.Context, p core.Principal, ev evidence.Evidence) error {
	key, err := s.EvidenceKey(ctx, p.Workspace, ev.Cred)
	if err != nil {
		return err
	}
	return checkWebAuthn(p, ev, key)
}

// EvidenceKey is the live passkey of a credential that reaches wsp; any other is no evidence. It asks the identity side,
// so a decision made in a transaction (DecideUpstream) gets it from its caller.
func (s *Service) EvidenceKey(ctx context.Context, wsp core.WorkspaceID, cred []byte) (core.PasskeyKey, error) {
	key, err := s.passkey(ctx, wsp, cred)
	if kelso.CodeOf(err) == problem.NotFound {
		return key, errBadEvidence()
	}
	return key, err
}

// checkWebAuthn is verifyWebAuthn with the evidence's passkey at hand.
func checkWebAuthn(p core.Principal, ev evidence.Evidence, key core.PasskeyKey) error {
	if key.Removed || key.User != core.UserID(p.Root()) {
		return errBadEvidence()
	}
	v, err := evidence.VerifyAssertion(ev, evidence.Key{
		CredentialID: ev.Cred, COSEKey: key.COSEKey, Alg: key.Alg, RPID: key.RPID, Origin: key.Origin,
	})
	if err != nil {
		return errBadEvidence()
	}
	if subtle.ConstantTimeCompare([]byte(v.Who), []byte(key.User)) != 1 {
		return errBadEvidence()
	}
	return nil
}

var (
	_ core.Confirmer        = passkeyConfirmer{}
	_ core.EvidenceVerifier = passkeyVerifier{}
)
