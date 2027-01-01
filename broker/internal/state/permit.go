package state

import (
	"context"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// ProviderRule refuses a request that a rule of the service keeps off way (manifest.Forbids), with the rule as its reason.
func ProviderRule(m manifest.Manifest, use, way string, now time.Time) error {
	if r := m.Forbids(use, way, now); r != nil {
		return refuse(grant.RefusalProviderRule, r.Says())
	}
	return nil
}

// Permit refuses the use of a slot's credential that none of those it is for may make of it (docs/design/40 Where it is
// decided). Whom names them as the gateway signed them (grant.Action.Consumer): several only where one request serves several
// sources, nobody when it isn't known. The refusal's reason is an appuse.Reason.
func (s *State) Permit(c store.Credential, whom []string, use appuse.Use) error {
	if s.st.ManagingApp() != "" && c.Kind == store.KindToken && c.Variant == "token" && c.Generation != 0 {
		rec, ok, err := s.Record(c.Connection)
		if err != nil {
			return err
		}
		if ok && (rec.Connector == "mattermost" || rec.Connector == "gitlab") {
			if _, err := s.inputAdmission(rec); err != nil {
				return err
			}
		}
	}
	if len(whom) == 0 {
		whom = []string{""}
	}
	var why appuse.Reason
	var failed error
	for _, signed := range whom {
		switch r, err := s.MayUse(c, signed, use); {
		case err != nil:
			failed = err // another of them may be permitted all the same
		case r == appuse.Permitted:
			return nil
		default:
			why = r
		}
	}
	if failed != nil {
		return failed
	}
	return refuse(grant.RefusalUseNotPermitted, string(why))
}

// PermitSlot is Permit where the credential itself isn't needed: for a request that carries none, and for content that came
// before. What it needs of the credential is kept until that is replaced, because it is asked for every streamed event. An
// empty slot refuses only whom a withdrawal is for: deleting the credential doesn't end one.
func (s *State) PermitSlot(ctx context.Context, con, slot string, whom []string, use appuse.Use) error {
	c, err := s.slotCredential(ctx, con, slot)
	if err != nil {
		return err
	}
	return s.Permit(c, whom, use)
}

// slotCredential is the credential of a slot without its secret, one that only names the slot if it has none.
func (s *State) slotCredential(ctx context.Context, con, slot string) (store.Credential, error) {
	var fp [32]byte
	var ok bool
	if err := s.st.View(func(tx *store.Tx) error {
		m, there, err := tx.CredentialMeta(con, slot)
		fp, ok = m.Fingerprint, there
		return err
	}); err != nil {
		return store.Credential{}, refuse(grant.RefusalStoreUnavailable, "")
	}
	if !ok {
		return store.Credential{Connection: con, Slot: slot}, nil
	}
	key := con + "\x00" + slot
	s.useMu.Lock()
	c, kept := s.uses[key]
	s.useMu.Unlock()
	if !kept || c.Fingerprint != fp {
		var err error
		if c, err = s.st.Credential(ctx, con, slot); err != nil {
			return store.Credential{}, refuse(grant.RefusalStoreUnavailable, "")
		}
		c.Secret.Clear()
		c.Secret = store.Secret{}
		s.useMu.Lock()
		s.uses[key] = c
		s.useMu.Unlock()
	}
	return c, nil
}
