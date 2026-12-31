package state

import (
	"context"
	"errors"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

// ErrOtherConsumer refuses a sign-in for one consumer on a credential that a person agreed to for another. Its ChangeError's
// reason may be shown to whoever began the sign-in.
var ErrOtherConsumer = errors.New("state: the credential is another consumer's")

// SignInConsumer is for whom a sign-in begins, never by a request. A managed workspace's only consumer is the product that
// the host's list names for its managing app, whatever the gateway signed or an operator does. Elsewhere an operator on the
// broker's host acts for the workspace, and a sign-in through the gateway is for whom it signed (grant.Action.Consumer): of
// an app the host's list says which product it belongs to. The zero value isn't known, as from an older gateway, and such a
// sign-in records no consent. Nor does one of store.Unlisted.
func (s *State) SignInConsumer(source, signed string) (store.Consumer, error) {
	managed := s.st.TakesOrders()
	switch {
	case managed:
	case source == SourceLocal, signed == grant.ConsumerKelso, signed == grant.ConsumerPrograms:
		return store.Workspace, nil
	case signed == "":
		return store.Consumer{}, nil
	}
	list, err := s.HostList()
	if err != nil {
		return store.Consumer{}, err
	}
	product := list.ProductOf(signed)
	if managed {
		product = list.ProductManagedBy(s.st.ManagingApp())
	}
	switch {
	case product == "" && managed:
		return store.Consumer{}, nil
	case product == "":
		return store.Unlisted, nil
	}
	return store.Consumer{Kind: store.ConsumerProduct, ID: product}, nil
}

// NewConsent gives the consent of a sign-in that begins its number: in a broker pool's store the sign-in's own. It is 0 for a
// consumer that isn't known.
func (s *State) NewConsent(whose store.Consumer, generation uint64) (uint64, error) {
	if !whose.Known() || s.st.Managed() {
		return generation, nil
	}
	n, err := s.st.NewConsent()
	if err != nil {
		return 0, refuse(grant.RefusalStoreUnavailable, "")
	}
	return n, nil
}

// MaySignIn refuses a sign-in for a consumer on a slot whose credential is another one's, before the person is sent to the
// service. The commit checks again.
func (s *State) MaySignIn(ctx context.Context, con, slot string, whose store.Consumer) error {
	if whose == (store.Consumer{}) {
		return nil
	}
	held, err := s.heldConsents(ctx, con, slot)
	if err != nil {
		return err
	}
	return s.st.View(func(tx *store.Tx) error { return held.admit(tx, con, slot, whose) })
}

// heldConsents are the consents of the credential a sign-in would replace, and which credential that was.
type heldConsents struct {
	of   [32]byte // store.Credential.Fingerprint
	list []store.Consent
}

func (s *State) heldConsents(ctx context.Context, con, slot string) (heldConsents, error) {
	c, err := s.st.Credential(ctx, con, slot)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return heldConsents{}, nil
	case errors.Is(err, store.ErrCorrupt):
		// Nobody can use what doesn't open, and a sign-in is how the connection gets a credential again.
		var h heldConsents
		err = s.st.View(func(tx *store.Tx) error {
			m, _, err := tx.CredentialMeta(con, slot)
			h.of = m.Fingerprint
			return err
		})
		if err != nil {
			return h, refuse(grant.RefusalStoreUnavailable, "")
		}
		return h, nil
	case err != nil:
		return heldConsents{}, refuse(grant.RefusalStoreUnavailable, "")
	}
	c.Secret.Clear()
	return heldConsents{c.Fingerprint, c.Consents}, nil
}

// admit refuses a sign-in for a consumer while another one's consent holds.
func (h heldConsents) admit(tx *store.Tx, con, slot string, whose store.Consumer) error {
	m, _, err := tx.CredentialMeta(con, slot)
	if err != nil {
		return refuse(grant.RefusalStoreUnavailable, "")
	}
	if m.Fingerprint != h.of {
		return versionConflict()
	}
	have, err := tx.Consents(con, slot, h.list)
	if err != nil {
		return refuse(grant.RefusalStoreUnavailable, "")
	}
	for _, e := range have {
		if !e.Withdrawn && e.Consumer != whose {
			return &ChangeError{Code: grant.RefusalRequestMismatch, Err: ErrOtherConsumer,
				Reason: "somebody signed in to this connection for another product or for the workspace, and it serves one of them: use a connection of its own"}
		}
	}
	return nil
}
