package state

import (
	"context"
	"errors"
	"slices"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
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
	return s.st.View(func(tx *store.Tx) error { return s.admit(tx, held, con, slot, whose) })
}

// heldConsents are the consents of the credential a sign-in would replace, and which credential that was.
type heldConsents struct {
	of     [32]byte // store.Credential.Fingerprint
	list   []store.Consent
	usable bool // there is one, and it opens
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
	return heldConsents{of: c.Fingerprint, list: c.Consents, usable: true}, nil
}

// admit refuses a sign-in for a consumer while another one's consent holds. A credential without any, a pasted token or one
// from before there were consents, is the workspace's: a product's sign-in would take it from everybody who uses it.
func (s *State) admit(tx *store.Tx, h heldConsents, con, slot string, whose store.Consumer) error {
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
			return otherConsumer("somebody signed in to this connection for another product or for the workspace, and it serves one of them: use a connection of its own")
		}
	}
	withdrew := slices.ContainsFunc(have, func(e store.ConsentState) bool { return e.Consumer == store.Workspace })
	if h.usable && len(h.list) == 0 && whose != store.Workspace && !withdrew && !s.st.TakesOrders() { // a managed workspace has one consumer
		return otherConsumer("this connection already has a credential of the workspace: use a connection of its own")
	}
	return nil
}

func otherConsumer(reason string) *ChangeError {
	return &ChangeError{Code: grant.RefusalRequestMismatch, Err: ErrOtherConsumer, Reason: reason}
}

// pasteConsent gives a commit the consent that entering a token is, with its number: the workspace's, unless an app's request
// entered it, and in a managed workspace that of its only consumer, the product. It is nobody's if the list doesn't say which
// product that is. A sealed entry has its number since it came. Another gets one here, before the account probe, so that a
// withdrawal meanwhile holds.
func (s *State) pasteConsent(c *Commit) error {
	whose, err := s.SignInConsumer(c.Source, c.PastedBy)
	if err != nil || !whose.Known() || whose != store.Workspace && !s.st.TakesOrders() {
		return nil
	}
	c.pastedAs = whose
	if c.entry != nil {
		c.pasted = c.number
		return nil
	}
	c.pasted, err = s.NewConsent(whose, c.Generation)
	return err
}

// notePaste ends the withdrawals that entering a token ends: those of whoever's consent it is, and in a managed workspace every
// product's, because it has one consumer. It reports whether one goes on because the token is nobody's consent.
func (s *State) notePaste(tx *store.Tx, c Commit) (goesOn bool, err error) {
	if c.pasted == 0 {
		gone, err := tx.Consents(c.Connection, c.Slot, nil)
		return len(gone) > 0, err
	}
	for _, e := range tx.Withdrew(c.Connection, c.Slot) {
		if e == c.pastedAs || s.st.TakesOrders() && e.Kind == store.ConsumerProduct {
			if err := tx.NoteConsent(c.Connection, c.Slot, e, c.pasted); err != nil {
				return false, err
			}
		}
	}
	return false, nil
}

// MayUse says whether whoever a grant or source names may use a slot's credential for use (appuse.UseFor). An error means that it
// can't be told, and refuses too.
func (s *State) MayUse(c store.Credential, signed string, use appuse.Use) (appuse.Reason, error) {
	slot, err := s.slotOf(c)
	if err != nil {
		return "", err
	}
	r := slot.Decide(signed, use)
	if slot.NoList && r != appuse.Permitted {
		// With the list it may be permitted, so nobody is told to sign in for it.
		return "", refuse(grant.RefusalStoreUnavailable, "the host's list")
	}
	return r, nil
}

// slotOf is what decides who may use c's slot. The gateway is told the same (Report).
func (s *State) slotOf(c store.Credential) (appuse.Slot, error) {
	list, lerr := s.HostList()
	out := appuse.Slot{Mode: appuse.Hosted, NoList: lerr != nil, Occupied: c.Kind != "", Pasted: c.Kind == store.KindToken, Caller: appuse.CallerNamed, Scopes: c.Scopes}
	if lerr == nil && !list.Hosted && !s.st.Managed() {
		out.Mode = appuse.Standalone
	}
	sole := ""
	if s.st.TakesOrders() {
		// A managed workspace has one consumer. While nobody knows which product that is, a withdrawal of any holds.
		out.Caller = appuse.CallerUnknown
		if sole = list.ProductManagedBy(s.st.ManagingApp()); sole != "" {
			out.Caller = appuse.CallerSole
		}
	}
	var states []store.ConsentState
	connector := ""
	if err := s.st.View(func(tx *store.Tx) (err error) {
		rec, _, err := tx.Record(c.Connection)
		if err != nil {
			return err
		}
		connector = rec.Connector
		states, err = tx.Consents(c.Connection, c.Slot, c.Consents)
		return err
	}); err != nil {
		return appuse.Slot{}, refuse(grant.RefusalStoreUnavailable, "")
	}
	out.OwnHistories = list.OpensOwnApps(connector, manifest.UseHistory)
	if out.App, lerr = s.whose(c.App, connector); lerr != nil {
		out.NoList = true // the pool's apps stand beside its list
	}
	for _, e := range states {
		product := e.Consumer.Kind == store.ConsumerProduct
		if sole != "" && len(c.Consents) == 0 && e.Withdrawn && product {
			// This credential doesn't say which product the workspace's one consumer was. Otherwise naming another product in the
			// host's list would end a withdrawal.
			out.Entries = append(out.Entries, appuse.SlotEntry{Sole: true, Withdrawn: true, Earlier: true})
			continue
		}
		entry := appuse.SlotEntry{Workspace: e.Consumer == store.Workspace, Sole: product && sole != "" && e.Consumer.ID == sole,
			Scopes: brokerlocal.ScopesOf(e.Scopes, e.NoScopes), Withdrawn: e.Withdrawn,
			// A pasted token is the workspace's, so its withdrawal is one of that token.
			Earlier: e.Earlier && (!out.Pasted || e.Consumer != store.Workspace)}
		if product && sole == "" {
			entry.Apps = list.AppsOf(e.Consumer.ID)
		}
		out.Entries = append(out.Entries, entry)
	}
	return out, nil
}

// whose is whose app made a credential, as far as the host says.
func (s *State) whose(a *store.App, connector string) (appuse.Whose, error) {
	if a == nil || a.Client == "" || connector == "" {
		return "", nil
	}
	if s.oauthApp == nil {
		return appuse.OwnApp, nil
	}
	switch owner, known, err := s.oauthApp(connector, a.Client); {
	case err != nil:
		return "", err
	case !known:
		return appuse.OwnApp, nil
	case owner == "":
		return appuse.SharedApp, nil
	case owner == s.st.ManagingApp():
		return appuse.SoleApp, nil
	default:
		return appuse.OtherApp, nil
	}
}
