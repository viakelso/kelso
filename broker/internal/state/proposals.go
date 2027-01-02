package state

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/manifest"
)

// Kinds of ChangeProposal, re-exported for readability.
const (
	KindCreate     = brokerv1.ChangeProposal_CREATE
	KindNarrow     = brokerv1.ChangeProposal_NARROW
	KindSettings   = brokerv1.ChangeProposal_SETTINGS
	KindCredential = brokerv1.ChangeProposal_CREDENTIAL
	KindRefresh    = brokerv1.ChangeProposal_REFRESH
)

// MaxChangeIDLen bounds a change id.
const MaxChangeIDLen = 128

// Apply handles a ChangeProposal from the authenticated tunnel (06 Change proposals). Creation and narrowing need no
// grant: the creation cap and the narrowing rules bound them, whoever sends them.
//
// It returns the outcome, which is also queued for the next StateReport. A CREDENTIAL proposal that passes its
// checks is held until the grant naming its change id arrives (ExecCredential), and Apply returns nil for it; the
// outcome follows when the credential is committed or refused. Every applied or refused change is in the change log.
func (s *State) Apply(_ context.Context, p *brokerv1.ChangeProposal) *brokerv1.ChangeOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == nil {
		p = &brokerv1.ChangeProposal{}
	}
	out := &brokerv1.ChangeOutcome{ChangeId: p.GetChangeId(), Kind: p.GetKind(), Id: p.GetConnectionId()}
	if p.GetKind() == KindSettings {
		out.Id = brokerlocal.SettingsID
	}
	var stored []byte
	var clipped bool
	var err error
	switch {
	case p.GetChangeId() == "" || len(p.GetChangeId()) > MaxChangeIDLen:
		err = refuse(brokerlocal.CodeInvalidObject, "change id")
	default:
		switch p.GetKind() {
		case KindCreate:
			stored, clipped, out.RecordRevision, err = s.create(p)
		case KindNarrow:
			out.RecordRevision, err = s.narrow(p)
		case KindRefresh:
			out.RecordRevision, err = s.refresh(p)
		case KindSettings:
			err = s.settings(p)
		case KindCredential:
			err = s.holdCredential(p)
			if err == nil {
				return nil
			}
		case KindSource:
			var id string
			stored, clipped, id, err = s.source(p)
			if id != "" {
				out.Id = id
			}
		default:
			err = refuse(brokerlocal.CodeInvalidObject, "unknown kind")
		}
	}
	switch {
	case err != nil:
		out.Status, out.Code = brokerlocal.OutcomeRefused, changeCode(err)
		s.logRefusal(p, out.Code)
	case clipped:
		out.Status, out.Object = brokerlocal.OutcomeClipped, stored
	default:
		out.Status = brokerlocal.OutcomeApplied
	}
	s.queue(out)
	return out
}

// changeCode maps an error to a ChangeOutcome code; anything unexpected is invalid_object, never a crash.
func changeCode(err error) string {
	if c := Code(err); c != "" {
		return c
	}
	return brokerlocal.CodeInvalidObject
}

func kindOf(k brokerv1.ChangeProposal_Kind) string {
	switch k {
	case KindSettings:
		return brokerlocal.KindSettings
	case KindCredential:
		return brokerlocal.KindCredential
	case KindSource:
		return brokerlocal.KindSource
	}
	return brokerlocal.KindConnection
}

// logRefusal records a refused tunnel change. The digests are those of the stored object, unchanged.
func (s *State) logRefusal(p *brokerv1.ChangeProposal, code string) {
	id := p.GetConnectionId()
	if p.GetKind() == KindSettings {
		id = brokerlocal.SettingsID
	}
	s.logRefused(brokerlocal.ChangeLogEntry{Source: SourceTunnel, ChangeID: truncate(p.GetChangeId()),
		Kind: kindOf(p.GetKind()), ID: truncate(id), Outcome: brokerlocal.OutcomeRefused, Code: code},
		func(tx *store.Tx) []byte { return s.objectDigest(tx, p.GetKind(), id) })
}

// truncate keeps attacker-sized strings out of the change log.
func truncate(s string) string {
	if len(s) > MaxChangeIDLen {
		return s[:MaxChangeIDLen]
	}
	return s
}

// objectDigest returns the digest of the stored object, or nil if there is none.
func (s *State) objectDigest(tx *store.Tx, k brokerv1.ChangeProposal_Kind, id string) []byte {
	if k == KindSource {
		return nil // a refused source changes nothing; its id may not even be known
	}
	if k == KindSettings {
		if st, ok, err := s.settingsNow(tx); err == nil && ok {
			if d, err := brokerlocal.SettingsDigest(st.BrokerSettings); err == nil {
				return d.SHA256[:]
			}
		}
		return nil
	}
	if r, ok, err := tx.Record(id); err == nil && ok {
		if d, err := brokerlocal.RecordDigest(r); err == nil {
			return d.SHA256[:]
		}
	}
	return nil
}

func recordDigest(r brokerlocal.ConnectionRecord) []byte {
	d, err := brokerlocal.RecordDigest(r)
	if err != nil {
		return nil
	}
	return d.SHA256[:]
}

// create handles CREATE (06 Who can change it, 26 Owner-confirmed connections): only for a known manifest that
// declares an identity probe and whose fence takes no config, or takes config that matches the manifest's
// well-known hosts, or comes with an owner confirmation by a pinned approver, or names no server yet
// (serverComesLater); the id never existed; fence and slots equal what the broker derives; no account fields; the
// ceiling clipped to the creation cap.
func (s *State) create(p *brokerv1.ChangeProposal) ([]byte, bool, int64, error) {
	// 27: the host's management mode first, so a refusal never spends an owner confirmation. An unreadable
	// management object reads as local.
	var mg brokerlocal.Management
	_ = s.st.View(func(tx *store.Tx) error {
		mg = s.tunnelManagement(tx)
		return nil
	})
	if mg.Mode == brokerlocal.ModeLocal {
		return nil, false, 0, refuse(brokerlocal.CodeModeLocal, "connections are created on the broker host")
	}
	if len(p.GetSealed()) != 0 || p.GetSlot() != "" {
		return nil, false, 0, refuse(brokerlocal.CodeInvalidObject, "create carries credential fields")
	}
	rec, err := brokerlocal.DecodeRecord(p.GetObject())
	if err != nil {
		return nil, false, 0, refuse(brokerlocal.CodeInvalidObject, "record")
	}
	if rec.ID != p.GetConnectionId() {
		return nil, false, 0, refuse(brokerlocal.CodeInvalidObject, "connection id differs from the record")
	}
	m, ok := s.ms.Get(rec.Connector, rec.Major)
	if !ok {
		return nil, false, 0, refuse(brokerlocal.CodeManifestUnknown, "")
	}
	confirmed := len(p.GetStatement()) != 0 || len(p.GetEvidence()) != 0
	switch {
	case mg.Mode == brokerlocal.ModeConfirmed && !confirmed:
		// 27: every create needs an owner confirmation, whatever the connector.
		return nil, false, 0, refuse(brokerlocal.CodeConfirmationRequired, "")
	case mg.Mode == brokerlocal.ModeConfirmed:
		if err := s.checkConfirmation(p); err != nil {
			return nil, false, 0, err
		}
	case !manifest.TakesConfig(m.Manifest) || manifest.WellKnownConfig(m.Manifest, rec.Config):
		if confirmed {
			// A confirmation where none is needed is a gateway bug or a probe; it is never silently ignored.
			return nil, false, 0, refuse(brokerlocal.CodeInvalidObject, "confirmation for a connection that needs none")
		}
	case !confirmed && s.serverComesLater(rec):
	case !confirmed:
		return nil, false, 0, refuse(brokerlocal.CodeFenceRequiresLocal, "")
	default:
		if err := s.checkConfirmation(p); err != nil {
			return nil, false, 0, err
		}
	}
	if m.Manifest.Account == nil {
		// Without an identity probe there is no account pin, and the account index can't hold.
		return nil, false, 0, refuse(brokerlocal.CodeFenceRequiresLocal, "connector declares no identity probe")
	}
	if err := checkDerived(m, rec); err != nil {
		return nil, false, 0, err
	}
	var stored []byte
	var clipped bool
	revision, err := s.updateRecord(func(tx *store.Tx) error {
		if tx.IDUsed(rec.ID) {
			return refuse(brokerlocal.CodeConnectionExists, "")
		}
		st, ok, err := s.settingsNow(tx)
		if err != nil || !ok {
			return refuse(brokerlocal.CodeInvalidObject, "no broker settings")
		}
		next, c, err := brokerlocal.Clip(rec, st.CreationCap)
		switch {
		case errors.Is(err, brokerlocal.ErrNoCommonRoot):
			return refuse(brokerlocal.CodeWideningRequiresLocal, "no root principal in common with the creation cap")
		case err != nil:
			return refuse(brokerlocal.CodeInvalidObject, "ceiling")
		}
		if err := tx.PutRecord(next); err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "record")
		}
		clipped = c
		if c {
			if stored, err = brokerlocal.Marshal(next); err != nil {
				return err
			}
		}
		outcome := brokerlocal.OutcomeApplied
		if c {
			outcome = brokerlocal.OutcomeClipped
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceTunnel, ChangeID: p.GetChangeId(),
			Kind: brokerlocal.KindConnection, ID: next.ID, NewDigest: recordDigest(next), Outcome: outcome})
	})
	return stored, clipped, revision, err
}

// checkConfirmation verifies an owner confirmation of a CREATE (26 Broker checks): approvers are pinned, and the
// statement and its evidence verify against them for this workspace, this broker and the proposal's exact record,
// within the statement's window on the broker's clock. Failures say nothing about the evidence.
func (s *State) checkConfirmation(p *brokerv1.ChangeProposal) error {
	pins, err := s.Approvers()
	if err != nil {
		return err
	}
	if len(pins.Approvers) == 0 {
		return refuse(brokerlocal.CodeApproversUnpinned, "")
	}
	_, _, err = brokerlocal.VerifyConfirmation(p.GetStatement(), p.GetEvidence(),
		brokerlocal.Expect{Workspace: s.workspace, Broker: s.broker, Object: p.GetObject(), Now: s.now()}, pins)
	if err != nil {
		return &ChangeError{Code: brokerlocal.CodeConfirmationInvalid, Reason: "owner confirmation", Err: err}
	}
	return nil
}

// checkDerived refuses a record whose fence or slots differ from what the broker derives from its manifest and
// config (06 Derived fields).
func checkDerived(m *Manifest, rec brokerlocal.ConnectionRecord) error {
	fence, err := manifest.ResolveFence(m.Manifest, rec.Config)
	if err != nil {
		return refuse(brokerlocal.CodeInvalidObject, "config")
	}
	if !sameFence(fence, rec.Fence) {
		return refuse(brokerlocal.CodeInvalidObject, "fence differs from the derived fence")
	}
	if !slices.Equal(sorted(manifest.Slots(m.Manifest)), sorted(rec.Slots)) {
		return refuse(brokerlocal.CodeInvalidObject, "slots differ from the derived slots")
	}
	return nil
}

func sorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return s
}

func sameFence(a, b map[string][]brokerlocal.FenceEntry) bool {
	if len(a) != len(b) {
		return false
	}
	key := func(e brokerlocal.FenceEntry) string {
		port := ""
		if e.Port != nil {
			port = strconv.Itoa(int(*e.Port))
		}
		return e.Scheme + "\x00" + e.Host + "\x00" + port + "\x00" + e.PathPrefix
	}
	for slot, ea := range a {
		eb, ok := b[slot]
		if !ok || len(ea) != len(eb) {
			return false
		}
		ka, kb := make([]string, len(ea)), make([]string, len(eb))
		for i := range ea {
			ka[i], kb[i] = key(ea[i]), key(eb[i])
		}
		slices.Sort(ka)
		slices.Sort(kb)
		if !slices.Equal(ka, kb) {
			return false
		}
	}
	return true
}

// refresh handles REFRESH (09 Connector updates): a connection gets the fence and slots the broker derives from its
// current manifest and the stored config, which a newer minor of the connector may have widened (a new API root).
// Everything else in the proposed record must be the stored record's; the account pin and allow_shared_account may
// be omitted, as in a NARROW. The fence is the broker's derivation, so the gateway chooses nothing in it: in remote
// mode no confirmation is needed, whatever the config's host (the host was accepted when the connection was created,
// and the manifest's own hosts need none). As a widening it follows the mode and locks of 27 as a CREATE does:
// refused in local mode and under a full lock, and in confirmed mode only with an owner confirmation of the exact
// record. A slot the stored record has and the derivation lacks is refused (a credential would be orphaned); the
// host moves a connection between manifests with `kelso-broker connection upgrade`.
func (s *State) refresh(p *brokerv1.ChangeProposal) (int64, error) {
	if len(p.GetSealed()) != 0 || p.GetSlot() != "" {
		return 0, refuse(brokerlocal.CodeInvalidObject, "refresh carries credential fields")
	}
	var mg brokerlocal.Management
	_ = s.st.View(func(tx *store.Tx) error {
		mg = s.tunnelManagement(tx)
		return nil
	})
	if mg.Mode == brokerlocal.ModeLocal {
		return 0, refuse(brokerlocal.CodeModeLocal, "connections are changed on the broker host: kelso-broker connection upgrade")
	}
	next, err := brokerlocal.DecodeRecord(p.GetObject())
	if err != nil {
		return 0, refuse(brokerlocal.CodeInvalidObject, "record")
	}
	if next.ID != p.GetConnectionId() {
		return 0, refuse(brokerlocal.CodeInvalidObject, "connection id differs from the record")
	}
	if l, ok := mg.Lock(next.ID); ok && l.Full {
		return 0, refuse(brokerlocal.CodeCeilingLocked, "the connection is locked on the broker host")
	}
	confirmed := len(p.GetStatement()) != 0 || len(p.GetEvidence()) != 0
	switch {
	case mg.Mode == brokerlocal.ModeConfirmed && !confirmed:
		return 0, refuse(brokerlocal.CodeConfirmationRequired, "")
	case mg.Mode == brokerlocal.ModeConfirmed:
		if err := s.checkConfirmation(p); err != nil {
			return 0, err
		}
	case confirmed:
		return 0, refuse(brokerlocal.CodeInvalidObject, "confirmation for a change that needs none")
	}
	m, ok := s.ms.Get(next.Connector, next.Major)
	if !ok {
		return 0, refuse(brokerlocal.CodeManifestUnknown, "")
	}
	if err := checkDerived(m, next); err != nil {
		return 0, err
	}
	return s.updateRecord(func(tx *store.Tx) error {
		prev, ok, err := tx.Record(next.ID)
		if err != nil {
			return err
		}
		if !ok {
			return refuse(brokerlocal.CodeInvalidObject, "unknown connection")
		}
		if next.Account == "" {
			next.Account = prev.Account
		}
		if next.AccountActsAs == "" {
			next.AccountActsAs = prev.AccountActsAs
		}
		if next.AllowSharedAccount == nil {
			next.AllowSharedAccount = prev.AllowSharedAccount
		}
		for _, sl := range prev.Slots {
			if !slices.Contains(next.Slots, sl) {
				return refuse(brokerlocal.CodeInvalidObject, "the derived slots drop slot "+sl)
			}
		}
		want := prev
		want.Fence, want.Slots = next.Fence, next.Slots
		a, errA := brokerlocal.Marshal(want)
		b, errB := brokerlocal.Marshal(next)
		if errA != nil || errB != nil || !bytes.Equal(a, b) {
			return refuse(brokerlocal.CodeInvalidObject, "a refresh changes the fence and slots only")
		}
		if err := tx.PutRecord(next); err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "record")
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceTunnel, ChangeID: p.GetChangeId(),
			Kind: brokerlocal.KindConnection, ID: next.ID, PrevDigest: recordDigest(prev),
			NewDigest: recordDigest(next), Outcome: brokerlocal.OutcomeApplied})
	})
}

// narrow handles NARROW: the record exists and the proposal narrows it in every field (manifest.RecordNarrowing).
// The account pin and allow_shared_account are broker-set; a proposal may omit them (the stored values are kept)
// but not change them. A connection the broker doesn't have is refused with connection_unknown and the revision up to which
// that holds: the gateway then stops asking for the disabling, so nothing else is refused with that code.
func (s *State) narrow(p *brokerv1.ChangeProposal) (int64, error) {
	if len(p.GetSealed()) != 0 || p.GetSlot() != "" || len(p.GetStatement()) != 0 || len(p.GetEvidence()) != 0 {
		return 0, refuse(brokerlocal.CodeInvalidObject, "narrow carries credential fields")
	}
	next, err := brokerlocal.DecodeRecord(p.GetObject())
	if err != nil {
		return 0, refuse(brokerlocal.CodeInvalidObject, "record")
	}
	if next.ID != p.GetConnectionId() {
		return 0, refuse(brokerlocal.CodeInvalidObject, "connection id differs from the record")
	}
	var absent int64 // up to which write there is no such connection
	revision, err := s.updateRecord(func(tx *store.Tx) error {
		prev, ok, err := tx.Record(next.ID)
		if err != nil {
			return err
		}
		if !ok {
			absent = tx.RecordRevision()
			return refuse(brokerlocal.CodeConnectionUnknown, "")
		}
		if next.Account == "" {
			next.Account = prev.Account
		}
		if next.AccountActsAs == "" {
			next.AccountActsAs = prev.AccountActsAs
		}
		if next.AllowSharedAccount == nil {
			next.AllowSharedAccount = prev.AllowSharedAccount
		}
		var narrower bool
		if m, ok := s.ms.Get(prev.Connector, prev.Major); ok {
			narrower, _ = manifest.RecordNarrowing(m.Manifest, prev, next)
		} else {
			narrower, _ = brokerlocal.IsNarrowing(prev, next)
		}
		if !narrower {
			return refuse(brokerlocal.CodeWideningRequiresLocal, "")
		}
		if !maps.Equal(prev.Config, next.Config) { // else the manifest may be missing: disabling needs none
			if err := s.accountStays(prev, next); err != nil {
				return refuse(brokerlocal.CodeWideningRequiresLocal, "the pinned account belongs to another server")
			}
		}
		if err := s.withinLock(tx, next.ID, next.Ceiling); err != nil { // 27 Locks
			return err
		}
		if err := tx.PutRecord(next); err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "record")
		}
		if same, _ := brokerlocal.CeilingNarrowing(next.Ceiling, prev.Ceiling); !same { // else disabling needs no key
			if err := s.ceilingNarrowed(tx, next); err != nil {
				return err
			}
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceTunnel, ChangeID: p.GetChangeId(),
			Kind: brokerlocal.KindConnection, ID: next.ID, PrevDigest: recordDigest(prev),
			NewDigest: recordDigest(next), Outcome: brokerlocal.OutcomeApplied})
	})
	if absent != 0 {
		return absent, err
	}
	return revision, err
}

// settings handles SETTINGS: the creation cap narrows as a ceiling, max_inflight only downwards.
func (s *State) settings(p *brokerv1.ChangeProposal) error {
	if p.GetConnectionId() != "" || len(p.GetSealed()) != 0 || p.GetSlot() != "" || len(p.GetStatement()) != 0 ||
		len(p.GetEvidence()) != 0 {
		return refuse(brokerlocal.CodeInvalidObject, "settings carry connection fields")
	}
	next, err := brokerlocal.DecodeSettings(p.GetObject())
	if err != nil {
		return refuse(brokerlocal.CodeInvalidObject, "settings")
	}
	return s.update(func(tx *store.Tx) error {
		prev, ok, err := s.settingsNow(tx)
		if err != nil || !ok {
			return refuse(brokerlocal.CodeInvalidObject, "no broker settings")
		}
		if narrower, _ := brokerlocal.SettingsNarrowing(prev.BrokerSettings, next); !narrower {
			return refuse(brokerlocal.CodeWideningRequiresLocal, "")
		}
		if err := s.putSettings(tx, prev, next, SourceTunnel, capAsItWas); err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "settings")
		}
		pd, _ := brokerlocal.SettingsDigest(prev.BrokerSettings)
		nd, _ := brokerlocal.SettingsDigest(next)
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceTunnel, ChangeID: p.GetChangeId(),
			Kind: brokerlocal.KindSettings, ID: brokerlocal.SettingsID, PrevDigest: pd.SHA256[:],
			NewDigest: nd.SHA256[:], Outcome: brokerlocal.OutcomeApplied})
	})
}

// holdCredential checks a CREDENTIAL proposal and holds its sealed blob until the grant that names it arrives. The
// blob must open with this workspace, broker, connection and slot and the destination the connection has now
// (seal_mismatch otherwise: a credential typed for another host is not tried at this one); for the "app" slot the
// plaintext must be an app-credential (the OAuth app's client id and secret, 06 OAuth apps). The plaintext is
// discarded at once and opened again at commit. A blob that doesn't open is refused and dropped, but its change id is
// held: the gateway sends the grant without waiting for this outcome, and the grant's answer is what the person sees.
func (s *State) holdCredential(p *brokerv1.ChangeProposal) error {
	switch {
	case len(p.GetObject()) != 0 || len(p.GetSealed()) == 0 || len(p.GetSealed()) > hpke.EncSize+hpke.MaxPlaintext+64 ||
		len(p.GetStatement()) != 0 || len(p.GetEvidence()) != 0:
		return refuse(brokerlocal.CodeInvalidObject, "sealed blob")
	case s.st.Managed(): // its grant is refused too (verify): the sender knows no generation
		return refuse(grant.RefusalLocalOnly, "a broker pool takes no pasted credential over the tunnel")
	case s.sealing == nil:
		return refuse(brokerlocal.CodeSealMismatch, "no sealing key")
	case len(p.GetNumber()) != hpke.NumberSize:
		return refuse(brokerlocal.CodeInvalidObject, "number")
	}
	rec, ok, err := s.Record(p.GetConnectionId())
	if err != nil || !ok {
		return refuse(brokerlocal.CodeInvalidObject, "unknown connection")
	}
	if !slices.Contains(rec.Slots, p.GetSlot()) {
		return refuse(brokerlocal.CodeInvalidObject, "slot")
	}
	if err := s.RemoteCredentialAllowed(rec.ID, p.GetSlot()); err != nil { // 27: a full lock, or local mode
		return err
	}
	refused := func(code string) error {
		if err := s.hold(p.GetChangeId(), pendingCredential{rec: rec, slot: p.GetSlot(), refused: code}); err != nil {
			return err
		}
		return refuse(code, "")
	}
	pt, err := s.unseal(rec, p.GetSlot(), p.GetNumber(), p.GetSealed())
	if err != nil {
		return refused(brokerlocal.CodeSealMismatch)
	}
	if brokerlocal.IsAppSlot(p.GetSlot()) {
		a, err := brokerlocal.DecodeAppCredential(pt)
		clear(pt)
		if err != nil {
			return refuse(brokerlocal.CodeInvalidObject, "app credential")
		}
		clear(a.Secret)
	}
	clear(pt)
	// It counts from now, because the gateway can delay the grant past a withdrawal. One that was used before is held all the
	// same: the grant's answer is what the person sees.
	id := store.NewEntryID(p.GetSealed())
	_, err = s.st.TakeEntry(rec.ID, p.GetSlot(), p.GetChangeId(), id, s.numbered(rec.ID, p.GetSlot(), p.GetNumber(), p.GetChangeId(), id))
	switch {
	case errors.Is(err, store.ErrEntryEnded):
		return refused(brokerlocal.CodeEntryEnded)
	case err != nil && !errors.Is(err, store.ErrEntryUsed):
		return refuse(grant.RefusalStoreUnavailable, "")
	}
	s.letIn(p.GetNumber(), p.GetChangeId(), id)
	return s.hold(p.GetChangeId(), pendingCredential{rec: rec, slot: p.GetSlot(), sealed: slices.Clone(p.GetSealed()), number: slices.Clone(p.GetNumber())})
}

// hold keeps a credential change for PendingTTL. Callers hold s.mu.
func (s *State) hold(changeID string, pc pendingCredential) error {
	now := s.now()
	maps.DeleteFunc(s.pending, func(_ string, pc pendingCredential) bool { return now.After(pc.expires) })
	if _, dup := s.pending[changeID]; dup {
		return refuse(brokerlocal.CodeInvalidObject, "duplicate change id")
	}
	if len(s.pending) >= MaxPending {
		return refuse(brokerlocal.CodeInvalidObject, "too many pending credential changes")
	}
	pc.expires = now.Add(PendingTTL)
	s.pending[changeID] = pc
	return nil
}

// PendingChange reports whether a held CREDENTIAL proposal with this change id targets connection con and slot
// (06 Verification order step 7: credential actions name a matching change).
func (s *State) PendingChange(changeID, con, slot string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	pc, ok := s.pending[changeID]
	return ok && pc.rec.ID == con && pc.slot == slot && !s.now().After(pc.expires)
}

// takePending removes and returns a held proposal. Callers hold s.mu.
func (s *State) takePending(changeID, con, slot string) (pendingCredential, bool) {
	pc, ok := s.pending[changeID]
	if !ok || pc.rec.ID != con || pc.slot != slot || s.now().After(pc.expires) {
		return pendingCredential{}, false
	}
	delete(s.pending, changeID)
	return pc, true
}
