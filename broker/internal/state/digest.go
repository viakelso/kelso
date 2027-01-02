package state

import (
	"context"
	"slices"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// metaTrustBundle is the store meta key of the pinned trust bundle (encoded, as the join token's hash covers it).
const metaTrustBundle = "trust_bundle"

// TrustBundleID is the change log id of the pinned trust bundle (kind "settings").
const TrustBundleID = "trust_bundle"

// KeysetID is the change log id of the pinned grant keyset (kind "settings").
const KeysetID = "keyset"

// LogKeyset records a grant keyset the gateway sent (06 Gateway keys): applied, with prev and next the SHA-256 of
// the keyset documents and code the alert it raised (keyset_rotation_early), or refused when next is nil
// (keyset_rejected; budgeted like other refusals from the tunnel). It is a record, not a change the gateway asked
// for: the keyset itself is kept by the tunnel's key store.
func (s *State) LogKeyset(prev, next []byte, code string) error {
	e := brokerlocal.ChangeLogEntry{Source: SourceTunnel, Kind: brokerlocal.KindSettings, ID: KeysetID, Code: code}
	if next == nil {
		e.Outcome = brokerlocal.OutcomeRefused
		s.logRefused(e, func(*store.Tx) []byte { return prev })
		return nil
	}
	e.Outcome, e.PrevDigest, e.NewDigest = brokerlocal.OutcomeApplied, prev, next
	return s.update(func(tx *store.Tx) error { return s.logChange(tx, e) })
}

// LogKeysetTx records an accepted keyset as LogKeyset does, inside the caller's transaction (the one that pins the
// keyset), so the two commit together. Call MaintainLog after it commits.
func (s *State) LogKeysetTx(tx *store.Tx, prev, next []byte, code string) error {
	return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceTunnel, Kind: brokerlocal.KindSettings, ID: KeysetID,
		Code: code, Outcome: brokerlocal.OutcomeApplied, PrevDigest: prev, NewDigest: next})
}

// MaintainLog runs the change log's rotation and checkpointing after an entry appended in a caller's transaction.
func (s *State) MaintainLog() { _ = s.chain.Maintain(context.Background()) }

// PinTrustBundle stores the trust bundle the broker pinned at join or by a local re-pin. The caller has checked it
// against the join token's hash (grant.DecodeTrustBundle). Its hash enters the state digest. The pin is a local
// change: it goes to the change log (kind settings, id trust_bundle, the previous and new bundle hashes) and to the
// next StateReport. Pinning the bundle already pinned changes nothing.
func (s *State) PinTrustBundle(encoded []byte) error {
	if len(encoded) == 0 {
		return refuse(brokerlocal.CodeInvalidObject, "empty trust bundle")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	err := s.update(func(tx *store.Tx) error {
		old := tx.Meta(metaTrustBundle)
		var prev []byte
		if old != nil {
			prev = grant.TrustBundleHash(old)
		}
		next := grant.TrustBundleHash(encoded)
		if old != nil && grant.EqualHash(prev, next) {
			return nil
		}
		changed = true
		if err := tx.PutMeta(metaTrustBundle, encoded); err != nil {
			return err
		}
		return s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceLocal, Kind: brokerlocal.KindSettings,
			ID: TrustBundleID, PrevDigest: prev, NewDigest: next, Outcome: brokerlocal.OutcomeAppliedLocally})
	})
	if err == nil && changed {
		s.queue(&brokerv1.ChangeOutcome{Kind: KindSettings, Id: TrustBundleID, Status: brokerlocal.OutcomeAppliedLocally})
	}
	return err
}

// TrustBundle returns the pinned trust bundle, or nil before join.
func (s *State) TrustBundle() ([]byte, error) {
	var b []byte
	err := s.st.View(func(tx *store.Tx) error { b = tx.Meta(metaTrustBundle); return nil })
	return b, err
}

// objects returns the digests of every broker-local object in tx.
func (s *State) objects(tx *store.Tx) ([]brokerlocal.ObjectDigest, error) {
	recs, err := tx.Records()
	if err != nil {
		return nil, err
	}
	out := make([]brokerlocal.ObjectDigest, 0, len(recs)+1)
	for _, r := range recs {
		d, err := brokerlocal.RecordDigest(r)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	if st, ok, err := s.settingsNow(tx); err != nil {
		return nil, err
	} else if ok {
		d, err := brokerlocal.SettingsDigest(st.BrokerSettings)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// Digest returns the state digest over all broker-local state (06 Change proposals): the object digests, the
// manifest digests and the trust-bundle hash (all zero before join), plus the object digests themselves.
func (s *State) Digest() ([32]byte, []brokerlocal.ObjectDigest, error) {
	d, objs, _, err := s.digest()
	return d, objs, err
}

// digest is Digest with the revision of the records it covers (store.Tx.RecordRevision).
func (s *State) digest() ([32]byte, []brokerlocal.ObjectDigest, int64, error) {
	var objs []brokerlocal.ObjectDigest
	var tb []byte
	var revision int64
	err := s.st.View(func(tx *store.Tx) error {
		revision = tx.RecordRevision()
		var err error
		objs, err = s.objects(tx)
		if err != nil {
			return err
		}
		src, err := s.sourceDigests(tx)
		if err != nil {
			return err
		}
		objs = append(objs, src...)
		tb = tx.Meta(metaTrustBundle)
		return nil
	})
	if err != nil {
		return [32]byte{}, nil, 0, err
	}
	var tbHash [32]byte
	if tb != nil {
		copy(tbHash[:], grant.TrustBundleHash(tb))
	}
	d, err := brokerlocal.StateDigest(objs, s.ms.Digests(), tbHash)
	return d, objs, revision, err
}

// ManifestRefs returns the manifests the broker enforces, for Hello.manifests.
func (s *State) ManifestRefs() []*brokerv1.ManifestRef {
	var out []*brokerv1.ManifestRef
	for _, m := range s.ms.Digests() {
		out = append(out, &brokerv1.ManifestRef{Id: m.ID, Version: m.Version, Digest: slices.Clone(m.Digest[:])})
	}
	return out
}

// Report returns a StateReport with the current digests and every outcome queued since the last report, and
// clears the queue. Outcomes carry stored records and metadata, never secrets.
//
// Outcomes are queued only after their change committed, and the queue is drained before the digest is computed,
// so every reported outcome is covered by the reported digest. If the report can't be sent, Requeue puts its
// outcomes back.
func (s *State) Report() (*brokerv1.StateReport, error) {
	s.mu.Lock()
	changes, held := s.outcomes, []*brokerv1.ChangeOutcome(nil)
	if !s.gatewayDecodesFiles() {
		// A gateway before file support can't decode an object with file fields; it waits for one that can (local.go).
		changes, held = nil, nil
		for _, o := range s.outcomes {
			if carriesFileFields(o) {
				held = append(held, o)
			} else {
				changes = append(changes, o)
			}
		}
	}
	s.outcomes = held
	s.mu.Unlock()
	// Before the objects: a connection that is deleted in between is then named here and not there. The other way round it would
	// look as if it were there and nobody had withdrawn.
	consents := s.ConsentReport(context.Background())
	d, objs, revision, err := s.digest()
	if err != nil {
		s.Requeue(changes)
		return nil, err
	}
	mode, mg := s.managementReport()
	install, _ := s.InstallMode() // hosted when it can't be read
	rep := &brokerv1.StateReport{StateDigest: slices.Clone(d[:]), Changes: changes, ApproverCreds: s.approverCreds(),
		ManagementMode: mode, InstallMode: string(install), RecordRevision: revision}
	for _, id := range mg.LockedIDs() {
		l := mg.Locks[id]
		max, err := brokerlocal.Marshal(l.Max)
		if err != nil {
			continue
		}
		rep.Locks = append(rep.Locks, &brokerv1.ConnectionLock{ConnectionId: id, Max: max, Full: l.Full})
	}
	for _, o := range objs {
		rep.Objects = append(rep.Objects, &brokerv1.ObjectDigest{Kind: o.Kind, Id: o.ID, Sha256: slices.Clone(o.SHA256[:])})
	}
	rep.Credentials = s.CredentialStates()
	rep.Consents = consents
	return rep, nil
}

// ConsentReport is what the gateway is told of the consents, nil when it can't be told now.
func (s *State) ConsentReport(ctx context.Context) *brokerv1.ConsentReport {
	s.consentMu.Lock() // a later number is a later look
	defer s.consentMu.Unlock()
	type at struct{ con, slot string }
	var slots []at
	if err := s.st.View(func(tx *store.Tx) error {
		recs, err := tx.Records()
		if err != nil {
			return err
		}
		for _, r := range recs {
			for _, slot := range slotsOf(tx, r) {
				slots = append(slots, at{r.ID, slot})
			}
		}
		return nil
	}); err != nil {
		return nil
	}
	rep := &brokerv1.ConsentReport{}
	if s.st.TakesOrders() && s.st.ManagingApp() != "" && s.signIns != nil {
		if offers, err := s.signIns(); err == nil {
			offers.NewAccounts = s.newAccounts()
			rep.SignIns = offers
		}
	}
	for _, x := range slots {
		out := &brokerv1.SlotConsents{ConnectionId: x.con, Slot: x.slot, Unreadable: true}
		if c, err := s.slotCredential(ctx, x.con, x.slot); err == nil {
			slot, err := s.slotOf(c)
			switch {
			case err != nil:
			case slot.NoList:
				return nil
			case !slot.Occupied && len(slot.Entries) == 0:
				continue
			default:
				out = slotReport(x.con, x.slot, slot)
			}
		}
		rep.Slots = append(rep.Slots, out)
	}
	s.consentReports++
	rep.Number = s.consentReports
	return rep
}

func slotReport(con, name string, s appuse.Slot) *brokerv1.SlotConsents {
	out := &brokerv1.SlotConsents{ConnectionId: con, Slot: name, Occupied: s.Occupied, Pasted: s.Pasted, Caller: string(s.Caller),
		Scopes: s.Scopes, NoScopes: brokerlocal.NoScopes(s.Scopes), Standalone: s.Mode == appuse.Standalone,
		App: string(s.App), OwnHistories: s.OwnHistories}
	for _, e := range s.Entries {
		out.Consents = append(out.Consents, &brokerv1.SlotConsent{Workspace: e.Workspace, Sole: e.Sole, Apps: e.Apps,
			Scopes: e.Scopes, NoScopes: brokerlocal.NoScopes(e.Scopes), Withdrawn: e.Withdrawn, Earlier: e.Earlier})
	}
	return out
}

// RecordObject returns the encoded record of connection id as it is now, for a RecordAnswer, and up to which write
// (store.Tx.RecordRevision); nil when the gateway of the session couldn't decode it (file fields, as in Report), or when
// there is none, which none says, with the revision.
func (s *State) RecordObject(id string) (obj []byte, revision int64, none bool, err error) {
	var rec brokerlocal.ConnectionRecord
	var ok bool
	err = s.st.View(func(tx *store.Tx) (err error) {
		revision = tx.RecordRevision()
		rec, ok, err = tx.Record(id)
		return err
	})
	switch {
	case err != nil:
		return nil, 0, false, err
	case !ok:
		return nil, revision, true, nil
	case brokerlocal.HasFileFields(rec.Ceiling) && !s.gatewayDecodesFiles():
		return nil, 0, false, nil
	}
	obj, err = brokerlocal.Marshal(rec)
	return obj, revision, false, err
}

// CredentialStates is the metadata of every stored credential, by connection and slot, for the report: what fills a
// slot, until when and with which scopes, never the secret.
func (s *State) CredentialStates() []*brokerv1.CredentialSlotState {
	var out []*brokerv1.CredentialSlotState
	_ = s.st.View(func(tx *store.Tx) error {
		recs, err := tx.Records()
		if err != nil {
			return err
		}
		for _, r := range recs {
			for _, m := range tx.Credentials(r.ID) {
				scopes := m.Scopes
				variant := ""
				if m.Kind == store.KindOAuth2 { // a row from before may hold what the service wrote
					var mf manifest.Manifest
					if known, ok := s.ms.Get(r.Connector, r.Major); ok {
						mf = known.Manifest
					}
					scopes, variant = mf.ShownScopes(scopes), SignInKind(mf, m)
				}
				st := &brokerv1.CredentialSlotState{ConnectionId: r.ID, Slot: m.Slot, Kind: m.Kind, StoredAtUnix: m.StoredAt.Unix(),
					Scopes: scopes, NoScopes: brokerlocal.NoScopes(scopes), Revision: m.Revision, Variant: variant}
				if m.Slot == brokerlocal.SlotDefault {
					if st.AccountIdSteady = s.accountIDSteady(tx, r); st.AccountIdSteady != nil {
						st.AccountId = r.Account
					}
				}
				if !m.ExpiresAt.IsZero() {
					st.ExpiresAtUnix = m.ExpiresAt.Unix()
				}
				out = append(out, st)
			}
		}
		return nil
	})
	return out
}

// Requeue puts the outcomes of a report that could not be sent back in front of the queue (still bounded by
// MaxQueuedOutcomes: the oldest go first).
func (s *State) Requeue(changes []*brokerv1.ChangeOutcome) {
	if len(changes) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all := append(slices.Clone(changes), s.outcomes...)
	if len(all) > MaxQueuedOutcomes {
		all = all[len(all)-MaxQueuedOutcomes:]
	}
	s.outcomes = all
}
