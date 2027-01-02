package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap"
)

// ErrStageBindingMismatch refuses an action whose immutable reference differs from the original one.
var ErrStageBindingMismatch = errors.New("store: binding_mismatch")

// ErrStageAccountLimited is a bounded refusal from the pool policy, without a host-specific reason.
var ErrStageAccountLimited = errors.New("store: account limited")

var bucketStaging = []byte("staging")
var bucketStageOutcomes = []byte("stage_outcomes")

// StageBinding is fixed before a provider exchange. Workspace and app come from the store's enrolment.
type StageBinding struct {
	Session       string   `cbor:"session"`
	Connection    string   `cbor:"connection"`
	Slot          string   `cbor:"slot"`
	Owner         string   `cbor:"owner"`
	Reconnect     string   `cbor:"reconnect,omitempty"`
	Authorization string   `cbor:"authorization,omitempty"`
	Scopes        []string `cbor:"scopes,omitempty"`
}

// StageOutcome outlives the credential. Account metadata is read from the living connection, never kept here.
type StageOutcome struct {
	BindingHash []byte `cbor:"binding_hash" json:"-"`
	// AccessEnded is recomputed from the canonical connection, never persisted.
	AccessEnded bool `cbor:"-"`
	staged      bool
	Session     string `cbor:"session"`
	Generation  uint64 `cbor:"generation"`
	Status      string `cbor:"status"`
	Code        string `cbor:"code,omitempty"`
	Connection  string `cbor:"connection"`
	Reconnected bool   `cbor:"reconnected,omitempty"`
}

// StageAccount is an identity established by the broker's probe, never supplied over the tunnel.
type StageAccount struct {
	Connector string `cbor:"connector"`
	Instance  string `cbor:"instance"`
	ID        string `cbor:"id"`
}

// StagePolicy checks the current pool limits in the committing transaction, before ownership is inspected.
// On activation it also persists the account limit and returns the canonical record within that limit.
type StagePolicy func(*Tx, brokerlocal.ConnectionRecord, bool) (brokerlocal.ConnectionRecord, error)

// UnknownStageRetention covers both issue-time and expiry-time clock allowance, including the boundary second.
const UnknownStageRetention = time.Duration(grant.MaxLifetimeSeconds+2*grant.ClockSkewSeconds+1) * time.Second

type stagePending struct {
	Cancellation bool            `cbor:"cancellation,omitempty"`
	Account      StageAccount    `cbor:"account"`
	Input        *stageInput     `cbor:"input,omitempty"`
	Candidate    *stageCandidate `cbor:"candidate,omitempty"`

	Binding       StageBinding `cbor:"binding"`
	BeginDeadline int64        `cbor:"begin_deadline"`
	Deadline      int64        `cbor:"deadline"`
	Credential    *credRow     `cbor:"credential,omitempty"`
}

func (t *Tx) stagingAllowed() error {
	if !t.s.managed {
		return ErrNotManaged
	}
	if !t.s.TakesOrders() {
		return ErrNoOrders
	}
	return nil
}

// StageOutcome returns only the durable decision, including after replacement or destruction.
func (t *Tx) StageOutcome(session string) (StageOutcome, bool, error) {
	if err := t.stagingAllowed(); err != nil {
		return StageOutcome{}, false, err
	}
	var out StageOutcome
	b := t.tx.Bucket(bucketStageOutcomes).Get([]byte(session))
	if b == nil {
		return out, false, nil
	}
	if err := dcbor.Unmarshal(b, &out); err != nil || out.Session != session || len(out.BindingHash) != sha256.Size {
		return out, false, fmt.Errorf("%w: stage outcome", ErrCorrupt)
	}
	switch out.Status {
	case "staged", "activated":
		out.staged = true
	case "dropped_after_staging":
		out.Status = "dropped"
		out.staged = true
	case "expired_after_staging":
		out.Status = "expired"
		out.staged = true
	}
	if out.Status == "activated" {
		rec, ok, err := t.Record(out.Connection)
		if err != nil {
			return out, false, err
		}
		out.AccessEnded = !ok || rec.Status != brokerlocal.StatusActive
		usable := false
		for _, meta := range t.Credentials(out.Connection) {
			if brokerlocal.IsAppSlot(meta.Slot) {
				continue
			}
			row, ok, err := t.credRow(out.Connection, meta.Slot)
			if err == nil && ok && t.checkRow(row) == nil {
				usable = true
				break
			}
		}
		out.AccessEnded = out.AccessEnded || !usable
	}
	return out, true, nil
}

func (t *Tx) putStageOutcome(out StageOutcome) error {
	stored := out
	if out.staged && (out.Status == "dropped" || out.Status == "expired") {
		stored.Status = out.Status + "_after_staging"
	}
	b, err := dcbor.Marshal(stored)
	if err != nil {
		return err
	}
	t.unsummed = true
	return t.tx.Bucket(bucketStageOutcomes).Put([]byte(out.Session), b)
}

func (t *Tx) stagePending(session string) (stagePending, bool, error) {
	if err := t.stagingAllowed(); err != nil {
		return stagePending{}, false, err
	}
	var p stagePending
	b := t.tx.Bucket(bucketStaging).Get([]byte(session))
	if b == nil {
		return p, false, nil
	}
	if err := dcbor.Unmarshal(b, &p); err != nil || p.Binding.Session != session {
		return p, false, fmt.Errorf("%w: staged credential", ErrCorrupt)
	}
	return p, true, nil
}
func (t *Tx) putStagePending(p stagePending) error {
	b, err := dcbor.Marshal(p)
	if err != nil {
		return err
	}
	t.unsummed = true
	return t.tx.Bucket(bucketStaging).Put([]byte(p.Binding.Session), b)
}

// BeginStage assigns one generation per session in the same transaction as its immutable binding.
// A duplicate returns the original decision and cannot renew its deadline.
func (t *Tx) BeginStage(binding StageBinding, deadline int64) (StageOutcome, error) {
	if err := t.stagingAllowed(); err != nil {
		return StageOutcome{}, err
	}
	if len(binding.Connection) > 128 || len(binding.Slot) > 128 || len(binding.Owner) > 128 || len(binding.Reconnect) > 128 || len(binding.Authorization) > 128 || len(binding.Session) > 128 || !strings.HasPrefix(binding.Session, "cse_") || binding.Connection == "" || binding.Slot == "" || !strings.HasPrefix(binding.Owner, "usr_") || strings.ContainsRune(binding.Session+binding.Connection+binding.Slot+binding.Owner+binding.Reconnect, 0) {
		return StageOutcome{}, ErrInvalid
	}
	out, ok, err := t.StageOutcome(binding.Session)
	if err != nil {
		return out, err
	}
	if ok {
		if err := t.matchStageBinding(out, binding, out.Generation); err != nil {
			return StageOutcome{}, err
		}
		return out, nil
	}
	if deadline <= t.s.now().UnixMilli() {
		return out, ErrInvalid
	}
	n := t.number(keyGiven) + 1
	if n > MaxGeneration {
		return out, ErrInvalid
	}
	if err := t.putNumber(keyGiven, n); err != nil {
		return out, err
	}
	hash, err := t.stageBindingHash(binding, n)
	if err != nil {
		return out, err
	}
	out = StageOutcome{Session: binding.Session, Generation: n, Status: "begun", Connection: binding.Connection, BindingHash: hash}
	if err := t.putStagePending(stagePending{Binding: binding, Deadline: deadline, BeginDeadline: deadline}); err != nil {
		return out, err
	}
	return out, t.putStageOutcome(out)
}

// PutStaged checks the account and policy in this transaction and stores ciphertext outside the live bucket.
// Repeating a stage never replaces its ciphertext.
func (t *Tx) PutStaged(binding StageBinding, generation uint64, sc *SealedCredential, deadline int64, account StageAccount, policy StagePolicy) (StageOutcome, error) {
	session := binding.Session
	if err := t.stagingAllowed(); err != nil {
		return StageOutcome{}, err
	}
	out, err := t.checkedStageOutcome(binding, generation)
	if err != nil {
		return out, err
	}
	if out.Status != "begun" {
		if out.staged {
			out.Status = "staged"
			out.Code = ""
		}
		return out, nil
	}
	p, ok, err := t.stagePending(session)
	if err != nil {
		return out, err
	}
	if !ok {
		return out, ErrCorrupt
	}
	if p.Deadline <= t.s.now().UnixMilli() {
		return t.EndStage(session, generation, "expired")
	}
	if sc == nil || sc.row.Gen != generation || sc.row.Con != p.Binding.Connection || sc.row.Slot != p.Binding.Slot || deadline <= t.s.now().UnixMilli() {
		return out, ErrInvalid
	}
	if sc.row.KRef != string(t.tx.Bucket(bucketMeta).Get(keyStoreKey)) {
		return out, ErrKeyReplaced
	}
	if account.Connector == "" || account.ID == "" || strings.ContainsRune(account.Connector+account.Instance+account.ID, 0) || policy == nil {
		return out, ErrInvalid
	}
	p.Account = account
	canonical, code, err := t.stageTarget(p, policy, false)
	if err != nil {
		return out, err
	}
	if code != "" {
		return t.EndStage(session, generation, code)
	}
	retired, err := t.Retired(sc.row.Con, sc.row.Slot, generation)
	if err != nil {
		return out, err
	}
	if retired {
		return t.EndStage(session, generation, "access_ended")
	}
	row, err := t.slotRow(sc.row.Con, sc.row.Slot)
	if err != nil {
		return out, err
	}
	if row.StagedNewest >= generation {
		return t.EndStage(session, generation, "superseded")
	}
	if err := t.rememberStage(p, sc.row.Con, generation, false); err != nil {
		return out, err
	}
	if canonical.ID != sc.row.Con {
		if err := t.rememberStage(p, canonical.ID, generation, false); err != nil {
			return out, err
		}
	}
	out.Connection = canonical.ID
	if err := t.supersedeStages(p, out.Generation, len(t.Credentials(canonical.ID)) > 0); err != nil {
		return out, err
	}
	p.Credential = &sc.row
	p.Deadline = deadline
	out.Status = "staged"
	out.Code = ""
	out.staged = true
	if err := t.putStagePending(p); err != nil {
		return out, err
	}
	return out, t.putStageOutcome(out)
}

// EndStage retires an attempt even before its exchange has returned. An activation is never undone.
func (t *Tx) EndStage(session string, generation uint64, code string) (StageOutcome, error) {
	if err := t.stagingAllowed(); err != nil {
		return StageOutcome{}, err
	}
	out, ok, err := t.StageOutcome(session)
	if err != nil {
		return out, err
	}
	if !ok || out.Generation != generation {
		return out, ErrInvalid
	}
	if out.Status != "begun" && out.Status != "staged" {
		return out, nil
	}
	if code == "" {
		code = "cancelled"
	}
	switch code {
	case "cancelled", "expired", "superseded", "access_ended", "other_account", "already_connected", "account_busy", "account_limited", "binding_mismatch", "exchange_lost", "refresh_required", "oauth_failed", "probe_failed", "oauth_failed:configuration", "oauth_failed:unavailable", "oauth_failed:rejected", "probe_failed:configuration", "probe_failed:unavailable", "probe_failed:rejected", "tries_exhausted":
	default:
		return out, ErrInvalid
	}

	p, _, err := t.stagePending(session)
	if err != nil {
		return out, err
	}
	if p.Credential != nil {
		if _, err := t.retire(); err != nil {
			return out, err
		}
	}
	out.Status = "dropped"
	out.Code = code
	switch code {
	case "expired":
		out.Status = "expired"
	case "tries_exhausted":
		out.Status = "failed"
	}
	if err := t.tx.Bucket(bucketStaging).Delete([]byte(session)); err != nil {
		return out, err
	}
	return out, t.putStageOutcome(out)
}

// StageBinding returns the immutable binding while the attempt is pending.
func (t *Tx) StageBinding(session string) (StageBinding, bool, error) {
	p, ok, err := t.stagePending(session)
	return p.Binding, ok, err
}

// StagedCredential is available only to the activation path. Ordinary credential lookups never see it.
// A later activation still has to recheck the session in its committing transaction.
func (s *Store) StagedCredential(ctx context.Context, session string, generation uint64) (Credential, error) {
	var row credRow
	err := s.View(func(t *Tx) error {
		out, ok, err := t.StageOutcome(session)
		if err != nil {
			return err
		}
		if !ok || out.Generation != generation || out.Status != "staged" {
			return ErrRetired
		}
		p, ok, err := t.stagePending(session)
		if err != nil {
			return err
		}
		if !ok || p.Credential == nil {
			return ErrCorrupt
		}
		if p.Deadline <= s.now().UnixMilli() {
			return ErrRetired
		}
		row = *p.Credential
		return nil
	})
	if err != nil {
		return Credential{}, err
	}
	return s.open(ctx, row)
}

// ActivateStaged commits the same generation after the caller has checked its canonical target,
// ownership, pin and account limits inside this transaction. sc may be resealed for a same-user target.
func (t *Tx) ActivateStaged(binding StageBinding, generation uint64, sc *SealedCredential, expect uint32, reconnected bool, policy StagePolicy) (StageOutcome, error) {
	session := binding.Session
	if err := t.stagingAllowed(); err != nil {
		return StageOutcome{}, err
	}
	out, err := t.checkedStageOutcome(binding, generation)
	if err != nil {
		return out, err
	}
	if out.Status != "staged" {
		return out, nil
	}
	p, ok, err := t.stagePending(session)
	if err != nil {
		return out, err
	}
	if !ok || p.Credential == nil {
		return out, ErrCorrupt
	}
	if p.Deadline <= t.s.now().UnixMilli() {
		return t.EndStage(session, generation, "expired")
	}
	if sc == nil || sc.row.Gen != generation || sc.row.Slot != p.Binding.Slot {
		return out, ErrInvalid
	}
	if p.Binding.Reconnect != "" && p.Binding.Reconnect != sc.row.Con {
		return out, ErrInvalid
	}
	retired, err := t.Retired(p.Binding.Connection, p.Binding.Slot, generation)
	if err != nil {
		return out, err
	}
	if retired {
		return t.EndStage(session, generation, "access_ended")
	}
	canonical, code, err := t.stageTarget(p, policy, true)
	if err != nil {
		return out, err
	}
	if code != "" {
		return t.EndStage(session, generation, code)
	}
	if canonical.ID != sc.row.Con {
		return out, ErrVersionConflict
	}
	if err := t.rememberStage(p, canonical.ID, generation, true); err != nil {
		return out, err
	}
	if !slices.Contains(t.AccountHoldersAt(p.Account.Connector, p.Account.Instance, p.Account.ID), canonical.ID) {
		if err := t.IndexAccountAt(p.Account.Connector, p.Account.Instance, p.Account.ID, canonical.ID); err != nil {
			return out, err
		}
	}
	if err := t.PutRecord(canonical); err != nil {
		return out, err
	}
	if err := t.PutCredential(sc, expect); err != nil {
		return out, err
	}
	// The staged ciphertext must lose its wrapping key even when activation needed another sealing.
	if _, err := t.retire(); err != nil {
		return out, err
	}
	if err := t.tx.Bucket(bucketStaging).Delete([]byte(session)); err != nil {
		return out, err
	}
	out.Status = "activated"
	out.Connection = sc.row.Con
	out.Reconnected = reconnected
	return out, t.putStageOutcome(out)
}

// ExpireStages retires attempts without needing a gateway connection.
func (t *Tx) ExpireStages() error {
	if err := t.stagingAllowed(); err != nil {
		return err
	}
	pending, err := t.pendingStages()
	if err != nil {
		return err
	}
	for _, p := range pending {
		session := p.Binding.Session
		if p.Deadline <= t.s.now().UnixMilli() {
			if p.Cancellation {
				if err := t.tx.Bucket(bucketStageOutcomes).Delete([]byte(session)); err != nil {
					return err
				}
				if err := t.tx.Bucket(bucketStaging).Delete([]byte(session)); err != nil {
					return err
				}
				t.unsummed = true
				continue
			}
			out, _, err := t.StageOutcome(session)
			if err != nil {
				return err
			}
			if _, err := t.EndStage(session, out.Generation, "expired"); err != nil {
				return err
			}
		}
	}
	return nil
}

// pendingStages takes a snapshot so callers may delete or replace entries while walking it.
func (t *Tx) pendingStages() ([]stagePending, error) {
	var pending []stagePending
	err := t.tx.Bucket(bucketStaging).ForEach(func(k, _ []byte) error {
		p, _, err := t.stagePending(string(k))
		if err == nil {
			pending = append(pending, p)
		}
		return err
	})
	return pending, err
}

func (t *Tx) retireStages(con, slot string, upTo uint64) error {
	pending, err := t.pendingStages()
	if err != nil || len(pending) == 0 {
		return err
	}
	type accountOwner struct {
		account StageAccount
		owner   string
	}
	accounts := map[accountOwner]bool{}
	record, exists, err := t.Record(con)
	if err != nil {
		return err
	}
	for _, p := range pending {
		if p.Credential == nil {
			continue
		}
		out, _, err := t.StageOutcome(p.Binding.Session)
		if err != nil {
			return err
		}
		named := p.Binding.Connection == con && (p.Binding.Slot == slot || slot == otherSlots) && out.Generation <= upTo
		indexed := exists && record.Owner == p.Binding.Owner && record.Connector == p.Account.Connector && slices.Contains(t.AccountHoldersAt(p.Account.Connector, p.Account.Instance, p.Account.ID), con)
		if named || indexed {
			accounts[accountOwner{p.Account, p.Binding.Owner}] = true
		}
	}
	for _, p := range pending {
		out, _, err := t.StageOutcome(p.Binding.Session)
		if err != nil {
			return err
		}
		named := p.Binding.Connection == con && (p.Binding.Slot == slot || slot == otherSlots)
		sameAccount := p.Credential != nil && accounts[accountOwner{p.Account, p.Binding.Owner}]
		if (named || sameAccount) && out.Generation <= upTo {
			if _, err := t.EndStage(p.Binding.Session, out.Generation, "access_ended"); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *Tx) rewrapStages(ctx context.Context, next keywrap.KeyRef) error {
	pending, err := t.pendingStages()
	if err != nil {
		return err
	}
	for _, p := range pending {
		session := p.Binding.Session
		if p.Credential == nil {
			continue
		}
		r := p.Credential
		ref, err := aead.ParseKeyRef(r.KRef)
		if err != nil {
			return ErrCorrupt
		}
		sealed, err := aead.Rewrap(ctx, t.s.kw, aead.Sealed{Ciphertext: r.CT, Wrapped: keywrap.WrappedKey{Ref: ref, Ciphertext: r.WDEK}}, t.s.aad(r.Con, r.Slot, r.Kind, r.Version), next)
		if errors.Is(err, keywrap.ErrNotFound) || errors.Is(err, keywrap.ErrUnwrap) {
			out, _, err := t.StageOutcome(session)
			if err != nil {
				return err
			}
			if _, err := t.EndStage(session, out.Generation, "access_ended"); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		r.KRef, err = aead.MarshalKeyRef(next)
		if err != nil {
			return err
		}
		r.WDEK = sealed.Wrapped.Ciphertext
		if err := t.putStagePending(p); err != nil {
			return err
		}
	}
	return nil
}

func (t *Tx) stageTarget(p stagePending, policy StagePolicy, activate bool) (brokerlocal.ConnectionRecord, string, error) {
	rec, ok, err := t.Record(p.Binding.Connection)
	if err != nil {
		return rec, "", err
	}
	if !ok || rec.Scope != brokerlocal.ScopePersonal || rec.Owner != p.Binding.Owner || rec.Status != brokerlocal.StatusActive {
		return rec, "access_ended", nil
	}
	rec, err = candidateRecord(p, rec)
	if err != nil {
		return rec, "", err
	}
	if rec.Connector != p.Account.Connector || rec.Account != "" && rec.Account != p.Account.ID {
		return rec, "other_account", nil
	}
	// A product's session proposes a connection of its own, so the account that it reconnects is at the other one.
	if p.Binding.Reconnect != "" && p.Binding.Reconnect != rec.ID {
		again, ok, err := t.Record(p.Binding.Reconnect)
		if err != nil {
			return rec, "", err
		}
		if ok && again.Owner == p.Binding.Owner && len(t.Credentials(again.ID)) > 0 && again.Account != "" && again.Account != p.Account.ID {
			return rec, "other_account", nil
		}
	}
	if policy == nil {
		return rec, "", ErrInvalid
	}
	// The policy runs before the index so host limits cannot reveal another person's connection.
	probe := rec
	probe.Account = p.Account.ID
	if _, err := policy(t, probe, false); err != nil {
		if errors.Is(err, ErrStageAccountLimited) {
			return rec, "account_limited", nil
		}
		return rec, "", err
	}
	for _, id := range t.AccountHoldersAt(p.Account.Connector, p.Account.Instance, p.Account.ID) {
		other, ok, err := t.Record(id)
		if err != nil {
			return rec, "", err
		}
		if !ok {
			return rec, "", ErrCorrupt
		}
		if len(t.Credentials(id)) == 0 {
			if t.DestructionPending() {
				return rec, "account_busy", nil
			}
			continue
		}
		if other.Scope != brokerlocal.ScopePersonal || other.Owner != p.Binding.Owner {
			return rec, "already_connected", nil
		}
		if p.Binding.Reconnect != "" && p.Binding.Reconnect != id {
			return rec, "access_ended", nil
		}
		rec = other
	}
	if p.Binding.Reconnect != "" && (rec.ID != p.Binding.Reconnect || len(t.Credentials(rec.ID)) == 0) {
		return rec, "access_ended", nil
	}
	// Check a canonical connection's current pin before the form patch could hide a concurrent local change.
	if p.Candidate != nil && rec.ID != p.Binding.Connection {
		if _, err := policy(t, rec, false); err != nil {
			if errors.Is(err, ErrStageAccountLimited) {
				return rec, "account_limited", nil
			}
			return rec, "", err
		}
	}
	rec = applyCandidate(p, rec)
	rec.Account = p.Account.ID
	out, _, err := t.StageOutcome(p.Binding.Session)
	if err != nil {
		return rec, "", err
	}
	if len(t.Credentials(rec.ID)) > 0 || activate {
		row, err := t.slotRow(rec.ID, p.Binding.Slot)
		if err != nil {
			return rec, "", err
		}
		if max(row.Newest, row.StagedNewest) > out.Generation {
			return rec, "superseded", nil
		}

	}
	if activate {
		rec, err = policy(t, rec, true)
		if errors.Is(err, ErrStageAccountLimited) {
			return rec, "account_limited", nil
		}
	}

	return rec, "", err
}

// DropStage also accepts a generation lost in a restored store. Advancing the high-water mark prevents reuse.
func (t *Tx) DropStage(binding StageBinding, generation uint64) (StageOutcome, error) {
	if err := t.stagingAllowed(); err != nil {
		return StageOutcome{}, err
	}
	out, ok, err := t.StageOutcome(binding.Session)
	if err != nil {
		return out, err
	}
	if ok {
		if generation == 0 {
			generation = out.Generation
		}
		if err := t.matchStageBinding(out, binding, generation); err != nil {
			return StageOutcome{}, err
		}
		return t.EndStage(binding.Session, generation, "cancelled")
	}
	if generation == 0 {
		// No connection or provider is needed: the final binding alone fences any already-signed late begin.
		deadline := t.s.now().Add(UnknownStageRetention).UnixMilli()
		out, err = t.BeginStage(binding, deadline)
		if err != nil {
			return out, err
		}
		out.Status, out.Code = "dropped", "cancelled"
		if err := t.putStagePending(stagePending{Binding: binding, Deadline: deadline, BeginDeadline: deadline, Cancellation: true}); err != nil {
			return out, err
		}
		return out, t.putStageOutcome(out)
	}
	given := t.number(keyGiven)
	if generation == 0 || generation > MaxGeneration || generation > given+maxAhead || binding.Session == "" || binding.Connection == "" || binding.Slot == "" {
		return out, ErrInvalid
	}
	if generation > given {
		if err := t.putNumber(keyGiven, generation); err != nil {
			return out, err
		}
	}
	hash, err := t.stageBindingHash(binding, generation)
	if err != nil {
		return out, err
	}
	out = StageOutcome{Session: binding.Session, Generation: generation, Status: "dropped", Code: "cancelled", Connection: binding.Connection, BindingHash: hash}
	return out, t.putStageOutcome(out)
}

func (t *Tx) supersedeStages(p stagePending, generation uint64, connected bool) error {
	pending, err := t.pendingStages()
	if err != nil {
		return err
	}
	for _, other := range pending {
		session := other.Binding.Session
		if other.Credential == nil {
			continue
		}
		sameSlot := other.Binding.Connection == p.Binding.Connection && other.Binding.Slot == p.Binding.Slot
		sameAccount := connected && other.Account == p.Account && other.Binding.Owner == p.Binding.Owner
		if !sameSlot && !sameAccount {
			continue
		}
		out, _, err := t.StageOutcome(session)
		if err != nil {
			return err
		}
		if out.Generation < generation {
			if _, err := t.EndStage(session, out.Generation, "superseded"); err != nil {
				return err
			}
		}
	}
	return nil
}

// ExpireStaged destroys expired pending credentials and retries outstanding key cleanup.
// A store without due work takes no write transaction.
func (s *Store) ExpireStaged(ctx context.Context) error {
	if !s.managed {
		return ErrNotManaged
	}
	if !s.TakesOrders() {
		return ErrNoOrders
	}
	due, keys := false, false
	if err := s.View(func(t *Tx) error {
		keys = t.DestructionPending()
		return t.tx.Bucket(bucketStaging).ForEach(func(k, _ []byte) error {
			p, _, err := t.stagePending(string(k))
			if err == nil && p.Deadline <= s.now().UnixMilli() {
				due = true
			}
			return err
		})
	}); err != nil {
		return err
	}
	if due {
		if err := s.Update((*Tx).ExpireStages); err != nil {
			return err
		}
		keys = true
	}
	if keys {
		return s.DestroyRetired(ctx)
	}
	return nil
}

func (t *Tx) rememberStage(p stagePending, con string, generation uint64, inherit bool) error {
	row, err := t.slotRow(con, p.Binding.Slot)
	if err != nil {
		return err
	}
	row.StagedNewest = max(row.StagedNewest, generation)
	if inherit {
		if err := t.tx.Bucket(bucketStaging).ForEach(func(k, _ []byte) error {
			other, _, err := t.stagePending(string(k))
			if err != nil {
				return err
			}
			if other.Credential != nil && other.Account == p.Account && other.Binding.Owner == p.Binding.Owner {
				out, _, err := t.StageOutcome(string(k))
				if err != nil {
					return err
				}
				row.StagedNewest = max(row.StagedNewest, out.Generation)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return t.putSlotRow(row)
}

// ActivateStage resolves the canonical same-user connection and reseals for its current version.
// The committing transaction repeats the resolution, so a concurrent sign-in cannot redirect a stale decision.
func (s *Store) ActivateStage(ctx context.Context, binding StageBinding, generation uint64, policy StagePolicy) (StageOutcome, error) {
	session := binding.Session
	for range 8 {
		var out StageOutcome
		var pending stagePending
		var target brokerlocal.ConnectionRecord
		var version uint32
		var refusal string
		err := s.View(func(t *Tx) error {
			var ok bool
			var err error
			out, err = t.checkedStageOutcome(binding, generation)
			if err != nil {
				return err
			}
			if out.Status != "staged" {
				return nil
			}
			pending, ok, err = t.stagePending(session)
			if err != nil {
				return err
			}
			if !ok || pending.Credential == nil {
				return ErrCorrupt
			}
			target, refusal, err = t.stageTarget(pending, policy, false)
			if err != nil {
				return err
			}
			meta, _, err := t.CredentialMeta(target.ID, pending.Binding.Slot)
			version = meta.Version
			return err
		})
		if err != nil || out.Status != "staged" {
			return out, err
		}
		if refusal != "" || pending.Deadline <= s.now().UnixMilli() {
			err = s.Update(func(t *Tx) error {
				current, ok, err := t.stagePending(session)
				if err != nil {
					return err
				}
				if !ok {
					out, _, err = t.StageOutcome(session)
					return err
				}
				code := "expired"
				if current.Deadline > s.now().UnixMilli() {
					_, code, err = t.stageTarget(current, policy, false)
					if err != nil {
						return err
					}
					if code == "" {
						return ErrVersionConflict
					}
				}
				out, err = t.EndStage(session, generation, code)
				return err
			})
			if errors.Is(err, ErrVersionConflict) {
				continue
			}
			return out, err
		}
		c, err := s.open(ctx, *pending.Credential)
		if err != nil {
			// A concurrent retirement can destroy the key between reading the row and opening it.
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			continue
		}
		c.Connection = target.ID
		sc, err := s.Seal(ctx, c, version+1)
		c.Secret.Clear()
		if err != nil {
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			continue
		}
		err = s.Update(func(t *Tx) error {
			var err error
			out, err = t.ActivateStaged(binding, generation, sc, version, target.ID != pending.Binding.Connection || version > 0, policy)
			return err
		})
		if errors.Is(err, ErrVersionConflict) || errors.Is(err, ErrKeyReplaced) {
			continue
		}
		if err == nil {
			_ = s.DestroyRetired(ctx)
		}
		return out, err
	}
	return StageOutcome{}, ErrVersionConflict
}

func (t *Tx) stageBindingHash(binding StageBinding, generation uint64) ([]byte, error) {
	encoded, err := dcbor.Marshal(struct {
		V          uint         `cbor:"v"`
		Workspace  string       `cbor:"workspace"`
		App        string       `cbor:"app"`
		Generation uint64       `cbor:"generation"`
		Binding    StageBinding `cbor:"binding"`
	}{1, t.s.workspace, t.s.ManagingApp(), generation, binding})
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(encoded)
	return hash[:], nil
}
func (t *Tx) matchStageBinding(out StageOutcome, binding StageBinding, generation uint64) error {
	hash, err := t.stageBindingHash(binding, generation)
	if err != nil {
		return err
	}
	if generation != out.Generation || !bytes.Equal(hash, out.BindingHash) {
		return ErrStageBindingMismatch
	}
	return nil
}
func (t *Tx) checkedStageOutcome(binding StageBinding, generation uint64) (StageOutcome, error) {
	out, ok, err := t.StageOutcome(binding.Session)
	if err != nil {
		return StageOutcome{}, err
	}
	if !ok {
		return StageOutcome{}, ErrInvalid
	}
	if err := t.matchStageBinding(out, binding, generation); err != nil {
		return StageOutcome{}, err
	}
	return out, nil
}
