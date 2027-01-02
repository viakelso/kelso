package state

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// BeginStaging fixes the binding and generation before the provider sees an authorization request.
func (s *State) BeginStaging(binding store.StageBinding, validUntil time.Time) (out store.StageOutcome, created bool, err error) {
	return s.beginStaging(binding, 10*time.Minute, validUntil)
}

func (s *State) beginStaging(binding store.StageBinding, ttl time.Duration, validUntil time.Time) (out store.StageOutcome, created bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.st.TakesOrders() || s.st.ManagingApp() == "" {
		return out, false, store.ErrNoOrders
	}
	err = s.st.Update(func(tx *store.Tx) error {
		// A queued begin may outlive a cancellation's short receipt. Check again before it can allocate anything.
		if !s.now().Before(validUntil) {
			return &grant.Error{Code: grant.RefusalGrantExpired}
		}
		_, exists, err := tx.StageOutcome(binding.Session)
		if err != nil {
			return err
		}
		if !exists {
			rec, ok, err := tx.Record(binding.Connection)
			if err != nil {
				return err
			}
			if !ok || rec.Scope != brokerlocal.ScopePersonal || rec.Owner != binding.Owner || rec.Status != brokerlocal.StatusActive {
				return store.ErrInvalid
			}
		}
		created = !exists
		out, err = tx.BeginStage(binding, s.now().Add(ttl).UnixMilli())
		return err
	})
	return
}

func (s *State) StagingDetails(binding store.StageBinding, generation uint64) (details store.StagingDetails, err error) {
	err = s.st.View(func(tx *store.Tx) error {
		var err error
		details, err = tx.StagingDetails(binding, generation)
		return err
	})
	return
}

func (s *State) ClaimStageExchange(binding store.StageBinding, generation uint64) (out store.StageOutcome, claimed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.st.Update(func(tx *store.Tx) error {
		var err error
		out, claimed, err = tx.ClaimStageExchange(binding, generation)
		return err
	})
	return
}

func (s *State) EndStaging(ctx context.Context, binding store.StageBinding, generation uint64, code string) (out store.StageOutcome, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.st.Update(func(tx *store.Tx) error {
		if _, err := tx.StagingDetails(binding, generation); err != nil {
			return err
		}
		var err error
		out, err = tx.EndStage(binding.Session, generation, code)
		return err
	})
	if err == nil {
		s.destroyRetired(ctx)
	}
	return
}

func (s *State) DropStaging(ctx context.Context, binding store.StageBinding, generation uint64) (out store.StageOutcome, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err = s.st.Update(func(tx *store.Tx) error { var err error; out, err = tx.DropStage(binding, generation); return err })
	if err == nil {
		s.destroyRetired(ctx)
	}
	return
}

// StageCredential probes once, then commits only unusable ciphertext. The old live credential is not changed.
func (s *State) StageCredential(ctx context.Context, binding store.StageBinding, generation uint64, c Commit, injected []string) (store.StageOutcome, error) {
	return s.stageCredential(ctx, binding, generation, c, injected, nil)
}

func (s *State) stageCredential(ctx context.Context, binding store.StageBinding, generation uint64, c Commit, injected []string, admission func() error) (store.StageOutcome, error) {
	details, err := s.StagingDetails(binding, generation)
	if err != nil {
		return store.StageOutcome{}, err
	}
	if details.Outcome.Status != "begun" {
		return details.Outcome, nil
	}
	var rec brokerlocal.ConnectionRecord
	err = s.st.View(func(tx *store.Tx) error { var err error; rec, err = tx.StageRecord(binding, generation); return err })
	if errors.Is(err, store.ErrRetired) {
		return s.EndStaging(ctx, binding, generation, "access_ended")
	}
	if err != nil {
		return store.StageOutcome{}, err
	}
	if c.Kind != store.KindOAuth2 && c.Kind != store.KindToken || c.Connection != binding.Connection || c.Slot != binding.Slot || !slices.Equal(c.Destination, s.Destination(rec)) {
		return store.StageOutcome{}, destinationChanged()
	}
	mf, ok := s.ms.Get(rec.Connector, rec.Major)
	if !ok || mf.Manifest.Account == nil {
		return store.StageOutcome{}, refuse(brokerlocal.CodeAccountProbeFailed, "")
	}
	cred := store.Credential{Connection: rec.ID, Slot: binding.Slot, Kind: c.Kind, Secret: store.NewSecret(c.Secret), Scopes: slices.Clone(c.Scopes), Servers: rec.Servers(binding.Slot, s.files(rec)), Generation: generation, ExpiresAt: c.ExpiresAt, ClientID: c.ClientID, Variant: c.Variant, App: c.App}
	defer cred.Secret.Clear()
	acct, err := s.prober.Probe(ctx, ProbeRequest{Record: rec, Manifest: mf.Manifest, Slot: binding.Slot, Credential: cred, StagedInput: c.Kind == store.KindToken})
	if err != nil {
		if c.Kind == store.KindToken {
			if _, ok := errors.AsType[*ProbeFailure](err); ok {
				return store.StageOutcome{}, err
			}
			return store.StageOutcome{}, &ProbeFailure{Code: "probe_failed", Class: "rejected", Sent: true}
		}
		return store.StageOutcome{}, probeRefusal(err)
	}
	if !grant.AccountIDOK(acct.ID) || stageAccountLeaks(acct, injected) {
		return store.StageOutcome{}, refuse(brokerlocal.CodeAccountProbeFailed, "")
	}
	if c.Kind == store.KindToken && rec.Connector == "gitlab" {
		cred.Scopes, cred.ExpiresAt = slices.Clone(acct.TokenScopes), acct.TokenExpiresAt
	}
	instance, err := s.accountInstance(rec)
	if err != nil {
		return store.StageOutcome{}, err
	}
	if _, err := s.accountNames(ctx, rec.Connector, instance, acct.ID); err != nil {
		return store.StageOutcome{}, err
	}
	var said *bool
	if c.Kind == store.KindOAuth2 && (len(mf.Manifest.Account.StableID) > 0 || mf.Manifest.Account.Steady == manifest.SteadySignIn) {
		yes := true
		said = &yes
	}
	requested := rec.Ceiling
	cred.Identity = &store.CredentialIdentity{RequestedCeiling: &requested, ID: acct.ID, Label: stageLabel(acct.Label), Host: store.FenceInstance(rec.Fence), Steady: mf.Manifest.Account.IsSteady(acct.Kind, said), Earlier: acct.Earlier, ActsAs: acct.ActsAs, ActsAsFixed: acct.ActsAsFixed}
	if c.Consent != nil {
		one := *c.Consent
		if c.Kind == store.KindToken && rec.Connector == "gitlab" {
			one.Scopes, one.NoScopes = slices.Clone(cred.Scopes), brokerlocal.NoScopes(cred.Scopes)
		}
		if c.App != nil {
			one.App = *c.App
		}
		one.Account, one.At = acct.ID, s.now().UnixMilli()
		cred.Consents = []store.Consent{one}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, err := s.SignInConsumer(SourceTunnel, "")
	if err != nil {
		return store.StageOutcome{}, err
	}
	if !current.Known() || current != c.Consumer {
		return store.StageOutcome{}, otherConsumer("")
	}
	var out store.StageOutcome
	for range 8 {
		sealed, sealErr := s.st.Seal(ctx, cred, 1)
		if sealErr != nil {
			return out, sealErr
		}
		err = s.st.Update(func(tx *store.Tx) error {
			now, err := tx.StageRecord(binding, generation)
			if errors.Is(err, store.ErrRetired) {
				out, err = tx.EndStage(binding.Session, generation, "access_ended")
				return err
			}
			if err != nil {
				return err
			}
			if !SameDestination(rec, now) {
				return destinationChanged()
			}
			policy := s.inputStagePolicy(rec, mf.Manifest, admission)
			out, err = tx.PutStaged(binding, generation, sealed, s.now().Add(5*time.Minute).UnixMilli(), store.StageAccount{Connector: rec.Connector, Instance: instance, ID: acct.ID}, policy)
			return err
		})
		if !errors.Is(err, store.ErrKeyReplaced) {
			break
		}
	}

	if err == nil {
		s.destroyRetired(ctx)
	}
	return out, err
}

// ActivateStaging uses the same account/consent policy as ordinary sign-in, inside the atomic activation. checkApp refuses an OAuth
// app that the store may not use any more, and says whether the host states that it is marked for AI agents.
func (s *State) ActivateStaging(ctx context.Context, binding store.StageBinding, generation uint64, checkApp func(brokerlocal.ConnectionRecord, store.Credential) (forAgents bool, err error)) (store.StageOutcome, error) {
	if err := s.st.ExpireStaged(ctx); err != nil {
		return store.StageOutcome{}, err
	}
	var expected brokerlocal.ConnectionRecord
	var admission func() error
	detailsBefore, err := s.StagingDetails(binding, generation)
	if err != nil {
		return store.StageOutcome{}, err
	}
	if detailsBefore.Outcome.Status != "staged" {
		return detailsBefore.Outcome, nil
	}
	err = s.st.View(func(tx *store.Tx) error {
		var err error
		expected, err = tx.StageRecord(binding, generation)
		return err
	})
	if errors.Is(err, store.ErrRetired) {
		return s.EndStaging(ctx, binding, generation, "access_ended")
	}
	if err != nil {
		return store.StageOutcome{}, err
	}
	if detailsBefore.SealedInput {
		admission, err = s.checkInput(ctx, expected)
	}
	current, readErr := s.StagingDetails(binding, generation)
	if readErr != nil {
		return store.StageOutcome{}, readErr
	}
	if current.Outcome.Status != "staged" {
		return current.Outcome, nil
	}
	if err != nil {
		return store.StageOutcome{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	details, err := s.StagingDetails(binding, generation)
	if err != nil {
		return store.StageOutcome{}, err
	}
	if details.Outcome.Status != "staged" {
		return details.Outcome, nil
	}
	c, err := s.st.StagedCredential(ctx, binding.Session, generation)
	if err != nil {
		return store.StageOutcome{}, err
	}
	defer c.Secret.Clear()
	consumer, err := s.SignInConsumer(SourceTunnel, "")
	if err != nil {
		return store.StageOutcome{}, err
	}
	if !consumer.Known() || len(c.Consents) != 1 || c.Consents[0].Consumer != consumer {
		return store.StageOutcome{}, otherConsumer("")
	}
	var ids []string
	if err := s.st.View(func(tx *store.Tx) error {
		ids = tx.AccountHoldersAt(details.Account.Connector, details.Account.Instance, details.Account.ID)
		return nil
	}); err != nil {
		return store.StageOutcome{}, err
	}
	ids = append(ids, binding.Connection)
	held := map[string]heldConsents{}
	for _, id := range ids {
		h, err := s.heldConsents(ctx, id, binding.Slot)
		if err != nil {
			return store.StageOutcome{}, err
		}
		held[id] = h
	}
	policy := func(tx *store.Tx, rec brokerlocal.ConnectionRecord, activate bool) (brokerlocal.ConnectionRecord, error) {
		mf, ok := s.ms.Get(rec.Connector, rec.Major)
		if !ok {
			return rec, refuse(brokerlocal.CodeManifestUnknown, "")
		}
		next, err := s.inputStagePolicy(expected, mf.Manifest, admission)(tx, rec, activate)
		if err != nil {
			return rec, err
		}
		if err := s.admit(tx, held[rec.ID], rec.ID, binding.Slot, consumer); err != nil {
			return rec, err
		}
		forAgents := false
		if checkApp != nil {
			if forAgents, err = checkApp(rec, c); err != nil {
				return rec, err
			}
		}
		if err := CheckServers(mf.Manifest, rec, c.Meta()); err != nil {
			return rec, err
		}
		if !activate {
			return next, nil
		}
		before, _, err := tx.Record(rec.ID)
		if err != nil {
			return rec, err
		}
		next = withStatement(mf.Manifest, forAgents, next)
		if !slices.Contains(tx.AccountHoldersAt(details.Account.Connector, details.Account.Instance, details.Account.ID), rec.ID) {
			if err := tx.IndexAccountAt(details.Account.Connector, details.Account.Instance, details.Account.ID, rec.ID); err != nil {
				return rec, err
			}
		}
		if c.Identity != nil {
			next.AccountActsAs = c.Identity.ActsAs
			if err := s.knowAccount(tx, next, c.Identity.Earlier, !c.Identity.ActsAsFixed); err != nil {
				return rec, err
			}
		}
		if err := s.logChange(tx, brokerlocal.ChangeLogEntry{Source: SourceTunnel, Kind: brokerlocal.KindCredential, ID: rec.ID, PrevDigest: recordDigest(before), NewDigest: recordDigest(next), Outcome: brokerlocal.OutcomeApplied}); err != nil {
			return rec, err
		}
		return next, nil
	}
	out, err := s.st.ActivateStage(ctx, binding, generation, policy)
	if err == nil {
		s.maintain()
	}
	return out, err
}

// withStatement is rec with the host's statement about the OAuth app that made its new sign-in: with it, that one sign-in serves the
// service's MCP servers too. Nothing else decides this, neither what the record said before nor what the gateway proposed. It changes
// in the same step as the credential, so a sign-in through an app without the statement never reaches those servers. They are the
// installed connector's own, which a new account gets as well, so an older record that lacks one gets it here.
func withStatement(m manifest.Manifest, forAgents bool, rec brokerlocal.ConnectionRecord) brokerlocal.ConnectionRecord {
	field := manifest.OneClientField(m)
	if _, set := rec.Config[field]; field == "" || !forAgents && !set {
		return rec
	}
	rec.Config, rec.Fence = maps.Clone(rec.Config), maps.Clone(rec.Fence)
	if rec.Config == nil {
		rec.Config = map[string]string{}
	}
	rec.Config[field] = manifest.OneClientStated
	reach := slices.Clone(rec.Fence[brokerlocal.SlotDefault])
	for i := range m.MCP {
		if !m.MCP[i].OneClientFor(rec.Config) {
			continue
		}
		t, err := netguard.ParseURL(m.MCP[i].URL)
		if err != nil {
			continue // a manifest is checked when it is loaded
		}
		server := brokerlocal.FenceEntryOf(t)
		switch {
		case !forAgents:
			reach = slices.DeleteFunc(reach, func(e brokerlocal.FenceEntry) bool { return e.URL() == server.URL() })
		case !brokerlocal.InFence(reach, t):
			reach = append(reach, server)
		}
	}
	if !forAgents {
		delete(rec.Config, field)
	}
	rec.Fence[brokerlocal.SlotDefault] = reach
	return rec
}

// StagingResult returns private gateway metadata only while its credential is still present.
func (s *State) StagingResult(ctx context.Context, binding store.StageBinding, generation uint64, op string) (*brokerv1.StagingResult, error) {
	if err := s.st.ExpireStaged(ctx); err != nil {
		return nil, err
	}
	details, err := s.StagingDetails(binding, generation)
	if err != nil {
		return nil, err
	}
	out := details.Outcome
	if op == grant.OpStagingStage {
		if err := s.st.View(func(tx *store.Tx) error { var err error; out, err = tx.RepeatStage(binding, generation); return err }); err != nil {
			return nil, err
		}
	}
	result := &brokerv1.StagingResult{Session: out.Session, Generation: out.Generation, Status: out.Status, Code: out.Code, Connection: out.Connection, Reconnected: out.Reconnected, AccessEnded: out.AccessEnded, DeadlineMs: details.Deadline}
	if op == grant.OpStagingDrop && out.Status == "activated" {
		result.Status = "already_activated"
	}
	if base, class, ok := strings.Cut(result.Code, ":"); ok {
		result.Code, result.FailureClass = base, class
	}
	var c store.Credential
	if details.Outcome.Status == "staged" {
		c, err = s.st.StagedCredential(ctx, binding.Session, generation)
	} else if details.Outcome.Status == "activated" && !out.AccessEnded {
		c, err = s.st.Credential(ctx, out.Connection, binding.Slot)
	} else {
		if result.Status == "staged" {
			result.AccessEnded = true
		}
		return result, nil
	}
	if err != nil {
		if errors.Is(err, store.ErrRetired) || errors.Is(err, store.ErrNotFound) {
			result.AccessEnded = true
			return result, nil
		}
		return nil, err
	}
	defer c.Secret.Clear()
	identity := c.Identity
	if identity == nil {
		rec, ok, err := s.Record(out.Connection)
		if err != nil || !ok {
			return result, err
		}
		identity = &store.CredentialIdentity{ID: rec.Account, Label: rec.Account, Host: store.FenceInstance(rec.Fence)}
	}
	result.Account = &brokerv1.StagingAccount{Id: identity.ID, Host: identity.Host, Label: identity.Label, Steady: identity.Steady, Scopes: slices.Clone(c.Scopes), NoScopes: brokerlocal.NoScopes(c.Scopes)}
	if err := s.st.View(func(tx *store.Tx) error {
		rec, exists, err := tx.Record(out.Connection)
		if err != nil || !exists {
			return err
		}
		proposed := rec.Ceiling
		if identity.RequestedCeiling != nil {
			proposed = *identity.RequestedCeiling
		}
		rec.Account = identity.ID
		effective, err := s.effective(tx, rec)
		if err != nil {
			return err
		}
		most := uint64(brokerlocal.MaxFileBytes)
		if m, ok := s.ms.Get(rec.Connector, rec.Major); ok {
			most = m.Manifest.FileMaxBytes()
		}
		result.Limited = brokerlocal.WiderThanCap(withoutOwner(effective, effective.Ceiling), withoutOwner(rec, proposed), most) ||
			effective.Status != brokerlocal.StatusActive
		return nil
	}); err != nil {
		return nil, err
	}
	return result, nil
}

func stageLabel(value string) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
	runes := []rune(value)
	if len(runes) > 512 {
		runes = runes[:512]
	}
	return string(runes)
}

func stageAccountLeaks(account Account, secrets []string) bool {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		for _, form := range leakscan.Forms([]byte(secret)) {
			for _, field := range []string{account.ID, account.Label, account.Earlier, account.ActsAs, account.Context} {
				if strings.Contains(field, string(form)) {
					return true
				}
			}
		}
	}
	return false
}
