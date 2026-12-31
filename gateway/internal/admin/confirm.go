package admin

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/webauthn"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// Owner confirmations at the gateway (26 Owner-confirmed connections, Gateway and admin).

// ConfirmationLifetime is how long a statement from PrepareConnectionConfirmation stays valid.
const ConfirmationLifetime = core.ConfirmationLifetime

// maxStatementBytes bounds a statement a client sends back (a record is a few KiB at most).
const maxStatementBytes = 16 << 10

// newSpec is a new connection as a create (or its confirmation) asks for it, checked as a create checks it.
type newSpec struct {
	label, shortcut, scope, owner string
	group                         string
	m                             *manifest.Manifest
	major                         int
	config                        map[string]string
	fence                         map[string][]brokerlocal.FenceEntry
	ceiling                       brokerlocal.Ceiling
	// confirm: the fence takes config on a host that isn't well-known, so only an owner confirmation (or the broker
	// host) creates it.
	confirm bool
}

// newSpec checks a create body (confirmed: one an owner confirmation covers): label, shortcut, scope and owner, connector and major, config against the manifest
// (its patterns; refused for a connector that declares none; settings no fence template uses, such as Google's
// sizes, are taken without a confirmation), the ceiling.
func (a *Admin) newSpec(ctx context.Context, p core.Principal, body *gen.ConnectionCreate, confirmed bool) (newSpec, error) {
	if body == nil || !brokerlocal.ValidLabel(body.Label) || ids.Check(ids.PrefixConnection, body.Label) == nil {
		return newSpec{}, kelso.New(problem.InvalidInput, "label")
	}
	// shortcut is a permission shortcut for this connection (30 Shortcuts); none: the workspace's permission
	// settings. An owner confirmation (26) covers the connection record, not its policy entry, so it can't carry
	// full-access: that loosening is made in the permission settings, with a touch bound to it.
	s := newSpec{label: body.Label, group: body.BrokerGroup}
	if body.Shortcut != nil {
		if !body.Shortcut.Valid() {
			return newSpec{}, kelso.New(problem.InvalidInput, "shortcut")
		}
		if *body.Shortcut == gen.ShortcutFullAccess && confirmed {
			return newSpec{}, kelso.New(problem.InvalidInput,
				"shortcut: full-access isn't set with an owner confirmation; create the connection, then set it in the permission settings")
		}
		s.shortcut = string(*body.Shortcut)
	}
	var err error
	switch {
	case body.Scope != nil && *body.Scope == gen.ConnectionCreateScopePersonal:
		s.scope = brokerlocal.ScopePersonal
	case body.Scope != nil || body.Owner != nil:
		s.scope = brokerlocal.ScopeShared
	default:
		if s.scope, err = a.unnamedScope(ctx, p); err != nil {
			return newSpec{}, err
		}
	}
	if s.scope == brokerlocal.ScopePersonal {
		s.owner = string(p.Root())
		if body.Owner != nil {
			s.owner = *body.Owner
		}
		if ids.Check(ids.PrefixUser, s.owner) != nil {
			return newSpec{}, kelso.New(problem.InvalidInput, "owner: a personal connection belongs to a user")
		}
	} else if body.Owner != nil {
		return newSpec{}, kelso.New(problem.InvalidInput, "owner: only for a personal connection")
	}
	var owner *string
	if s.owner != "" {
		owner = &s.owner
	}
	if err := mayChange(p, s.scope, owner); err != nil {
		return newSpec{}, err
	}
	if s.m, s.major, err = a.manifest(body.Connector, body.Major); err != nil {
		return newSpec{}, err
	}
	s.config = map[string]string{}
	if body.Config != nil {
		s.config = *body.Config
	}
	takes := manifest.TakesConfig(*s.m)
	if len(s.m.Config) == 0 && len(s.config) > 0 {
		return newSpec{}, kelso.New(problem.InvalidInput, "config: this connector takes none")
	}
	if s.fence, err = manifest.ResolveFence(*s.m, s.config); err != nil {
		if len(s.m.Config) > 0 {
			return newSpec{}, kelso.New(problem.InvalidInput, "config: "+configHint(*s.m))
		}
		return newSpec{}, internal(err)
	}
	s.confirm = takes && !manifest.WellKnownConfig(*s.m, s.config)
	s.ceiling = presetCeiling(s.shortcut, s.m)
	if body.Ceiling != nil {
		if s.ceiling, err = localCeiling(*body.Ceiling); err != nil {
			return newSpec{}, err
		}
	}
	if s.scope == brokerlocal.ScopePersonal {
		// The personal binding at the broker (14): only chains rooted at the owner run on it.
		s.ceiling.RootPrincipals = []string{s.owner}
	}
	return s, nil
}

// unnamedScope is the scope of the create whose request names none: the one the person confirmed (the lines a verified
// step-up showed, or what ctx carries from another confirmation), else the default. Working the default out again
// after the confirmation would let somebody who joins in between turn a personal connection into a shared one.
func (a *Admin) unnamedScope(ctx context.Context, p core.Principal) (string, error) {
	if s := core.ConnectionScope(ctx); s != "" {
		return s, nil
	}
	lines, ok := core.ShownLines(ctx)
	if !ok {
		return a.defaultScope(ctx, p)
	}
	for _, scope := range []string{brokerlocal.ScopePersonal, brokerlocal.ScopeShared} {
		if slices.Contains(lines, ConnectionScopeLines(p, scope, "")[0]) {
			return scope, nil
		}
	}
	return "", kelso.New(problem.Conflict, "the step-up didn't show who may use the connection; name a scope and confirm again")
}

// confirmedScope returns ctx with the scope of the record an owner confirmation carries, for a create that names none.
// The proof isn't verified yet: verifyConfirmation refuses a record that isn't the one this request then builds.
func confirmedScope(ctx context.Context, proof gen.ConnectionConfirmationProof) context.Context {
	st, err := base64.RawURLEncoding.DecodeString(proof.Statement)
	if err != nil || len(st) == 0 || len(st) > maxStatementBytes {
		return ctx
	}
	stmt, err := brokerlocal.DecodeStatement(st)
	if err != nil {
		return ctx
	}
	rec, err := brokerlocal.DecodeRecord(stmt.Rec)
	if err != nil || rec.Scope != brokerlocal.ScopePersonal && rec.Scope != brokerlocal.ScopeShared {
		return ctx
	}
	return core.WithConnectionScope(ctx, rec.Scope)
}

// NewConnectionScope is the scope a create by p that names none gets now, for a review or a log that shows it.
func (a *Admin) NewConnectionScope(ctx context.Context, p core.Principal) (string, error) {
	return a.defaultScope(ctx, p)
}

// defaultScope is the scope of a new connection whose request names none (14 Shared and personal connections): personal
// for the workspace's only active member, else shared. Alone, shared and personal differ only later: a shared connection
// would open to whoever joins, without anybody having decided it.
func (a *Admin) defaultScope(ctx context.Context, p core.Principal) (string, error) {
	scope := brokerlocal.ScopeShared
	err := a.tx(ctx, func(q *store.Queries) error {
		alone, err := q.MemberAlone(ctx, string(a.cfg.Workspace), string(p.Root()))
		if err != nil {
			return internal(err)
		}
		if alone {
			scope = brokerlocal.ScopePersonal
		}
		return nil
	})
	return scope, err
}

// configHint names the config fields a manifest asks for, for a refusal that never quotes the input.
func configHint(m manifest.Manifest) string {
	out := "the connector asks for"
	for i, f := range m.Config {
		if i > 0 {
			out += ","
		}
		out += " " + f.Name
		if f.Description != "" {
			out += " (" + f.Description + ")"
		}
	}
	return out
}

// record is the exact connection record a CREATE proposes for the spec, and its dCBOR bytes.
func (s newSpec) record(id string) (brokerlocal.ConnectionRecord, []byte, error) {
	rec := brokerlocal.ConnectionRecord{V: brokerlocal.Version, ID: id, Connector: s.m.ID, Major: uint(s.major),
		Config: s.config, Fence: s.fence, Slots: manifest.Slots(*s.m), Scope: s.scope, Owner: s.owner,
		Ceiling: s.ceiling, Status: brokerlocal.StatusActive}
	if err := brokerlocal.ValidateRecord(rec); err != nil {
		return rec, nil, kelso.New(problem.InvalidInput, "connection: "+err.Error())
	}
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		return rec, nil, internal(err)
	}
	return rec, obj, nil
}

// confirmed is a verified owner confirmation: the connection id and the broker it names, the record it carries, and
// what the CREATE proposal sends along.
type confirmed struct {
	id, broker          string
	rec                 []byte
	statement, evidence []byte
	credential          string // the passkey's fingerprint, for the audit entry
}

func confirmationRefused(detail string) error {
	return &kelso.Error{Code: problem.InvalidInput, Refusal: brokerlocal.CodeConfirmationInvalid, Detail: "confirmation: " + detail}
}

// owner checks that the caller is an owner acting as themself: a confirmation is a person's passkey.
func owner(p core.Principal) error {
	if p.Kind != ids.KindUser || p.ID != p.Root() || p.App != "" || !slices.Contains(p.Roles, "owner") {
		return kelso.New(problem.LevelRequired, "an owner confirms a connection to a self-hosted service with their passkey")
	}
	return nil
}

// approvers returns the caller's own passkeys among the approver set brokers pin.
func (a *Admin) approvers(ctx context.Context, p core.Principal) (brokerlocal.ApproverSet, error) {
	if a.cfg.Owners == nil {
		return brokerlocal.ApproverSet{}, kelso.New(problem.InvalidInput, "owner confirmations are not available on this gateway")
	}
	set, err := a.cfg.Owners.Approvers(ctx, a.cfg.Workspace)
	if err != nil {
		return brokerlocal.ApproverSet{}, internal(err)
	}
	set.Approvers = slices.DeleteFunc(set.Approvers, func(ap brokerlocal.Approver) bool { return ap.User != string(p.Root()) })
	if len(set.Approvers) == 0 {
		return set, kelso.New(problem.InvalidInput, "confirmation: you have no passkey to confirm with")
	}
	return set, nil
}

// verifyConfirmation checks a confirmation as the broker will (26 Gateway and admin): the statement names this
// workspace and the request's label, its record is the exact one this request builds with the statement's connection
// id, and the assertion is the caller's own passkey (an owner) over it, within its window. The caller then checks
// the broker it names.
func (a *Admin) verifyConfirmation(ctx context.Context, p core.Principal, s newSpec, proof gen.ConnectionConfirmationProof) (confirmed, error) {
	return a.verifyProof(ctx, p, s.label, proof, func(id string) ([]byte, error) {
		_, obj, err := s.record(id)
		return obj, err
	})
}

// verifyProof checks an owner confirmation of a connection record: the statement names this workspace and label,
// its record decodes with a connection id, and is byte for byte the record expect builds for that id; the
// assertion is the caller's own passkey (an owner) over the statement, within its window.
func (a *Admin) verifyProof(ctx context.Context, p core.Principal, label string, proof gen.ConnectionConfirmationProof,
	expect func(id string) ([]byte, error)) (confirmed, error) {
	if err := owner(p); err != nil {
		return confirmed{}, err
	}
	pins, err := a.approvers(ctx, p)
	if err != nil {
		return confirmed{}, err
	}
	st, err := base64.RawURLEncoding.DecodeString(proof.Statement)
	if err != nil || len(st) == 0 || len(st) > maxStatementBytes {
		return confirmed{}, confirmationRefused("statement")
	}
	stmt, err := brokerlocal.DecodeStatement(st)
	if err != nil || stmt.Wsp != string(a.cfg.Workspace) || stmt.Label != label {
		return confirmed{}, confirmationRefused("the statement isn't for this request")
	}
	got, err := brokerlocal.DecodeRecord(stmt.Rec)
	if err != nil || ids.Check(ids.PrefixConnection, got.ID) != nil {
		return confirmed{}, confirmationRefused("the statement isn't for this request")
	}
	obj, err := expect(got.ID)
	if err != nil {
		return confirmed{}, err
	}
	if !bytes.Equal(obj, stmt.Rec) {
		return confirmed{}, confirmationRefused("the confirmed connection differs from this request")
	}
	raw, err := json.Marshal(proof.Credential)
	if err != nil {
		return confirmed{}, confirmationRefused("credential")
	}
	as, err := webauthn.ParseAssertion(raw)
	if err != nil {
		return confirmed{}, confirmationRefused("credential")
	}
	ev, err := brokerlocal.MarshalEvidence(brokerlocal.ConnectionEvidence{Cred: as.CredentialID, AD: as.AuthenticatorData,
		CDJ: as.ClientDataJSON, Sig: as.Signature})
	if err != nil {
		return confirmed{}, confirmationRefused("credential")
	}
	_, ap, err := brokerlocal.VerifyConfirmation(st, ev, brokerlocal.Expect{Workspace: string(a.cfg.Workspace), Broker: stmt.Brk,
		Object: obj, Now: a.now()}, pins)
	if err != nil {
		a.cfg.Log.InfoContext(ctx, "owner confirmation refused", "reason", err.Error())
		return confirmed{}, confirmationRefused("the passkey assertion doesn't verify, or the statement expired: confirm again")
	}
	return confirmed{id: got.ID, broker: stmt.Brk, rec: obj, statement: st, evidence: ev,
		credential: brokerlocal.Fingerprint(ap.Key)}, nil
}

// lockBroker holds the confirmation's broker as pickBroker holds the one it picks: in the group, active and
// connected.
func (a *Admin) lockBroker(ctx context.Context, q *store.Queries, group, brk string) (store.Broker, error) {
	if !connected(a.cfg.Hub, a.cfg.Workspace)[core.BrokerID(brk)] {
		return store.Broker{}, kelso.New(problem.BrokerUnavailable, "the broker the confirmation names isn't connected")
	}
	locked, err := q.BrokerLockShare(ctx, string(a.cfg.Workspace), brk)
	if err != nil {
		return store.Broker{}, internal(err)
	}
	if len(locked) != 1 || locked[0].GroupID != group || locked[0].Status != "active" {
		return store.Broker{}, confirmationRefused("the broker it names isn't an active broker of the group")
	}
	if a.mode(core.BrokerID(brk)) == brokerlocal.ModeLocal {
		return store.Broker{}, modeLocal("this broker's connections are created on its host: kelso-broker connection add")
	}
	return locked[0], nil
}

// PrepareConnectionConfirmation builds the statement an owner confirms with a passkey to create a connection on a
// host that isn't well-known (26 Gateway and admin). It checks what a create checks, picks the connection id and a
// connected broker of the group that pins one of the caller's passkeys, and answers the statement with its WebAuthn
// request options. Nothing is stored: the create carries the statement back.
func (a *Admin) PrepareConnectionConfirmation(ctx context.Context, req gen.PrepareConnectionConfirmationRequestObject) (gen.PrepareConnectionConfirmationResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	if err := owner(p); err != nil {
		return nil, err
	}
	s, err := a.newSpec(ctx, p, req.Body, true)
	if err != nil {
		return nil, err
	}
	if req.Body.Confirmation != nil {
		return nil, kelso.New(problem.InvalidInput, "confirmation: not part of the request to confirm")
	}
	mine, err := a.approvers(ctx, p)
	if err != nil {
		return nil, err
	}
	var brk string
	var allow [][]byte
	err = a.tx(ctx, func(q *store.Queries) error {
		gs, err := q.BrokerGroupGet(ctx, string(a.cfg.Workspace), s.group)
		if err != nil {
			return internal(err)
		}
		if len(gs) != 1 {
			return kelso.New(problem.NotFound, "broker group")
		}
		if err := a.labelFree(ctx, q, s.label); err != nil {
			return err
		}
		bs, err := q.BrokerListActiveInGroup(ctx, string(a.cfg.Workspace), gs[0].ID)
		if err != nil {
			return internal(err)
		}
		conn := connected(a.cfg.Hub, a.cfg.Workspace)
		online := false
		modes := map[string]bool{}
		for _, b := range bs {
			if !conn[core.BrokerID(b.ID)] {
				continue
			}
			online = true
			// 27: a local broker creates nothing from here; a connection that needs no confirmation is confirmed
			// only for a confirmed broker.
			mode := a.mode(core.BrokerID(b.ID))
			modes[mode] = true
			if mode == brokerlocal.ModeLocal || (!s.confirm && mode != brokerlocal.ModeConfirmed) {
				continue
			}
			pinned, _ := a.cfg.Hub.ApproverCreds(a.cfg.Workspace, core.BrokerID(b.ID))
			for _, ap := range mine.Approvers {
				if slices.ContainsFunc(pinned, func(c []byte) bool { return bytes.Equal(c, ap.Cred) }) {
					allow = append(allow, ap.Cred)
				}
			}
			if len(allow) > 0 {
				brk = b.ID
				return nil
			}
		}
		switch {
		case !online:
			return kelso.New(problem.BrokerUnavailable, "no broker of the group is connected")
		case !s.confirm && !modes[brokerlocal.ModeConfirmed] && !modes[brokerlocal.ModeRemote]:
			return modeLocal("connections of this broker group are created on the broker host: kelso-broker connection add")
		case !s.confirm && !modes[brokerlocal.ModeConfirmed]:
			return kelso.New(problem.InvalidInput, "config: this connection needs no owner confirmation; create it")
		case s.confirm && !modes[brokerlocal.ModeRemote] && !modes[brokerlocal.ModeConfirmed]:
			return modeLocal("connections of this broker group are created on the broker host: kelso-broker connection add")
		}
		return &kelso.Error{Code: problem.InvalidInput, Refusal: brokerlocal.CodeApproversUnpinned,
			Detail: "no connected broker of the group pins your passkey: on its host, run kelso-broker approvers show, then kelso-broker approvers pin --expect <its digest> (or create the connection there: kelso-broker connection add)"}
	})
	if err != nil {
		return nil, err
	}
	id := ids.New(ids.PrefixConnection)
	rec, obj, err := s.record(id)
	if err != nil {
		return nil, err
	}
	out, err := a.statement(ctx, brk, s.label, rec, obj, allow)
	if err != nil {
		return nil, err
	}
	return gen.PrepareConnectionConfirmation200JSONResponse(out), nil
}

// statement builds the connection statement for record rec (dCBOR obj) on broker brk under label, with the
// WebAuthn request options for the passkeys allow, valid for ConfirmationLifetime.
func (a *Admin) statement(ctx context.Context, brk, label string, rec brokerlocal.ConnectionRecord, obj []byte, allow [][]byte) (gen.ConnectionConfirmation, error) {
	now := a.now()
	exp := now.Add(ConfirmationLifetime)
	st, err := brokerlocal.MarshalStatement(brokerlocal.ConnectionStatement{V: brokerlocal.Version, Wsp: string(a.cfg.Workspace),
		Brk: brk, Rec: obj, Label: label, Iat: uint64(now.Unix()), Exp: uint64(exp.Unix())}) //nolint:gosec // G115: a clock after 1970
	if err != nil {
		return gen.ConnectionConfirmation{}, internal(err)
	}
	opts, err := a.cfg.Owners.ConfirmationOptions(ctx, brokerlocal.ConfirmationChallenge(st), allow, ConfirmationLifetime)
	if err != nil {
		return gen.ConnectionConfirmation{}, internal(err)
	}
	var pk map[string]any
	if err := json.Unmarshal(opts, &pk); err != nil {
		return gen.ConnectionConfirmation{}, internal(err)
	}
	return gen.ConnectionConfirmation{ConnectionId: rec.ID, Broker: brk,
		Statement: base64.RawURLEncoding.EncodeToString(st), PublicKey: pk, Fence: fenceURLs(rec.Fence),
		ExpiresAt: gen.Time(time.Unix(exp.Unix(), 0).UTC())}, nil
}

// fenceURLs lists a resolved fence as URLs, without duplicates across slots, sorted.
func fenceURLs(fence map[string][]brokerlocal.FenceEntry) []string {
	out := []string{}
	for _, entries := range fence {
		for _, e := range entries {
			host := e.Host
			if e.Port != nil {
				host += ":" + strconv.Itoa(int(*e.Port))
			}
			out = append(out, e.Scheme+"://"+host+e.PathPrefix)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// OpenConnectionConfirmationHandOff keeps a statement from PrepareConnectionConfirmation for the owner's browser (28
// Owner confirmations from the CLI): the CLI that can't run the passkey ceremony itself polls for the assertion and
// creates with it. The statement must be for this workspace, unexpired, within the confirmation lifetime and name an
// active broker; the create checks the rest, and the broker checks it all again.
func (a *Admin) OpenConnectionConfirmationHandOff(ctx context.Context, req gen.OpenConnectionConfirmationHandOffRequestObject) (gen.OpenConnectionConfirmationHandOffResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	if err := owner(p); err != nil {
		return nil, err
	}
	if a.cfg.HandOffs == nil {
		return nil, kelso.New(problem.NotFound, "owner confirmations can't be handed off on this gateway")
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "statement")
	}
	st, err := base64.RawURLEncoding.DecodeString(req.Body.Statement)
	if err != nil || len(st) == 0 || len(st) > maxStatementBytes {
		return nil, confirmationRefused("statement")
	}
	stmt, err := brokerlocal.DecodeStatement(st)
	if err != nil || stmt.Wsp != string(a.cfg.Workspace) {
		return nil, confirmationRefused("the statement isn't for this gateway")
	}
	rec, err := brokerlocal.DecodeRecord(stmt.Rec)
	if err != nil || ids.Check(ids.PrefixConnection, rec.ID) != nil {
		return nil, confirmationRefused("statement")
	}
	now := a.now()
	exp := time.Unix(int64(min(stmt.Exp, 1<<62)), 0)
	iat := time.Unix(int64(min(stmt.Iat, 1<<62)), 0)
	if !now.Before(exp) || exp.Sub(iat) > ConfirmationLifetime {
		return nil, confirmationRefused("the statement expired: prepare it again")
	}
	if _, err := a.approvers(ctx, p); err != nil {
		return nil, err
	}
	err = a.tx(ctx, func(q *store.Queries) error {
		bs, err := q.BrokerGet(ctx, string(a.cfg.Workspace), stmt.Brk)
		if err != nil {
			return internal(err)
		}
		if len(bs) != 1 || bs[0].Status != "active" {
			return confirmationRefused("the broker it names isn't active")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	h, err := a.cfg.HandOffs.OpenConnectionHandOff(ctx, p, st, "Confirm connection "+stmt.Label+" ("+rec.Connector+")", exp)
	if err != nil {
		return nil, err
	}
	out, err := handOffStatus(h)
	if err != nil {
		return nil, err
	}
	return gen.OpenConnectionConfirmationHandOff201JSONResponse(out), nil
}

// GetConnectionConfirmationHandOff is the opener's poll of a hand-off.
func (a *Admin) GetConnectionConfirmationHandOff(ctx context.Context, req gen.GetConnectionConfirmationHandOffRequestObject) (gen.GetConnectionConfirmationHandOffResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	if a.cfg.HandOffs == nil {
		return nil, kelso.New(problem.NotFound, "hand-off")
	}
	h, err := a.cfg.HandOffs.ConnectionHandOffStatus(ctx, p, req.ChallengeId)
	if err != nil {
		return nil, err
	}
	out, err := handOffStatus(h)
	if err != nil {
		return nil, err
	}
	return gen.GetConnectionConfirmationHandOff200JSONResponse(out), nil
}

func handOffStatus(h core.ConfirmationHandOffStatus) (gen.ConfirmationHandOffStatus, error) {
	out := gen.ConfirmationHandOffStatus{ChallengeId: h.ChallengeID, Status: gen.ConfirmationHandOffStatusStatus(h.Status),
		ExpiresAt: gen.Time(h.ExpiresAt)}
	if len(h.Credential) > 0 {
		var cred map[string]any
		if err := json.Unmarshal(h.Credential, &cred); err != nil {
			return out, internal(err)
		}
		out.Credential = &cred
	}
	return out, nil
}
