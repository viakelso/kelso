package upstream

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Changes that decide who the provider is or weaken what it must prove (ADR-0027 §4). Through the API they are held as
// kelso.settings.idp@1 for a second owner or admin, whatever the confirmation method (the provider signs users in under
// either), as the confirmation settings are:
//
//   - adding a provider (Create): removing one and adding a weaker one has the effect of the changes below;
//   - a new issuer, client or client authentication (in the upstream method these stay host-only);
//   - other extra scopes (a scope may pick whom the provider signs in, such as an organisation);
//   - acr_any or amr_any accepting more, a larger skew, or new pinned hosts.
//
// A workspace with one owner or admin makes them with the host command (host_only). A held change runs only against
// the provider it was asked against (none, for an addition). It never carries a secret: a private_key_jwt key is
// made when it runs, and a client_secret_basic secret is set by a step-up change of its own once it ran (until then
// the token requests fail).

// heldReasons are the widenings held for a second owner or admin.
var heldReasons = []string{"issuer", "client_id", "client_auth", "extra_scopes", "acr_any", "amr_any", "skew_seconds", "accept_hosts"}

// The kinds of a held change (bind "change").
const (
	heldCreate = "create"
	heldUpdate = "update"
)

// OpNames lists the ops this service runs, for approvals.Config.InternalOps; the requester's own user never decides
// them (approvals.Config.RuleOps).
func OpNames() []string { return []string{core.OpSettingsIdP} }

// Ops returns the internal ops this service runs, for pipeline.Config.InternalOps.
func (s *Service) Ops() core.InternalOps { return core.InternalOps{core.OpSettingsIdP: idpOp{s}} }

// heldOf is the part of why that is held.
func heldOf(why []string) []string {
	var out []string
	for _, w := range why {
		if slices.Contains(heldReasons, w) {
			out = append(out, w)
		}
	}
	return out
}

// holdChange holds a change to next (cur is the provider it replaces; zero for an addition) for a second owner or
// admin, and returns the held approval as a core.HeldError.
func (s *Service) holdChange(ctx context.Context, kind string, cur, next Provider, in ProviderInput, why []string, doc Discovery, o ChangeOptions) error {
	if in.ClientSecret != nil || in.ClientKey != nil || in.EventsSecret != nil {
		return kelso.New(problem.InvalidInput,
			"this change waits for a second owner or admin and carries no secret: set client_secret, client_key or events_secret once it ran")
	}
	// A private_key_jwt key is made when the change runs, of the type the provider takes now.
	keyAlg := ""
	if next.ClientAuth == PrivateKeyJWT && (kind == heldCreate || cur.ClientAuth != PrivateKeyJWT) {
		var err error
		if keyAlg, err = clientKeyAlg(doc.TokenAuthAlgs); err != nil {
			return err
		}
	}
	var admins int32
	if err := s.tx(ctx, func(q *store.Queries) error {
		row, err := q.TeamSettingsGet(ctx, s.wsp())
		admins = row.Admins
		return err
	}); err != nil {
		return internal("count admins", err)
	}
	if admins < 2 {
		return kelso.New(problem.HostOnly,
			"with one owner or admin, this identity provider change is made with kelso-gateway admin upstream set")
	}
	if s.cfg.Rule == nil {
		return kelso.New(problem.Internal, "upstream: the two-person rule is not wired")
	}
	settings, err := settingsJSON(next.Settings)
	if err != nil {
		return err
	}
	hosts, err := json.Marshal(next.Hosts)
	if err != nil {
		return internal("encode hosts", err)
	}
	base := ""
	summary := "Add the identity provider " + next.DisplayName
	if kind == heldUpdate {
		if base, err = fingerprint(cur); err != nil {
			return err
		}
		summary = "Change the identity provider " + cur.DisplayName
	}
	bind := map[string]string{"change": kind, "idp": string(cur.ID), "base": base, "display_name": next.DisplayName,
		"issuer": next.Issuer, "client_id": next.ClientID, "client_auth": next.ClientAuth, "settings": string(settings),
		"hosts": string(hosts), "widening": strings.Join(why, ",")}
	if keyAlg != "" {
		bind["client_key_alg"] = keyAlg
	}
	reasons := make([]string, len(why))
	for i, w := range why {
		switch w {
		case "issuer", "client_id", "client_auth":
			reasons[i] = "a new " + w + ": whoever controls it signs users in"
		case "extra_scopes":
			reasons[i] = "other extra_scopes: a scope may change whom the provider signs in"
		default:
			reasons[i] = w + " would accept more"
		}
	}
	if kind == heldCreate {
		reasons = append([]string{"a new identity provider: whoever controls it signs users in"}, reasons...)
	}
	a, err := s.cfg.Rule.HoldFor(ctx, o.Principal, core.OpSettingsIdP, bind, summary, reasons)
	if err != nil {
		return err
	}
	return &core.HeldError{Approval: a}
}

// heldCredential makes a held change's new client credential: a private_key_jwt key of the algorithm the change was
// asked with (alg), sealed, or for client_secret_basic none (the secret is set afterwards).
func (s *Service) heldCredential(ctx context.Context, p *Provider, alg string) (*sealed, error) {
	if p.ClientAuth != PrivateKeyJWT {
		p.Settings.ClientJWK = nil
		return nil, nil
	}
	der, jwk, err := newClientKey(alg, string(p.ID))
	if err != nil {
		return nil, internal("client key", err)
	}
	defer clear(der)
	p.Settings.ClientJWK = jwk
	sl, err := s.seal(ctx, secretAAD(s.cfg.Workspace, p.ID), der)
	return &sl, err
}

// idpOp runs an approved kelso.settings.idp@1 in one transaction: an addition while the workspace still
// has no provider, a change while the provider is still what it was asked against (otherwise conflict, and the
// requester asks again).
type idpOp struct{ s *Service }

// OwnTransactions implements core.OwnTxOp: a new issuer asks the identity side for the linked users' passkeys first.
func (idpOp) OwnTransactions() {}

func (o idpOp) Execute(ctx context.Context, _ *store.Queries, a core.Approval) (out []byte, err error) {
	s := o.s
	b := a.Bind
	next := Provider{DisplayName: b["display_name"], Issuer: b["issuer"], ClientID: b["client_id"], ClientAuth: b["client_auth"]}
	mismatch := kelso.New(problem.Conflict, "the provider change does not match its approval")
	if a.Connection != "" || a.Workspace != s.cfg.Workspace ||
		json.Unmarshal([]byte(b["settings"]), &next.Settings) != nil || json.Unmarshal([]byte(b["hosts"]), &next.Hosts) != nil ||
		(next.ClientAuth != ClientSecretBasic && next.ClientAuth != PrivateKeyJWT) || next.Issuer == "" || next.ClientID == "" {
		return nil, mismatch
	}
	var why []string
	if b["widening"] != "" {
		why = strings.Split(b["widening"], ",")
	}
	by := core.UserID(a.Requester.Root())
	switch b["change"] {
	case heldCreate:
		err = s.tx(ctx, func(q *store.Queries) error {
			out, err = o.create(ctx, q, a, next, by, why)
			return err
		})
	case heldUpdate:
		safe, stranding := o.stranding(ctx, a, next)
		err = s.tx(ctx, func(q *store.Queries) error {
			out, err = o.update(ctx, q, a, next, by, why, safe, stranding)
			return err
		})
	default:
		return nil, mismatch
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// stranding asks, before the change's transaction, whether a new issuer strands a linked user; update returns the
// refusal once it found the provider unchanged.
func (o idpOp) stranding(ctx context.Context, a core.Approval, next Provider) (unstranded, error) {
	cur, err := o.s.provider(ctx, core.IdentityProviderID(a.Bind["idp"]))
	if err != nil || next.Issuer == cur.Issuer {
		return nil, err
	}
	return o.s.refuseStranding(ctx, cur.ID, "the provider's issuer")
}

func (o idpOp) create(ctx context.Context, q *store.Queries, a core.Approval, p Provider, by core.UserID, why []string) ([]byte, error) {
	s := o.s
	if rows, err := q.UpstreamProviderList(ctx, s.wsp()); err != nil {
		return nil, internal("list providers", err)
	} else if len(rows) > 0 {
		return nil, kelso.New(problem.Conflict, "the workspace already has an identity provider")
	}
	p.ID = core.IdentityProviderID(ids.New(ids.PrefixIdentityProvider))
	sl, err := s.heldCredential(store.Join(ctx, q), &p, a.Bind["client_key_alg"])
	if err != nil {
		return nil, err
	}
	settings, err := settingsJSON(p.Settings)
	if err != nil {
		return nil, err
	}
	enc, wdek, kref := secretColumns(sl)
	r, err := q.UpstreamProviderInsert(ctx, store.UpstreamProviderInsertParams{
		WorkspaceID: s.wsp(), ID: string(p.ID), DisplayName: p.DisplayName, Issuer: p.Issuer, ClientID: p.ClientID,
		ClientAuth: p.ClientAuth, SecretEnc: enc, SecretWdek: wdek, SecretKref: kref, AllowedHosts: p.Hosts,
		Settings: settings, CreatedBy: string(by), Now: s.now()})
	if store.IsUniqueViolation(err) {
		return nil, kelso.New(problem.Conflict, "a provider with this issuer exists")
	}
	if err != nil {
		return nil, internal("insert provider", err)
	}
	if p, err = providerOf(r); err != nil {
		return nil, err
	}
	f := s.idpFields(p, ChangeOptions{By: by}, "added", why)
	f["approval"] = string(a.ID)
	if err := s.audit(ctx, q, core.AuditAdmin, audit.EventSettingsIdPChanged, f); err != nil {
		return nil, err
	}
	store.AfterCommit(store.Join(ctx, q), func(context.Context) { s.forget(p.ID) })
	return json.Marshal(map[string]any{"idp": string(p.ID), "client_public_jwk": p.Settings.ClientJWK})
}

func (o idpOp) update(ctx context.Context, q *store.Queries, a core.Approval, next Provider, by core.UserID, why []string,
	safe unstranded, stranding error) ([]byte, error) {
	s := o.s
	id := a.Bind["idp"]
	locked, err := q.UpstreamProviderLock(ctx, s.wsp(), id)
	if store.IsNotFound(err) {
		return nil, kelso.New(problem.NotFound, "identity provider")
	}
	if err != nil {
		return nil, internal("lock provider", err)
	}
	cur, err := providerOf(locked)
	if err != nil {
		return nil, err
	}
	base, err := fingerprint(cur)
	if err != nil {
		return nil, err
	}
	if base != a.Bind["base"] {
		return nil, kelso.New(problem.Conflict, "the provider changed since this was asked; ask again")
	}
	next.ID = cur.ID
	newIssuer := next.Issuer != cur.Issuer
	if newIssuer || next.ClientID != cur.ClientID || next.ClientAuth != cur.ClientAuth {
		// Host-only while confirmations use the provider: the method may have changed since this was asked.
		m, err := s.cfg.Confirmer.Method(store.Join(ctx, q), s.cfg.Workspace)
		if err != nil {
			return nil, err
		}
		if m != core.ConfirmPasskey {
			return nil, kelso.New(problem.HostOnly,
				"issuer and client change only with kelso-gateway admin upstream set while confirmations use the provider")
		}
	}
	if newIssuer {
		linked, err := s.linkedUsers(ctx, q, cur.ID)
		if err != nil {
			return nil, err
		}
		if stranding != nil {
			return nil, stranding
		}
		if err := safe.cover(linked); err != nil {
			return nil, err
		}
		if err := q.UpstreamForgetLinks(ctx, s.wsp(), id); err != nil {
			return nil, internal("forget links", err)
		}
		if err := s.endAdmitted(ctx, q, linked, "upstream_issuer_changed"); err != nil {
			return nil, err
		}
		if err := q.UpstreamForgetKeys(ctx, s.wsp(), id); err != nil {
			return nil, internal("forget keys", err)
		}
	}
	var sl *sealed
	setSecret := next.ClientAuth != cur.ClientAuth
	if setSecret {
		if sl, err = s.heldCredential(store.Join(ctx, q), &next, a.Bind["client_key_alg"]); err != nil {
			return nil, err
		}
	}
	settings, err := settingsJSON(next.Settings)
	if err != nil {
		return nil, err
	}
	enc, wdek, kref := secretColumns(sl)
	r, err := q.UpstreamProviderUpdate(ctx, store.UpstreamProviderUpdateParams{DisplayName: next.DisplayName,
		Issuer: next.Issuer, ClientID: next.ClientID, ClientAuth: next.ClientAuth, AllowedHosts: next.Hosts,
		Settings: settings, SetSecret: setSecret, SecretEnc: enc, SecretWdek: wdek, SecretKref: kref,
		Now: s.now(), WorkspaceID: s.wsp(), ID: id})
	if store.IsUniqueViolation(err) {
		return nil, kelso.New(problem.Conflict, "a provider with this issuer exists")
	}
	if err != nil {
		return nil, internal("update provider", err)
	}
	if next, err = providerOf(r); err != nil {
		return nil, err
	}
	if !newIssuer && !subset(next.Hosts, cur.Hosts) {
		if err := s.audit(ctx, q, core.AuditAdmin, audit.EventUpstreamHostsChanged, map[string]any{
			"idp": id, "iss": next.Issuer, "hosts": next.Hosts, "pinned": cur.Hosts, "result": "accepted",
			"user": string(by), "approval": string(a.ID)}); err != nil {
			return nil, err
		}
	}
	change := "changed"
	if newIssuer {
		change = "issuer_changed"
	}
	f := s.idpFields(next, ChangeOptions{By: by}, change, why)
	f["approval"] = string(a.ID)
	if err := s.audit(ctx, q, core.AuditAdmin, audit.EventSettingsIdPChanged, f); err != nil {
		return nil, err
	}
	// The cached discovery document and keys are dropped (the pinned hosts are read from the row on every fetch).
	store.AfterCommit(store.Join(ctx, q), func(context.Context) { s.forget(cur.ID) })
	return json.Marshal(map[string]any{"idp": id, "widening": why, "client_public_jwk": next.Settings.ClientJWK})
}

// fingerprint is what a held change replaces: the provider's content, not its change time (two changes may share
// one), so the change runs only while that content is still in place.
func fingerprint(p Provider) (string, error) {
	b, err := json.Marshal([]any{p.DisplayName, p.Issuer, p.ClientID, p.ClientAuth, p.Hosts, p.Settings})
	if err != nil {
		return "", internal("fingerprint provider", err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:16]), nil
}
