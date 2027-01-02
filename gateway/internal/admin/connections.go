package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// SealSuite is the HPKE suite credentials are sealed with (pkg/hpke).
const SealSuite = "DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/AES-256-GCM"

// localCeiling converts an API ceiling to the broker's.
func localCeiling(c gen.Ceiling) (brokerlocal.Ceiling, error) {
	if c.Rate.Rps < 0 || c.Rate.Burst < 0 || c.Rate.Concurrency < 0 {
		return brokerlocal.Ceiling{}, kelso.New(problem.InvalidInput, "ceiling.rate")
	}
	out := brokerlocal.Ceiling{Access: string(c.Access), Ops: slices.Clone(c.Ops), Raw: string(c.Raw), MCP: string(c.Mcp),
		Rate: brokerlocal.Rate{RPS: uint(c.Rate.Rps), Burst: uint(c.Rate.Burst), Concurrency: uint(c.Rate.Concurrency)}}
	if out.Ops == nil {
		out.Ops = []string{}
	}
	if c.RootPrincipals != nil {
		out.RootPrincipals = slices.Clone(*c.RootPrincipals)
	}
	if c.Files != nil {
		out.Files = string(*c.Files)
	}
	if c.MaxFileBytes != nil {
		if *c.MaxFileBytes < 0 {
			return brokerlocal.Ceiling{}, kelso.New(problem.InvalidInput, "ceiling.max_file_bytes")
		}
		n := uint64(*c.MaxFileBytes)
		out.MaxFileBytes = &n
	}
	if err := brokerlocal.ValidateCeiling(out); err != nil {
		return brokerlocal.Ceiling{}, kelso.New(problem.InvalidInput, "ceiling: "+err.Error())
	}
	return out, nil
}

// apiCeiling reads a stored ceiling column (the API JSON form).
func apiCeiling(raw json.RawMessage) *gen.Ceiling {
	if len(raw) == 0 {
		return nil
	}
	var c gen.Ceiling
	if json.Unmarshal(raw, &c) != nil {
		return nil
	}
	if c.Ops == nil {
		c.Ops = []string{}
	}
	return &c
}

// presetCeiling is what a new connection asks for when the admin gives no ceiling: everything the service has, unless its
// permission shortcut is read-only (none: the workspace's settings, which may allow writes, requests kelso doesn't
// recognise, the service's own tools and uploads). The broker clips it to its creation cap, read-only unless its host
// raised it.
func presetCeiling(shortcut string, m *manifest.Manifest) brokerlocal.Ceiling {
	c := brokerlocal.DefaultCreationCap()
	if shortcut == "read-only" {
		return c
	}
	c.Access = brokerlocal.AccessReadWrite
	if m.Raw != nil || m.GraphQL != nil {
		c.Raw = brokerlocal.TierAllow
	}
	if len(m.MCP) > 0 {
		c.MCP = brokerlocal.TierAllow
	}
	if slices.ContainsFunc(m.Ops, manifest.IsUpload) {
		c.Files = brokerlocal.TierAllow
	}
	return c
}

// credentialSlots are the credential slots that a connection has a use for (manifest.UsedSlots), nil when the gateway
// doesn't know the manifest.
func (a *Admin) credentialSlots(c store.Connection) []string {
	m, ok := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor))
	if !ok {
		return nil
	}
	return manifest.UsedSlots(*m, configOf(c))
}

// updateFirst says what of c's connector works only once the connection is updated to its present version (refresh.go):
// the credential slots that version has and the broker's record of c doesn't, and the tools of its MCP servers if their
// sign-in is one of them. Nil when nothing waits, or when the record isn't known.
func (a *Admin) updateFirst(c store.Connection) *gen.ConnectionUpdateFirst {
	m, ok := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor))
	if !ok || !recordKnown(c) {
		return nil
	}
	rec, err := current(c)
	if err != nil {
		return nil
	}
	lacks := func(slot string) bool { return !slices.Contains(rec.Slots, slot) }
	slots := slices.DeleteFunc(slices.Clone(manifest.UsedSlots(*m, rec.Config)), func(s string) bool { return !lacks(s) })
	tools := len(m.MCP) > 0 && !slices.ContainsFunc(m.MCP, func(s manifest.MCP) bool { return !lacks(s.SlotFor(rec.Config)) })
	if len(slots) == 0 && !tools {
		return nil
	}
	return &gen.ConnectionUpdateFirst{Slots: slots, Tools: tools}
}

// configOf is c's config, nil without one.
func configOf(c store.Connection) map[string]string {
	if config, _ := connectionConfig(c); config != nil {
		return *config
	}
	return nil
}

// offeredVariants are the auth variants a connection with config can use: all but the OAuth sign-ins of another host
// (manifest.OAuthInFence). A config that doesn't fill the current fence rules none out.
func offeredVariants(m *manifest.Manifest, config map[string]string) []manifest.AuthVariant {
	fence, err := manifest.ResolveFence(*m, config)
	if err != nil {
		return m.Auth.Variants
	}
	return slices.DeleteFunc(slices.Clone(m.Auth.Variants), func(v manifest.AuthVariant) bool {
		return v.OAuth != nil && !manifest.OAuthInFence(v.OAuth, fence)
	})
}

// setupGuide is the connector's setup guide (api/manifests setup.yaml) joined with its manifest's auth variants: the
// kind of each and the OAuth scopes (a token variant gets its connector's OAuth scopes, the ones its token needs).
// A sign-in the connection's host doesn't have is left out (GitLab's is GitLab.com's). Nil when the gateway knows no
// manifest or guide for the connector.
func (a *Admin) setupGuide(c store.Connection) *gen.ConnectorSetup {
	m, ok := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor))
	if !ok {
		return nil
	}
	g, err := manifests.Setup(c.Connector)
	if err != nil {
		return nil
	}
	var config map[string]string
	if cfg, _ := connectionConfig(c); cfg != nil {
		config = *cfg
	}
	offered := offeredVariants(m, config)
	var oauthScopes []string
	for _, mv := range offered {
		if mv.OAuth != nil && len(mv.OAuth.Scopes) > 0 {
			oauthScopes = mv.OAuth.Scopes
			break
		}
	}
	out := &gen.ConnectorSetup{Variants: []gen.ConnectorSetupVariant{}}
	for _, gv := range g.Variants {
		i := slices.IndexFunc(offered, func(mv manifest.AuthVariant) bool { return mv.ID == gv.Variant })
		if i < 0 {
			continue // a guide for a variant this major, or this connection's host, doesn't have
		}
		mv := offered[i]
		v := gen.ConnectorSetupVariant{Variant: gv.Variant, Kind: mv.Kind, Title: gv.Title, Steps: []gen.ConnectorSetupStep{}}
		scopes := oauthScopes
		if mv.OAuth != nil {
			scopes = mv.OAuth.Scopes
		}
		if len(scopes) > 0 {
			v.Scopes = ptr(manifest.RequestedScopes(scopes))
		}
		if gv.After != "" {
			v.After = ptr(gv.After)
		}
		phases := gv.Phases()
		for i, st := range gv.Steps {
			step := gen.ConnectorSetupStep{Text: st.Text}
			if phases != nil {
				step.Phase = ptr(gen.ConnectorSetupStepPhase(phases[i]))
			}
			if st.Link != nil {
				step.Link = &struct {
					Label string `json:"label"`
					Url   string `json:"url"`
				}{Label: st.Link.Label, Url: st.Link.URL}
			}
			if st.Show != "" {
				step.Show = ptr(gen.ConnectorSetupStepShow(st.Show))
			}
			v.Steps = append(v.Steps, step)
		}
		for _, tr := range gv.Troubleshooting {
			e := gen.ConnectorSetupTrouble{When: gen.ConnectorSetupTroubleWhen(tr.When), Text: tr.Text}
			if tr.Link != nil {
				e.Link = &struct {
					Label string `json:"label"`
					Url   string `json:"url"`
				}{Label: tr.Link.Label, Url: tr.Link.URL}
			}
			if v.Troubleshooting == nil {
				v.Troubleshooting = &[]gen.ConnectorSetupTrouble{}
			}
			*v.Troubleshooting = append(*v.Troubleshooting, e)
		}
		out.Variants = append(out.Variants, v)
	}
	return out
}

// ownMCPSlot is the slot of the connector's MCP server when it takes a credential of its own, which the server's own
// sign-in fills; "" otherwise, also where the connection states that its one client serves the server too.
func (a *Admin) ownMCPSlot(c store.Connection) string {
	if m, ok := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor)); ok {
		if s := m.MCPSignInSlot(); s != brokerlocal.SlotDefault && slices.Contains(manifest.UsedSlots(*m, configOf(c)), s) {
			return s
		}
	}
	return ""
}

// ownMCPApp reports whether that sign-in is made with an OAuth app of its own (manifest.MCPClientOwn).
func (a *Admin) ownMCPApp(c store.Connection) bool {
	m, ok := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor))
	return ok && slices.Contains(manifest.UsedSlots(*m, configOf(c)), brokerlocal.SlotMCPApp)
}

// ceilingFileCommand sets the whole ceiling of connection id on its broker's host, from a file.
func ceilingFileCommand(id string) string {
	return "kelso-broker ceiling apply --connection " + id + " --file FILE"
}

// allowChangesCommand opens connection id for changes on its broker's host. It needs no input.
func allowChangesCommand(id string) string {
	return "kelso-broker ceiling apply --connection " + id + " --allow-changes"
}

// Account is the server that a connection's account ids are unique on, where that matters, and the account's kind: person, bot or ""
// when nobody knows.
func (a *Admin) Account(c store.Connection) (host, kind string) {
	if c.AccountKind != nil {
		kind = *c.AccountKind
	}
	m, ok := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor))
	if !ok || m.Account == nil {
		return "", kind
	}
	if config, _ := connectionConfig(c); config != nil {
		host = manifest.AccountHost(*m, *config)
	}
	if k := m.Account.Kind.Fixed(); k != "" {
		kind = k // every account of the connector is of this kind
	}
	return host, kind
}

func (a *Admin) connectionView(c store.Connection) gen.Connection {
	v := gen.Connection{
		Id: c.ID, Label: c.Label, Connector: c.Connector, ConnectorMajor: int(c.ConnectorMajor), BrokerGroup: optional(c.BrokerGroupID),
		CreatedAt: c.CreatedAt.UTC(), Health: gen.ConnectionHealth(c.Health), Origin: gen.ConnectionOrigin(c.Origin),
		Scope: gen.ConnectionScope(c.Scope), Status: gen.ConnectionStatus(c.Status), Owner: c.OwnerUserID, Broker: c.BrokerID,
		AccountId: c.AccountID, AccountLabel: displayLine(c.AccountLabel),
		AccountKind: (*gen.ConnectionAccountKind)(c.AccountKind), AccountContext: displayLine(c.AccountContext), AppClientId: c.AppClientID, Env: c.Env, PresetHint: c.PresetHint,
		RequestedCeiling: apiCeiling(c.RequestedCeiling), StoredCeiling: apiCeiling(c.StoredCeiling),
		LocalCeilingCommand:    ptr(allowChangesCommand(c.ID)),
		LocalCredentialCommand: ptr("kelso-broker credential set --connection " + c.ID + " --slot {slot}"),
		LocalDeleteCommand:     ptr(localDeleteCommand(c.ID)),
		LocalEnableCommand:     ptr("kelso-broker connection enable " + c.ID),
	}
	if m, ok := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor)); ok && m.Account != nil {
		host, kind := a.Account(c)
		if host != "" {
			v.AccountHost = &host
		}
		if kind != "" {
			v.AccountKind = (*gen.ConnectionAccountKind)(&kind)
		}
		v.AccountIdSteady = accountIDSteady(m.Account, c)
	}
	if c.BrokerID != nil && (c.Status == brokerlocal.StatusDisabled || c.Status == catalog.StatusRemoved) {
		v.DisabledAtBroker = ptr(routing.DisabledAtBroker(c))
	}
	if c.DeletedAtBroker() {
		v.DeletedAtBroker = ptr(true)
		// Each of them would fail on the broker's host.
		v.LocalCeilingCommand, v.LocalCredentialCommand, v.LocalDeleteCommand, v.LocalEnableCommand = nil, nil, nil, nil
	}
	if c.ConnectorVersion != "" {
		v.ConnectorVersion = ptr(c.ConnectorVersion)
	}
	if len(c.RecordDigest) > 0 {
		v.RecordDigest = ptr(hex.EncodeToString(c.RecordDigest))
	}
	if c.AccountAdmin {
		v.AccountAdmin = ptr(true) // a warning: the token administers the service
	}
	if slots := a.credentialSlots(c); slots != nil {
		v.CredentialSlots = &slots
	}
	if s := a.ownMCPSlot(c); s != "" && v.CredentialSlots != nil && slices.Contains(*v.CredentialSlots, s) {
		v.McpSignInSlot = ptr(s)
	}
	v.UpdateFirst = a.updateFirst(c)
	v.Setup = a.setupGuide(c)
	v.Config, v.Fence = connectionConfig(c)
	if c.BrokerID != nil {
		if m, ok := a.cfg.Hub.Management(a.cfg.Workspace, core.BrokerID(*c.BrokerID)); ok { // 27: as the broker reports it
			v.ManagementMode = ptr(gen.BrokerManagementMode(m.Mode))
			if slots, ok := m.Credentials[c.ID]; ok { // What fills each slot, as the broker reports it
				out := make([]gen.CredentialSlotState, 0, len(slots))
				for _, cs := range slots {
					st := gen.CredentialSlotState{Slot: cs.Slot, Kind: cs.Kind}
					if !cs.ExpiresAt.IsZero() {
						st.ExpiresAt = ptr(cs.ExpiresAt)
					}
					if !cs.StoredAt.IsZero() {
						st.StoredAt = ptr(cs.StoredAt)
					}
					if cs.Variant != "" {
						st.Variant = ptr(cs.Variant)
					}
					out = append(out, st)
				}
				v.Credentials = &out
			}
			if l, ok := m.Lock(c.ID); ok {
				v.Lock = &gen.ConnectionLock{Full: l.Full}
				if l.Max != nil {
					v.Lock.Max = apiCeiling(routing.CeilingJSON(*l.Max))
				}
			}
		}
	}
	if c.AdoptedAt != nil {
		v.AdoptedAt = ptr(c.AdoptedAt.UTC())
	}
	if c.HealthCheckedAt != nil {
		v.HealthCheckedAt = ptr(c.HealthCheckedAt.UTC())
	}
	if c.HealthCode != "" && c.Health != "ok" {
		v.HealthCode = ptr(c.HealthCode)
	}
	return v
}

// accountIDSteady says whether c's account id is the account's own; nil when it can't be told or there is no account.
func accountIDSteady(a *manifest.Account, c store.Connection) *bool {
	if c.AccountID == nil {
		return nil
	}
	var said *bool
	if c.SteadyAccountID != nil && *c.SteadyAccountID == *c.AccountID {
		said = c.AccountIDSteady
	}
	var kind string
	if c.AccountKind != nil {
		kind = *c.AccountKind
	}
	return a.IsSteady(kind, said)
}

// connectionConfig returns a connection's config and fence (as URLs) from the record its broker reported, or the
// config it was created with before the broker reported it; nil for a connector without config.
func connectionConfig(c store.Connection) (*map[string]string, *[]string) {
	if len(c.Record) > 0 {
		if rec, err := brokerlocal.DecodeRecord(c.Record); err == nil {
			var config *map[string]string
			if len(rec.Config) > 0 {
				config = ptr(maps.Clone(rec.Config))
			}
			return config, ptr(fenceURLs(rec.Fence))
		}
	}
	var config map[string]string
	if json.Unmarshal(c.Config, &config) != nil || len(config) == 0 {
		return nil, nil
	}
	return &config, nil
}

// etag is a connection's strong ETag: the digest of the broker record it reflects.
func etag(c store.Connection) string {
	return `"` + hex.EncodeToString(c.RecordDigest) + `"`
}

func (a *Admin) connection(ctx context.Context, q *store.Queries, ref string, lock bool) (store.Connection, error) {
	c, ok, err := store.ConnectionByRef(ctx, q, string(a.cfg.Workspace), ref)
	if err != nil {
		return store.Connection{}, internal(err)
	}
	if !ok {
		return store.Connection{}, kelso.New(problem.NotFound, "connection")
	}
	if !lock {
		return c, nil
	}
	rows, err := q.ConnectionGetForUpdate(ctx, string(a.cfg.Workspace), c.ID)
	if err != nil {
		return store.Connection{}, internal(err)
	}
	if len(rows) != 1 {
		return store.Connection{}, kelso.New(problem.NotFound, "connection")
	}
	return rows[0], nil
}

// connectionByID is a connection by its id, a removed one too.
func (a *Admin) connectionByID(ctx context.Context, q *store.Queries, id string) (store.Connection, error) {
	rows, err := q.ConnectionGet(ctx, string(a.cfg.Workspace), id)
	if err != nil {
		return store.Connection{}, internal(err)
	}
	if len(rows) != 1 || rows[0].ID != id {
		return store.Connection{}, kelso.New(problem.NotFound, "connection")
	}
	return rows[0], nil
}

// viewer is what a caller sees of the connections: tokens.Seen and, for an app chain (ADR-0031), only what its root user
// left ticked on the app's consent page (none without a consent, or for a disabled app, whose consents are gone).
// A managed user's verified identity instead limits the view to their own accepted personal accounts.
type viewer struct {
	seen       tokens.Seen
	app        bool
	consent    []string
	managed    core.UserID
	connectors []string
}

// viewerOf reads what p sees of ids, or of every connection with nil.
func (a *Admin) viewerOf(ctx context.Context, q *store.Queries, p core.Principal, ids []string) (v viewer, err error) {
	if v.seen, err = tokens.SeenBy(ctx, q, p, ids); err != nil {
		return v, err
	}
	if p.ActingUser != nil {
		if p.App == "" || string(p.ActingUser.StatedBy) != p.App || core.PrincipalID(p.ActingUser.ID) != p.Root() || p.Ceiling == nil {
			return v, kelso.New(problem.Unauthenticated, "")
		}
		v.managed, v.connectors = p.ActingUser.ID, p.Ceiling.Connectors
		return v, nil
	}
	if p.App == "" {
		return v, nil
	}
	v.app = true
	c, err := q.AppGetConsent(ctx, string(a.cfg.Workspace), string(p.Root()), p.App)
	if store.IsNotFound(err) {
		return v, nil
	}
	v.consent = c.Connections
	return v, internal(err)
}

// maxOwnConnections bounds one read of a managed user's connections, as ConnectionList bounds the workspace's.
const maxOwnConnections = 5000

// sees reports whether the caller may know of c. One they may not know of is answered as one that isn't there.
func (v viewer) sees(c store.Connection) bool {
	if v.managed != "" && (c.Scope != "personal" || c.OwnerUserID == nil || *c.OwnerUserID != string(v.managed) ||
		(c.Status == "pending" || c.Status == "removed" && c.Label == c.ID) || !slices.Contains(v.connectors, c.Connector)) {
		return false
	}
	return v.seen.Has(c.ID, c.Scope) && (!v.app || slices.Contains(v.consent, c.ID))
}

// mark says on a connection the caller sees by their role that they can't use it.
func (v viewer) mark(c *gen.Connection) {
	if !v.seen.Usable(c.Id) {
		c.NoAccess = ptr(true)
	}
}

func (a *Admin) visibleConnection(ctx context.Context, ref string) (core.Principal, store.Connection, error) {
	return a.visibleIn(ctx, func(q *store.Queries) (store.Connection, error) { return a.connection(ctx, q, ref, false) })
}

// visibleIn returns the connection read reads if the caller may see it; else not_found.
func (a *Admin) visibleIn(ctx context.Context, read func(q *store.Queries) (store.Connection, error)) (core.Principal, store.Connection, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return p, store.Connection{}, err
	}
	var c store.Connection
	var v viewer
	err = a.tx(ctx, func(q *store.Queries) (err error) {
		if c, err = read(q); err != nil {
			return err
		}
		v, err = a.viewerOf(ctx, q, p, []string{c.ID})
		return err
	})
	if err == nil && !v.sees(c) {
		err = kelso.New(problem.NotFound, "connection")
	}
	return p, c, err
}

// changeableConnection is visibleConnection for a change: a shared connection is changed only by an admin or owner
// (mayChange), and a personal connection only by its owner (othersPersonal).
func (a *Admin) changeableConnection(ctx context.Context, ref string) (core.Principal, store.Connection, error) {
	p, c, err := a.visibleConnection(ctx, ref)
	if err == nil {
		err = othersPersonal(p, c)
	}
	if err == nil {
		err = mayChange(p, c.Scope, c.OwnerUserID)
	}
	return p, c, err
}

// MayChangeConnection applies the existing settings check, including the effective client's scopes and personal
// ownership. A service's lasting choice changes that connection's account for everybody who uses it.
func (a *Admin) MayChangeConnection(ctx context.Context, p core.Principal, con core.ConnectionID) error {
	_, _, err := a.changeableConnection(core.WithPrincipal(ctx, p), string(con))
	return err
}

// offboardableConnection is visibleConnection for disabling or removing: as changeableConnection, except that an
// admin or owner of the workspace may also disable or remove another member's personal connection (offboarding, a
// safety lever). removed: also one that is removed, by its id, while its broker hasn't confirmed that. That is all an admin does to it (14 Shared and personal connections): no credential, rename,
// ceiling, check, refresh or held mail. offboarding reports whether it is such a case, which the entry records.
func (a *Admin) offboardableConnection(ctx context.Context, ref string, removed bool) (p core.Principal, c store.Connection, offboarding bool, err error) {
	p, c, err = a.visibleIn(ctx, func(q *store.Queries) (store.Connection, error) {
		c, err := a.connection(ctx, q, ref, false)
		if removed && kelso.CodeOf(err) == problem.NotFound {
			if r, rerr := a.connectionByID(ctx, q, ref); rerr == nil && routing.StopOwed(r) {
				return r, nil
			}
		}
		return c, err
	})
	if err != nil {
		return p, c, false, err
	}
	if err = mayChange(p, c.Scope, c.OwnerUserID); err != nil {
		return p, c, false, err
	}
	return p, c, othersPersonal(p, c) != nil, nil
}

// othersPersonal refuses a personal connection that isn't the caller's: its owner alone changes it, uses its
// credential and reads what it holds. The workspace's admins see its metadata, and disable or remove it
// (offboardableConnection).
func othersPersonal(p core.Principal, c store.Connection) error {
	if c.Scope != brokerlocal.ScopePersonal || (c.OwnerUserID != nil && *c.OwnerUserID == string(p.Root())) {
		return nil
	}
	return kelso.New(problem.PersonalConnection, "another member's personal connection: only its owner changes it; "+
		"an admin or owner of the workspace sees its metadata, and may disable or remove it")
}

// offboarded adds to an entry whose connection was disabled or removed by someone other than its owner: the owner,
// so the owner reads it in their own view of the log (it is on their connection), and that an admin did it.
func offboarded(fields map[string]any, c store.Connection, offboarding bool) map[string]any {
	if offboarding && c.OwnerUserID != nil {
		fields["owner"] = *c.OwnerUserID
		fields["by_admin"] = true
	}
	return fields
}

// mayChange checks that p may create, adopt or change a connection of this scope and owner (14 Roles):
// admin:connections (connections.manage, an admin's or owner's) covers every connection; admin:personal_connections
// (connections.personal, a member's) only the caller's own personal ones. A member sees and uses shared connections
// as policy allows, but never creates, shares or changes one.
func mayChange(p core.Principal, scope string, owner *string) error {
	if p.HasScope(core.ScopeAdminConnections) {
		return nil
	}
	if scope == brokerlocal.ScopePersonal && owner != nil && *owner == string(p.Root()) &&
		p.HasScope(core.ScopeAdminPersonalConnections) {
		return nil
	}
	if scope == brokerlocal.ScopePersonal {
		return kelso.New(problem.LevelRequired, "an admin or owner manages another user's personal connection; a member's "+
			"own personal connections are theirs")
	}
	return kelso.New(problem.LevelRequired, "an admin or owner creates, shares and changes the workspace's shared "+
		"connections; a member creates and changes only their own personal connections (scope personal)")
}

// managedUserView is what a managed user, and so the product, reads of a connection: which account it is, whether it works or why not,
// and what it can do. How the operator runs it is left out, and so is every field that isn't named here.
func managedUserView(c gen.Connection) gen.Connection {
	return gen.Connection{Id: c.Id, Label: c.Label, Connector: c.Connector, ConnectorMajor: c.ConnectorMajor, Scope: c.Scope, Owner: c.Owner,
		AccountId: c.AccountId, AccountIdSteady: c.AccountIdSteady, AccountHost: c.AccountHost, AccountLabel: c.AccountLabel,
		AccountKind: c.AccountKind, AccountContext: c.AccountContext, Status: c.Status, State: c.State, Health: c.Health,
		HealthCode: c.HealthCode, HealthCheckedAt: c.HealthCheckedAt, Abilities: c.Abilities, Drafts: c.Drafts, Origin: c.Origin,
		CreatedAt: c.CreatedAt}
}

// ListConnections lists the connections the caller sees (viewer).
func (a *Admin) ListConnections(ctx context.Context, req gen.ListConnectionsRequestObject) (gen.ListConnectionsResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.Params.Status != nil && !req.Params.Status.Valid() {
		return nil, kelso.New(problem.InvalidInput, "status")
	}
	limit := 100
	if req.Params.Limit != nil {
		limit = min(max(*req.Params.Limit, 1), 500)
	}
	after := ""
	if req.Params.Cursor != nil {
		after = *req.Params.Cursor
	}
	var rows []store.Connection
	var v viewer
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		if v, err = a.viewerOf(ctx, q, p, nil); err != nil {
			return err
		}
		// Removed connections only when asked for (include_removed, status=removed): a client app tells a removed
		// connection from one it hasn't read yet.
		removed := (req.Params.IncludeRemoved != nil && *req.Params.IncludeRemoved) ||
			(req.Params.Status != nil && *req.Params.Status == gen.ConnectionStatusRemoved)
		switch {
		case v.managed != "": // by owner, so that the limit counts no one else's
			rows, err = q.ConnectionsOfUser(ctx, store.ConnectionsOfUserParams{WorkspaceID: string(a.cfg.Workspace), UserID: string(v.managed),
				Removed: removed, After: after, Lim: maxOwnConnections})
		case removed:
			rows, err = q.ConnectionListWithRemoved(ctx, string(a.cfg.Workspace))
		default:
			rows, err = q.ConnectionList(ctx, string(a.cfg.Workspace))
		}
		return internal(err)
	}); err != nil {
		return nil, err
	}
	slices.SortFunc(rows, func(x, y store.Connection) int { return compare(x.ID, y.ID) })
	out := gen.ListConnections200JSONResponse{Items: []gen.Connection{}, Complete: true}
	if v.managed != "" && len(rows) == maxOwnConnections { // there may be more
		out.Complete, out.Next = false, ptr(rows[len(rows)-1].ID)
	}
	var listed []store.Connection
	for _, c := range rows {
		if c.ID <= after || !v.sees(c) || (req.Params.Status != nil && string(*req.Params.Status) != c.Status) {
			continue
		}
		if len(out.Items) == limit {
			out.Complete = false
			out.Next = ptr(out.Items[len(out.Items)-1].Id)
			break
		}
		item := a.connectionView(c)
		v.mark(&item)
		out.Items, listed = append(out.Items, item), append(listed, c)
	}
	if err := a.withStates(ctx, listed, out.Items); err != nil {
		return nil, err
	}
	if err := a.withOwnerNames(ctx, out.Items); err != nil {
		return nil, err
	}
	if err := a.withKeptSettings(ctx, out.Items); err != nil {
		return nil, err
	}
	if err := a.withPersonShared(ctx, rows, out.Items); err != nil {
		return nil, err
	}
	if err := a.withAbilities(ctx, p, out.Items); err != nil {
		return nil, err
	}
	if v.managed != "" {
		for i, c := range out.Items {
			out.Items[i] = managedUserView(c)
		}
	}
	return out, nil
}

// withAbilities fills what the caller may have done through each active connection that they can use.
func (a *Admin) withAbilities(ctx context.Context, p core.Principal, items []gen.Connection) error {
	var cons []core.ConnectionID
	for _, c := range items {
		if c.Status == gen.ConnectionStatusActive && (c.NoAccess == nil || !*c.NoAccess) {
			cons = append(cons, core.ConnectionID(c.Id))
		}
	}
	if len(cons) == 0 {
		return nil
	}
	var known map[core.ConnectionID]catalog.Ability
	if a.cfg.Histories != nil {
		var err error
		known, err = a.cfg.Histories(ctx, p, cons...)
		if err != nil {
			return err
		}
	}
	managed := a.managed(ctx, string(p.Workspace))
	if err := a.withAgents(ctx, p.Workspace, items, cons, managed); err != nil {
		return err
	}
	var poolBroker core.BrokerID
	poolRead := false
	for i := range items {
		item := &items[i]
		if item.Status != gen.ConnectionStatusActive || item.NoAccess != nil && *item.NoAccess {
			continue
		}
		if h, ok := known[core.ConnectionID(item.Id)]; ok {
			out := gen.ConnectionAbility{Possible: h.Possible, Permitted: h.Permitted, Reason: nonEmpty(h.Reason), Detail: nonEmpty(h.Detail)}
			if len(h.Needed) > 0 {
				out.Needed = &h.Needed
			}
			if h.App != "" {
				out.App = ptr(gen.ConnectionAbilityApp(h.App))
			}
			if item.Abilities == nil {
				item.Abilities = &gen.ConnectionAbilities{}
			}
			item.Abilities.History = &out
		}
		if m, ok := a.cfg.Registry.Manifest(item.Connector, item.ConnectorMajor); ok {
			for _, st := range m.Streams {
				if st.Mechanism != manifest.StreamSocketMode {
					continue
				}
				// Pools can serve ordinary workspaces too; the enrolled broker decides there, not the workspace's owner.
				if !managed && !poolRead {
					if err := a.cfg.Tx(ctx, p.Workspace, func(q *store.Queries) error {
						standing, err := q.StoreStandingGet(ctx, string(p.Workspace))
						if err == nil && len(standing) == 1 {
							poolBroker = core.BrokerID(standing[0].BrokerID)
						}
						return err
					}); err != nil {
						return internal(err)
					}
					poolRead = true
				}
				if !managed && (item.Broker == nil || poolBroker == "" || core.BrokerID(*item.Broker) != poolBroker) {
					break
				}
				if item.Abilities == nil {
					item.Abilities = &gen.ConnectionAbilities{}
				}
				item.Abilities.SocketModeEvents = &gen.ConnectionAbility{Reason: ptr("socket_mode_unavailable_in_pool"), Detail: ptr("Socket Mode events are not available in a broker pool yet; polling watches retain their documented gaps. No connection setting enables Socket Mode events here.")}
				break
			}
		}
	}
	return nil
}

// withOwnerNames fills each owned connection's owner_name (display-escaped), so a viewer who isn't the owner reads
// whose account a person's connection acts as (14 Shared and personal connections). An owner who is gone
// leaves it absent.
func (a *Admin) withOwnerNames(ctx context.Context, items []gen.Connection) error {
	names := map[string]*string{}
	for _, it := range items {
		if it.Owner != nil {
			names[*it.Owner] = nil
		}
	}
	if len(names) == 0 {
		return nil
	}
	if err := a.tx(ctx, func(q *store.Queries) error {
		for id := range names {
			u, err := q.GetUser(ctx, string(a.cfg.Workspace), id)
			if store.IsNotFound(err) {
				continue
			}
			if err != nil {
				return internal(err)
			}
			n := u.DisplayName
			if n == "" {
				n = u.Handle
			}
			names[id] = displayLine(&n)
		}
		return nil
	}); err != nil {
		return err
	}
	for i := range items {
		if items[i].Owner != nil {
			items[i].OwnerName = names[*items[i].Owner]
		}
	}
	return nil
}

// withKeptSettings fills since when each personal connection keeps the settings it had (keeps_settings_since).
func (a *Admin) withKeptSettings(ctx context.Context, items []gen.Connection) error {
	if !slices.ContainsFunc(items, func(c gen.Connection) bool { return c.Scope == "personal" }) {
		return nil
	}
	return a.tx(ctx, func(q *store.Queries) error {
		rows, err := q.PersonalPolicyKeptSince(ctx, string(a.cfg.Workspace))
		if err != nil {
			return internal(err)
		}
		for _, r := range rows {
			for i := range items {
				if items[i].Id == r.ConnectionID && items[i].Scope == "personal" {
					items[i].KeepsSettingsSince = ptr(r.Since.UTC())
				}
			}
		}
		return nil
	})
}

func compare(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// GetConnection reads one connection, a removed one too (its page shows the host command that deletes the broker's
// record and frees its account); every change refuses a removed connection.
func (a *Admin) GetConnection(ctx context.Context, req gen.GetConnectionRequestObject) (gen.GetConnectionResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	var rows []store.Connection
	var v viewer
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		if v, err = a.viewerOf(ctx, q, p, []string{req.Connection}); err != nil {
			return err
		}
		rows, err = q.ConnectionGet(ctx, string(a.cfg.Workspace), req.Connection)
		return internal(err)
	}); err != nil {
		return nil, err
	}
	if len(rows) != 1 || !v.sees(rows[0]) {
		return nil, kelso.New(problem.NotFound, "connection")
	}
	c := rows[0]
	managed := a.managed(ctx, string(a.cfg.Workspace))
	var hs healthSources
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		hs, err = a.healthSources(ctx, q, a.cfg.Workspace, managed, c)
		return err
	}); err != nil {
		return nil, err
	}
	view := a.connectionView(c)
	in := hs.input(a, c, a.now())
	st := connectionState(c, report(in))
	view.State = &st
	in.tellHost(&view)
	v.mark(&view)
	views := []gen.Connection{view}
	if err := a.withPersonShared(ctx, rows, views); err != nil {
		return nil, err
	}
	if err := a.withOwnerNames(ctx, views); err != nil {
		return nil, err
	}
	if err := a.withKeptSettings(ctx, views); err != nil {
		return nil, err
	}
	if err := a.withAbilities(ctx, p, views); err != nil {
		return nil, err
	}
	view = views[0]
	if view.Drafts, err = a.draftsWaiting(ctx, c.ID); err != nil {
		return nil, err
	}
	if v.managed != "" { // without the ETag too, a digest of the broker's record
		return gen.GetConnection200JSONResponse{Body: managedUserView(view)}, nil
	}
	return gen.GetConnection200JSONResponse{Body: view, Headers: gen.GetConnection200ResponseHeaders{ETag: ptr(etag(c))}}, nil
}

// ListConnectors lists, per broker group, the connectors its active brokers enforce (from their Hello manifests), and
// the groups themselves: all that a member's new-connection form needs of the brokers, which only admin:brokers lists.
func (a *Admin) ListConnectors(ctx context.Context, _ gen.ListConnectorsRequestObject) (gen.ListConnectorsResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	type key struct{ group, connector string }
	versions := map[key][]string{}
	out := gen.ListConnectors200JSONResponse{}
	out.BrokerGroups = []struct {
		ConfirmationRequired bool   `json:"confirmation_required"`
		Id                   string `json:"id"`
		Name                 string `json:"name"`
	}{}
	conn := connected(a.cfg.Hub, a.cfg.Workspace)
	err = a.tx(ctx, func(q *store.Queries) error {
		groups, err := q.BrokerGroupList(ctx, string(a.cfg.Workspace))
		if err != nil {
			return internal(err)
		}
		for _, g := range groups {
			bs, err := q.BrokerListActiveInGroup(ctx, string(a.cfg.Workspace), g.ID)
			if err != nil {
				return internal(err)
			}
			out.BrokerGroups = append(out.BrokerGroups, struct {
				ConfirmationRequired bool   `json:"confirmation_required"`
				Id                   string `json:"id"`
				Name                 string `json:"name"`
			}{ConfirmationRequired: confirmationOnly(a.modes(bs, conn)), Id: g.ID, Name: g.Name})
			for _, b := range bs {
				for _, m := range manifestsOf(b.Manifests) {
					k := key{g.ID, m.ID}
					if m.ID != "" && !slices.Contains(versions[k], m.Version) {
						versions[k] = append(versions[k], m.Version)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	scope, err := a.defaultScope(ctx, p)
	if err != nil {
		return nil, err
	}
	out.DefaultScope = gen.ConnectorListDefaultScope(scope)
	keys := make([]key, 0, len(versions))
	for k := range versions {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(x, y key) int {
		if c := compare(x.group, y.group); c != 0 {
			return c
		}
		return compare(x.connector, y.connector)
	})
	out.Items = make([]struct {
		BrokerGroup string                      `json:"broker_group"`
		Config      *[]gen.ConnectorConfigField `json:"config,omitempty"`
		Connector   string                      `json:"connector"`
		Fence       *[]string                   `json:"fence,omitempty"`
		Ops         []gen.ConnectorOp           `json:"ops"`
		Versions    []string                    `json:"versions"`
	}, len(keys))
	known := a.cfg.Registry.Connectors()
	for i, k := range keys {
		vs := versions[k]
		slices.Sort(vs)
		out.Items[i].BrokerGroup, out.Items[i].Connector, out.Items[i].Versions = k.group, k.connector, vs
		out.Items[i].Ops = connectorOps(known, k.connector, vs)
		out.Items[i].Config, out.Items[i].Fence = a.connectorConfig(known, k.connector, vs)
	}
	return out, nil
}

// connectorConfig returns, for the newest major among versions that the gateway knows, the config fields a new
// connection asks for and the manifest's fence templates (26 Gateway and admin); nil for a connector that declares
// no config fields. A connector whose fence takes no config may still declare settings (Google's sizes, 09
// Connection settings): its fields are listed too, and its templates have no placeholder for them to fill.
func (a *Admin) connectorConfig(known []catalog.Connector, connector string, versions []string) (*[]gen.ConnectorConfigField, *[]string) {
	major := newestMajor(known, connector, versions)
	if major == 0 {
		return nil, nil
	}
	m, ok := a.cfg.Registry.Manifest(connector, major)
	if !ok || len(m.Config) == 0 {
		return nil, nil
	}
	fields := make([]gen.ConnectorConfigField, 0, len(m.Config))
	for _, f := range m.Config {
		cf := gen.ConnectorConfigField{Name: f.Name}
		if f.Description != "" {
			cf.Description = ptr(f.Description)
		}
		if f.Pattern != "" {
			cf.Pattern = ptr(f.Pattern)
		}
		if len(f.WellKnown) > 0 {
			cf.WellKnown = ptr(slices.Clone(f.WellKnown))
		}
		if f.Optional {
			cf.Optional = ptr(true)
		}
		if f.Default != "" {
			cf.Default = ptr(f.Default)
		}
		fields = append(fields, cf)
	}
	var fence []string
	for _, tpls := range m.Fence {
		fence = append(fence, tpls...)
	}
	slices.Sort(fence)
	fence = slices.Compact(fence)
	return &fields, &fence
}

// newestMajor is the newest major among versions that the gateway knows; 0 when it knows none.
func newestMajor(known []catalog.Connector, connector string, versions []string) int {
	majors := map[int]bool{}
	for _, v := range versions {
		if n, err := strconv.Atoi(strings.SplitN(v, ".", 2)[0]); err == nil {
			majors[n] = true
		}
	}
	pick := 0
	for _, c := range known {
		if c.ID == connector && majors[c.Major] && c.Major > pick {
			pick = c.Major
		}
	}
	return pick
}

// connectorOps lists the ops of the newest major among versions that the gateway knows, ordered by risk then id, so
// a client can explain what the permission settings do with the connector: each with its categories and, when the
// connector ships a message catalog, its English label and description.
func connectorOps(known []catalog.Connector, connector string, versions []string) []gen.ConnectorOp {
	majors := map[int]bool{}
	for _, v := range versions {
		if n, err := strconv.Atoi(strings.SplitN(v, ".", 2)[0]); err == nil {
			majors[n] = true
		}
	}
	var pick *catalog.Connector
	for i := range known {
		if c := &known[i]; c.ID == connector && majors[c.Major] && (pick == nil || c.Major > pick.Major) {
			pick = c
		}
	}
	ops := []gen.ConnectorOp{}
	if pick == nil {
		return ops
	}
	for _, d := range pick.Ops {
		op := gen.ConnectorOp{Id: d.Op.ID, Title: d.Title, Kind: gen.ConnectorOpKind(d.Op.Kind),
			Risk: d.Op.Risk, Critical: d.Op.Critical(), Categories: []gen.ConnectorOpCategories{}}
		for _, c := range manifest.OpCategories(d.Op.Kind, d.Op.Risk, d.Op.Effects) {
			op.Categories = append(op.Categories, gen.ConnectorOpCategories(c))
		}
		if msg, ok := d.Labels[manifest.DefaultLocale]; ok {
			op.Label, op.Description = &msg.Label, &msg.Description
		}
		if d.Op.Explicit {
			explicit := true
			op.Explicit = &explicit // no permission setting allows it (manifest explicit); absent means false
		}
		ops = append(ops, op)
	}
	slices.SortFunc(ops, func(x, y gen.ConnectorOp) int {
		if x.Risk != y.Risk {
			return x.Risk - y.Risk
		}
		return compare(x.Id, y.Id)
	})
	return ops
}

// pickBroker chooses the connected active broker of a group that receives a new connection.
func (a *Admin) pickBroker(ctx context.Context, q *store.Queries, group string) (store.Broker, error) {
	bs, err := q.BrokerListActiveInGroup(ctx, string(a.cfg.Workspace), group)
	if err != nil {
		return store.Broker{}, internal(err)
	}
	conn := connected(a.cfg.Hub, a.cfg.Workspace)
	modes := a.modes(bs, conn)
	for _, b := range bs {
		// 27: only a remote broker takes a create without an owner confirmation; the broker enforces it anyway.
		if !conn[core.BrokerID(b.ID)] || a.mode(core.BrokerID(b.ID)) != brokerlocal.ModeRemote {
			continue
		}
		// Hold the broker's row until the connection is inserted, and read it again under the lock: a move
		// (MoveBroker, FOR UPDATE) either finished before, and the broker is no longer in the group, or waits for this
		// transaction and then moves the new connection with the broker (never bound to a group its broker left).
		locked, err := q.BrokerLockShare(ctx, string(a.cfg.Workspace), b.ID)
		if err != nil {
			return store.Broker{}, internal(err)
		}
		if len(locked) == 1 && locked[0].GroupID == group && locked[0].Status == "active" {
			return locked[0], nil
		}
	}
	switch {
	case modes[brokerlocal.ModeConfirmed]:
		return store.Broker{}, &kelso.Error{Code: problem.InvalidInput, Refusal: brokerlocal.CodeConfirmationRequired,
			Detail: "the broker's host requires an owner's passkey confirmation for every new connection: confirm it in the web admin, or create it on the broker host: kelso-broker connection add"}
	case modes[brokerlocal.ModeLocal]:
		return store.Broker{}, modeLocal("connections of this broker group are created on the broker host: kelso-broker connection add")
	}
	return store.Broker{}, kelso.New(problem.BrokerUnavailable, "no broker of the group is connected")
}

// modes are the management modes of the connected brokers among bs.
func (a *Admin) modes(bs []store.Broker, conn map[core.BrokerID]bool) map[string]bool {
	out := map[string]bool{}
	for _, b := range bs {
		if conn[core.BrokerID(b.ID)] {
			out[a.mode(core.BrokerID(b.ID))] = true
		}
	}
	return out
}

// confirmationOnly says whether a group whose connected brokers have these modes takes a create only with an owner
// confirmation: none takes a plain one (remote), and one takes a confirmed one.
func confirmationOnly(modes map[string]bool) bool {
	return !modes[brokerlocal.ModeRemote] && modes[brokerlocal.ModeConfirmed]
}

// mode is the management mode a connected broker reported (27); remote when it reported none.
func (a *Admin) mode(brk core.BrokerID) string {
	if m, ok := a.cfg.Hub.Management(a.cfg.Workspace, brk); ok {
		return m.Mode
	}
	return brokerlocal.ModeRemote
}

// modeLocal is the refusal of a change a local broker's host keeps for itself (27 Broker management modes and
// locks).
func modeLocal(detail string) error {
	return &kelso.Error{Code: problem.InvalidInput, Refusal: brokerlocal.CodeModeLocal, Detail: detail}
}

// ceilingLocked is the refusal of a change beyond a connection's lock (27 Broker management modes and locks).
func ceilingLocked(detail string) error {
	return &kelso.Error{Code: problem.InvalidInput, Refusal: brokerlocal.CodeCeilingLocked, Detail: detail}
}

// CreateConnection creates a connection on a broker of the group (06 Who can change it, 26 Owner-confirmed
// connections): for a connector whose fence takes no config, or whose config names a well-known host, with the
// route's step-up; for any other host, with an owner confirmation (PrepareConnectionConfirmation), which the broker
// verifies against the owner passkeys it pinned. The broker clips the ceiling to its creation cap. The connection
// is active once the broker applied it; a credential follows (PutConnectionCredential or BeginConnectionOAuth).
func (a *Admin) CreateConnection(ctx context.Context, req gen.CreateConnectionRequestObject) (gen.CreateConnectionResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	body := req.Body
	if body != nil && body.Confirmation != nil {
		ctx = confirmedScope(ctx, *body.Confirmation)
	}
	s, err := a.newSpec(ctx, p, body, body != nil && body.Confirmation != nil)
	if err != nil {
		return nil, err
	}
	var cf confirmed
	switch {
	case s.confirm && body.Confirmation == nil:
		return nil, &kelso.Error{Code: problem.InvalidInput, Refusal: brokerlocal.CodeFenceRequiresLocal,
			Detail: "this host isn't run by the provider: an owner confirms it with a passkey (the web admin), or the broker host creates it: kelso-broker connection add"}
	case body.Confirmation != nil:
		// A host the provider doesn't run, or any connection on a confirmed broker (27, checked below).
		if cf, err = a.verifyConfirmation(ctx, p, s, *body.Confirmation); err != nil {
			return nil, err
		}
	default:
		// A change set's connection has its id since the proposal: the set's policy holds rules for it.
		if cf.id = string(core.CreatedIDFrom(ctx)); cf.id == "" {
			cf.id = ids.New(ids.PrefixConnection)
		}
	}
	rec, obj, err := s.record(cf.id)
	if err != nil {
		return nil, err
	}
	if body.Confirmation != nil && !bytes.Equal(obj, cf.rec) {
		return nil, confirmationRefused("the confirmed connection differs from this request")
	}
	shortcut, scope, owner, major, m := s.shortcut, s.scope, s.owner, s.major, s.m
	configJSON, err := json.Marshal(s.config)
	if err != nil {
		return nil, internal(err)
	}
	// A personal connection's shortcut is its baseline: what the policy already says about the label may narrow it,
	// not widen it. Checked before the broker creates anything; EnsureConnection checks again under the lock.
	newRef := core.ConnectionRef{ID: core.ConnectionID(rec.ID), Label: body.Label, Connector: rec.Connector, Scope: scope,
		Owner: core.UserID(owner)}
	if err := a.cfg.Policy.CheckConnection(ctx, a.cfg.Workspace, newRef, shortcut, defaultLocks(m), p.ID); err != nil {
		return nil, err
	}
	var brk store.Broker
	var pending store.Connection
	err = a.tx(ctx, func(q *store.Queries) error {
		gs, err := q.BrokerGroupGet(ctx, string(a.cfg.Workspace), body.BrokerGroup)
		if err != nil {
			return internal(err)
		}
		if len(gs) != 1 {
			return kelso.New(problem.NotFound, "broker group")
		}
		if err := a.labelFree(ctx, q, body.Label); err != nil {
			return err
		}
		if cf.broker != "" {
			// A confirmation names its connection id once: one the gateway already holds (created, or refused by the
			// broker and abandoned) is spent.
			used, uerr := q.ConnectionGet(ctx, string(a.cfg.Workspace), cf.id)
			if uerr != nil {
				return internal(uerr)
			}
			if len(used) > 0 {
				return confirmationRefused("it was used already: confirm again")
			}
			brk, err = a.lockBroker(ctx, q, gs[0].ID, cf.broker)
			if err == nil && !s.confirm && a.mode(core.BrokerID(brk.ID)) != brokerlocal.ModeConfirmed {
				err = kelso.New(problem.InvalidInput, "confirmation: only for a host the provider doesn't run, or a broker whose host requires one")
			}
		} else {
			brk, err = a.pickBroker(ctx, q, gs[0].ID)
		}
		if err != nil {
			return err
		}
		var ownerID *string
		if owner != "" {
			ownerID = &owner
		}
		pending, err = q.ConnectionInsert(ctx, store.ConnectionInsertParams{WorkspaceID: string(a.cfg.Workspace), ID: rec.ID,
			Label: body.Label, Connector: rec.Connector, ConnectorMajor: int32(major), ConnectorVersion: m.Version, //nolint:gosec // a registered major
			Scope: scope, OwnerUserID: ownerID, BrokerGroupID: &gs[0].ID, BrokerID: &brk.ID, Config: configJSON,
			Status: "pending", Health: "unknown", Origin: "tunnel", RequestedCeiling: routing.CeilingJSON(s.ceiling),
			PresetHint: &shortcut, Now: a.now()})
		return internal(err)
	})
	if err != nil {
		return nil, err
	}
	entry := map[string]any{"connection": rec.ID, "label": body.Label, "connector": rec.Connector, "broker": brk.ID,
		"shortcut": shortcut, "config": s.config, "confirmed_with": cf.credential}
	out, err := a.cfg.Hub.Propose(ctx, a.cfg.Workspace, core.BrokerID(brk.ID), &brokerv1.ChangeProposal{
		ChangeId: ids.New(ids.PrefixChange), Kind: brokerv1.ChangeProposal_CREATE, ConnectionId: rec.ID, Object: obj,
		Statement: cf.statement, Evidence: cf.evidence})
	if err == nil {
		err = outcomeErr(out)
	}
	if err != nil {
		a.recordUnknown(ctx, "connection.created", p.ID, entry, err)
		if kelso.CodeOf(err) != problem.UnknownOutcome {
			// Nothing was created at the broker: the label is free again.
			ctx, cancel := audit.Outlive(ctx)
			defer cancel()
			_ = a.tx(ctx, func(q *store.Queries) error {
				return q.ConnectionAbandon(ctx, a.now(), string(a.cfg.Workspace), rec.ID)
			})
		}
		return nil, err
	}
	stored := obj
	if out.GetStatus() == brokerlocal.OutcomeClipped && len(out.GetObject()) > 0 {
		if got, err := brokerlocal.DecodeRecord(out.GetObject()); err == nil && got.ID == rec.ID {
			rec, stored = got, out.GetObject()
		}
	}
	var row store.Connection
	var joined []core.AppRef
	entry["outcome"] = out.GetStatus()
	err = a.finish(ctx, "connection.created", p.ID, entry, func(ctx context.Context) error {
		if _, err := a.cfg.Policy.EnsureConnection(ctx, a.cfg.Workspace, newRef, shortcut, defaultLocks(m), p.ID); err != nil {
			return err
		}
		return a.tx(ctx, func(q *store.Queries) error {
			applied, err := routing.Applied(ctx, q, a.cfg.Workspace, core.BrokerID(brk.ID), pending.ID, rec, stored, out.Place(), a.now())
			if err != nil {
				return internal(err)
			}
			if row, err = a.connection(ctx, q, rec.ID, false); err != nil { // removed meanwhile, for one
				return err
			}
			status := rec.Status
			if newer, err := brokerlocal.DecodeRecord(row.Record); !applied && err == nil {
				status = newer.Status // the host's operator may have disabled it already
			}
			if row.Status == "pending" { // Applied locked the row; whoever disabled the connection meanwhile did so for good
				if err := q.ConnectionSetStatus(ctx, status, a.now(), string(a.cfg.Workspace), rec.ID); err != nil {
					return internal(err)
				}
			}
			if row, err = a.connection(ctx, q, rec.ID, false); err != nil {
				return err
			}
			if joined, err = a.joinApps(ctx, q, p, newRef); err != nil {
				return err
			}
			return a.audit(ctx, q, "connection.created", p.ID, superseded(entry, !applied))
		})
	})
	if err != nil {
		return nil, err
	}
	a.changed(ctx, connStates(row.ID))
	a.announceApps(ctx, p, joined, newRef)
	return gen.CreateConnection201JSONResponse(a.connectionView(row)), nil
}

// joinApps puts a connection p adds into the app grants whose rules match it, in the transaction that adds it.
func (a *Admin) joinApps(ctx context.Context, q *store.Queries, p core.Principal, con core.ConnectionRef) ([]core.AppRef, error) {
	if a.cfg.Apps == nil {
		return nil, nil
	}
	return a.cfg.Apps.ConnectionAdded(ctx, q, p, con)
}

func (a *Admin) announceApps(ctx context.Context, p core.Principal, apps []core.AppRef, con core.ConnectionRef) {
	if len(apps) > 0 {
		a.cfg.Apps.Announce(ctx, p, apps, con)
	}
}

// defaultLocks are the default locks m suggests for a new connection (manifest defaults.locks); nil m has none.
func defaultLocks(m *manifest.Manifest) []core.DefaultLock {
	if m == nil || m.Defaults == nil {
		return nil
	}
	out := make([]core.DefaultLock, 0, len(m.Defaults.Locks))
	for _, l := range m.Defaults.Locks {
		out = append(out, core.DefaultLock{Scope: l.Scope, NeverPass: l.NeverPass})
	}
	return out
}

func ptrInt(v int) *int { return &v }

// manifest returns the registered manifest of a connector (the highest major when none is given).
func (a *Admin) manifest(connector string, major *int) (*manifest.Manifest, int, error) {
	want := 0
	if major != nil {
		want = *major
	} else {
		for _, c := range a.cfg.Registry.Connectors() {
			if c.ID == connector && c.Major > want {
				want = c.Major
			}
		}
	}
	m, ok := a.cfg.Registry.Manifest(connector, want)
	if !ok {
		return nil, 0, kelso.New(problem.InvalidInput, "connector: unknown connector or major")
	}
	return m, want, nil
}

// AdoptConnection adopts a connection the broker's local operator created: it gets a label, a scope and optionally
// a permission shortcut, and becomes active.
func (a *Admin) AdoptConnection(ctx context.Context, req gen.AdoptConnectionRequestObject) (gen.AdoptConnectionResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	body := req.Body
	if body == nil || !brokerlocal.ValidLabel(body.Label) || !body.Scope.Valid() {
		return nil, kelso.New(problem.InvalidInput, "label and scope")
	}
	if body.Record == "" {
		return nil, kelso.New(problem.InvalidInput, "record: the record_digest of the connection shown")
	}
	shortcut := ""
	if body.Shortcut != nil {
		if !body.Shortcut.Valid() {
			return nil, kelso.New(problem.InvalidInput, "shortcut")
		}
		shortcut = string(*body.Shortcut)
	}
	var owner *string
	switch {
	case body.Scope == gen.ConnectionAdoptScopePersonal:
		o := string(p.Root())
		if body.Owner != nil {
			o = *body.Owner
		}
		if ids.Check(ids.PrefixUser, o) != nil {
			return nil, kelso.New(problem.InvalidInput, "owner: a personal connection belongs to a user")
		}
		owner = &o
	case body.Owner != nil:
		return nil, kelso.New(problem.InvalidInput, "owner: only for a personal connection")
	}
	if err := mayChange(p, string(body.Scope), owner); err != nil {
		return nil, err
	}
	var c store.Connection
	err = a.tx(ctx, func(q *store.Queries) error {
		if c, err = a.connection(ctx, q, req.Connection, true); err != nil {
			return err
		}
		// The broker's record may name the connection another user's personal one: a member doesn't see it, so
		// can't adopt it as their own (it would hand them that person's token).
		if v, err := a.viewerOf(ctx, q, p, []string{c.ID}); err != nil {
			return err
		} else if !v.sees(c) {
			return kelso.New(problem.NotFound, "connection")
		}
		// The scope the broker recorded counts as much as the one asked for: a connection its host created as shared
		// is the workspace's, so only an admin or owner adopts it, whatever scope the adoption names.
		if err := mayChange(p, c.Scope, c.OwnerUserID); err != nil {
			return err
		}
		if c.Status != "pending" || c.Origin != "local" {
			return kelso.New(problem.Conflict, "only a pending, locally created connection is adopted")
		}
		if err := sameRecord(c, body.Record); err != nil {
			return err
		}
		if c.Label != body.Label {
			if err := a.labelFree(ctx, q, body.Label); err != nil {
				return err
			}
		}
		if body.Scope == gen.ConnectionAdoptScopePersonal {
			// Members added while the connection was pending stay: it becomes personal only if they are its new
			// owner alone (the database refuses it otherwise).
			foreign, err := q.ConnectionHasForeignMembers(ctx, string(a.cfg.Workspace), c.ID, *owner)
			if err != nil {
				return internal(err)
			}
			if foreign {
				return kelso.New(problem.Conflict, "the connection has members other than its owner: remove them "+
					"before adopting it as personal")
			}
		}
		if body.Scope == gen.ConnectionAdoptScopeShared {
			// A person's token (the broker's report of the local connection's probe) is the person's own: adopted
			// as shared only when the workspace allows shared person accounts (14 Shared and personal connections).
			allowed, err := a.sharedPersonAllowed(ctx, q, a.cfg.Workspace)
			if err != nil {
				return err
			}
			if a.personSharedAs(c, string(body.Scope), allowed) {
				return kelso.New(problem.PersonTokenShared, "the connection holds a person's token: adopt it as "+
					"the person's own (scope personal, owner the person), or allow shared person accounts in the "+
					"workspace settings first")
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	am, _, err := a.manifest(c.Connector, ptrInt(int(c.ConnectorMajor)))
	if err != nil {
		am = nil // a connector no longer registered: no defaults to suggest
	}
	adopted := core.ConnectionRef{ID: core.ConnectionID(c.ID), Label: body.Label, Connector: c.Connector, Scope: string(body.Scope)}
	if owner != nil {
		adopted.Owner = core.UserID(*owner)
	}
	if c.Env != nil {
		adopted.Env = *c.Env
	}
	if _, err := a.cfg.Policy.EnsureConnection(ctx, a.cfg.Workspace, adopted, shortcut, defaultLocks(am), p.ID); err != nil {
		return nil, err
	}
	var joined []core.AppRef
	err = a.tx(ctx, func(q *store.Queries) error {
		n, err := q.ConnectionAdopt(ctx, store.ConnectionAdoptParams{Label: body.Label, Scope: string(body.Scope),
			OwnerUserID: owner, AdoptedBy: string(p.ID), Now: a.now(), WorkspaceID: string(a.cfg.Workspace), ID: c.ID})
		if err != nil {
			if store.IsCheckViolation(err) { // a member added since the check above
				return kelso.New(problem.Conflict, "the connection has members other than its owner")
			}
			return internal(err)
		}
		if n == 0 { // disabled or removed since the check above
			return kelso.New(problem.Conflict, "the connection is no longer pending: look at it again")
		}
		if c, err = a.connection(ctx, q, c.ID, false); err != nil {
			return err
		}
		if joined, err = a.joinApps(ctx, q, p, adopted); err != nil {
			return err
		}
		return a.audit(ctx, q, "connection.adopted", p.ID, map[string]any{"connection": c.ID, "label": body.Label,
			"shortcut": shortcut})
	})
	if err != nil {
		return nil, err
	}
	a.changed(ctx, connStates(c.ID))
	a.announceApps(ctx, p, joined, adopted)
	return gen.AdoptConnection200JSONResponse(a.connectionView(c)), nil
}

// RenameConnection gives a connection a new label (the HTTP layer verified the step-up). The policy names the
// connection by its id, so nothing it says moves. The old label is kept in former_labels, reserved to this
// connection: agent configs that name it stop matching, and no other connection inherits them. The broker's record is not involved: labels are the gateway's.
func (a *Admin) RenameConnection(ctx context.Context, req gen.RenameConnectionRequestObject) (gen.RenameConnectionResponseObject, error) {
	p, c, err := a.changeableConnection(ctx, req.Connection)
	if err != nil {
		return nil, err
	}
	if req.Body == nil || !brokerlocal.ValidLabel(req.Body.Label) {
		return nil, kelso.New(problem.InvalidInput, "label")
	}
	to := req.Body.Label
	if c.Status == "pending" {
		return nil, kelso.New(problem.Conflict, "a pending connection gets its label when it is adopted")
	}
	if to == c.Label {
		return gen.RenameConnection200JSONResponse(a.connectionView(c)), nil
	}
	from := c.Label
	err = a.tx(ctx, func(q *store.Queries) error {
		if err := a.labelFreeFor(ctx, q, to, c.ID); err != nil {
			return err
		}
		n, err := q.ConnectionRename(ctx, store.ConnectionRenameParams{Label: to, OldLabel: from, Now: a.now(),
			WorkspaceID: string(a.cfg.Workspace), ID: c.ID})
		if err != nil {
			if store.IsUniqueViolation(err) {
				return kelso.New(problem.Conflict, "a connection with this label exists")
			}
			return internal(err)
		}
		if n != 1 {
			return kelso.New(problem.Conflict, "the connection changed meanwhile; reload and try again")
		}
		if c, err = a.connection(ctx, q, c.ID, false); err != nil {
			return err
		}
		return a.audit(ctx, q, "connection.renamed", p.ID, map[string]any{"connection": c.ID, "from": from, "to": to})
	})
	if err != nil {
		return nil, err
	}
	a.changed(ctx, connStates(c.ID))
	return gen.RenameConnection200JSONResponse(a.connectionView(c)), nil
}

// sameRecord refuses an adoption whose record (the record_digest shown) isn't the broker record the connection holds
// now: the step-up named the fence of the record shown, and the broker host may report another
// before the adoption applies.
func sameRecord(c store.Connection, record string) error {
	if len(c.RecordDigest) == 0 || subtle.ConstantTimeCompare([]byte(record), []byte(hex.EncodeToString(c.RecordDigest))) != 1 {
		return kelso.New(problem.Conflict, "the broker's record of this connection changed since it was shown; review it again")
	}
	return nil
}

// current returns the broker record a connection reflects, checked against the digest the broker last reported.
func current(c store.Connection) (brokerlocal.ConnectionRecord, error) {
	if !recordKnown(c) {
		return brokerlocal.ConnectionRecord{}, kelso.New(problem.Conflict,
			"the gateway doesn't have the broker's current record of this connection: try the change again in a moment. "+
				"If that doesn't help, the broker is too old to send the record: update it, or change the connection on the broker's host")
	}
	rec, err := brokerlocal.DecodeRecord(c.Record)
	if err != nil || rec.ID != c.ID {
		return brokerlocal.ConnectionRecord{}, kelso.Wrap(problem.Internal, err, "")
	}
	return rec, nil
}

func recordKnown(c store.Connection) bool {
	d := sha256.Sum256(c.Record)
	return len(c.Record) > 0 && c.BrokerID != nil && bytes.Equal(d[:], c.RecordDigest)
}

// toChange asks the broker for c's record if the gateway doesn't have it, so that a later try finds it. Every change that
// needs the record calls it, and no read does: a read must not act on a broker.
func (a *Admin) toChange(c store.Connection) store.Connection {
	if !recordKnown(c) && c.BrokerID != nil {
		if err := a.cfg.Hub.AskRecord(core.WorkspaceID(c.WorkspaceID), core.BrokerID(*c.BrokerID), c.ID); err != nil {
			a.cfg.Log.Warn("ask for the broker's record", "connection", c.ID, "code", string(kelso.CodeOf(err)))
		}
	}
	return c
}

// narrow proposes a narrowed record to the broker that holds the connection and returns the record as sent and the broker's
// answer. The caller stores the record (routing.Applied).
func (a *Admin) narrow(ctx context.Context, c store.Connection, next brokerlocal.ConnectionRecord) ([]byte, core.ChangeOutcome, error) {
	obj, err := brokerlocal.Marshal(next)
	if err != nil {
		return nil, core.ChangeOutcome{}, internal(err)
	}
	out, err := a.cfg.Hub.Propose(ctx, core.WorkspaceID(c.WorkspaceID), core.BrokerID(*c.BrokerID), &brokerv1.ChangeProposal{
		ChangeId: ids.New(ids.PrefixChange), Kind: brokerv1.ChangeProposal_NARROW, ConnectionId: c.ID, Object: obj})
	if err == nil {
		err = outcomeErr(out)
	}
	return obj, out, err
}

// superseded returns the fields of an entry for a change the broker made, marked when a newer change of the connection
// was stored first: what the gateway shows is that one.
func superseded(fields map[string]any, newer bool) map[string]any {
	if !newer {
		return fields
	}
	f := maps.Clone(fields)
	f["superseded"] = true
	return f
}

// NarrowConnectionCeiling narrows the stored ceiling; widening is `kelso-broker ceiling apply` on the host.
func (a *Admin) NarrowConnectionCeiling(ctx context.Context, req gen.NarrowConnectionCeilingRequestObject) (gen.NarrowConnectionCeilingResponseObject, error) {
	p, c, err := a.changeableConnection(ctx, req.Connection)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "ceiling")
	}
	if req.Params.IfMatch != nil && !equalString(*req.Params.IfMatch, etag(c)) {
		return nil, kelso.New(problem.Conflict, "the connection changed")
	}
	next, err := localCeiling(*req.Body)
	if err != nil {
		return nil, err
	}
	rec, err := current(a.toChange(c))
	if err != nil {
		return nil, err
	}
	if ok, field := brokerlocal.CeilingNarrowing(rec.Ceiling, next); !ok {
		how := "widening is local. To open less, set the ceiling from a file with --file FILE instead; this opens changes, file " +
			"uploads, requests kelso doesn't recognise and the service's own tools together: " + allowChangesCommand(c.ID)
		if !slices.Contains([]string{"access", "raw", "mcp", "files"}, field) { // the flag opens only these
			how = "widening is local: " + ceilingFileCommand(c.ID)
		}
		return nil, &kelso.Error{Code: problem.InvalidInput, Refusal: brokerlocal.CodeWideningRequiresLocal,
			Detail: "ceiling." + field + " widens; " + how}
	}
	// file_hosts are local only and not in the API's ceiling: a narrowing keeps those the broker holds.
	next.FileHosts = rec.Ceiling.FileHosts
	rec.Ceiling = next
	entry := map[string]any{"connection": c.ID, "label": c.Label}
	obj, out, err := a.narrow(ctx, c, rec)
	if err != nil {
		if out.NoConnection(c.ID) {
			a.noteDeleted(ctx, c, out) // refused all the same; the connection says why from now on
		}
		a.recordUnknown(ctx, "connection.ceiling_narrowed", p.ID, entry, err)
		return nil, err
	}
	var row store.Connection
	if err := a.finish(ctx, "connection.ceiling_narrowed", p.ID, entry, func(ctx context.Context) error {
		return a.tx(ctx, func(q *store.Queries) error {
			stored, err := routing.Applied(ctx, q, a.cfg.Workspace, core.BrokerID(*c.BrokerID), c.ID, rec, obj, out.Place(), a.now())
			if err != nil {
				return internal(err)
			}
			if row, err = a.connection(ctx, q, c.ID, false); err != nil {
				return err
			}
			return a.audit(ctx, q, "connection.ceiling_narrowed", p.ID, superseded(entry, !stored))
		})
	}); err != nil {
		return nil, err
	}
	a.changed(ctx, connStates(c.ID))
	return gen.NarrowConnectionCeiling200JSONResponse(a.connectionView(row)), nil
}

// DisableConnection disables a connection: the gateway stops routing to it at once, and the broker is told with a
// NARROW proposal setting status disabled (best effort while it is offline). Enabling is local. For a removed connection
// whose broker hasn't confirmed that yet, because drafts are still being deleted with its credential, it only tells the
// broker at once: whoever suspects the credential doesn't wait for the drafts.
func (a *Admin) DisableConnection(ctx context.Context, req gen.DisableConnectionRequestObject) (gen.DisableConnectionResponseObject, error) {
	p, c, offboarding, err := a.offboardableConnection(ctx, req.Connection, true)
	if err != nil {
		return nil, err
	}
	var stop int64
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		stop, err = q.ConnectionStop(ctx, a.now(), string(a.cfg.Workspace), c.ID)
		return internal(err)
	}); err != nil {
		return nil, err
	}
	type disabled struct {
		view gen.Connection
		err  error
	}
	res, ok := keeper.FollowUp(ctx, keeper.FollowUpTime, a.cfg.Log, func(ctx context.Context) (out disabled) {
		a.changed(ctx, connStates(c.ID))
		tctx, cancel := context.WithTimeout(ctx, keeper.FollowUpTime-keeper.TellTime) // the rest is for the records
		told, _ := a.disableAtBroker(tctx, c, stop)
		cancel()
		fields := offboarded(map[string]any{"connection": c.ID, "label": c.Label, "broker_told": told}, c, offboarding)
		var row store.Connection
		if out.err = a.recordRan(ctx, func(ctx context.Context, q *store.Queries) (err error) {
			if row, err = a.connectionByID(ctx, q, c.ID); err != nil {
				return err
			}
			return a.audit(ctx, q, "connection.disabled", p.ID, fields)
		}); out.err != nil {
			return out
		}
		out.view = a.connectionView(row)
		d, err := a.draftsWaiting(ctx, c.ID)
		if err != nil {
			// Disabled all the same: an error here would say it isn't.
			a.cfg.Log.Error("count the drafts of a disabled connection", "connection", c.ID, "err", err.Error())
		}
		out.view.Drafts = d
		return out
	})
	if !ok { // disabled here, and not confirmed at the broker yet
		if c.Stops = stop; c.Status != "removed" {
			c.Status = brokerlocal.StatusDisabled
		}
		res.view = a.connectionView(c)
	}
	if res.err != nil {
		return nil, res.err
	}
	return gen.DisableConnection200JSONResponse(res.view), nil
}

// disableAtBroker narrows the broker's record to disabled, for the gateway's disabling stop (ConnectionStop); it reports
// whether the broker applied it, and whether that is what confirmed the stop (first). A record that is disabled already is sent too: the broker's host may have enabled it since,
// and only the broker's outcome confirms the stop. A broker that has no such connection counts as told: that is recorded and
// audited as such (noteDeleted), not as a disabling.
func (a *Admin) disableAtBroker(ctx context.Context, c store.Connection, stop int64) (told, first bool) {
	rec, err := current(a.toChange(c))
	if err != nil {
		return false, false
	}
	rec.Status = brokerlocal.StatusDisabled
	obj, out, err := a.narrow(ctx, c, rec)
	gone := out.NoConnection(c.ID)
	if err != nil && !gone {
		a.cfg.Log.Warn("disable at the broker", "connection", c.ID, "code", string(kelso.CodeOf(err)))
		return false, false
	}
	if gone {
		return a.noteDeleted(ctx, c, out), false
	}
	ctx, cancel := audit.Outlive(ctx)
	defer cancel()
	wsp := core.WorkspaceID(c.WorkspaceID)
	if err := a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if _, err := routing.Applied(ctx, q, wsp, core.BrokerID(*c.BrokerID), c.ID, rec, obj, out.Place(), a.now()); err != nil {
			return err
		}
		n, err := q.ConnectionStopConfirmed(ctx, store.ConnectionStopConfirmedParams{Stop: stop, Run: out.Place().Run, Revision: out.Place().Revision,
			WorkspaceID: c.WorkspaceID, ID: c.ID, BrokerID: *c.BrokerID})
		first = n == 1
		return err
	}); err != nil {
		a.cfg.Log.Error("disable at the broker: record", "connection", c.ID, "code", string(kelso.CodeOf(err)))
		return true, false
	}
	return true, first
}

// noteDeleted records that c's broker has no such connection, as out says (core.ChangeOutcome.NoConnection), and reports
// whether that counts (routing.DeletedAtBroker).
func (a *Admin) noteDeleted(ctx context.Context, c store.Connection, out core.ChangeOutcome) (counts bool) {
	ctx, cancel := audit.Outlive(ctx)
	defer cancel()
	wsp := core.WorkspaceID(c.WorkspaceID)
	if err := a.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
		counts, err = routing.DeletedAtBroker(ctx, q, a.cfg.Audit, wsp, core.BrokerID(*c.BrokerID), c.ID, out.Place(), a.now())
		return err
	}); err != nil {
		a.cfg.Log.Error("deleted at the broker: record", "connection", c.ID, "err", err.Error())
		return false
	}
	return counts
}

// localDeleteCommand is the one line the broker host runs to delete a connection's record and credentials, which is
// also the only way to free its account for another connection (a disabled record keeps blocking it).
func localDeleteCommand(id string) string {
	return "kelso-broker connection delete --connection " + id
}

// RemoveConnection removes a connection at the gateway and has its broker disable it; deleting the broker's record
// (and its credentials), which frees its account, is `kelso-broker connection delete` on the host. In between, while the
// broker still has the credential, the drafts kelso made with it are deleted at the service, or they would post by
// themselves; a broker that is still needed for that, or isn't connected, is told later by the keeper (TellBroker).
//
// The removal is made and recorded in one transaction. What follows goes on though the caller has gone, but the answer
// doesn't wait longer than keeper.FollowUpTime for it; whatever is cut off there the keeper's sweep finishes.
func (a *Admin) RemoveConnection(ctx context.Context, req gen.RemoveConnectionRequestObject) (gen.RemoveConnectionResponseObject, error) {
	p, c, offboarding, err := a.offboardableConnection(ctx, req.Connection, false)
	if err != nil {
		return nil, err
	}
	if err := a.tx(ctx, func(q *store.Queries) error {
		rows, err := q.ConnectionEnd(ctx, a.now(), string(a.cfg.Workspace), c.ID)
		if err != nil {
			return internal(err)
		}
		if len(rows) != 1 {
			return kelso.New(problem.NotFound, "connection") // removed meanwhile
		}
		c = rows[0]
		if err := keeper.MarkEnding(ctx, q, a.cfg.Workspace, []string{c.ID}, a.now()); err != nil {
			return internal(err)
		}
		return a.audit(ctx, q, "connection.removed", p.ID, offboarded(map[string]any{"connection": c.ID, "label": c.Label}, c, offboarding))
	}); err != nil {
		return nil, err
	}
	type removed struct {
		row    store.Connection
		drafts core.KeptEnded
	}
	done, ok := keeper.FollowUp(ctx, keeper.FollowUpTime, a.cfg.Log, func(ctx context.Context) removed {
		out := removed{row: c}
		out.drafts, _ = a.finishEnding(ctx, a.cfg.Workspace, c, keeper.RequestLimits)
		if err := a.tx(ctx, func(q *store.Queries) error {
			row, err := a.connectionByID(ctx, q, c.ID)
			if err == nil {
				out.row = row
			}
			return err
		}); err != nil {
			// Removed all the same: an error here would say it isn't.
			a.cfg.Log.Error("read a removed connection", "connection", c.ID, "err", err.Error())
		}
		return out
	})
	if !ok {
		done.row = c // removed here, and not confirmed at the broker yet
	}
	v := a.connectionView(done.row)
	v.Drafts = httpapi.DraftsView(done.drafts)
	return gen.RemoveConnection200JSONResponse(v), nil
}

// finishEnding does what follows the end of a connection: its drafts go, and then its broker is told. It reports whether the
// drafts go on in the background: the broker then keeps the connection until the keeper is through.
func (a *Admin) finishEnding(ctx context.Context, wsp core.WorkspaceID, c store.Connection, lim keeper.Limits) (drafts core.KeptEnded, retrying bool) {
	tell := func() {
		ctx, cancel := context.WithTimeout(ctx, keeper.TellTime)
		defer cancel()
		a.TellBroker(ctx, wsp, core.ConnectionID(c.ID))
	}
	a.cfg.CatalogChanged()
	a.refreshStates(ctx, wsp, connStates(c.ID))
	// An earlier stop the broker hasn't confirmed waits for nothing: whoever disabled the connection wanted that at once.
	earlier := c.StopsConfirmed < c.Stops-1
	if earlier {
		tell()
	}
	if drafts, retrying = a.endDrafts(ctx, wsp, c.ID, lim); !earlier && !retrying {
		tell()
	}
	return drafts, retrying
}

// endDrafts deletes the drafts of a connection the gateway has stopped and reports whether that goes on in the background: its
// broker must then keep the connection.
func (a *Admin) endDrafts(ctx context.Context, wsp core.WorkspaceID, con string, lim keeper.Limits) (core.KeptEnded, bool) {
	if a.cfg.Drafts == nil {
		return core.KeptEnded{}, false
	}
	id := core.ConnectionID(con)
	res, err := a.cfg.Drafts.End(ctx, wsp, []core.ConnectionID{id}, lim)
	if err != nil {
		// The connection is marked (keeper.MarkEnding), so the keeper's next pass takes its drafts.
		a.cfg.Log.Error("delete the drafts of a removed connection", "connection", con, "err", err.Error())
		return core.KeptEnded{}, true
	}
	return res, res.Retrying(id)
}

// draftsWaiting counts the drafts a service holds for a connection; nil when there are none.
func (a *Admin) draftsWaiting(ctx context.Context, con string) (*gen.ConnectionDrafts, error) {
	var w store.KeptWaitingRow
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		w, err = q.KeptWaiting(ctx, string(a.cfg.Workspace), con)
		return internal(err)
	}); err != nil || w.Items == 0 {
		return nil, err
	}
	v := &gen.ConnectionDrafts{Waiting: int(w.Items)}
	if first := w.FirstActs.UTC(); first.Unix() > 0 {
		v.FirstPostsAt = &first
	}
	return v, nil
}

// TellBroker tells the broker of a connection the gateway stopped to disable it, and reports whether the broker has
// (keeper.Config.TellBroker). One that has confirmed the last stop, or has no such connection, is left alone.
func (a *Admin) TellBroker(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) bool {
	var c store.Connection
	var held bool
	if err := a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ConnectionGet(ctx, string(wsp), string(con))
		if err == nil && len(rows) != 1 {
			return kelso.New(problem.NotFound, "connection")
		}
		if err == nil {
			c = rows[0]
			held, err = q.BrowsersHoldStop(ctx, string(wsp), string(con))
		}
		return err
	}); err != nil {
		a.cfg.Log.Error("disable at the broker: read", "connection", string(con), "err", err.Error())
		return false
	}
	if c.BrokerID == nil || c.Status == brokerlocal.StatusActive || !routing.StopOwed(c) {
		return true // nothing to tell
	}
	if held { // only this credential can end the browsers that it started
		return false
	}
	told, first := a.disableAtBroker(ctx, c, c.Stops)
	if !first {
		return told
	}
	if a.cfg.Audit == nil {
		return told
	}
	if err := audit.Ran(ctx, wsp, core.AuditAdmin, func(ctx context.Context) error {
		return a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
			return a.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: routing.EventDisabledAtBroker, Time: a.now(),
				Fields: map[string]any{"connection": c.ID, "label": c.Label, "broker": *c.BrokerID, "actor": "gateway"}})
		})
	}); err != nil {
		a.cfg.Log.Error("disable at the broker: the audit entry", "connection", c.ID, "err", err.Error())
	}
	return told
}

// GetSealTarget names the broker key a credential for this connection is sealed to (pkg/hpke), with what a client
// needs to check it: the broker's identity key, the sealing key's signature and the SAS inputs; and the destination the
// credential is sealed for, from the broker's record. What would refuse the credential refuses the target, so that nobody types
// one in vain. Only who may put the credential gets a target, because its number can end somebody else's.
func (a *Admin) GetSealTarget(ctx context.Context, req gen.GetSealTargetRequestObject) (gen.GetSealTargetResponseObject, error) {
	p, c, err := a.changeableConnection(ctx, req.Connection)
	if err != nil {
		return nil, err
	}
	slot := brokerlocal.SlotDefault
	if req.Params.Slot != nil {
		slot = *req.Params.Slot
	}
	b, err := a.credentialPlace(ctx, c, slot)
	if err != nil {
		return nil, err
	}
	rec, err := current(c)
	if err != nil {
		return nil, err
	}
	major := int(rec.Major)
	m, _, err := a.manifest(rec.Connector, &major)
	if err != nil {
		return nil, err
	}
	if wait, ok := a.takeNumber(p.Root()); !ok {
		return nil, &kelso.Error{Code: problem.RateLimited, Detail: "too many seal targets in ten minutes", RetryAfter: wait}
	}
	number, code, err := a.cfg.Hub.EntryNumber(ctx, a.cfg.Workspace, core.BrokerID(b.ID), c.ID, slot)
	if err != nil {
		return nil, err
	}
	switch code {
	case "":
	case grant.RefusalRateLimited:
		return nil, &kelso.Error{Code: problem.RateLimited, Detail: "the broker waits for as many credentials as it can; try again in a minute",
			RetryAfter: time.Minute}
	default:
		return nil, &kelso.Error{Code: problem.BrokerRefused, Detail: "the broker takes no credential here", Refusal: code}
	}
	return gen.GetSealTarget200JSONResponse{Number: b64.EncodeToString(number), Broker: b.ID, Connection: c.ID, Workspace: string(a.cfg.Workspace), Destination: rec.Destination(manifest.InjectHosts(*m, rec.Config)),
		IdentityPub: b64.EncodeToString(b.IdentityPub), SealingPub: b64.EncodeToString(b.SealingPub),
		SealingPubSig: b64.EncodeToString(b.SealingPubSig), JoinGid: b64.EncodeToString(b.JoinGid),
		JoinTokenId: b.JoinTokenID, Suite: SealSuite}, nil
}

// ContentReleaseUnavailable is the detail of a content release request on a gateway without a withheld store.
const ContentReleaseUnavailable = "content release is not available in this release: withheld values are not stored, " +
	"so no withheld id can be released"

// RequestContentRelease is not served by a gateway that runs without a withheld store, so the content filter's withheld
// values are dropped and no withheld id names anything to release.
func (a *Admin) RequestContentRelease(context.Context, gen.RequestContentReleaseRequestObject) (gen.RequestContentReleaseResponseObject, error) {
	return nil, kelso.New(problem.NotFound, ContentReleaseUnavailable)
}

// labelFree checks that no connection has the label or had it before a rename. A label being renamed away is, at
// every moment, either that connection's label or one of its former_labels, so the check needs no lock; two takers
// of a free label meet the unique index.
func (a *Admin) labelFree(ctx context.Context, q *store.Queries, label string) error {
	return a.labelFreeFor(ctx, q, label, "")
}

// labelFreeFor is labelFree for connection self, which may take back a label it held before a rename.
func (a *Admin) labelFreeFor(ctx context.Context, q *store.Queries, label, self string) error {
	taken, err := q.ConnectionGet(ctx, string(a.cfg.Workspace), label)
	if err != nil {
		return internal(err)
	}
	if len(taken) > 0 {
		return labelTaken(taken[0])
	}
	retired, err := q.ConnectionLabelRetired(ctx, string(a.cfg.Workspace), label)
	if err != nil {
		return internal(err)
	}
	if len(retired) > 0 && retired[0].ID != self {
		return kelso.New(problem.Conflict, "the label belonged to a connection before it was renamed and stays reserved; choose another")
	}
	return nil
}

// labelTaken is the conflict for a label in use. A removed connection's label stays reserved: agent
// configs name connections by label, and a new connection must not inherit them.
func labelTaken(c store.Connection) error {
	if c.Status == "removed" {
		return kelso.New(problem.Conflict, "the label belonged to a removed connection and stays reserved; choose another")
	}
	return kelso.New(problem.Conflict, "a connection with this label exists")
}

// displayLine display-escapes an optional single-line field the API declares display-escaped (screen.EscapeLine, the
// shared display vectors): an account label comes from the provider.
func displayLine(s *string) *string {
	if s == nil {
		return nil
	}
	out, _ := screen.EscapeLine(*s)
	return &out
}
