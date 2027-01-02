package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// A handler runs one local command against an opened broker. The same handlers serve the control socket of the
// running broker and a local command when no broker runs.
type handler struct {
	run func(ctx context.Context, a *app, args json.RawMessage) (any, error)
	// daemon: the command needs the running broker (its state lives in memory).
	daemon bool
}

var handlers = map[string]handler{
	"connection.add":     {run: connectionAdd},
	"connection.set":     {run: connectionSet},
	"connection.upgrade": {run: connectionUpgrade},
	"connection.delete":  {run: connectionDelete},
	"connection.list":    {run: connectionList},
	"ceiling.show":       {run: ceilingShow},
	"ceiling.apply":      {run: ceilingApply},
	"settings.show":      {run: settingsShow},
	"settings.apply":     {run: settingsApply},
	"credential.target":  {run: credentialTarget},
	"credential.set":     {run: credentialSet},
	"credential.delete":  {run: credentialDelete},
	"oauth.start":        {run: oauthStart, daemon: true},
	"state.log":          {run: stateLog},
	"state.export":       {run: stateExport},
	"receipts.export":    {run: receiptsExport},
	"trust.repin":        {run: trustRepin},
	"approvers.show":     {run: approversShow},
	"approvers.pin":      {run: approversPin, daemon: true},
	"approvers.clear":    {run: approversClear},
	"consent.list":       {run: consentList},
	"consent.withdraw":   {run: consentWithdraw},
	"host-list.show":     {run: hostListShow},
	"host-list.apply":    {run: hostListApply},
	"manage.show":        {run: manageShow},
	"manage.set":         {run: manageSet},
	"manage.reset":       {run: manageReset},
	"limit.reset":        {run: limitReset},
	"lock.set":           {run: lockSet},
	"lock.clear":         {run: lockClear},
	"trust.revoke-key":   {run: trustRevokeKey},
	"status":             {run: status},
	"sources":            {run: sources, daemon: true},
}

// decode strictly decodes command arguments.
func decode(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("arguments: %w", err)
	}
	return nil
}

// ceilingJSON is a ceiling as the operator writes it (api/cddl/broker-local.cddl names).
type ceilingJSON struct {
	Access         string   `json:"access"`
	Ops            []string `json:"ops"`
	Raw            string   `json:"raw"`
	MCP            string   `json:"mcp"`
	RootPrincipals []string `json:"root_principals,omitempty"`
	Rate           struct {
		RPS         uint `json:"rps"`
		Burst       uint `json:"burst"`
		Concurrency uint `json:"concurrency"`
	} `json:"rate"`
	// files.go: file downloads.
	Files        string      `json:"files,omitempty"`
	MaxFileBytes *uint64     `json:"max_file_bytes,omitempty"`
	FileHosts    []fenceJSON `json:"file_hosts,omitempty"`
}

func (c ceilingJSON) ceiling() *brokerlocal.Ceiling {
	out := &brokerlocal.Ceiling{Access: c.Access, Ops: c.Ops, Raw: c.Raw, MCP: c.MCP, RootPrincipals: c.RootPrincipals,
		Rate: brokerlocal.Rate{RPS: c.Rate.RPS, Burst: c.Rate.Burst, Concurrency: c.Rate.Concurrency}}
	c.filesIn(out)
	return out
}

func ceilingOut(c brokerlocal.Ceiling) ceilingJSON {
	out := ceilingJSON{Access: c.Access, Ops: c.Ops, Raw: c.Raw, MCP: c.MCP, RootPrincipals: c.RootPrincipals}
	out.Rate.RPS, out.Rate.Burst, out.Rate.Concurrency = c.Rate.RPS, c.Rate.Burst, c.Rate.Concurrency
	filesOut(c, &out)
	return out
}

type settingsJSON struct {
	CreationCap ceilingJSON `json:"creation_cap"`
	MaxInflight uint        `json:"max_inflight"`
}

type fenceJSON struct {
	Scheme     string  `json:"scheme"`
	Host       string  `json:"host"`
	Port       *uint16 `json:"port,omitempty"`
	PathPrefix string  `json:"path_prefix"`
}

type recordJSON struct {
	ID                 string                 `json:"id"`
	Connector          string                 `json:"connector"`
	Major              uint                   `json:"major"`
	Config             map[string]string      `json:"config,omitempty"`
	Fence              map[string][]fenceJSON `json:"fence"`
	Slots              []string               `json:"slots"`
	Scope              string                 `json:"scope"`
	Owner              string                 `json:"owner,omitempty"`
	Account            string                 `json:"account,omitempty"`
	AllowSharedAccount bool                   `json:"allow_shared_account,omitempty"`
	Ceiling            ceilingJSON            `json:"ceiling"`
	Status             string                 `json:"status"`
	Lock               string                 `json:"lock,omitempty"`         // 27: "max" or "full" (kelso-broker lock set)
	AccountLock        string                 `json:"account_lock,omitempty"` // in a pool, of its account: "max", "full" or "unreadable"
	// EnterAgain says which stored credentials aren't used, because the connection goes to a server they weren't
	// entered for (06 A credential is for one destination).
	EnterAgain []string `json:"enter_again,omitempty"`
}

func recordOut(r brokerlocal.ConnectionRecord) recordJSON {
	out := recordJSON{ID: r.ID, Connector: r.Connector, Major: r.Major, Config: r.Config, Slots: r.Slots, Scope: r.Scope,
		Owner: r.Owner, Account: r.Account, Ceiling: ceilingOut(r.Ceiling), Status: r.Status,
		Fence: map[string][]fenceJSON{}}
	if r.AllowSharedAccount != nil {
		out.AllowSharedAccount = *r.AllowSharedAccount
	}
	for slot, es := range r.Fence {
		for _, e := range es {
			out.Fence[slot] = append(out.Fence[slot], fenceJSON{Scheme: e.Scheme, Host: e.Host, Port: e.Port, PathPrefix: e.PathPrefix})
		}
	}
	return out
}

type connectionAddArgs struct {
	Connector          string            `json:"connector"`
	Major              uint              `json:"major"`
	Config             map[string]string `json:"config,omitempty"`
	Scope              string            `json:"scope,omitempty"`
	Owner              string            `json:"owner,omitempty"`
	Ceiling            *ceilingJSON      `json:"ceiling,omitempty"`
	AllowSharedAccount bool              `json:"allow_shared_account,omitempty"`
	Label              string            `json:"label,omitempty"`
	Preset             string            `json:"preset,omitempty"`
}

func connectionAdd(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	var in connectionAddArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if in.Label != "" && !brokerlocal.ValidLabel(in.Label) {
		return nil, errors.New("--label is lower-case letters, digits and hyphens (at most 63, starting with a letter or digit), as the gateway requires")
	}
	if in.Major == 0 {
		in.Major = 1
	}
	lc := state.LocalConnection{Connector: in.Connector, Major: in.Major, Config: in.Config, Scope: in.Scope,
		Owner: in.Owner, AllowSharedAccount: in.AllowSharedAccount, Label: in.Label, Preset: in.Preset}
	if in.Ceiling != nil {
		lc.Ceiling = in.Ceiling.ceiling()
	}
	if err := checkFilesCeiling(lc.Ceiling); err != nil { // files.go
		return nil, err
	}
	if err := checkInjectDomains(a, in.Connector, in.Major, in.Config); err != nil { // files.go
		return nil, err
	}
	rec, err := a.state.LocalAddConnection(ctx, lc)
	if err != nil {
		return nil, err
	}
	a.notify()
	return recordOut(rec), nil
}

type connectionSetArgs struct {
	ID                 string            `json:"id"`
	Config             map[string]string `json:"config,omitempty"`
	Status             *string           `json:"status,omitempty"`
	Account            *string           `json:"account,omitempty"`
	AllowSharedAccount *bool             `json:"allow_shared_account,omitempty"`
	Scope              *string           `json:"scope,omitempty"`
	Owner              *string           `json:"owner,omitempty"`
	FileHosts          []string          `json:"file_hosts,omitempty"` // files.go: --file-host
}

func connectionSet(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	var in connectionSetArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	maps.DeleteFunc(in.Config, func(_, v string) bool { return v == "" }) // key= takes a setting back; no setting has an empty value
	edit := state.LocalEdit{Config: in.Config, Status: in.Status,
		Account: in.Account, AllowSharedAccount: in.AllowSharedAccount, Scope: in.Scope, Owner: in.Owner}
	if err := fileEdit(a, in, &edit); err != nil { // files.go: --file-host, and the inject domains of a new config
		return nil, err
	}
	rec, err := a.state.LocalEditConnection(ctx, in.ID, edit)
	if err != nil {
		return nil, err
	}
	a.notify()
	out := recordOut(rec)
	out.EnterAgain = a.state.MovedCredentials(rec)
	return out, nil
}

type connectionUpgradeArgs struct {
	ID      string  `json:"id"`
	Major   uint    `json:"major"`
	Account *string `json:"account,omitempty"`
}

func connectionUpgrade(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	var in connectionUpgradeArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	rec, err := a.state.LocalUpgradeConnection(ctx, in.ID, in.Major, in.Account)
	if err != nil {
		return nil, err
	}
	a.notify()
	out := recordOut(rec)
	out.EnterAgain = a.state.MovedCredentials(rec)
	return out, nil
}

type idArgs struct {
	ID string `json:"id"`
}

func connectionDelete(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	var in idArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if err := a.state.LocalDeleteConnection(ctx, in.ID); err != nil {
		return nil, err
	}
	a.notify()
	return "deleted " + in.ID + " and its credentials", nil
}

func connectionList(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return nil, err
	}
	recs, err := a.state.Records()
	if err != nil {
		return nil, err
	}
	m, err := a.state.Management() // unreadable: list without the locks (manage show says how to reset)
	out := []recordJSON{}
	for _, r := range recs {
		j := recordOut(r)
		j.EnterAgain = a.state.MovedCredentials(r)
		if l, ok := m.Lock(r.ID); err == nil && ok {
			j.Lock = "max"
			if l.Full {
				j.Lock = "full"
			}
		}
		if l, ok, err := a.state.AccountLockOf(r.ID); err != nil {
			j.AccountLock = "unreadable"
		} else if ok {
			j.AccountLock = "max"
			if l.Lock.Full {
				j.AccountLock = "full"
			}
		}
		out = append(out, j)
	}
	return out, nil
}

type connectionArgs struct {
	Connection string `json:"connection"`
}

// ceilingShownJSON is the answer to ceiling.show. The ceiling alone is what `ceiling apply` takes, so the notice is kept apart.
type ceilingShownJSON struct {
	Ceiling ceilingJSON `json:"ceiling"`
	Notice  string      `json:"notice,omitempty"`
}

// ceilingShow leaves out what the present sign-in takes away: applied again, that would become permanent.
func ceilingShow(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	var in connectionArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	rec, ok, err := a.state.RecordForAnySignIn(in.Connection)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("no connection %s", in.Connection)
	}
	return ceilingShownJSON{Ceiling: ceilingOut(rec.Ceiling), Notice: signInNote(a, rec)}, nil
}

type ceilingApplyArgs struct {
	Connection   string      `json:"connection"`
	Ceiling      ceilingJSON `json:"ceiling"`
	AllowChanges bool        `json:"allow_changes,omitempty"` // opens the stored ceiling; Ceiling is empty then
}

func ceilingApply(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	var in ceilingApplyArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if in.AllowChanges {
		rec, err := a.state.LocalEditConnection(ctx, in.Connection, state.LocalEdit{AllowChanges: true})
		if err != nil {
			return nil, err
		}
		a.notify()
		return changesAllowed(a, rec), nil // files.go
	}
	c := in.Ceiling.ceiling()
	noMax, err := prepareFilesCeiling(a, c) // files.go
	if err != nil {
		return nil, err
	}
	rec, err := a.state.LocalEditConnection(ctx, in.Connection, state.LocalEdit{Ceiling: c})
	if err != nil {
		return nil, err
	}
	a.notify()
	return ceilingApplied(a, rec, noMax), nil // files.go: the ceiling, and the file hosts it accepts
}

func settingsShow(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return nil, err
	}
	s, err := a.state.Settings()
	if err != nil {
		return nil, err
	}
	return settingsJSON{CreationCap: ceilingOut(s.CreationCap), MaxInflight: s.MaxInflight}, nil
}

type settingsApplyArgs struct {
	Settings settingsJSON `json:"settings"`
	// One of these instead of settings: whose creation cap the store goes by, in a pool.
	OwnCap    bool `json:"own_cap,omitempty"`
	FollowApp bool `json:"follow_app,omitempty"`
}

func settingsApply(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	var in settingsApplyArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if in.OwnCap || in.FollowApp {
		choose := a.state.LocalKeepCap
		if in.FollowApp {
			choose = a.state.LocalFollowApp
		}
		if err := choose(ctx); err != nil {
			return nil, err
		}
		a.notify()
		return "settings applied" + capStands(a), nil
	}
	next := brokerlocal.BrokerSettings{V: brokerlocal.Version, CreationCap: *in.Settings.CreationCap.ceiling(),
		MaxInflight: in.Settings.MaxInflight}
	lapsed, err := a.applySettings(ctx, next)
	if err != nil {
		return nil, err
	}
	a.notify()
	done := "settings applied (max_inflight takes effect when kelso-broker run restarts)"
	if lapsed {
		done += "\nthey replace what join --allow-changes was still to allow once the gateway answers"
	}
	return done + capStands(a), nil
}

// capStands says, in the store of a managing app, whose creation cap counts now, and how to have the other one.
func capStands(a *app) string {
	const own = "To keep the cap it has now, whatever the app's becomes: settings apply --own-cap"
	switch c, err := a.state.CapStand(); {
	case err != nil || !c.App:
		return ""
	case c.Own:
		return "\nthis store has a creation cap of its own, whatever its managing app's is. To go by the app's again: settings apply --follow-app"
	case c.Narrowed:
		return "\nthis store goes by its managing app's creation cap, within what the gateway narrowed here. To go by the app's alone: " +
			"settings apply --follow-app. " + own
	default:
		return "\nthis store goes by its managing app's creation cap. " + own
	}
}

// applySettings applies the operator's settings and drops what a join with --allow-changes left for the first Welcome,
// also when the settings are the ones that hold already: the operator's last word counts. The mark goes first, so that a
// crash in between leaves the narrower cap.
func (a *app) applySettings(ctx context.Context, next brokerlocal.BrokerSettings) (lapsed bool, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	mark := a.cfg.AllowChangesCap
	if mark == "" {
		return false, a.state.LocalApplySettings(ctx, next)
	}
	a.cfg.AllowChangesCap = ""
	if err := a.cfg.save(a.dir); err != nil {
		a.cfg.AllowChangesCap = mark
		return false, err
	}
	if err := a.state.LocalApplySettings(ctx, next); err != nil { // refused: nothing was replaced
		a.cfg.AllowChangesCap = mark
		return false, errors.Join(err, a.cfg.save(a.dir))
	}
	return true, nil
}

type credentialSetArgs struct {
	Connection string   `json:"connection"`
	Slot       string   `json:"slot"`
	Kind       string   `json:"kind"` // token | app
	Secret     []byte   `json:"secret"`
	ClientID   string   `json:"client_id,omitempty"`
	Scopes     []string `json:"scopes,omitempty"`
	// AppFrom shares the OAuth app of another connection of the same connector (slot app or mcp_app); the secret is
	// copied inside the broker and never passes through the command line.
	AppFrom string `json:"app_from,omitempty"`
	// Destination is the connection's (credential.target) as the prompt showed it; a secret comes with it, and is refused
	// once the connection goes elsewhere.
	Destination []string `json:"destination,omitempty"`
}

type committedJSON struct {
	Connection   string   `json:"connection"`
	Slot         string   `json:"slot"`
	Version      uint32   `json:"version"`
	AccountID    string   `json:"account_id,omitempty"`
	AccountLabel string   `json:"account_label,omitempty"`
	AccountKind  string   `json:"account_kind,omitempty"`
	AccountAdmin bool     `json:"account_admin,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
	ExpiresAt    string   `json:"expires_at,omitempty"`
	ClientID     string   `json:"client_id,omitempty"`
	Note         string   `json:"note,omitempty"`
}

// credentialTarget answers with the record a credential is about to be typed for and where it goes.
func credentialTarget(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	var in idArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	rec, ok, err := a.state.Record(in.ID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("unknown connection")
	}
	return credentialTargetJSON{Record: recordOut(rec), Destination: a.state.Destination(rec)}, nil
}

type credentialTargetJSON struct {
	Record      recordJSON `json:"record"`
	Destination []string   `json:"destination"`
}

func credentialSet(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	var in credentialSetArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	defer clear(in.Secret)
	if in.Slot == "" {
		in.Slot = brokerlocal.SlotDefault
	}
	if in.AppFrom != "" {
		return shareApp(ctx, a, in)
	}
	kind := store.KindToken
	switch in.Kind {
	case "", "token":
		if brokerlocal.IsAppSlot(in.Slot) {
			kind = store.KindApp
		}
	case "app":
		kind = store.KindApp
	default:
		return nil, fmt.Errorf("unknown credential kind %q (token or app)", in.Kind)
	}
	if kind == store.KindApp && (!brokerlocal.IsAppSlot(in.Slot) || in.ClientID == "") {
		return nil, errors.New("an OAuth app goes in slot app or mcp_app with --client-id")
	}
	if len(in.Secret) == 0 {
		return nil, errors.New("empty secret")
	}
	if len(in.Destination) == 0 {
		return nil, errors.New("no destination: ask for credential.target before the secret")
	}
	c, err := a.state.LocalSetCredential(ctx, state.Commit{Connection: in.Connection, Slot: in.Slot, Kind: kind,
		Secret: in.Secret, ClientID: in.ClientID, Scopes: in.Scopes, Destination: in.Destination})
	if err != nil {
		return nil, err
	}
	a.notify()
	return committed(in.Connection, in.Slot, c), nil
}

// shareApp stores the OAuth app of connection in.AppFrom in the app slot of in.Connection (06 OAuth apps: several
// connections of one connector on one broker can share an app).
func shareApp(ctx context.Context, a *app, in credentialSetArgs) (any, error) {
	if !brokerlocal.IsAppSlot(in.Slot) || len(in.Secret) != 0 || in.ClientID != "" {
		return nil, errors.New("--app-from takes slot app or mcp_app and no secret or client id of its own")
	}
	if in.AppFrom == in.Connection {
		return nil, errors.New("--app-from names the same connection")
	}
	src, ok, err := a.state.Record(in.AppFrom)
	if err != nil {
		return nil, err
	}
	dst, ok2, err := a.state.Record(in.Connection)
	if err != nil {
		return nil, err
	}
	if !ok || !ok2 {
		return nil, errors.New("unknown connection")
	}
	if src.Connector != dst.Connector {
		return nil, fmt.Errorf("%s is a %s connection; an app is shared only within one connector", in.AppFrom, src.Connector)
	}
	app, err := a.st.Credential(ctx, in.AppFrom, in.Slot)
	if err != nil {
		return nil, fmt.Errorf("%s has no OAuth app: %w", in.AppFrom, err)
	}
	defer app.Secret.Clear()
	if app.Kind != store.KindApp || app.ClientID == "" {
		return nil, fmt.Errorf("%s has no OAuth app", in.AppFrom)
	}
	if err := state.CheckServers(manifest.Manifest{}, dst, app.Meta()); err != nil {
		return nil, fmt.Errorf("%s would get the app of %s: %w", in.Connection, in.AppFrom, err)
	}
	c, err := a.state.LocalSetCredential(ctx, state.Commit{Connection: in.Connection, Slot: in.Slot,
		Kind: store.KindApp, Secret: app.SecretUnsent(), ClientID: app.ClientID, Destination: a.state.Destination(dst)})
	if err != nil {
		return nil, err
	}
	a.notify()
	return committed(in.Connection, in.Slot, c), nil
}

const (
	noConsentNote = "the token is stored, but it counts as nobody's consent: the host's list can't be read, or names no product " +
		"for the app that manages this workspace"
	stillWithdrawnNote = ". An earlier withdrawal goes on, so the token can't be used. Name the product with host-list apply, " +
		"then enter the token again"
)

func committed(con, slot string, c state.Committed) committedJSON {
	out := committedJSON{Connection: con, Slot: slot, Version: c.Version, AccountID: c.Account.ID,
		AccountLabel: c.Account.Label, AccountKind: c.Account.Kind, AccountAdmin: c.Account.Admin, Scopes: c.Scopes, ClientID: c.ClientID}
	if !c.Expires.IsZero() {
		out.ExpiresAt = c.Expires.UTC().Format(time.RFC3339)
	}
	if c.NoConsent {
		out.Note = noConsentNote
	}
	if c.StillWithdrawn {
		out.Note += stillWithdrawnNote
	}
	return out
}

type slotArgs struct {
	Connection string `json:"connection"`
	Slot       string `json:"slot"`
}

func credentialDelete(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	var in slotArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if in.Slot == "" {
		in.Slot = brokerlocal.SlotDefault
	}
	if err := a.state.LocalDeleteCredential(ctx, in.Connection, in.Slot); err != nil {
		return nil, err
	}
	a.notify()
	return fmt.Sprintf("deleted the %s credential of %s", in.Slot, in.Connection), nil
}

type oauthStartArgs struct {
	Connection string   `json:"connection"`
	Slot       string   `json:"slot,omitempty"`
	Scopes     []string `json:"scopes,omitempty"`
	Variant    string   `json:"variant,omitempty"`
}

type oauthStarted struct {
	AuthorizeURL string   `json:"authorize_url"`
	ClientID     string   `json:"client_id"`
	Scopes       []string `json:"scopes"`
	Variant      string   `json:"variant,omitempty"` // the kind of sign-in that runs
	ExpiresIn    string   `json:"expires_in"`
}

// oauthStart begins an authorization as the local operator. The provider redirects to the gateway callback, which
// routes the state back to this broker over the tunnel to complete it.
func oauthStart(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	var in oauthStartArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	b, err := a.oauth.Begin(ctx, in.Connection, in.Slot, in.Scopes, in.Variant, state.SourceLocal)
	if err != nil {
		return nil, err
	}
	return oauthStarted{AuthorizeURL: b.AuthorizeURL, ClientID: b.ClientID, Scopes: b.Scopes,
		Variant: b.Variant, ExpiresIn: "10m"}, nil
}

type stateLogArgs struct {
	From uint64 `json:"from"`
}

type logEntryJSON struct {
	Seq        uint64 `json:"seq"`
	At         string `json:"at"`
	Source     string `json:"source"`
	ChangeID   string `json:"change_id,omitempty"`
	Kind       string `json:"kind"`
	ID         string `json:"id"`
	Op         string `json:"op,omitempty"`
	Generation uint64 `json:"generation,omitempty"`
	PrevDigest string `json:"prev_digest,omitempty"`
	NewDigest  string `json:"new_digest,omitempty"`
	Outcome    string `json:"outcome"`
	Code       string `json:"code,omitempty"`
}

func stateLog(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	var in stateLogArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	es, err := a.state.ChangeLog(in.From)
	if err != nil {
		return nil, err
	}
	out := []logEntryJSON{}
	for _, e := range es {
		out = append(out, logEntryJSON{Seq: e.Seq, At: time.UnixMilli(int64(e.At)).UTC().Format(time.RFC3339Nano), //nolint:gosec // G115: ms timestamps
			Source: e.Source, ChangeID: e.ChangeID, Kind: e.Kind, ID: e.ID, Op: e.Op, Generation: e.Generation,
			PrevDigest: hex.EncodeToString(e.PrevDigest),
			NewDigest:  hex.EncodeToString(e.NewDigest), Outcome: e.Outcome, Code: e.Code})
	}
	return out, nil
}

type trustRepinArgs struct {
	GatewayIdentity string `json:"gateway_identity,omitempty"`
	Bundle          []byte `json:"bundle,omitempty"`
	BundleHash      string `json:"bundle_hash,omitempty"`
}

// trustRepin replaces the pinned gateway identity and/or trust bundle as the local operator (06 Gateway keys,
// Gateway identity and TLS): the recovery after a gateway key compromise, never reachable over the tunnel.
func trustRepin(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	var in trustRepinArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if in.GatewayIdentity == "" && in.BundleHash == "" {
		return nil, errors.New("nothing to repin: pass --gateway-identity and/or --bundle-hash with --bundle")
	}
	if a.in != nil {
		return nil, errors.New("a store trusts what its pool trusts: use kelso-broker pool repin in the pool's folder")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	gid, err := a.cfg.gid()
	if err != nil {
		return nil, err
	}
	if in.GatewayIdentity != "" {
		if gid, err = parseGID(in.GatewayIdentity); err != nil {
			return nil, err
		}
	}
	var msgs []string
	if in.BundleHash != "" {
		h, err := parseHash(in.BundleHash)
		if err != nil {
			return nil, err
		}
		tb, _, err := grant.DecodeTrustBundle(in.Bundle, h)
		if err != nil {
			return nil, fmt.Errorf("trust bundle: %w", err)
		}
		if tb.Wsp != a.cfg.Workspace {
			return nil, errors.New("the trust bundle is for another workspace")
		}
		if !gatewayid.EqualGID(tb.GatewayIdentity, gid) {
			return nil, errors.New("the trust bundle names another gateway identity; pass --gateway-identity too")
		}
		if err := a.state.PinTrustBundle(in.Bundle); err != nil {
			return nil, err
		}
		if err := a.keys.Repin(in.Bundle); err != nil {
			return nil, err
		}
		a.cfg.TrustBundleHash = in.BundleHash
		msgs = append(msgs, "trust bundle re-pinned")
	}
	if in.GatewayIdentity != "" {
		a.cfg.GatewayIdentity = gatewayid.Fingerprint(gid)
		a.gw.Repin(gid)
		msgs = append(msgs, "gateway identity re-pinned to "+a.cfg.GatewayIdentity)
	}
	if err := a.cfg.save(a.dir); err != nil {
		return nil, err
	}
	if tb := in.Bundle; len(tb) > 0 && a.certs != nil {
		if b, _, err := grant.DecodeTrustBundle(tb, grant.TrustBundleHash(tb)); err == nil {
			a.certs.SetBrokerCA(b.BrokerCA)
		}
	}
	// End the live session: the gateway the operator stopped trusting keeps none. The next dial is checked
	// against the new pin, and its state report carries the repin.
	if a.client != nil {
		a.client.Reconnect()
	}
	return fmt.Sprint(msgs), nil
}

type kidArgs struct {
	Kid string `json:"kid"`
}

func trustRevokeKey(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	var in kidArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if in.Kid == "" {
		return nil, errors.New("no key id")
	}
	if err := a.keys.Revoke(in.Kid); err != nil {
		return nil, err
	}
	return "revoked grant key " + in.Kid + "; a later keyset can't bring it back", nil
}

type statusJSON struct {
	BrokerID        string `json:"broker_id"`
	Workspace       string `json:"workspace"`
	Group           string `json:"group"`
	Gateway         string `json:"gateway"`
	GatewayIdentity string `json:"gateway_identity"`
	SAS             string `json:"sas"`
	Running         bool   `json:"running"`
	Connected       bool   `json:"connected"`
	// The rest comes from the running broker only (offlineStatus).
	// Version is the release that runs, which after an upgrade is the old one until the broker is restarted.
	Version string `json:"version,omitempty"`
	// Keyset is the pinned grant keyset; KeysetAlerts are the alerts it raised (an early rotation, a rejected
	// keyset), kept here as well as reported to the gateway.
	Keyset       *keysetJSON          `json:"keyset,omitempty"`
	KeysetAlerts []tunnel.KeysetAlert `json:"keyset_alerts,omitempty"`
	Files        []connFilesJSON      `json:"files,omitempty"` // files.go: the file hosts in force
	// GatewayFileProtocol is the current gateway session's Welcome.file_protocol (0: file fields refused).
	GatewayFileProtocol uint32 `json:"gateway_file_protocol"`
}

type keysetJSON struct {
	Seq  uint64   `json:"seq"`
	Iat  string   `json:"iat"`
	Kids []string `json:"kids"`
}

// statusOf is the part of status that needs only the broker's config and identity.
func statusOf(cfg *config, id *tunnel.Identity) statusJSON {
	out := statusJSON{BrokerID: cfg.BrokerID, Workspace: cfg.Workspace, Group: cfg.Group, Gateway: cfg.Gateway,
		GatewayIdentity: cfg.GatewayIdentity}
	if jg, err := parseGID(cfg.JoinGatewayIdentity); err == nil {
		out.SAS, _ = id.SAS(jg, cfg.JoinTokenID)
	}
	return out
}

// repin moves a pool's store to the gateway identity that its host trusts now.
func (a *app) repin(gid []byte) {
	a.gw.Repin(gid)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cfg.GatewayIdentity = gatewayid.Fingerprint(gid)
	if a.client != nil {
		a.client.Reconnect()
	}
}

func status(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := statusOf(a.cfg, a.id)
	if a.client != nil {
		out.Running, out.Version = true, version
		out.Connected = a.client.Connected()
	}
	if a.keys != nil {
		ks := a.keys.Keyset()
		kj := &keysetJSON{Seq: ks.Seq, Iat: time.Unix(int64(ks.Iat), 0).UTC().Format(time.RFC3339), Kids: []string{}} //nolint:gosec // G115: a time after 1970
		for _, k := range ks.Keys {
			kj.Kids = append(kj.Kids, k.Kid)
		}
		out.Keyset, out.KeysetAlerts = kj, a.keys.LocalAlerts()
	}
	out.Files, out.GatewayFileProtocol = statusFiles(a), a.state.GatewayFileProtocol() // files.go
	return out, nil
}

// sources lists the running broker's watch sources as its poll scheduler sees them (watch.SourceView): ids, kind,
// state, cadence, next poll and the last poll's outcome. No arguments, cursors or payloads.
func sources(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return nil, err
	}
	a.mu.Lock()
	sch := a.sch
	a.mu.Unlock()
	if sch == nil {
		return []watch.SourceView{}, nil
	}
	return sch.SourceViews(), nil
}
