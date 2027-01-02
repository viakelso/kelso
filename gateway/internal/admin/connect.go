package admin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/api/stagingwire"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/view"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/poolwire"
)

type connectPort struct{ a *Admin }

type stagingHub interface {
	StagingProtocol(core.WorkspaceID, core.BrokerID) uint32
	SealedStagingProtocol(core.WorkspaceID, core.BrokerID) uint32
	RetireGeneration(context.Context, *store.Queries, core.WorkspaceID, core.BrokerID, string, string, uint64) error
}

// ConnectPort uses the pool's signed staging protocol. It never accepts a product-selected OAuth app or a credential.
func (a *Admin) ConnectPort() managed.ConnectPort { return connectPort{a} }

func (p connectPort) Offers(ctx context.Context, wsp core.WorkspaceID) (out managed.SignInOffers, err error) {
	err = p.a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		stores, e := q.StoreStandingGet(ctx, string(wsp))
		if e != nil {
			return e
		}
		if len(stores) != 1 || stores[0].Ordinary {
			return nil
		}
		rows, e := q.BrokerSignInOffers(ctx, string(wsp), stores[0].BrokerID)
		if e != nil {
			return e
		}
		if len(rows) != 1 || len(rows[0]) == 0 {
			return nil
		}
		var snap brokerv1.SignInOffers
		if e = protojson.Unmarshal(rows[0], &snap); e != nil {
			return errors.New("connect: invalid sign-in availability")
		}
		out = managed.SignInOffers{Known: true}
		if v := snap.GetNewAccounts(); v == managed.NewAccountsReadOnly || v == managed.NewAccountsChanges {
			out.NewAccounts = v // any other says nothing this gateway knows
		}
		for _, o := range snap.Offers {
			method := o.GetMethod()
			if method == "" {
				method = managed.MethodOAuth
			}
			m, ok := p.a.cfg.Registry.Manifest(o.GetConnector(), int(o.GetMajor()))
			if !ok {
				continue
			}
			// A way that the pool reports in another method than it has here is none that this gateway can run.
			way, ok := managed.ConnectWay(o.GetConnector(), o.GetAuthorization())
			if !ok || o.GetAuthorization() == "" || way.Method() != method || !slices.ContainsFunc(m.Auth.Variants, func(v manifest.AuthVariant) bool {
				return v.ID == way.ID && (v.Kind == manifest.AuthOAuth2) != way.Sealed()
			}) {
				continue
			}
			out.List = append(out.List, managed.SignInOffer{Connector: o.Connector, Major: o.Major, Authorization: o.Authorization, Method: method, App: o.App, Reason: o.Reason, MailProviders: mailProviders(o.MailProviders)})
		}
		return nil
	})
	return
}

func mailProviders(rows []*brokerv1.MailProviderDefaults) (out []managed.MailProvider) {
	for _, r := range rows {
		out = append(out, managed.MailProvider{ID: r.GetId(), Domains: r.GetDomains(), Config: r.GetConfig(), PasswordHelp: httpsOnly(r.GetPasswordHelpUrl()), AppPassword: r.GetAppPassword(),
			NoPasswords: r.GetPasswordUnavailable(), SetupHelp: httpsOnly(r.GetSetupHelpUrl()), IMAPMustBeEnabled: r.GetImapMustBeEnabled()})
	}
	return out
}

// httpsOnly is a broker's link for the page, or nothing.
func httpsOnly(link string) string {
	if u, err := url.Parse(link); err != nil || u.Scheme != "https" || u.Host == "" {
		return ""
	}
	return link
}

// Service leaves out what a title says in brackets, such as Google's parts: a sentence on the page reads better without.
func (p connectPort) Service(connector string) string {
	for _, c := range p.a.cfg.Registry.Connectors() {
		if c.ID == connector {
			name, _, _ := strings.Cut(c.Title, " (")
			return name
		}
	}
	return connector
}

// readOnlyChoice reports a sign-in that was chosen to read only.
func readOnlyChoice(b managed.StagingBinding) bool {
	way, ok := managed.ConnectWay(b.Connector, b.Authorization)
	return ok && !way.Writes
}

// wider reports a read-only choice where the service granted rights the connector doesn't ask for in it.
func (p connectPort) wider(b managed.StagingBinding, granted []string) bool {
	m, ok := p.a.cfg.Registry.Manifest(b.Connector, int(b.Major))
	if !ok || !readOnlyChoice(b) {
		return false
	}
	for _, v := range m.Auth.Variants {
		if v.ID == b.Authorization && v.OAuth != nil {
			return slices.ContainsFunc(granted, func(s string) bool { return !slices.Contains(v.OAuth.Scopes, s) })
		}
	}
	return false
}

// ConnectSessionOf finds the connect session a state was made for, whoever shows it and however long ago: the session's
// own checks decide what it is good for.
func (a *Admin) ConnectSessionOf(ctx context.Context, state string) (wsp core.WorkspaceID, id string, err error) {
	brk, con, ok := splitState(state)
	if !ok {
		return "", "", nil
	}
	scoped, err := a.oauthWorkspace(ctx, brk)
	if err != nil {
		return "", "", err
	}
	id, err = scoped.connectSession(ctx, brk, con)
	return scoped.cfg.Workspace, id, err
}

// connectSession is the connect session the connection was proposed for at the broker; empty for an ordinary one.
func (a *Admin) connectSession(ctx context.Context, brk, con string) (id string, err error) {
	err = a.tx(ctx, func(q *store.Queries) error {
		rows, e := q.ConnectSessionByBinding(ctx, string(a.cfg.Workspace), brk, con)
		if len(rows) > 0 {
			id = rows[0]
		}
		return e
	})
	return id, err
}

func connectPrincipal(wsp core.WorkspaceID, b managed.StagingBinding) core.Principal {
	id := core.PrincipalID(b.Owner)
	return core.Principal{Workspace: wsp, ID: id, Kind: ids.KindUser, Chain: core.Chain{IDs: []core.PrincipalID{id}}, Scopes: []string{core.ScopeAdminPersonalConnections}}
}

// connectServers are the config fields that say where a secret of the connect page goes first.
var connectServers = []string{"host", "imap_host"}

func serverNotChosen(config map[string]string) bool {
	return slices.ContainsFunc(connectServers, func(f string) bool { return config[f] == brokerlocal.ServerNotChosen })
}

// connectConfig is the config of a connection before anybody has typed a server: the service's own, which its OAuth apps belong
// to, and where it has none the name that stands for none (brokerlocal.ServerNotChosen). What was typed replaces either.
func connectConfig(m manifest.Manifest) map[string]string {
	config := map[string]string{}
	for _, f := range m.Config {
		if !slices.Contains(connectServers, f.Name) && f.Name != "login" || f.Default != "" || f.Optional {
			continue
		}
		config[f.Name] = brokerlocal.ServerNotChosen
		if i := slices.IndexFunc(f.WellKnown, func(h string) bool { return !strings.Contains(h, "*") }); i >= 0 {
			config[f.Name] = f.WellKnown[i]
		}
	}
	return config
}

func (p connectPort) spec(ctx context.Context, wsp core.WorkspaceID, b managed.StagingBinding, group string) (newSpec, error) {
	scope := gen.ConnectionCreateScopePersonal
	major := int(b.Major)
	body := gen.ConnectionCreate{Label: "account-" + strings.TrimPrefix(b.Session, string(ids.PrefixConnectSession)), Connector: b.Connector, Major: &major, BrokerGroup: group, Scope: &scope}
	if m, ok := p.a.cfg.Registry.Manifest(b.Connector, major); ok {
		if config := connectConfig(*m); len(config) > 0 {
			body.Config = &config
		}
	}
	s, err := p.a.newSpec(ctx, connectPrincipal(wsp, b), &body, false)
	if err == nil && readOnlyChoice(b) {
		// The service may grant more than it was asked for.
		roots := s.ceiling.RootPrincipals
		s.ceiling = presetCeiling("read-only", s.m)
		s.ceiling.RootPrincipals = roots
	}
	return s, err
}

func (p connectPort) Prepare(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, b *managed.StagingBinding) (fixed map[string]string, err error) {
	if b.Major > 1<<31-1 {
		return nil, kelso.New(problem.InvalidInput, "connector major")
	}

	rows, err := q.StoreStandingGet(ctx, string(wsp))
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 || rows[0].Ordinary {
		return nil, kelso.New(problem.BrokerUnavailable, "")
	}
	brokers, err := q.BrokerGet(ctx, string(wsp), rows[0].BrokerID)
	if err != nil {
		return nil, err
	}
	if len(brokers) != 1 || brokers[0].Status != "active" {
		return nil, kelso.New(problem.BrokerUnavailable, "")
	}
	brk := brokers[0]
	s, err := p.spec(ctx, wsp, *b, brk.GroupID)
	if err != nil {
		return nil, err
	}
	config, err := json.Marshal(s.config)
	if err != nil {
		return nil, err
	}
	owner := string(b.Owner)
	_, err = q.ConnectionInsert(ctx, store.ConnectionInsertParams{WorkspaceID: string(wsp), ID: string(b.Connection), Label: s.label, Connector: s.m.ID, ConnectorMajor: int32(b.Major), ConnectorVersion: s.m.Version, Scope: brokerlocal.ScopePersonal, OwnerUserID: &owner, BrokerGroupID: &brk.GroupID, BrokerID: &brk.ID, Config: config, Status: "pending", Health: "unknown", Origin: "tunnel", RequestedCeiling: routing.CeilingJSON(s.ceiling), Now: p.a.now()})
	if err != nil {
		return nil, err
	}
	b.Broker = core.BrokerID(brk.ID)
	way, _ := managed.ConnectWay(b.Connector, b.Authorization)
	if b.Reconnect == "" || !way.Sealed() || len(way.Form.Fields) == 0 {
		return nil, nil
	}
	// The account of before is one server's, so its person isn't asked for the server again, nor for a mailbox's login.
	target, err := q.ConnectionGet(ctx, string(wsp), string(b.Reconnect))
	if err != nil {
		return nil, err
	}
	fixed = map[string]string{}
	if len(target) == 1 {
		config := routing.ConfigOf(target[0].Config)
		for _, f := range way.Form.Fields {
			if v := config[f.Key]; v != "" {
				fixed[f.Key] = v
			}
		}
	}
	if !slices.ContainsFunc(connectServers, func(f string) bool { return fixed[f] != "" }) {
		return nil, kelso.New(problem.Conflict, "connect connection ended")
	}
	return fixed, nil
}

// SealKeys are what the pool's broker enrolled with, which its identity key signed.
func (p connectPort) SealKeys(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID) (out managed.SealKeys, err error) {
	err = p.a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, e := q.BrokerGet(ctx, string(wsp), string(brk))
		if e != nil {
			return e
		}
		if len(rows) != 1 || rows[0].Status != "active" || len(rows[0].SealingPub) == 0 {
			return kelso.New(problem.BrokerUnavailable, "")
		}
		out = managed.SealKeys{Identity: rows[0].IdentityPub, Sealing: rows[0].SealingPub, Signature: rows[0].SealingPubSig}
		return nil
	})
	return out, err
}

// held checks the immutable engine record even for cleanup. A destructive signer must not become a general signing bypass.
func (p connectPort) held(ctx context.Context, wsp core.WorkspaceID, a managed.StagingAction, live bool) (r store.ConnectSession, err error) {
	err = p.a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		var e error
		r, e = q.ConnectSessionGet(ctx, string(wsp), a.Binding.Session)
		if e != nil {
			return e
		}
		var b managed.StagingBinding
		if json.Unmarshal(r.Binding, &b) != nil || !reflect.DeepEqual(b, a.Binding) || r.UserID != string(b.Owner) || r.Connector != b.Connector {
			return kelso.New(problem.Conflict, "connect binding changed")
		}
		n, e := strconv.ParseUint(r.Generation, 10, 64)
		if e != nil || n != a.Generation && (a.Op != grant.OpStagingBegin || a.Generation != 0) { // a begin never names one
			return kelso.New(problem.Conflict, "connect generation changed")
		}
		if "staging."+r.Action != a.Op {
			return kelso.New(problem.Conflict, "connect action changed")
		}
		if !live {
			if r.Action != "drop" {
				return kelso.New(problem.Conflict, "")
			}
			return nil
		}
		side, e := q.GetManagedSide(ctx, string(wsp))
		if e != nil {
			return e
		}
		if side.Manager != r.AppID {
			return kelso.New(problem.Conflict, "connect manager changed")
		}
		users, e := q.UserHoldForReading(ctx, string(wsp), r.UserID)
		if e != nil {
			return e
		}
		accepted := a.Op == grant.OpStagingActivate && a.Generation > 0 && r.State == "completing" &&
			r.AcceptedUser != nil && *r.AcceptedUser == r.ExternalUser
		// The broker alone decides whether an accepted activation committed before its original deadline.
		if len(users) != 1 || users[0] != "active" || r.EndedAt != nil || !accepted && !p.a.now().Before(r.Deadline) {
			return kelso.New(problem.Conflict, "connect access ended")
		}
		if a.Op == grant.OpStagingBegin && r.State != "started" || a.Op == grant.OpStagingStage && r.State != "started" || a.Op == grant.OpStagingActivate && (r.State != "completing" || r.AcceptedUser == nil || *r.AcceptedUser != r.ExternalUser) {
			return kelso.New(problem.Conflict, "")
		}
		return nil
	})
	return
}

func (p connectPort) propose(ctx context.Context, wsp core.WorkspaceID, b managed.StagingBinding) error {
	var c store.Connection
	err := p.a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, e := q.ConnectionGet(ctx, string(wsp), string(b.Connection))
		if e != nil {
			return e
		}
		if len(rows) != 1 || rows[0].Status != "pending" || rows[0].OwnerUserID == nil || *rows[0].OwnerUserID != string(b.Owner) {
			return kelso.New(problem.Conflict, "connect connection ended")
		}
		c = rows[0]
		return nil
	})
	if err != nil {
		return err
	}
	s, err := p.spec(ctx, wsp, b, *c.BrokerGroupID)
	if err != nil {
		return err
	}
	if len(c.Record) > 0 {
		return nil
	}
	rec, obj, err := s.record(string(b.Connection))
	if err != nil {
		return err
	}
	out, err := p.a.cfg.Hub.Propose(ctx, wsp, b.Broker, &brokerv1.ChangeProposal{ChangeId: ids.New(ids.PrefixChange), Kind: brokerv1.ChangeProposal_CREATE, ConnectionId: string(b.Connection), Object: obj})
	if err != nil {
		return err
	}
	if err = outcomeErr(out); err != nil {
		return err
	}
	if out.GetStatus() == brokerlocal.OutcomeClipped && len(out.GetObject()) > 0 {
		rec, err = brokerlocal.DecodeRecord(out.GetObject())
		if err != nil || rec.ID != string(b.Connection) {
			return errors.New("connect: invalid connection answer")
		}
		obj = out.GetObject()
	}
	return p.a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		_, e := routing.Applied(ctx, q, wsp, b.Broker, string(b.Connection), rec, obj, out.Place(), p.a.now())
		return e
	})
}

func (p connectPort) Action(ctx context.Context, wsp core.WorkspaceID, a managed.StagingAction) (out managed.StagingResult, err error) {
	hub, ok := p.a.cfg.Hub.(stagingHub)
	if !ok || hub.StagingProtocol(wsp, a.Binding.Broker) != 1 || a.Input != nil && hub.SealedStagingProtocol(wsp, a.Binding.Broker) != 1 {
		return out, kelso.New(problem.BrokerUnavailable, "")
	}
	cleanup := a.Op == grant.OpStagingDrop
	if !cleanup && core.IsDestroying(ctx) {
		return out, kelso.New(problem.Conflict, "connect sign-in needs live authority")
	}
	r, err := p.held(ctx, wsp, a, !cleanup)
	if err != nil {
		return out, err
	}
	if a.Op == grant.OpStagingBegin {
		if err = p.propose(ctx, wsp, a.Binding); err != nil {
			return out, err
		}
	}

	ca := &brokerv1.CredentialAction{Op: a.Op, Slot: a.Binding.Slot, Scopes: a.Binding.Scopes, OauthState: a.State, OauthCode: a.Code, OauthIss: a.Issuer, Staging: &brokerv1.StagingReference{Session: a.Binding.Session, Generation: a.Generation, Connection: string(a.Binding.Connection), Slot: a.Binding.Slot}, StagingBegin: &brokerv1.StagingBegin{Owner: string(a.Binding.Owner), Reconnect: string(a.Binding.Reconnect), Authorization: a.Binding.Authorization}}
	if in := a.Input; in != nil {
		ca.StagingInput = &brokerv1.StagingInput{TryId: in.Try, Config: in.Config, Number: in.Number, Sealed: in.Sealed}
	}
	hash, err := stagingwire.Hash(ca)
	if err != nil {
		return out, err
	}
	principal := connectPrincipal(wsp, a.Binding)
	principal.App = r.AppID
	principal.ManagedEpoch = r.Epoch
	principal.ManagedNarrowings = r.Narrowings
	if cleanup {
		ctx = core.WithDestroying(ctx)
	} else {
		ctx = core.WithJudge(ctx, core.Judge{May: func(ctx context.Context) error { _, e := p.held(ctx, wsp, a, true); return e }})
	}
	signer, err := p.a.cfg.Grants.GrantSigner(ctx, wsp, principal)
	if err != nil {
		return out, err
	}
	consumer, use := core.GrantCaller(p.a.cfg.Hub, principal, wsp, a.Binding.Broker)
	act := grant.Action{K: grant.ActionCredential, Op: a.Op, Slot: a.Binding.Slot, Gen: a.Generation, StagingHash: hash, Consumer: consumer, Use: use}
	if a.Op == grant.OpStagingStage && a.Input == nil {
		h := sha256.Sum256([]byte(a.State))
		act.SH = h[:]
	}
	chain, err := grant.ChainHash(string(a.Binding.Owner))
	if err != nil {
		return out, err
	}
	gid := make([]byte, 16)
	if _, err = rand.Read(gid); err != nil {
		return out, err
	}
	pv := make([]byte, 32)
	if v, e := p.a.cfg.Policy.Active(ctx, wsp); e == nil {
		pv = v.Hash[:]
	}
	now := p.a.now()
	tmo := uint64(20000)
	g := grant.Grant{
		V: grant.Version, Iss: p.a.cfg.Origin, Aud: string(a.Binding.Broker), Wsp: string(wsp), Gid: gid,
		Iat: uint64(now.Unix()), Exp: uint64(now.Add(opruntime.GrantLifetime).Unix()), //nolint:gosec // grant times after 1970
		Call: ids.New(ids.PrefixCall), Con: string(a.Binding.Connection), Act: act,
		Cls:   grant.Class{Kind: "write", Eff: []grant.Effect{grant.EffectSecurity}},
		Chain: grant.Chain{Root: string(a.Binding.Owner), Leaf: string(a.Binding.Owner), H: chain},
		Dec:   grant.Decision{Out: "allow", PV: pv, Rules: []string{}}, Lim: &grant.Limits{Tmo: &tmo},
	}
	signed, err := grant.Sign(ctx, signer, g)
	if err != nil {
		return out, err
	}
	var began *core.SignInStart
	if a.Op == grant.OpStagingBegin {
		v, e := p.a.cfg.Hub.SignInBegins(ctx, wsp, a.Binding.Broker, string(a.Binding.Connection), a.Binding.Slot)
		if e != nil {
			return out, e
		}
		began = &v
	}
	result, err := p.a.cfg.Hub.Execute(ctx, core.ExecRequest{Workspace: wsp, Broker: a.Binding.Broker, Exec: &brokerv1.ExecRequest{ExecId: ids.New(ids.PrefixExec), Grant: signed, DeadlineUnixMs: now.Add(20 * time.Second).UnixMilli(), Action: &brokerv1.ExecRequest_Credential{Credential: ca}}})
	if err != nil {
		return out, errors.New("connect: broker answer unavailable")
	}
	// What the broker refused before it took anything, in its own fixed words and never the service's.
	if code := result.Result.GetRefusal(); a.Input != nil && managed.InputRefused(code) {
		return managed.StagingResult{Session: a.Binding.Session, Status: managed.StagingRefused, Code: code}, nil
	}
	res := result.Result.GetStaging()
	if res == nil || res.GetSession() != a.Binding.Session || res.GetGeneration() == 0 || (poolwire.List{Highest: res.GetGeneration()}).Check() != nil {
		return out, errors.New("connect: invalid staging answer")
	}
	if a.Generation != 0 && res.Generation != a.Generation {
		return out, errors.New("connect: wrong staging generation")
	}
	// Remember every number before exposing its answer, even a drop that resolved a lost begin.
	if err = p.observeGeneration(ctx, wsp, a.Binding.Broker, res.Generation); err != nil {
		return out, err
	}
	if a.Op == grant.OpStagingBegin {
		if err = p.a.cfg.Hub.SignInNumbered(ctx, wsp, a.Binding.Broker, string(a.Binding.Connection), a.Binding.Slot, began, res.Generation); err != nil {
			return out, err
		}
	}
	if in := res.GetInput(); a.Input != nil && (res.Status == "begun" || res.Status == managed.StagingRetry) &&
		(in.GetMethod() != managed.MethodSealed || in.GetTryId() != a.Input.Try || !maps.Equal(in.GetConfig(), a.Input.Config)) {
		return out, errors.New("connect: invalid sealed answer")
	}
	if res.Status == "begun" && a.Input == nil {
		brk, con, valid := splitState(res.GetOauth().GetState())
		u, e := url.Parse(res.GetOauth().GetAuthorizeUrl())
		if !valid || brk != string(a.Binding.Broker) || con != string(a.Binding.Connection) || e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || len(u.Query()["state"]) != 1 || u.Query().Get("state") != res.GetOauth().GetState() {
			return out, errors.New("connect: invalid authorization answer")
		}
	}

	if !cleanup && !res.AccessEnded && (res.Status == "staged" || res.Status == "activated" || res.Status == "already_activated") && res.Connection != string(a.Binding.Connection) {
		if err = p.numberCanonical(ctx, wsp, a.Binding, res.Connection, res.Generation); err != nil {
			return out, err
		}
	}
	var deadline time.Time
	if res.DeadlineMs > 0 {
		deadline = time.UnixMilli(res.DeadlineMs)
	}
	if (res.Status == "activated" || res.Status == "already_activated") && !res.AccessEnded &&
		res.Account != nil {
		if err = p.ensureActivatedPolicy(ctx, wsp, a.Binding, res.Connection); err != nil {
			return out, err
		}
	}

	limited := res.Limited
	if (res.Status == "activated" || res.Status == "already_activated") && !res.AccessEnded && !limited {
		// The broker compares with the ceiling it stored, which its host's creation cap may have cut already.
		if err = p.a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
			rows, e := q.ConnectionGet(ctx, string(wsp), res.Connection)
			limited = e == nil && len(rows) == 1 && p.a.clipped(rows[0])
			return e
		}); err != nil {
			return out, err
		}
	}

	out = managed.StagingResult{Session: res.Session, Generation: res.Generation, Status: res.Status, Code: res.Code, FailureClass: res.FailureClass, Deadline: deadline, Connection: core.ConnectionID(res.Connection), Reconnected: res.Reconnected, Limited: limited, AccessEnded: res.AccessEnded, AuthorizeURL: res.GetOauth().GetAuthorizeUrl(), OAuthState: res.GetOauth().GetState()}
	if in := res.GetInput(); in != nil {
		out.Part = res.FailurePart
		out.Input = &managed.StagingInputResult{Try: in.TryId, Number: in.Number, Destination: in.Destination, TriesLeft: in.TriesLeft, Unverified: in.SameAccountUnverified}
		if in.NumberDeadlineMs > 0 {
			out.Input.NumberDeadline = time.UnixMilli(in.NumberDeadlineMs)
		}
	}
	if ac := res.GetAccount(); ac != nil {
		out.Account = &managed.StagingAccount{ID: ac.Id, Host: ac.Host, Steady: ac.Steady, Label: view.CleanIdentity(ac.Label), Scopes: ac.Scopes, NoScopes: ac.NoScopes}
		out.Wider = p.wider(a.Binding, ac.Scopes)
	}
	return out, nil
}

// A canonical target can still be pending after an earlier attempt lost its policy write. Every pending target
// needs its own entry and default locks before publication; an already published target keeps its settings.
func (p connectPort) ensureActivatedPolicy(ctx context.Context, wsp core.WorkspaceID, b managed.StagingBinding, target string) error {
	var c store.Connection
	var needed bool
	err := p.a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		r, err := q.ConnectSessionGet(ctx, string(wsp), b.Session)
		if err != nil {
			return err
		}
		if r.EndedAt != nil {
			return nil
		}
		rows, err := q.ConnectionGet(ctx, string(wsp), target)
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return kelso.New(problem.Conflict, "connect target is unknown")
		}
		c = rows[0]
		if c.OwnerUserID == nil || *c.OwnerUserID != string(b.Owner) || c.BrokerID == nil || *c.BrokerID != string(b.Broker) ||
			c.Scope != brokerlocal.ScopePersonal || c.Connector != b.Connector ||
			c.Status == "removed" || c.Status == "disabled" || c.EndStop != nil {
			return kelso.New(problem.Conflict, "connect target changed")
		}
		needed = c.Status == "pending"
		return nil
	})
	if err != nil || !needed {
		return err
	}
	m, ok := p.a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor))
	if !ok {
		return kelso.New(problem.Conflict, "connect target connector is unknown")
	}
	ref := core.ConnectionRef{ID: core.ConnectionID(c.ID), Label: c.Label, Connector: c.Connector, Scope: c.Scope, Owner: core.UserID(*c.OwnerUserID)}
	_, err = p.a.cfg.Policy.EnsureConnection(ctx, wsp, ref, "", defaultLocks(m), core.PrincipalID(*c.OwnerUserID))
	return err
}

func (p connectPort) Activated(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, b managed.StagingBinding, r managed.StagingResult) error {
	if r.Account == nil || r.Account.ID == "" {
		return errors.New("connect: activation has no account")
	}
	rows, err := q.ConnectionGet(ctx, string(wsp), string(r.Connection))
	if err != nil {
		return err
	}
	if len(rows) != 1 {
		return kelso.New(problem.Conflict, "connect connection missing")
	}
	c := rows[0]
	if c.OwnerUserID == nil || *c.OwnerUserID != string(b.Owner) || c.BrokerID == nil || *c.BrokerID != string(b.Broker) || c.Scope != brokerlocal.ScopePersonal || c.Connector != b.Connector || c.Status == "removed" || c.Status == "disabled" || c.EndStop != nil {
		return kelso.New(problem.Conflict, "connect connection ended")
	}
	digest := sha256.Sum256(c.Record)
	rec, e := brokerlocal.DecodeRecord(c.Record)
	if e != nil || !bytes.Equal(digest[:], c.RecordDigest) || rec.ID != c.ID || rec.Owner != string(b.Owner) || rec.Scope != brokerlocal.ScopePersonal || rec.Connector != b.Connector || rec.Status != brokerlocal.StatusActive || serverNotChosen(rec.Config) {
		return managed.ErrUnreported
	}
	n, err := q.ConnectConnectionActivated(ctx, store.ConnectConnectionActivatedParams{WorkspaceID: string(wsp), ID: c.ID, Owner: string(b.Owner), Broker: string(b.Broker), AccountID: r.Account.ID, AccountLabel: view.CleanIdentity(r.Account.Label), Steady: r.Account.Steady, Now: ptr(p.a.now())})
	if err != nil {
		return err
	}
	if n != 1 {
		return kelso.New(problem.Conflict, "connect connection ended")
	}
	source := credentialOAuth
	if way, _ := managed.ConnectWay(b.Connector, b.Authorization); way.Sealed() {
		source = credentialPasted
	}
	return q.ConnectionActivityCredential(ctx, store.ConnectionActivityCredentialParams{WorkspaceID: string(wsp), ConnectionID: c.ID, Source: source, SetBy: string(b.Owner)})
}

func (p connectPort) RetireActivated(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, b managed.StagingBinding, r managed.StagingResult) error {
	h, ok := p.a.cfg.Hub.(stagingHub)
	if !ok {
		return errors.New("connect: retirement unavailable")
	}
	return h.RetireGeneration(ctx, q, wsp, b.Broker, string(r.Connection), b.Slot, r.Generation)
}

// observeGeneration does not retire a slot: dropping a staged credential must preserve its older live credential.
func (p connectPort) observeGeneration(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, n uint64) error {
	return p.a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.StoreStandingLock(ctx, string(wsp))
		if err != nil {
			return err
		}
		if len(rows) != 1 || rows[0].BrokerID != string(brk) {
			return nil
		}
		return q.StoreHighest(ctx, int64(n), string(wsp)) //nolint:gosec // the staging answer is bounded by poolwire.List.Check
	})
}

// A same-user reconnect can acquire a different canonical target after begin. Number it before the account is published,
// so an older standing destruction order cannot grow over the new sign-in, and its own cleanup has room in the outbox.
func (p connectPort) numberCanonical(ctx context.Context, wsp core.WorkspaceID, b managed.StagingBinding, con string, n uint64) error {
	err := p.a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		rows, e := q.ConnectionGet(ctx, string(wsp), con)
		if e != nil {
			return e
		}
		if len(rows) != 1 {
			return kelso.New(problem.Conflict, "connect target is unknown")
		}
		c := rows[0]
		if c.OwnerUserID == nil || *c.OwnerUserID != string(b.Owner) || c.BrokerID == nil || *c.BrokerID != string(b.Broker) || c.Scope != brokerlocal.ScopePersonal || c.Connector != b.Connector {
			return kelso.New(problem.Conflict, "connect target changed")
		}
		return nil
	})
	if err != nil {
		return err
	}
	began, err := p.a.cfg.Hub.SignInBegins(ctx, wsp, b.Broker, con, b.Slot)
	if err != nil {
		return err
	}
	return p.a.cfg.Hub.SignInNumbered(ctx, wsp, b.Broker, con, b.Slot, &began, n)
}
