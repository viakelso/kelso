package admin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"viakelso.com/kelso/gateway/internal/tunnelhub"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/view"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/manifest"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/tlog"
)

// Limits of the OAuth flow the gateway routes.
const (
	OAuthStateTTL   = 10 * time.Minute // the broker keeps its state as long
	maxOAuthStates  = 10000
	maxOAuthScopes  = 32
	maxSealed       = hpke.MaxPlaintext + hpke.Overhead
	credentialTmo   = 30 * time.Second
	maxOAuthCodeLen = 4096
)

// actor is on whose authority a credential grant acts: the caller's delegation chain.
type actor struct {
	chain []string // root first
	id    core.PrincipalID
	p     core.Principal // who asked; zero when a flow goes on without them, whose consumer the broker kept
}

func actorOf(p core.Principal) (actor, error) {
	out := actor{id: p.ID, p: p}
	for _, id := range p.Chain.IDs {
		out.chain = append(out.chain, string(id))
	}
	if len(out.chain) == 0 {
		out.chain = []string{string(p.ID)}
	}
	if out.chain[len(out.chain)-1] != string(p.ID) {
		return actor{}, kelso.New(problem.Internal, "")
	}
	return out, nil
}

// credential signs a credential grant for one action and executes it at the broker holding the connection.
// execution is what the audit entry of a credential action records about the grant sent to the broker (12 What is
// logged, Reconciliation): its id, the hash of the broker's receipt, and the outcome. A zero execution: no grant
// was sent.
type execution struct {
	gid      []byte
	call     string // the grant's call id, which the broker's receipt carries
	receipt  []byte // SHA-256 of the signed receipt; nil when none came back
	openings []tlog.Opening
	consumer string // for whom the grant was signed
	status   string // ok | refused | failed | unknown
	refusal  string // the broker's refusal code
	detail   string // its refusal_detail (refusalDetail)
	run      int64  // core.ExecResult.Run of the answer
	// The account's id before and after, when the action moved the pin to the connector's stable id: the same account.
	accountWas, accountNow string
	// As accountWas and accountNow, for the id that rules name the account by, which a sign-in changed.
	actsAsWas, actsAsNow string
}

// answered records the answer's receipt, if it has one.
func (e *execution) answered(a audit.SignedAnswer) {
	if len(a.GetReceipt()) > 0 {
		h := sha256.Sum256(a.GetReceipt())
		e.receipt, e.openings = h[:], audit.Openings(a)
	}
}

// fields adds the execution to an audit entry, as the call pipeline records one.
func (e execution) fields(f map[string]any) {
	if e.gid == nil {
		return
	}
	f["grant"] = hex.EncodeToString(e.gid)
	f["call"] = e.call
	if e.receipt != nil {
		f["receipt"] = hex.EncodeToString(e.receipt)
	}
	audit.AddExecution(f, e.consumer, e.openings)
	f["result"] = map[string]any{"status": e.status}
	if e.refusal != "" {
		f["refusal"] = map[string]any{"broker": e.refusal}
	}
	if e.accountWas != "" {
		f["account_id"] = map[string]any{"from": e.accountWas, "to": e.accountNow}
	}
	if e.actsAsWas != "" {
		f["account_acts_as"] = map[string]any{"from": e.actsAsWas, "to": e.actsAsNow}
	}
}

func (a *Admin) credential(ctx context.Context, who actor, brk core.BrokerID, con string, act grant.Action,
	ca *brokerv1.CredentialAction) (*brokerv1.CredentialResult, execution, error) {
	wsp := a.cfg.Workspace
	// A broker-host flow first reaches the gateway at completion. Reserve its slot before the call too,
	// so a concurrent destruction order covers the result before anybody hears that sign-in succeeded.
	begins := act.Op == "put" || act.Op == "rotate" || act.Op == "oauth.begin" || act.Op == "oauth.complete"
	var began *core.SignInStart
	if begins {
		start, err := a.cfg.Hub.SignInBegins(ctx, wsp, brk, con, act.Slot)
		if err != nil {
			return nil, execution{}, err
		}
		began = &start
	}
	r, ex, err := a.credentialIn(ctx, wsp, who, brk, con, act, ca)
	if err != nil && begins && (ex.gid == nil || ex.status == "refused" || kelso.CodeOf(err) == problem.BrokerUnavailable) { // it wasn't sent, or not taken
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), credentialTmo)
		defer cancel()
		if serr := a.cfg.Hub.SignInRefused(sctx, wsp, brk, con, act.Slot, *began); serr != nil {
			a.cfg.Log.Warn("a refused sign-in still counts as under way", "workspace", string(wsp), "connection", con, "err", serr)
		}
	}
	if err == nil && begins {
		// Also when the caller has gone: the broker has the sign-in.
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), credentialTmo)
		defer cancel()
		if err := a.cfg.Hub.SignInNumbered(sctx, wsp, brk, con, act.Slot, began, r.GetGeneration()); err != nil {
			return nil, ex, err
		}
	}
	return r, ex, err
}

// credentialIn is credential in any workspace, for an action that is no sign-in.
func (a *Admin) credentialIn(ctx context.Context, wsp core.WorkspaceID, who actor, brk core.BrokerID, con string, act grant.Action,
	ca *brokerv1.CredentialAction) (*brokerv1.CredentialResult, execution, error) {
	var ex execution
	// The wait, and the broker's deadline: credentialTmo, or the gateway's --check-timeout when that is longer, so an
	// owner who raised it for a slow server's probe (32 Settings) gets the probe's answer on a change too.
	tmo := max(credentialTmo, a.checkTimeout())
	// The broker runs a request at most its grant's lim.tmo (30 s when it has none), so the grant carries the wait:
	// without it a probe the owner gave longer would end at the broker's 30 s and read as account_probe_failed.
	// --check-timeout is at most grant.MaxTimeoutMillis, which bounds this too.
	tmoMs := uint64(min(tmo.Milliseconds(), grant.MaxTimeoutMillis)) //nolint:gosec // G115: from 30 s to MaxTimeoutMillis
	g, signed, err := a.signGrant(ctx, wsp, who, brk, con, act,
		grant.Class{Kind: "write", Eff: []grant.Effect{grant.EffectSecurity}}, tmoMs)
	if err != nil {
		return nil, ex, err
	}
	gid, now := g.Gid, a.cfg.Clock.Now()
	ex.gid, ex.call, ex.consumer, ex.status = gid, g.Call, g.Act.Consumer, "unknown"
	ctx, cancel := context.WithTimeout(ctx, tmo)
	defer cancel()
	// The broker's deadline is the wait the gateway keeps: Check now's own is shorter when --check-timeout is.
	deadline := now.Add(tmo)
	if dl, ok := ctx.Deadline(); ok {
		deadline = now.Add(time.Until(dl))
	}
	res, err := a.cfg.Hub.Execute(ctx, core.ExecRequest{Workspace: wsp, Broker: brk, Exec: &brokerv1.ExecRequest{
		ExecId: ids.New(ids.PrefixExec), Grant: signed, DeadlineUnixMs: deadline.UnixMilli(),
		Action: &brokerv1.ExecRequest_Credential{Credential: ca}}})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return nil, ex, kelso.Wrap(problem.UnknownOutcome, err, "broker timeout")
		}
		return nil, ex, err
	}
	r := res.Result
	ex.run = res.Run
	ex.answered(r)
	switch r.GetStatus() {
	case brokerv1.ExecResult_OK:
		ex.status = "ok"
		ex.accountWas, ex.accountNow = r.GetCredential().GetAccountWas(), r.GetCredential().GetAccountId()
		ex.actsAsWas, ex.actsAsNow = r.GetCredential().GetAccountActsAsWas(), r.GetCredential().GetAccountActsAs()
		return r.GetCredential(), ex, nil
	case brokerv1.ExecResult_REFUSED:
		code := r.GetRefusal()
		if len(code) > 64 {
			code = "refused"
		}
		ex.status, ex.refusal = "refused", code
		detail := code
		if d := refusalDetail(r); d != "" {
			ex.detail = d
			detail = "The broker could not reach " + d
			if code == grant.RefusalCredentialMoved {
				detail = "Nothing was sent: " + d
			}
		}
		if code == brokerlocal.CodeWideningRequiresLocal {
			detail = firstAccountOnHost(con, act.Op, act.Slot)
		}
		return nil, ex, &kelso.Error{Code: problem.BrokerRefused, Detail: detail, Refusal: code}
	case brokerv1.ExecResult_FAILED:
		ex.status = "failed"
		return nil, ex, &kelso.Error{Code: problem.UpstreamError, Detail: "the broker could not complete the credential action"}
	}
	return nil, ex, kelso.New(problem.UnknownOutcome, "broker")
}

// firstAccountOnHost says how a connection that was opened before it had an account gets its first one (06 Local connections
// and the gateway). Whoever reads it followed the steps in another order and has no other way to learn that.
func firstAccountOnHost(con, op, slot string) string {
	set := "kelso-broker credential set --connection " + con + " --slot " + slot
	host := set
	switch {
	case slot == brokerlocal.SlotApp:
		host = set + " --client-id CLIENT_ID, then kelso-broker oauth start --connection " + con
	case slot == brokerlocal.SlotMCPApp:
		host = set + " --client-id CLIENT_ID, then kelso-broker oauth start --connection " + con + " --slot " + brokerlocal.SlotMCP
	case op == "oauth.begin":
		host = "kelso-broker oauth start --connection " + con
		if slot != brokerlocal.SlotDefault {
			host += " --slot " + slot
		}
	}
	return "This connection has no account yet and may do more than its broker allows a new connection. Connect the account on " +
		"the broker's host: " + host + ". Or make a new connection and connect its account before you allow more."
}

// signGrant signs a grant for an admin action of who at the broker holding con: the policy's active version, a new
// grant and call id, the opruntime's lifetime and the wait tmoMs.
func (a *Admin) signGrant(ctx context.Context, wsp core.WorkspaceID, who actor, brk core.BrokerID, con string, act grant.Action,
	cls grant.Class, tmoMs uint64) (grant.Grant, []byte, error) {
	signer, err := a.cfg.Grants.GrantSigner(ctx, wsp, core.Principal{Workspace: wsp})
	if err != nil {
		return grant.Grant{}, nil, internal(err)
	}
	ch, err := grant.ChainHash(who.chain...)
	if err != nil {
		return grant.Grant{}, nil, internal(err)
	}
	pv := make([]byte, 32)
	if v, err := a.cfg.Policy.Active(ctx, wsp); err == nil {
		pv = v.Hash[:]
	}
	gid := make([]byte, 16)
	if _, err := rand.Read(gid); err != nil {
		return grant.Grant{}, nil, internal(err)
	}
	act.Consumer, act.Use = core.GrantCaller(a.cfg.Hub, who.p, wsp, brk)
	now := a.cfg.Clock.Now()
	g := grant.Grant{
		V: grant.Version, Iss: a.cfg.Origin, Aud: string(brk), Wsp: string(wsp), Gid: gid,
		Iat: uint64(now.Unix()), Exp: uint64(now.Add(opruntime.GrantLifetime).Unix()), //nolint:gosec // times after 1970
		Call: ids.New(ids.PrefixCall), Con: con, Act: act, Cls: cls,
		Chain: grant.Chain{Root: who.chain[0], Leaf: who.chain[len(who.chain)-1], H: ch},
		Dec:   grant.Decision{Out: "allow", PV: pv, Rules: []string{}},
		Lim:   &grant.Limits{Tmo: &tmoMs},
	}
	signed, err := grant.Sign(ctx, signer, g)
	if err != nil {
		return grant.Grant{}, nil, internal(err)
	}
	return g, signed, nil
}

// refusalDetail is the detail of an endpoint_unreachable or credential_moved refusal (grant.RefusalDetail), else "".
func refusalDetail(r *brokerv1.ExecResult) string {
	return grant.RefusalDetail(r.GetRefusal(), r.GetRefusalDetail())
}

func metadata(slot string, r *brokerv1.CredentialResult) gen.CredentialMetadata {
	out := gen.CredentialMetadata{Slot: slot}
	if s := r.GetAccountId(); s != "" {
		out.AccountId = ptr(s)
	}
	if s := r.GetAccountLabel(); s != "" {
		out.AccountLabel = ptr(s)
	}
	if s := r.GetClientId(); s != "" {
		out.ClientId = ptr(s)
	}
	if s := brokerlocal.ScopesOf(r.GetScopes(), r.GetNoScopes()); s != nil {
		out.Scopes = ptr(s)
	}
	if e := r.GetExpiresAtUnix(); e > 0 {
		out.ExpiresAt = ptr(time.Unix(e, 0).UTC())
	}
	return out
}

// holder returns the active broker that holds a connection's record.
func (a *Admin) holder(ctx context.Context, c store.Connection) (store.Broker, error) {
	if c.BrokerID == nil {
		return store.Broker{}, kelso.New(problem.Conflict, "no broker holds this connection yet")
	}
	var b store.Broker
	err := a.tx(ctx, func(q *store.Queries) (err error) {
		b, err = a.broker(ctx, q, *c.BrokerID, false)
		return err
	})
	if err == nil && b.Status != "active" {
		err = kelso.New(problem.BrokerUnavailable, "the broker holding the connection is not active")
	}
	return b, err
}

func validSlot(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for _, c := range []byte(s) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// managedHere refuses a credential change on slot of a connection its broker's host keeps (27 Broker management modes
// and locks, ADR-0039), as the broker reported: a fully locked connection (ceiling_locked); on a local broker, a
// connection with no account pinned yet, or a slot the account pin doesn't hold (the OAuth app's, a socket-mode
// stream's own) (mode_local). A local broker lets the gateway re-authorise the account a connection already pins.
// The broker refuses it regardless; this only says so before anything is sealed or granted.
func (a *Admin) managedHere(brk core.BrokerID, c store.Connection, slot string) error {
	m, ok := a.cfg.Hub.Management(a.cfg.Workspace, brk)
	if !ok {
		return nil
	}
	if l, locked := m.Lock(c.ID); locked && l.Full {
		return ceilingLocked("this connection is locked on its broker's host: put the credential there (kelso-broker credential set --connection " +
			c.ID + "), or lift the lock there: kelso-broker lock clear " + c.ID)
	}
	if m.Mode != brokerlocal.ModeLocal {
		return nil
	}
	if c.AccountID == nil || *c.AccountID == "" {
		return modeLocal("this broker's host sets a connection's first credential: kelso-broker credential set --connection " + c.ID)
	}
	if mf, ok := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor)); !ok || !manifest.PinChecked(*mf, slot) {
		cmd := "kelso-broker credential set --connection " + c.ID + " --slot " + slot
		if brokerlocal.IsAppSlot(slot) {
			cmd += " --kind app --client-id <client id>"
		}
		return modeLocal("this broker's host sets the " + slot + " credential, which names no account: " + cmd)
	}
	return nil
}

// credentialPlace checks that slot of c takes a credential sent through the gateway, and returns the broker that holds it.
func (a *Admin) credentialPlace(ctx context.Context, c store.Connection, slot string) (store.Broker, error) {
	if !validSlot(slot) {
		return store.Broker{}, kelso.New(problem.InvalidInput, "slot")
	}
	if slots := a.credentialSlots(c); slots != nil && !slices.Contains(slots, slot) {
		return store.Broker{}, kelso.New(problem.InvalidInput, "slot: not a slot of the "+c.Connector+" connector, whose slots are "+
			strings.Join(slots, ", "))
	}
	if u := a.updateFirst(c); u != nil && slices.Contains(u.Slots, slot) {
		return store.Broker{}, kelso.New(problem.Conflict, "update the connector first: this connection is from before its connector had the credential slot "+slot+
			". Update it under Connector updates on its page, or with kelso connections refresh "+c.Label)
	}
	if c.Status != "active" {
		return store.Broker{}, kelso.New(problem.Conflict, "the connection is not active")
	}
	b, err := a.holder(ctx, c)
	if err == nil {
		err = a.managedHere(core.BrokerID(b.ID), c, slot)
	}
	return b, err
}

// PutConnectionCredential puts or rotates a credential sealed to the broker (06 Putting a credential in): a
// CREDENTIAL proposal carries the HPKE blob, and a grant naming its change id has the broker open, probe and commit
// it. The gateway never sees the secret. For the app slot the blob is the OAuth app's client id and secret
// (brokerlocal.AppCredential); the broker stores it without a probe and returns the client id.
func (a *Admin) PutConnectionCredential(ctx context.Context, req gen.PutConnectionCredentialRequestObject) (gen.PutConnectionCredentialResponseObject, error) {
	p, c, err := a.changeableConnection(ctx, req.Connection)
	if err != nil {
		return nil, err
	}
	body := req.Body
	if body == nil || !validSlot(body.Slot) || (body.Op != gen.Put && body.Op != gen.Rotate) {
		return nil, kelso.New(problem.InvalidInput, "slot and op")
	}
	sealed, err := b64.DecodeString(body.Sealed)
	if err != nil || len(sealed) <= hpke.Overhead || len(sealed) > maxSealed {
		return nil, kelso.New(problem.InvalidInput, "sealed")
	}
	number, err := b64.DecodeString(body.Number)
	if err != nil || len(number) != hpke.NumberSize {
		return nil, kelso.New(problem.InvalidInput, "number: the seal target's")
	}
	b, err := a.credentialPlace(ctx, c, body.Slot)
	if err != nil {
		return nil, err
	}
	if !equalString(body.Broker, b.ID) {
		return nil, kelso.New(problem.Conflict, "sealed to another broker; fetch the seal target again")
	}
	who, err := actorOf(p)
	if err != nil {
		return nil, err
	}
	change := ids.New(ids.PrefixChange)
	if err := a.cfg.Hub.Offer(ctx, a.cfg.Workspace, core.BrokerID(b.ID), &brokerv1.ChangeProposal{ChangeId: change,
		Kind: brokerv1.ChangeProposal_CREDENTIAL, ConnectionId: c.ID, Slot: body.Slot, Sealed: sealed, Number: number}); err != nil {
		return nil, err
	}
	op := string(body.Op)
	r, ex, err := a.credential(ctx, who, core.BrokerID(b.ID), c.ID,
		grant.Action{K: grant.ActionCredential, Op: op, Slot: body.Slot, Change: change},
		&brokerv1.CredentialAction{Op: op, Slot: body.Slot, ChangeId: change})
	a.auditCredential(ctx, p.ID, c, "connection.credential_"+op, body.Slot, ex, err)
	if err != nil {
		return nil, a.explainPinned(ctx, p, c, explainSealed(err))
	}
	switch {
	case body.Slot == brokerlocal.SlotApp:
		a.recordAppClient(ctx, c.ID, r.GetClientId())
	case !brokerlocal.IsAppSlot(body.Slot):
		a.recordSignIn(ctx, p.ID, c.ID, c, body.Slot, ex.run, r)
		a.recordCredential(ctx, c.ID, body.Slot, credentialPasted, p.ID, ex.run, r)
		a.forgetSlotCheck(c.ID, body.Slot)
	}
	return gen.PutConnectionCredential200JSONResponse(metadata(body.Slot, r)), nil
}

// explainSealed adds to a seal_mismatch, entry_used or entry_ended refusal what happened and what the person does about it.
func explainSealed(err error) error {
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.BrokerRefused {
		return err
	}
	if ke.Refusal == grant.RefusalEntryUsed {
		return &kelso.Error{Code: ke.Code, Refusal: ke.Refusal, Err: err, Detail: "It was not used: this entry was sent " +
			"before, or the connection got a newer one meanwhile. Check the connection, then enter the credential again if you " +
			"still want this one."}
	}
	if ke.Refusal == grant.RefusalEntryEnded {
		return &kelso.Error{Code: ke.Code, Refusal: ke.Refusal, Err: err, Detail: "It was not used: storing it took too long, or " +
			"something changed at the connection meanwhile. Check the connection, then enter the credential again."}
	}
	if ke.Refusal != grant.RefusalSealMismatch {
		return err
	}
	return &kelso.Error{Code: ke.Code, Refusal: ke.Refusal, Err: err, Detail: "The connection's server or its broker's key " +
		"changed after the credential was typed, so it was not used. Check the server the connection goes to now, then enter " +
		"the credential again. If it is refused again, your kelso CLI is older than the gateway: see its version with " +
		"kelso version, and install the CLI of the gateway's release. If they match, the broker has another version than the " +
		"gateway: enter the credential on the broker's host, with kelso-broker credential set."}
}

// CheckConnection probes the connection's stored credential now (06 Identity probe: "and on check"): a check grant
// has the broker run the connector's identity probe and compare the account with the pin. Nothing is stored at the
// broker; the gateway records the outcome as the connection's health. A refusal or an offline broker is the outcome,
// not an error: the caller asked what the state is.
func (a *Admin) CheckConnection(ctx context.Context, req gen.CheckConnectionRequestObject) (gen.CheckConnectionResponseObject, error) {
	p, c, err := a.visibleConnection(ctx, req.Connection)
	if err != nil {
		return nil, err
	}
	slot := brokerlocal.SlotDefault
	if req.Body != nil && req.Body.Slot != nil {
		slot = *req.Body.Slot
	}
	if !validSlot(slot) || brokerlocal.IsAppSlot(slot) {
		return nil, kelso.New(problem.InvalidInput, "slot: the app slot holds the OAuth app's secret, which is never probed")
	}
	if slots := a.credentialSlots(c); slots != nil && !slices.Contains(slots, slot) {
		return nil, kelso.New(problem.InvalidInput, "slot: not a slot of the "+c.Connector+" connector, whose slots are "+
			strings.Join(slots, ", "))
	}
	if c.Status != "active" {
		return nil, kelso.New(problem.Conflict, "the connection is not active")
	}
	// Who records the result: an admin or owner, or a member on their own personal connection (mayChange). A
	// member who uses a shared connection (connections.use: ops:read, within the token's connections, which
	// visibleConnection checked) may probe it as a read: they see the outcome, but the connection's stored health,
	// account and credential state stay as an admin last recorded them.
	// Another member's personal connection is never probed for an admin: the probe uses its credential.
	if err := othersPersonal(p, c); err != nil {
		return nil, err
	}
	record := mayChange(p, c.Scope, c.OwnerUserID) == nil
	if !record && !p.HasScope(core.ScopeOpsRead) {
		return nil, kelso.New(problem.LevelRequired, "an admin or owner checks a shared connection; a member checks one "+
			"only as someone who uses it")
	}
	who, err := actorOf(p)
	if err != nil {
		return nil, err
	}
	// Check now asks the broker to probe the provider with the credential. Repeated clicks, or a script, must not
	// turn that into a stream of provider calls: within CheckInterval of the last recorded result (or, for a member's
	// unrecorded probe, of the last such probe), and while a probe of the connection is running, the answer is the
	// connection as last checked. A member's probe never holds back an admin's check, which records.
	if apart, works, calls := a.slotApart(c, slot); apart {
		return a.checkSlotApart(ctx, p, who, c, gen.ConnectionSlotCheck{Slot: slot, State: works}, record && !calls)
	}
	if c.HealthCheckedAt != nil && a.now().Sub(*c.HealthCheckedAt) < CheckInterval || !record && a.probedLately(c.ID) ||
		!a.startCheck(c.ID) {
		return a.checked(ctx, c)
	}
	defer a.endCheck(c.ID)
	r, run, err := a.askCheck(ctx, p, who, c, slot)
	var ke *kelso.Error
	if !record {
		// The outcome is shown, never stored. A check that a change overtook has none, and its answer says to check again.
		if kelso.CodeOf(err) != problem.Conflict {
			a.markProbed(c.ID)
		}
		now := a.now()
		c.HealthCheckedAt, c.HealthCode = &now, ""
		switch {
		case err == nil:
			c.Health = "ok"
		case errors.As(err, &ke) && ke.Code == problem.BrokerRefused && ke.Refusal != "":
			c.Health, c.HealthCode = "failing", ke.Refusal
		case errors.As(err, &ke) && ke.Code == problem.BrokerUnavailable:
			c.Health, c.HealthCode = "offline", string(ke.Code)
		default:
			return nil, err
		}
		return a.checked(ctx, c)
	}
	switch {
	case err == nil && r.GetAccountId() != "":
		a.recordAccount(ctx, p.ID, c.ID, c.RecordDigest, run, r)
		a.recordCredential(ctx, c.ID, slot, "", "", run, r)
	case err == nil:
		a.recordHealth(ctx, c, "ok", "")
	case errors.As(err, &ke) && ke.Code == problem.BrokerRefused && ke.Refusal != "":
		a.recordHealth(ctx, c, "failing", ke.Refusal)
	case errors.As(err, &ke) && ke.Code == problem.BrokerUnavailable:
		a.recordHealth(ctx, c, "offline", string(ke.Code))
	default:
		return nil, err
	}
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		c, err = a.connection(ctx, q, c.ID, false)
		return err
	}); err != nil {
		return nil, err
	}
	return a.checked(ctx, c)
}

// askCheck has the connection's broker check the credential in slot, and audits it. run is core.ExecResult.Run of the
// answer.
func (a *Admin) askCheck(ctx context.Context, p core.Principal, who actor, c store.Connection, slot string) (r *brokerv1.CredentialResult, run int64, err error) {
	b, err := a.holder(ctx, c)
	if err != nil {
		return nil, 0, err
	}
	// A broker that is connected but doesn't answer (stopped, overloaded) must not keep the page waiting for the
	// whole credential timeout: the probe changes nothing, so after CheckTimeout its outcome is "offline".
	pctx, cancel := context.WithTimeout(ctx, a.checkTimeout())
	defer cancel()
	r, ex, err := a.credential(pctx, who, core.BrokerID(b.ID), c.ID,
		grant.Action{K: grant.ActionCredential, Op: "check", Slot: slot},
		&brokerv1.CredentialAction{Op: "check", Slot: slot})
	if err != nil && errors.Is(pctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		err = kelso.Wrap(problem.BrokerUnavailable, err, "the broker didn't answer the check in time")
	}
	a.auditCredential(ctx, p.ID, c, "connection.checked", slot, ex, err)
	if ex.refusal == grant.RefusalRequestMismatch && recordHasSlot(c, slot) {
		err = kelso.New(problem.Conflict, "the connection or its credential changed while it was checked, so the check says nothing of it: check it again")
	}
	return r, ex.run, err
}

// recordHasSlot reports whether slot is one of those in c's record. Then a check's request_mismatch doesn't mean that the
// broker's record lacks it, unless that changed too.
func recordHasSlot(c store.Connection, slot string) bool {
	rec, err := brokerlocal.DecodeRecord(c.Record)
	return err == nil && slices.Contains(rec.Slots, slot)
}

// slotCheck is the outcome of a check of a slot apart, and when it ran.
type slotCheck struct {
	at  time.Time
	out gen.ConnectionSlotCheck
}

// slotApart reports whether slot holds another credential than the connection's own, whose check says nothing about
// the connection's health: the MCP server's, or a stream's app-level token. works is what a check that the broker
// doesn't refuse says of it, and calls whether the broker may call the service for it. Without the manifest of the
// connection's major only the default slot is known to be the connection's own, and of another one the gateway knows
// neither what it is nor whether the broker tried it.
func (a *Admin) slotApart(c store.Connection, slot string) (apart bool, works gen.ConnectionSlotCheckState, calls bool) {
	m, ok := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor))
	if !ok {
		return slot != brokerlocal.SlotDefault, gen.ConnectionSlotCheckStateStored, true
	}
	if _, socket := manifest.SocketSlot(*m, slot); socket {
		return true, gen.ConnectionSlotCheckStateAccepted, true
	}
	if works = gen.ConnectionSlotCheckStateStored; manifest.PinChecked(*m, slot) {
		works, calls = gen.ConnectionSlotCheckStateAccepted, true
	}
	return slot == a.ownMCPSlot(c), works, calls
}

func slotKey(con, slot string) string { return con + "/" + slot }

// checkSlotApart is Check now for a slot apart: the answer always says what the check found (slot_check), and nothing of
// it is recorded. sc is the outcome of a check the broker doesn't refuse. The slot's last outcome is the answer within
// CheckInterval, unless always: someone who may change the connection asks, and the check calls no provider.
func (a *Admin) checkSlotApart(ctx context.Context, p core.Principal, who actor, c store.Connection, sc gen.ConnectionSlotCheck,
	always bool) (gen.CheckConnectionResponseObject, error) {
	key := slotKey(c.ID, sc.Slot)
	if last, lately := a.slotCheckedLately(key); lately && !always {
		sc = last
	} else {
		if !a.startCheck(key) {
			return nil, kelso.New(problem.Conflict, "a check of this slot is running; try again in a moment")
		}
		defer a.endCheck(key)
		var ke *kelso.Error
		switch _, _, err := a.askCheck(ctx, p, who, c, sc.Slot); {
		case err == nil:
		case errors.As(err, &ke) && ke.Code == problem.BrokerRefused && ke.Refusal != "":
			sc.State, sc.Code = gen.ConnectionSlotCheckStateUnusable, &ke.Refusal
		case errors.As(err, &ke) && ke.Code == problem.BrokerUnavailable:
			sc.State, sc.Code = gen.ConnectionSlotCheckStateOffline, ptr(string(ke.Code))
		default:
			return nil, err
		}
		a.noteSlotCheck(key, sc)
	}
	out, err := a.checked(ctx, c)
	if err != nil {
		return nil, err
	}
	v := gen.Connection(out.(gen.CheckConnection200JSONResponse))
	v.SlotCheck = &sc
	return gen.CheckConnection200JSONResponse(v), nil
}

// checked is Check now's answer: the connection, marked when the catalog refuses it as a shared person account.
func (a *Admin) checked(ctx context.Context, c store.Connection) (gen.CheckConnectionResponseObject, error) {
	views := []gen.Connection{a.connectionView(c)}
	if err := a.withPersonShared(ctx, []store.Connection{c}, views); err != nil {
		return nil, err
	}
	if c.HealthCode != "" && a.managed(ctx, c.WorkspaceID) {
		if err := a.tx(ctx, func(q *store.Queries) error {
			hs, err := a.healthSources(ctx, q, core.WorkspaceID(c.WorkspaceID), true, c)
			if err == nil {
				hs.input(a, c, a.now()).tellHost(&views[0])
			}
			return err
		}); err != nil {
			return nil, err
		}
	}
	return gen.CheckConnection200JSONResponse(views[0]), nil
}

// CheckInterval is the shortest time between two probes of a connection by Check now.
const CheckInterval = 15 * time.Second

// DefaultCheckTimeout is how long Check now waits for the broker's probe unless Config.CheckTimeout says otherwise
// (the gateway's --check-timeout, KELSO_CHECK_TIMEOUT). A probe is usually one call to the service, but a mail
// connection's signs in at two servers, each bounded by the connection's settings (connect_timeout, 8 s by default,
// and sign_in_timeout, 12 s): 25 s lets a server the broker can't reach come back as endpoint_unreachable with the
// defaults. A broker that takes longer is reported offline rather than kept waiting on. MaxCheckTimeout is the
// largest: the grant's largest lim.tmo (grant.MaxTimeoutMillis), the longest a broker runs a request.
const (
	DefaultCheckTimeout = 25 * time.Second
	MaxCheckTimeout     = grant.MaxTimeoutMillis * time.Millisecond
)

func (a *Admin) checkTimeout() time.Duration {
	if a.cfg.CheckTimeout > 0 {
		return a.cfg.CheckTimeout
	}
	return DefaultCheckTimeout
}

func (a *Admin) startCheck(con string) bool {
	a.checkMu.Lock()
	defer a.checkMu.Unlock()
	if a.checking[con] {
		return false
	}
	a.checking[con] = true
	return true
}

// probedLately reports whether a member's unrecorded probe of con ran within CheckInterval.
func (a *Admin) probedLately(con string) bool {
	a.checkMu.Lock()
	defer a.checkMu.Unlock()
	t, ok := a.probed[con]
	return ok && a.now().Sub(t) < CheckInterval
}

// markProbed notes a member's unrecorded probe of con, dropping notes past CheckInterval.
func (a *Admin) markProbed(con string) {
	a.checkMu.Lock()
	defer a.checkMu.Unlock()
	now := a.now()
	for k, t := range a.probed {
		if now.Sub(t) >= CheckInterval {
			delete(a.probed, k)
		}
	}
	a.probed[con] = now
}

// slotCheckedLately is the outcome of a check of a slot apart within CheckInterval.
func (a *Admin) slotCheckedLately(key string) (gen.ConnectionSlotCheck, bool) {
	a.checkMu.Lock()
	defer a.checkMu.Unlock()
	l, ok := a.slots[key]
	return l.out, ok && a.now().Sub(l.at) < CheckInterval
}

// noteSlotCheck keeps the outcome of a check of a slot apart, dropping those past CheckInterval.
func (a *Admin) noteSlotCheck(key string, out gen.ConnectionSlotCheck) {
	a.checkMu.Lock()
	defer a.checkMu.Unlock()
	now := a.now()
	for k, l := range a.slots {
		if now.Sub(l.at) >= CheckInterval {
			delete(a.slots, k)
		}
	}
	a.slots[key] = slotCheck{at: now, out: out}
}

// forgetSlotCheck: a new credential in the slot makes the last outcome that of another one.
func (a *Admin) forgetSlotCheck(con, slot string) {
	a.checkMu.Lock()
	defer a.checkMu.Unlock()
	delete(a.slots, slotKey(con, slot))
}

func (a *Admin) endCheck(con string) {
	a.checkMu.Lock()
	defer a.checkMu.Unlock()
	delete(a.checking, con)
}

// recordAppClient stores the OAuth app client id the broker stored with the app secret, so the connection shows
// which app its sign-ins use. A failure here is logged, not returned.
func (a *Admin) recordAppClient(ctx context.Context, con, clientID string) {
	if clientID == "" {
		return
	}
	ctx, cancel := audit.Outlive(ctx) // the broker has it
	defer cancel()
	if err := a.tx(ctx, func(q *store.Queries) error {
		return q.ConnectionSetAppClient(ctx, clientID, a.now(), string(a.cfg.Workspace), con)
	}); err != nil {
		a.cfg.Log.Error("record the connection's OAuth app", "connection", con, "code", string(kelso.CodeOf(err)))
	}
}

// recordHealth stores a probe outcome that returned no account. A failure here is logged, not returned.
func (a *Admin) recordHealth(ctx context.Context, c store.Connection, health, code string) {
	wctx, cancel := audit.Outlive(ctx) // the probe ran
	defer cancel()
	if err := a.tx(wctx, func(q *store.Queries) error {
		return q.ConnectionSetHealth(wctx, store.ConnectionSetHealthParams{Health: health, Now: a.now(), Code: code,
			WorkspaceID: string(a.cfg.Workspace), ID: c.ID, Seen: c.HealthCheckedAt})
	}); err != nil {
		a.cfg.Log.Error("record the connection's health", "connection", c.ID, "code", string(kelso.CodeOf(err)))
		return
	}
	a.refreshStates(ctx, a.cfg.Workspace, connStates(c.ID))
}

// explainPinned adds to an account_pinned_elsewhere refusal which connection holds the account and how to free it.
// The broker refuses for any holder, enabled or disabled: a connection removed or disabled here keeps the account at
// the broker until the host deletes it, because the gateway alone must not move an account to another connection.
// The candidates are this broker's other connections of the connector that have an account (removed rows included).
// For each the detail gives the one host command that frees the account; for an active one it says to remove it
// here first. Sharing the account is the local alternative. The detail names the connections the caller can see by
// label and id, as the admin lists them, and only counts the others.
func (a *Admin) explainPinned(ctx context.Context, p core.Principal, c store.Connection, err error) error {
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.BrokerRefused || ke.Refusal != grant.RefusalAccountPinnedElsewhere || c.BrokerID == nil {
		return err
	}
	out := *ke
	out.Detail = a.pinnedHint(ctx, p, c)
	return &out
}

// heldElsewhere is explainPinned's detail for a connection whose last check found its account on another connection, else "".
func (a *Admin) heldElsewhere(ctx context.Context, p core.Principal, c store.Connection) string {
	if c.Health != "failing" || c.HealthCode != grant.RefusalAccountPinnedElsewhere || c.BrokerID == nil {
		return ""
	}
	return a.pinnedHint(ctx, p, c)
}

func (a *Admin) pinnedHint(ctx context.Context, p core.Principal, c store.Connection) string {
	var rows []store.Connection
	var v viewer
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		if v, err = a.viewerOf(ctx, q, p, nil); err != nil {
			return err
		}
		rows, err = q.ConnectionAccountHolders(ctx, string(a.cfg.Workspace), *c.BrokerID, c.Connector)
		return err
	}); err != nil {
		return ""
	}
	var live, gone []string
	hidden := 0
	for _, o := range rows {
		if o.ID == c.ID || o.Connector != c.Connector || o.BrokerID == nil || *o.BrokerID != *c.BrokerID || o.AccountID == nil {
			continue
		}
		if !v.sees(o) {
			hidden++
			continue
		}
		name := o.Label + " (" + o.ID + ")"
		switch o.Status {
		case "removed", "disabled":
			gone = append(gone, name+" ("+o.Status+" here): free it on the broker host with "+localDeleteCommand(o.ID))
		default:
			live = append(live, name+": remove it here, then free it on the broker host with "+localDeleteCommand(o.ID))
		}
	}
	var parts []string
	if len(gone) > 0 {
		parts = append(parts, "still held at the broker by "+strings.Join(gone, "; "))
	}
	if len(live) > 0 {
		parts = append(parts, "held by "+strings.Join(live, "; "))
	}
	if len(live)+len(gone) > 0 {
		parts = append(parts, "or let this connection share the account: kelso-broker connection set "+c.ID+
			" --allow-shared-account=true")
	}
	if hidden > 0 {
		parts = append(parts, "another user's personal connection on this broker may hold it")
	}
	if len(parts) == 0 {
		parts = append(parts, "held by a connection created on the broker host: find it with kelso-broker connection list "+
			"there and delete it with kelso-broker connection delete --connection <id>, or let this one share the account: "+
			"kelso-broker connection set "+c.ID+" --allow-shared-account=true")
	}
	for i, part := range parts {
		parts[i] = strings.ToUpper(part[:1]) + part[1:]
	}
	return strings.Join(parts, ". ") + "."
}

// recordSignIn is recordAccount for a new credential in slot. One in a slot apart says nothing about the health of the
// connection's own, so once the connection has its account there is nothing to store. before is connection con from before
// the action, empty when it couldn't be read.
func (a *Admin) recordSignIn(ctx context.Context, by core.PrincipalID, con string, before store.Connection, slot string, run int64,
	r *brokerv1.CredentialResult) {
	if apart, _, _ := a.slotApart(before, slot); !apart || before.AccountID == nil {
		a.recordAccount(ctx, by, con, before.RecordDigest, run, r)
	}
}

// recordAccount stores the account a credential action pinned, so the connection shows it (and the catalog serves
// it) before the broker's next report carries the record. The credential is in place either way: a failure here is
// logged, not returned.
// by is the principal whose credential action pinned it (the OAuth flow's starter at the callback, which has no
// signed-in caller), for the audit. seen is the digest of the connection's record from before the action. run is
// the broker's run that answered.
func (a *Admin) recordAccount(ctx context.Context, by core.PrincipalID, con string, seen []byte, run int64, r *brokerv1.CredentialResult) {
	acct := r.GetAccountId()
	if acct == "" {
		return
	}
	// The service's text, relayed by the broker: cleaned and bounded as an identity before it is stored; the kind
	// is one of two words or nothing; the admin mark is a warning only.
	label, place := view.OptionalIdentity(r.GetAccountLabel()), view.OptionalIdentity(r.GetAccountContext())
	var actsAs *string
	if as := r.GetAccountActsAs(); as != "" {
		actsAs = &as
	}
	if err := a.recordRan(ctx, func(ctx context.Context, q *store.Queries) error {
		// Where the record names this id (manifest account.acts_as_fixed), one that was reported since is the newer word.
		if now, err := a.connection(ctx, q, con, true); err != nil {
			return err
		} else if !bytes.Equal(now.RecordDigest, seen) && len(now.Record) > 0 {
			if rec, err := brokerlocal.DecodeRecord(now.Record); err == nil && rec.AccountActsAs != "" && rec.Account == acct {
				actsAs = nil
			}
		}
		n, err := q.ConnectionSetAccount(ctx, store.ConnectionSetAccountParams{AccountID: acct, AccountLabel: label,
			AccountKind: view.AccountKind(r.GetAccountKind()), AccountContext: place, AccountAdmin: r.GetAccountAdmin(),
			AccountActsAs: actsAs, Run: run, Revision: r.GetRevision(),
			Now: a.now(), WorkspaceID: string(a.cfg.Workspace), ID: con, SeenDigest: seen})
		if err != nil {
			return err
		}
		if n == 0 {
			// A newer record came first, and the answer says nothing of it. Or the reported record isn't here yet: the
			// credential works all the same.
			c, err := a.connection(ctx, q, con, false)
			if err != nil || !bytes.Equal(c.RecordDigest, seen) {
				return err
			}
			return q.ConnectionSetHealth(ctx, store.ConnectionSetHealthParams{Health: "ok", Now: a.now(),
				WorkspaceID: string(a.cfg.Workspace), ID: con, Seen: c.HealthCheckedAt})
		}
		if err := q.ConnectionSetSteady(ctx, store.ConnectionSetSteadyParams{Steady: r.AccountIdSteady, AccountID: acct, Run: run,
			Revision: r.GetRevision(), WorkspaceID: string(a.cfg.Workspace), ID: con}); err != nil {
			return err
		}
		return a.auditPersonShared(ctx, q, by, con)
	}); err != nil {
		a.cfg.Log.Error("record the connection's account", "connection", con, "code", string(kelso.CodeOf(err)))
		return
	}
	a.changed(ctx, connStates(con))
}

// auditPersonShared records, at a probe's outcome, that the probed account makes a shared connection one the
// catalog refuses (14 Shared and personal connections): the credential is stored at the broker, but
// no call or watch delivery runs on it until an admin acts. Ids only, never the account's name.
func (a *Admin) auditPersonShared(ctx context.Context, q *store.Queries, by core.PrincipalID, con string) error {
	c, err := a.connection(ctx, q, con, false)
	if err != nil || c.Scope != "shared" {
		return err
	}
	allowed, err := a.sharedPersonAllowed(ctx, q, a.cfg.Workspace)
	if err != nil || !a.personShared(c, allowed) {
		return err
	}
	a.cfg.Log.Warn("a shared connection holds a person's token; its calls are refused", "connection", c.ID,
		"code", string(problem.PersonTokenShared))
	return a.audit(ctx, q, "connection.person_token_shared", by, map[string]any{"connection": c.ID,
		"label": c.Label, "outcome": string(problem.PersonTokenShared)})
}

// auditCredential records a credential action and its outcome (never the secret).
func (a *Admin) auditCredential(ctx context.Context, by core.PrincipalID, c store.Connection, event, slot string, ex execution, err error) {
	a.auditCredentialWith(ctx, by, c, event, slot, ex, err, nil)
}

// auditCredentialWith is auditCredential with more fields (none of them secret), such as an OAuth begin's variant
// and scopes. The broker has run the action by then, so the entry is written also when the caller has gone.
func (a *Admin) auditCredentialWith(ctx context.Context, by core.PrincipalID, c store.Connection, event, slot string, ex execution, err error, extra map[string]any) {
	outcome := "ok"
	if err != nil {
		outcome = string(kelso.CodeOf(err))
	}
	f := map[string]any{"connection": c.ID, "label": c.Label, "slot": slot, "broker": optional(c.BrokerID), "outcome": outcome}
	for k, v := range extra {
		f[k] = v
	}
	ex.fields(f)
	if aerr := a.recordRan(ctx, func(ctx context.Context, q *store.Queries) error {
		return a.audit(ctx, q, event, by, f)
	}); aerr != nil {
		a.cfg.Log.Error("audit credential action", "connection", c.ID, "code", string(kelso.CodeOf(aerr)))
	}
}

// BeginConnectionOAuth starts OAuth at the broker (oauth.begin): the broker creates the state and the PKCE
// verifier and returns the authorization URL. The gateway remembers the state for its callback.
func (a *Admin) BeginConnectionOAuth(ctx context.Context, req gen.BeginConnectionOAuthRequestObject) (gen.BeginConnectionOAuthResponseObject, error) {
	p, c, err := a.changeableConnection(ctx, req.Connection)
	if err != nil {
		return nil, err
	}
	var scopes []string
	if req.Body != nil && req.Body.Scopes != nil {
		scopes = *req.Body.Scopes
	}
	if len(scopes) > maxOAuthScopes {
		return nil, kelso.New(problem.InvalidInput, "scopes")
	}
	var variant string
	if req.Body != nil && req.Body.Variant != nil {
		variant = *req.Body.Variant
	}
	slot := brokerlocal.SlotDefault
	if req.Body != nil && req.Body.Slot != nil && *req.Body.Slot != "" {
		slot = *req.Body.Slot
		if !validSlot(slot) {
			return nil, kelso.New(problem.InvalidInput, "slot")
		}
		if slots := a.credentialSlots(c); slots != nil && !slices.Contains(slots, slot) {
			return nil, kelso.New(problem.InvalidInput, "slot: not a slot of the "+c.Connector+" connector, whose slots are "+
				strings.Join(slots, ", "))
		}
	}
	if c.Status != "active" {
		return nil, kelso.New(problem.Conflict, "the connection is not active")
	}
	b, err := a.holder(ctx, c)
	if err != nil {
		return nil, err
	}
	if err := a.managedHere(core.BrokerID(b.ID), c, slot); err != nil {
		return nil, err
	}
	who, err := actorOf(p)
	if err != nil {
		return nil, err
	}
	r, ex, err := a.credential(ctx, who, core.BrokerID(b.ID), c.ID,
		grant.Action{K: grant.ActionCredential, Op: "oauth.begin", Slot: slot},
		&brokerv1.CredentialAction{Op: "oauth.begin", Slot: slot, Scopes: scopes, Variant: variant})
	ran := variant
	if v := r.GetVariant(); len(v) <= 64 && variantID.MatchString(v) {
		ran = v
	}
	// Which variant began matters for audit: a user-token flow acts as a person and reads their direct messages.
	a.auditCredentialWith(ctx, p.ID, c, "connection.oauth_begun", slot, ex, err,
		map[string]any{"variant": ran, "scopes": scopes})
	if err != nil {
		if kinds := a.unknownKind(c, slot); ex.refusal == grant.RefusalRequestMismatch && variant == "" && len(scopes) == 0 && len(kinds) > 1 {
			return nil, kelso.New(problem.InvalidInput, "variant: which kind of sign-in this connection has now isn't known; name the one "+
				"to sign in with: "+strings.Join(kinds, ", "))
		}
		var ke *kelso.Error
		if reason := a.hostApp(ctx, c.WorkspaceID, slot, ex.refusal); reason != ex.refusal && errors.As(err, &ke) {
			told := *ke
			told.Refusal, told.Detail = reason, core.HostAppText
			return nil, &told
		}
		return nil, err
	}
	state := r.GetState()
	if brk, con, ok := splitState(state); !ok || brk != b.ID || con != c.ID || r.GetAuthorizeUrl() == "" {
		return nil, kelso.New(problem.UnknownOutcome, "the broker returned an unusable OAuth state")
	}
	checked := a.checkedScopes(c, slot, scopes, r.GetScopes())
	now := a.cfg.Clock.Now()
	exp := now.Add(OAuthStateTTL)
	flow := newFlowID()
	// The flow's row is what getConnectionOAuthFlow reads and any instance's callback finishes, by the state's hash.
	sh := sha256.Sum256([]byte(state))
	if err := a.tx(ctx, func(q *store.Queries) error {
		if _, err := q.OAuthFlowSweep(ctx, string(a.cfg.Workspace), now.Add(-OAuthStateTTL)); err != nil {
			return err
		}
		live, err := q.OAuthFlowLive(ctx, string(a.cfg.Workspace), now)
		if err != nil {
			return err
		}
		if live >= maxOAuthStates {
			return kelso.New(problem.RateLimited, "too many OAuth flows in progress")
		}
		scopes := checked
		if scopes == nil {
			scopes = []string{}
		}
		return q.OAuthFlowBegin(ctx, store.OAuthFlowBeginParams{WorkspaceID: string(a.cfg.Workspace), FlowID: flow, PrincipalID: string(p.ID),
			ConnectionID: c.ID, StateHash: sh[:], Scopes: scopes, ExpiresAt: exp, Now: now})
	}); err != nil {
		return nil, err
	}
	if err := a.oauth.put(state, oauthFlow{who: who, brk: core.BrokerID(b.ID), con: c.ID, slot: slot,
		scopes: slices.Clone(checked), exp: exp}, now); err != nil {
		return nil, err
	}
	out := gen.BeginConnectionOAuth200JSONResponse{AuthorizeUrl: r.GetAuthorizeUrl(), Broker: b.ID, Flow: &flow, ExpiresAt: &exp}
	if s := r.GetClientId(); s != "" {
		out.ClientId = ptr(s)
	}
	if ran != "" {
		out.Variant = ptr(ran)
	}
	// The scopes kept are the default slot's.
	if _, again := a.signedIn(c, slot); again && slot == brokerlocal.SlotDefault && missingScopes(r.GetScopes(), c.CredentialScopes) {
		out.AsksMore = ptr(true)
	}
	return out, nil
}

// variantID is the form of a manifest's variant id: a broker's other text isn't passed on.
var variantID = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// signedIn returns the connection's own sign-in in slot as its broker reports it, and whether there is one.
func (a *Admin) signedIn(c store.Connection, slot string) (tunnelhub.CredentialSlot, bool) {
	if c.BrokerID == nil {
		return tunnelhub.CredentialSlot{}, false
	}
	m, _ := a.cfg.Hub.Management(a.cfg.Workspace, core.BrokerID(*c.BrokerID))
	for _, s := range m.Credentials[c.ID] {
		if s.Slot == slot && s.Kind == "oauth2" {
			return s, true
		}
	}
	return tunnelhub.CredentialSlot{}, false
}

// unknownKind returns the connector's OAuth variants when slot holds a sign-in whose own the broker doesn't know.
func (a *Admin) unknownKind(c store.Connection, slot string) []string {
	s, ok := a.signedIn(c, slot)
	m, known := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor))
	if !ok || !known || s.Variant != "" || slot == m.MCPTokenSlot() {
		return nil
	}
	return m.OAuthKinds()
}

// checkedScopes are the scopes a sign-in's grant is checked against for scopes_missing: those the broker asked for
// (the connector's, from its manifest), except for an MCP server's own sign-in, which asks for every scope the server
// lists when the caller names none. A server lists scopes its consent may not grant (one per product, of which the
// account has some), so only the scopes the caller named are checked there.
func (a *Admin) checkedScopes(c store.Connection, slot string, requested, asked []string) []string {
	if m, ok := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor)); ok && slot == m.MCPTokenSlot() {
		return requested
	}
	return asked
}

// splitState reads "<brk>.<con>.<random>".
func splitState(s string) (string, string, bool) {
	parts := strings.Split(s, ".")
	if len(s) > 512 || len(parts) != 3 || parts[2] == "" || ids.Check(ids.PrefixBroker, parts[0]) != nil ||
		ids.Check(ids.PrefixConnection, parts[1]) != nil {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// OAuthStateBegun reports whether state is one BeginConnectionOAuth handed out, on any instance, that still waits for
// its callback. It spends nothing.
func (a *Admin) OAuthStateBegun(ctx context.Context, state string) bool {
	brk, _, ok := splitState(state)
	if !ok {
		return false
	}
	scoped, err := a.oauthWorkspace(ctx, brk)
	if err != nil {
		return false
	}
	if scoped != a {
		return scoped.OAuthStateBegun(ctx, state)
	}
	sh := sha256.Sum256([]byte(state))
	begun := false
	err = a.tx(ctx, func(q *store.Queries) (err error) {
		begun, err = q.OAuthFlowBegun(ctx, string(a.cfg.Workspace), sh[:], a.cfg.Clock.Now())
		return err
	})
	return err == nil && begun
}

// OauthCallback is the provider's redirect (public): the state names the broker and the connection, and must be
// one this gateway began and not used yet. The code goes to the broker in an oauth.complete grant bound to the
// state (sh = SHA-256(state)); only the broker, with the verifier and the app secret, can exchange it.
//
// A state this instance didn't hand out (a flow the local operator began at the broker, or one begun before a
// restart) can only be judged by the broker it names. The request is unauthenticated and broker and connection ids
// are not secret, so that path refuses everything it can before the broker with the one answer
// oauth_state_unknown (no oracle on connection or broker state), and writes an audit entry only when the broker
// accepted the state: a forged state costs no entry in the append-only log. The HTTP layer rate-limits the route.
func (a *Admin) OauthCallback(ctx context.Context, req gen.OauthCallbackRequestObject) (gen.OauthCallbackResponseObject, error) {
	state := req.Params.State
	brk, con, ok := splitState(state)
	if !ok {
		return nil, kelso.New(problem.OAuthStateUnknown, "")
	}
	scoped, err := a.oauthWorkspace(ctx, brk)
	if err != nil {
		return nil, internal(err)
	}
	if scoped != a {
		return scoped.OauthCallback(ctx, req)
	}
	// A staged flow belongs to the connect page, which asks for its cookie (httpapi), never to an ordinary oauth.complete.
	if staged, e := a.connectSession(ctx, brk, con); e != nil || staged != "" {
		return nil, kelso.New(problem.OAuthStateUnknown, "")
	}
	code := ""
	if req.Params.Code != nil {
		code = *req.Params.Code
	}
	// RFC 9207: the issuer the authorization server says answered; the broker compares it with the one it signed in
	// with. Too long to be an issuer: passed as one that can't match.
	iss := ""
	if req.Params.Iss != nil {
		iss = *req.Params.Iss
		if len(iss) > 2048 {
			iss = "invalid"
		}
	}
	sh := sha256.Sum256([]byte(state))
	// done records how the flow ended in its row, for getConnectionOAuthFlow (the CLI's sign-in, the admin's record):
	// found by the state's hash, so it is the flow's whichever instance began it, and only a holder of the state can
	// finish it.
	done := func(result, reason string) { a.finishFlow(ctx, sh[:], con, result, reason, "", false) }
	f, began := a.oauth.take(state, a.cfg.Clock.Now())
	signedIn := f.who.id // empty when nobody knows who began it
	if !began {
		if req.Params.Error != nil {
			// Nothing to route: the provider says consent was refused, and the broker's state expires by itself. The
			// connection is not named: this instance didn't hand the state out. Its row, when another instance began
			// it, still learns why, provisionally: nothing here checked the state (anyone who saw it can send an
			// error), so a checked outcome that arrives later (the real answer, at the instance that began the
			// flow or through the broker) replaces it.
			reason := httpapi.ProviderErrorReason(*req.Params.Error)
			a.finishFlow(ctx, sh[:], con, httpapi.OAuthDenied, reason, "", true)
			return httpapi.OAuthDone("", httpapi.OAuthDenied, reason), nil
		}
		if code == "" || len(code) > maxOAuthCodeLen {
			return nil, kelso.New(problem.OAuthStateUnknown, "")
		}
		var err error
		if f, err = a.brokerFlow(ctx, brk, con, stateSlot(state)); err != nil {
			return nil, err
		}
		// Begun by another instance (or before a restart): its row has the scopes asked for, for scopes_missing, and who began it.
		f.scopes, signedIn = a.flowBegun(ctx, sh[:], con)
	}
	if string(f.brk) != brk || f.con != con {
		return nil, kelso.New(problem.OAuthStateUnknown, "")
	}
	if req.Params.Error != nil {
		reason := httpapi.ProviderErrorReason(*req.Params.Error)
		done(httpapi.OAuthDenied, reason)
		return httpapi.OAuthDone(con, httpapi.OAuthDenied, reason), nil
	}
	if code == "" || len(code) > maxOAuthCodeLen {
		done(httpapi.OAuthError, string(problem.InvalidInput))
		return nil, kelso.New(problem.InvalidInput, "code")
	}
	var before store.Connection // empty when it can't be read: recordAccount then waits for the broker's report
	_ = a.tx(ctx, func(q *store.Queries) (err error) {
		before, err = a.connection(ctx, q, f.con, false)
		return err
	})
	r, ex, err := a.credential(ctx, f.who, f.brk, f.con,
		grant.Action{K: grant.ActionCredential, Op: "oauth.complete", Slot: f.slot, SH: sh[:]},
		&brokerv1.CredentialAction{Op: "oauth.complete", Slot: f.slot, OauthState: state, OauthCode: code, OauthIss: iss})
	// An anonymous caller's refusals are not logged (the log is append-only); the broker's refusal receipts for them
	// executed nothing, and reconciliation counts them apart from its findings. A refusal the broker can only make
	// after it took the state (refusedAfterState) is no longer anonymous: the caller held a state the broker issued.
	// For a state this instance began, every refusal of the broker's is the result page's to explain: the caller
	// held a state the gateway handed out.
	accepted := refusedAfterState(err)
	if began && accepted == "" {
		accepted = brokerRefusal(err)
	}
	if began || err == nil || accepted != "" {
		var c store.Connection
		if terr := a.recordRan(ctx, func(ctx context.Context, q *store.Queries) (err error) { // read as the entry is written
			c, err = a.connection(ctx, q, f.con, false)
			return err
		}); terr == nil {
			a.auditCredential(ctx, f.who.id, c, "connection.oauth_completed", f.slot, ex, err)
		}
	}
	if err != nil {
		if accepted != "" {
			// The page explains the refusal from its code; account_pinned_elsewhere also names the host command.
			// Which host the broker couldn't reach is for who began the sign-in, so it is in the row and not in the address.
			unreached := ""
			if accepted == grant.RefusalEndpointUnreachable {
				unreached = ex.detail
			}
			accepted = a.hostApp(ctx, string(a.cfg.Workspace), f.slot, accepted)
			a.finishFlow(ctx, sh[:], con, httpapi.OAuthRefused, accepted, unreached, false)
			return httpapi.OAuthDone(con, httpapi.OAuthRefused, accepted), nil
		}
		if !began {
			return nil, kelso.New(problem.OAuthStateUnknown, "")
		}
		done(httpapi.OAuthError, string(kelso.CodeOf(err)))
		return nil, err
	}
	a.recordSignIn(ctx, f.who.id, f.con, before, f.slot, ex.run, r)
	a.recordCredential(ctx, f.con, f.slot, credentialOAuth, signedIn, ex.run, r)
	a.forgetSlotCheck(f.con, f.slot)
	if missingScopes(f.scopes, brokerlocal.ScopesOf(r.GetScopes(), r.GetNoScopes())) {
		done(httpapi.OAuthConnected, httpapi.ReasonScopesMissing)
		return httpapi.OAuthDone(con, httpapi.OAuthConnected, httpapi.ReasonScopesMissing), nil
	}
	done(httpapi.OAuthConnected, "")
	return httpapi.OAuthDone(con, httpapi.OAuthConnected, ""), nil
}

// refusedAfterState lists the refusals the broker makes for the gateway's oauth.complete (default slot, a code the
// gateway checked, a grant bound to the state) only after it took the state (the broker's oauth.Complete: the code,
// the variant, the OAuth app, the code exchange, the token's scopes, the identity probe, the account pin). They tell
// the browser nothing about a state it didn't hold, so the result page names them instead of "unknown state" (the
// web admin's oauth-done page has their text). Left out are the refusals the broker's checks before oauth.Complete
// can also make (connection_unknown, store_unavailable, ceiling_denied, rate_limited, route_mismatch): for a state
// this instance didn't begin they would answer on the connection and the broker without the state.
var refusedAfterStateCodes = map[string]bool{
	grant.RefusalAccountPinnedElsewhere: true,
	grant.RefusalAccountMismatch:        true,
	grant.RefusalAccountProbeFailed:     true,
	grant.RefusalUpstreamError:          true,
	grant.RefusalEndpointUnreachable:    true,
	grant.RefusalFenceViolation:         true,
	grant.RefusalOAuthClientRejected:    true,
	grant.RefusalOAuthRedirectMismatch:  true,
	grant.RefusalOAuthCodeRejected:      true,
	grant.RefusalRequestMismatch:        true,
	grant.RefusalChangeRequired:         true,
	grant.RefusalCredentialMoved:        true,
	grant.RefusalLocalOnly:              true,
}

// missingScopes reports whether the service granted fewer scopes than the sign-in asked for: some requested scope
// (each entry split on spaces and commas, as the broker splits a token answer's) is absent from what the broker
// stored. Identity scopes aren't looked for (manifest.IdentityScope). Nothing is missing when requested is empty (a flow this instance didn't begin) or granted is nil (not known).
func missingScopes(requested, granted []string) bool {
	if len(requested) == 0 || granted == nil {
		return false
	}
	split := func(list []string) map[string]bool {
		out := map[string]bool{}
		for _, e := range list {
			for f := range strings.FieldsFuncSeq(e, func(r rune) bool { return r == ' ' || r == ',' }) {
				out[f] = true
			}
		}
		return out
	}
	have := split(granted)
	for s := range split(requested) {
		if !have[s] && !manifest.IdentityScope(s) {
			return true
		}
	}
	return false
}

// hostApp is the reason that a refused sign-in is told with. In a workspace that an app manages, whatever is wrong with the OAuth
// app is for the host of its broker pool, and the broker's own code would send people to enter an app that they can't. An MCP
// server's sign-in has a client of its own.
func (a *Admin) hostApp(ctx context.Context, wsp, slot, refusal string) string {
	switch refusal {
	case grant.RefusalOAuthClientRejected, grant.RefusalChangeRequired, grant.RefusalCredentialMoved:
		if slot != brokerlocal.SlotMCP && a.managed(ctx, wsp) {
			return httpapi.ReasonHostApp
		}
	}
	return refusal
}

// refusedAfterState returns the broker's refusal code when err is one of refusedAfterStateCodes, else "".
func refusedAfterState(err error) string {
	if code := brokerRefusal(err); refusedAfterStateCodes[code] {
		return code
	}
	return ""
}

// brokerRefusal returns the broker's refusal code when err is a broker refusal, else "".
func brokerRefusal(err error) string {
	var ke *kelso.Error
	if errors.As(err, &ke) && ke.Code == problem.BrokerRefused {
		return ke.Refusal
	}
	return ""
}

// brokerFlow is the flow for a callback whose state this instance didn't hand out: the connection must exist and be
// held by the broker the state names, and that broker must be active. Every refusal is oauth_state_unknown: the
// caller is anonymous, and which of these failed is not theirs to learn.
func (a *Admin) brokerFlow(ctx context.Context, brk, con, slot string) (oauthFlow, error) {
	unknown := kelso.New(problem.OAuthStateUnknown, "")
	var c store.Connection
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		c, err = a.connection(ctx, q, con, false)
		return err
	}); err != nil {
		if kelso.CodeOf(err) == problem.NotFound {
			return oauthFlow{}, unknown
		}
		return oauthFlow{}, err
	}
	if c.BrokerID == nil || *c.BrokerID != brk || c.ID != con {
		return oauthFlow{}, unknown
	}
	// An anonymous callback may reserve only a slot this connection really uses. A refused state must not
	// leave an invented slot in the store's durable room for destruction orders.
	if !slices.Contains(a.credentialSlots(c), slot) || !recordHasSlot(c, slot) {
		return oauthFlow{}, unknown
	}
	if _, err := a.holder(ctx, c); err != nil {
		if code := kelso.CodeOf(err); code == problem.Conflict || code == problem.NotFound || code == problem.BrokerUnavailable {
			return oauthFlow{}, unknown
		}
		return oauthFlow{}, err
	}
	return oauthFlow{who: actor{chain: []string{brk}, id: core.PrincipalID(brk)}, brk: core.BrokerID(brk), con: con,
		slot: slot}, nil
}

// stateSlot is the slot a state names ("<brk>.<con>.<slot>~<random>": a sign-in to another slot than the default,
// such as a vendor MCP server's own), or the default slot.
func stateSlot(state string) string {
	parts := strings.Split(state, ".")
	if len(parts) == 3 {
		if slot, _, ok := strings.Cut(parts[2], "~"); ok && validSlot(slot) {
			return slot
		}
	}
	return brokerlocal.SlotDefault
}

// oauthFlow is an OAuth flow the gateway began.
type oauthFlow struct {
	who       actor
	brk       core.BrokerID
	con, slot string
	scopes    []string // what the broker asked the service for (oauth.begin's answer)
	exp       time.Time
}

// oauthStates holds the flows this instance began, single use, until they expire. How a flow ended is not kept
// here but in its oauth_flows row, which every instance reads and writes.
type oauthStates struct {
	mu sync.Mutex
	m  map[string]oauthFlow
}

func newOAuthStates() *oauthStates { return &oauthStates{m: map[string]oauthFlow{}} }

// newFlowID is a flow's id: "oaf_" and 128 random bits. It is not the state, which only the browser and the broker
// see; knowing it gives nothing but the outcome, and only to the principal that began the flow.
func newFlowID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "oaf_" + base64.RawURLEncoding.EncodeToString(b)
}

func (s *oauthStates) put(state string, f oauthFlow, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.m {
		if !now.Before(v.exp) {
			delete(s.m, k)
		}
	}
	if len(s.m) >= maxOAuthStates {
		return kelso.New(problem.RateLimited, "too many OAuth flows in progress")
	}
	s.m[state] = f
	return nil
}

// finishFlow records how the flow whose state hashes to sh ended, once, in its row; a provisional outcome (an
// unchecked denial) until a checked one replaces it. A state no instance of this gateway began has no row and
// records nothing. A failure is logged: the browser's answer doesn't depend on it.
func (a *Admin) finishFlow(ctx context.Context, sh []byte, con, result, reason, detail string, provisional bool) {
	var r, d *string
	if reason != "" {
		r = &reason
	}
	if detail != "" {
		d = &detail
	}
	ctx, cancel := audit.Outlive(ctx) // the CLI may wait for it when the browser has gone
	defer cancel()
	if err := a.tx(ctx, func(q *store.Queries) error {
		_, err := q.OAuthFlowFinish(ctx, store.OAuthFlowFinishParams{WorkspaceID: string(a.cfg.Workspace), StateHash: sh, ConnectionID: con,
			Result: result, Reason: r, Detail: d, Now: a.cfg.Clock.Now(), Provisional: provisional})
		return err
	}); err != nil {
		a.cfg.Log.Error("record the OAuth flow's outcome", "connection", con, "code", string(kelso.CodeOf(err)))
	}
}

// flowBegun returns the scopes asked for by the flow whose state hashes to sh, and who began it; nothing without its row.
func (a *Admin) flowBegun(ctx context.Context, sh []byte, con string) (scopes []string, by core.PrincipalID) {
	_ = a.tx(ctx, func(q *store.Queries) error {
		f, err := q.OAuthFlowByState(ctx, string(a.cfg.Workspace), sh, con)
		if err == nil {
			scopes, by = f.Scopes, core.PrincipalID(f.PrincipalID)
		}
		return nil
	})
	return scopes, by
}

// SweepOAuthFlows deletes the flows whose outcome was kept OAuthStateTTL after their state expired (the periodic
// sweep; beginning a flow sweeps too).
func (a *Admin) SweepOAuthFlows(ctx context.Context, wsp core.WorkspaceID) (int64, error) {
	var n int64
	err := a.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
		n, err = q.OAuthFlowSweep(ctx, string(wsp), a.cfg.Clock.Now().Add(-OAuthStateTTL))
		return err
	})
	return n, err
}

// GetConnectionOAuthFlow reports how a sign-in the caller began ended (06 OAuth apps: Errors the setup wizard
// explains), for a client that doesn't see the browser's answer: the CLI, and the admin's record. Anyone else's
// flow, an unknown one, and one of another connection are not_found alike.
func (a *Admin) GetConnectionOAuthFlow(ctx context.Context, req gen.GetConnectionOAuthFlowRequestObject) (gen.GetConnectionOAuthFlowResponseObject, error) {
	p, c, err := a.visibleConnection(ctx, req.Connection)
	if err != nil {
		return nil, err
	}
	var f store.OauthFlow
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		f, err = q.OAuthFlowGet(ctx, string(a.cfg.Workspace), req.Flow, string(p.ID), c.ID)
		return err
	}); err != nil {
		if store.IsNotFound(err) {
			return nil, kelso.New(problem.NotFound, "no such sign-in")
		}
		return nil, err
	}
	out := gen.GetConnectionOAuthFlow200JSONResponse{Flow: f.FlowID, Connection: c.ID, ExpiresAt: f.ExpiresAt, Status: "pending"}
	switch {
	case f.Result != nil:
		out.Status, out.Result, out.Reason, out.Detail, out.DoneAt = "done", f.Result, f.Reason, f.Detail, f.DoneAt
	case !a.cfg.Clock.Now().Before(f.ExpiresAt):
		out.Status = "expired"
	}
	return out, nil
}

func (s *oauthStates) take(state string, now time.Time) (oauthFlow, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.m[state]
	delete(s.m, state)
	return f, ok && now.Before(f.exp)
}

// oauthWorkspace creates a fresh scoped adapter: its caches and locks never mix workspaces. Durable flow state is shared.
func (a *Admin) oauthWorkspace(ctx context.Context, broker string) (*Admin, error) {
	if a.cfg.OAuthWorkspace == nil {
		return a, nil
	}
	wsp, err := a.cfg.OAuthWorkspace(ctx, core.BrokerID(broker))
	if err != nil {
		return nil, err
	}
	if wsp == "" || wsp == a.cfg.Workspace {
		return a, nil
	}
	cfg := a.cfg
	cfg.Workspace = wsp
	return New(cfg)
}
