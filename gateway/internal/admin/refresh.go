package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// Connector updates (09 Connector updates). A connection keeps the fence and credential slots resolved when it was
// created; a newer minor of its connector may add fence entries (a new API root: Google Drive, Confluence on a Jira
// site, GitLab's GraphQL) and OAuth scopes. Refreshing moves an existing connection to the connector's current
// defaults in place: its id, label, account pin, credentials, ceiling and policy stay, so agents and rules naming
// connector@label keep working. Removing and creating it again would change the label, which stays reserved to the
// removed connection, and leave the account pinned to the disabled record at the broker. New OAuth scopes need no
// change here: a sign-in asks for the connector's current scopes, so the owner signs in again after the refresh.

// refreshPlan is a connection's refresh: the record the broker holds and the record the refresh proposes.
type refreshPlan struct {
	c         store.Connection
	m         *manifest.Manifest
	prev      brokerlocal.ConnectionRecord
	next      brokerlocal.ConnectionRecord
	obj       []byte // dCBOR next
	confirm   bool   // the holding broker is in confirmed mode
	upToDate  bool
	added     []string            // URLs some slot's credential is newly sent to
	removed   []string            // URLs some slot's credential is no longer sent to
	slotAdded map[string][]string // per slot, the URLs its credential is newly sent to
	slotGone  map[string][]string // per slot, the URLs its credential is no longer sent to
	servers   map[string][]string // per slot that stays, the servers it didn't have: a pasted credential isn't used there
	slotsNew  []string
	slotsGone []string
	scopes    []string
	signInNew bool
	digest    string // binds a step-up to this plan (digest)
}

// refreshRoute is the refresh's route, as a step-up names it.
const refreshRoute = "/v1/admin/connections/{connection}/refresh"

// planRefresh builds the refresh of connection c from the broker's record and the gateway's manifest of its
// connector and major.
func (a *Admin) planRefresh(c store.Connection) (refreshPlan, error) {
	switch c.Status {
	case "active", "disabled":
	default:
		return refreshPlan{}, kelso.New(problem.Conflict, "only an active or disabled connection is refreshed")
	}
	prev, err := current(c)
	if err != nil {
		return refreshPlan{}, err
	}
	major := int(c.ConnectorMajor)
	m, _, err := a.manifest(c.Connector, &major)
	if err != nil {
		return refreshPlan{}, err
	}
	fence, err := manifest.ResolveFence(*m, prev.Config)
	if err != nil {
		return refreshPlan{}, kelso.New(problem.Conflict, "the connection's config doesn't fill the connector's current fence")
	}
	next := prev
	next.Fence, next.Slots = fence, manifest.Slots(*m)
	if err := brokerlocal.ValidateRecord(next); err != nil {
		return refreshPlan{}, internal(err)
	}
	obj, err := brokerlocal.Marshal(next)
	if err != nil {
		return refreshPlan{}, internal(err)
	}
	pl := refreshPlan{c: c, m: m, prev: prev, next: next, obj: obj,
		confirm:  a.mode(core.BrokerID(*c.BrokerID)) == brokerlocal.ModeConfirmed,
		slotsNew: minus(next.Slots, prev.Slots), slotsGone: minus(prev.Slots, next.Slots)}
	// The fence is per credential slot: a URL that one slot's credential already reached is still a widening for
	// another slot's credential, so the diff is taken slot by slot.
	pl.slotAdded, pl.added = fenceDiff(next.Fence, prev.Fence)
	pl.slotGone, pl.removed = fenceDiff(prev.Fence, next.Fence)
	files := manifest.InjectHosts(*m, prev.Config) // of both: they follow from the major and the config, which stay
	pl.servers = map[string][]string{}
	for _, slot := range minus(next.Slots, pl.slotsNew) {
		if s := next.ServersBeyond(slot, files, prev.Servers(slot, files)); len(s) > 0 {
			pl.servers[slot] = s
		}
	}
	// Up to date: the record already has the current defaults, and the connection was made under the current
	// version or under one kelso didn't record (a connection older than the version column): its record is what
	// matters, and a refresh would only note the version.
	pl.upToDate = len(pl.added) == 0 && len(pl.removed) == 0 && len(pl.slotsNew) == 0 && len(pl.slotsGone) == 0 &&
		(c.ConnectorVersion == "" || c.ConnectorVersion == m.Version)
	// What signing in again asks for: the scopes of the kind the connection has, which it keeps, else of the first.
	present, _ := a.signedIn(c, brokerlocal.SlotDefault)
	for _, v := range offeredVariants(m, prev.Config) {
		if v.OAuth != nil && len(v.OAuth.Scopes) > 0 && (pl.scopes == nil || v.ID == present.Variant) {
			pl.scopes = manifest.RequestedScopes(v.OAuth.Scopes)
		}
	}
	// A known earlier version may have asked for fewer scopes; an unrecorded one under the current record is taken
	// as current (up to date), since nothing says its scopes differ.
	pl.signInNew = len(pl.scopes) > 0 && !pl.upToDate && c.ConnectorVersion != m.Version
	d, err := json.Marshal(struct {
		Kind       string   `json:"kind"`
		Connection string   `json:"connection"`
		Prev       []byte   `json:"prev"`
		Next       []byte   `json:"next"`
		From       string   `json:"from"`
		To         string   `json:"to"`
		Scopes     []string `json:"scopes"`
	}{"kelso.connection-refresh-plan.v1", c.ID, c.Record, obj, c.ConnectorVersion, m.Version, pl.scopes})
	if err != nil {
		return refreshPlan{}, internal(err)
	}
	sum := sha256.Sum256(d)
	pl.digest = base64.RawURLEncoding.EncodeToString(sum[:])
	return pl, nil
}

// fenceDiff lists, per slot of a, the fence URLs b's same slot lacks, and all of them together, sorted.
func fenceDiff(a, b map[string][]brokerlocal.FenceEntry) (map[string][]string, []string) {
	per, all := map[string][]string{}, []string{}
	for slot, es := range a {
		d := minus(fenceURLs(map[string][]brokerlocal.FenceEntry{slot: es}),
			fenceURLs(map[string][]brokerlocal.FenceEntry{slot: b[slot]}))
		if len(d) > 0 {
			per[slot] = d
			all = append(all, d...)
		}
	}
	return per, minus(all, nil)
}

// bound refuses a request for another plan than this one: plan is the digest the caller showed (view's plan).
func (pl refreshPlan) bound(plan *string) error {
	if plan == nil || *plan == "" {
		return kelso.New(problem.InvalidInput, "plan: the digest of the refresh shown (GET /v1/admin/connections/"+
			pl.c.ID+"/refresh)")
	}
	if subtle.ConstantTimeCompare([]byte(*plan), []byte(pl.digest)) != 1 {
		return kelso.New(problem.Conflict, "the refresh of this connection changed since it was shown; review it again")
	}
	return nil
}

// statement is what a passkey signs for this plan, beyond the step-up's summary: every change the refresh makes, from
// the same diff the plan shows: the version, each URL a credential slot's credential is newly sent to or no longer sent
// to, each slot added or dropped, a pasted credential the refresh ends the use of, and the scopes a new sign-in asks
// for.
func (pl refreshPlan) statement() []string {
	from := "a version kelso didn't record"
	if pl.c.ConnectorVersion != "" {
		from = pl.c.ConnectorVersion
	}
	out := []string{"Connector " + pl.c.Connector + ": " + from + " → " + pl.m.Version}
	if pl.upToDate {
		return append(out, "The fence and credential slots are already "+pl.c.Connector+" "+pl.m.Version+
			"'s: the refresh changes nothing at the broker and records the version")
	}
	for _, slot := range pl.slotsNew {
		out = append(out, "+ new credential slot "+strconv.Quote(slot))
	}
	for _, slot := range pl.slotsGone {
		out = append(out, "- credential slot "+strconv.Quote(slot)+" is dropped")
	}
	for _, slot := range sortedKeys(pl.slotAdded) {
		for _, u := range pl.slotAdded[slot] {
			out = append(out, "+ the credential in slot "+strconv.Quote(slot)+" is now also sent to "+u)
		}
	}
	for _, slot := range sortedKeys(pl.servers) {
		out = append(out, "! a token or app secret pasted into slot "+strconv.Quote(slot)+" stops working and must be entered again: "+
			strings.Join(pl.servers[slot], ", ")+" is new to it")
	}
	for _, slot := range sortedKeys(pl.slotGone) {
		for _, u := range pl.slotGone[slot] {
			out = append(out, "- the credential in slot "+strconv.Quote(slot)+" is no longer sent to "+u)
		}
	}
	if len(pl.slotAdded) == 0 && len(pl.slotGone) == 0 && len(pl.slotsNew) == 0 && len(pl.slotsGone) == 0 {
		out = append(out, "Records the version only: the fence and credential slots are already "+pl.c.Connector+" "+
			pl.m.Version+"'s")
	}
	if pl.signInNew {
		q := make([]string, len(pl.scopes))
		for i, sc := range pl.scopes {
			q[i] = strconv.Quote(sc)
		}
		out = append(out, "+ an OAuth sign-in afterwards asks for the scopes "+strings.Join(q, ", "))
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// RefreshStepUpDetails is what a passkey signs, beyond the summary, for a refresh with a step-up: the changes of the
// plan the request's body names, which must be the gateway's plan now. Any other route gets none. The caller must be
// one who may refresh the connection, as the route itself requires.
func (a *Admin) RefreshStepUpDetails(ctx context.Context, p core.Principal, req core.StepUpRequest) ([]string, error) {
	if req.Method != "POST" || req.Route != refreshRoute {
		return nil, nil
	}
	var b struct {
		Plan *string `json:"plan"`
	}
	if len(req.Body) > 0 && json.Unmarshal(req.Body, &b) != nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	_, c, err := a.refreshable(core.WithPrincipal(ctx, p), req.Params["connection"])
	if err != nil {
		return nil, err
	}
	pl, err := a.planRefresh(a.toChange(c))
	if err != nil {
		return nil, err
	}
	if err := pl.bound(b.Plan); err != nil {
		return nil, err
	}
	return pl.statement(), nil
}

// minus lists the members of a that b lacks, sorted.
func minus(a, b []string) []string {
	out := []string{}
	for _, x := range a {
		if !slices.Contains(b, x) && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	slices.Sort(out)
	return out
}

func (pl refreshPlan) view() gen.ConnectionRefreshPlan {
	out := gen.ConnectionRefreshPlan{Connection: pl.c.ID, Label: pl.c.Label, Connector: pl.c.Connector,
		ToVersion: pl.m.Version, Fence: fenceURLs(pl.next.Fence), Added: pl.added, Removed: pl.removed,
		SlotsAdded: pl.slotsNew, SlotsRemoved: pl.slotsGone, UpToDate: pl.upToDate, Confirmation: pl.confirm,
		SignInAgain: pl.signInNew, Plan: pl.digest}
	if pl.c.ConnectorVersion != "" {
		out.FromVersion = ptr(pl.c.ConnectorVersion)
	}
	if len(pl.scopes) > 0 {
		out.Scopes = ptr(pl.scopes)
	}
	return out
}

// refreshable is the visible connection an owner may refresh.
func (a *Admin) refreshable(ctx context.Context, ref string) (core.Principal, store.Connection, error) {
	p, c, err := a.changeableConnection(ctx, ref)
	if err != nil {
		return p, c, err
	}
	if err := owner(p); err != nil {
		return p, c, kelso.New(problem.LevelRequired, "an owner refreshes a connection to its connector's defaults")
	}
	if c.BrokerID == nil {
		return p, c, kelso.New(problem.Conflict, "no broker holds this connection yet")
	}
	if a.mode(core.BrokerID(*c.BrokerID)) == brokerlocal.ModeLocal {
		return p, c, modeLocal("this broker's connections are changed on its host: kelso-broker connection upgrade --connection " +
			c.ID + " --major " + strconv.Itoa(int(c.ConnectorMajor)))
	}
	return p, c, nil
}

// GetConnectionRefresh answers what refreshing the connection would change; nothing is changed or sent.
func (a *Admin) GetConnectionRefresh(ctx context.Context, req gen.GetConnectionRefreshRequestObject) (gen.GetConnectionRefreshResponseObject, error) {
	_, c, err := a.visibleConnection(ctx, req.Connection)
	if err != nil {
		return nil, err
	}
	if c.BrokerID == nil {
		return nil, kelso.New(problem.Conflict, "no broker holds this connection yet")
	}
	pl, err := a.planRefresh(c)
	if err != nil {
		return nil, err
	}
	return gen.GetConnectionRefresh200JSONResponse(pl.view()), nil
}

// RefreshConnection proposes the connection's record with the fence and slots its connector's current version
// derives (a REFRESH change) to the broker that holds it, which derives them itself and refuses any other
// difference. The HTTP layer verified the step-up, unless the body carries an owner confirmation (a broker in
// confirmed mode), which is checked here as the request's step-up and again by the broker.
func (a *Admin) RefreshConnection(ctx context.Context, req gen.RefreshConnectionRequestObject) (gen.RefreshConnectionResponseObject, error) {
	p, c, err := a.refreshable(ctx, req.Connection)
	if err != nil {
		return nil, err
	}
	pl, err := a.planRefresh(a.toChange(c))
	if err != nil {
		return nil, err
	}
	var body gen.ConnectionRefresh
	if req.Body != nil {
		body = *req.Body
	}
	var cf confirmed
	switch {
	case body.Confirmation != nil:
		if !pl.confirm {
			return nil, kelso.New(problem.InvalidInput, "confirmation: this broker needs none; refresh with a step-up")
		}
		// The confirmation binds the exact record; a plan sent along must still be the one shown.
		if body.Plan != nil {
			if err := pl.bound(body.Plan); err != nil {
				return nil, err
			}
		}
		if cf, err = a.verifyProof(ctx, p, c.Label, *body.Confirmation, func(id string) ([]byte, error) {
			if id != c.ID {
				return nil, confirmationRefused("the statement is for another connection")
			}
			return pl.obj, nil
		}); err != nil {
			return nil, err
		}
		if cf.broker != *c.BrokerID {
			return nil, confirmationRefused("the statement names another broker than the one holding the connection")
		}
	case pl.confirm:
		return nil, &kelso.Error{Code: problem.InvalidInput, Refusal: brokerlocal.CodeConfirmationRequired,
			Detail: "the broker holding this connection asks for an owner confirmation: POST /v1/admin/connections/" + c.ID + "/refresh/confirmation"}
	default:
		// The step-up (verified by the HTTP layer) is bound to this body, so to the plan it names, whose changes
		// the step-up screen listed (RefreshStepUpDetails): apply that plan or none.
		if err := pl.bound(body.Plan); err != nil {
			return nil, err
		}
	}
	brk := core.BrokerID(*c.BrokerID)
	entry := map[string]any{"connection": c.ID, "label": c.Label,
		"connector": c.Connector, "from_version": c.ConnectorVersion, "to_version": pl.m.Version, "broker": *c.BrokerID,
		"fence_added": pl.added, "fence_removed": pl.removed, "slots_added": pl.slotsNew, "slots_removed": pl.slotsGone,
		"confirmed_with": cf.credential, "outcome": "ok"}
	var at core.RecordPlace
	if !pl.upToDate {
		out, err := a.cfg.Hub.Propose(ctx, a.cfg.Workspace, brk, &brokerv1.ChangeProposal{ChangeId: ids.New(ids.PrefixChange),
			Kind: brokerv1.ChangeProposal_REFRESH, ConnectionId: c.ID, Object: pl.obj, Statement: cf.statement,
			Evidence: cf.evidence})
		if err == nil {
			err = outcomeErr(out)
		}
		if err != nil {
			a.recordUnknown(ctx, "connection.refreshed", p.ID, entry, err)
			return nil, err
		}
		at = out.Place()
	}
	var row store.Connection
	err = a.finish(ctx, "connection.refreshed", p.ID, entry, func(ctx context.Context) error {
		return a.tx(ctx, func(q *store.Queries) (err error) {
			stored, err := routing.Applied(ctx, q, a.cfg.Workspace, brk, c.ID, pl.next, pl.obj, at, a.now())
			if err != nil {
				return internal(err)
			}
			if stored {
				if err := q.ConnectionSetConnectorVersion(ctx, pl.m.Version, a.now(), string(a.cfg.Workspace), c.ID); err != nil {
					return internal(err)
				}
			}
			if row, err = a.connection(ctx, q, c.ID, false); err != nil {
				return err
			}
			return a.audit(ctx, q, "connection.refreshed", p.ID, superseded(entry, !stored))
		})
	})
	if err != nil {
		return nil, err
	}
	a.changed(ctx, connStates(c.ID))
	return gen.RefreshConnection200JSONResponse(a.connectionView(row)), nil
}

// PrepareConnectionRefreshConfirmation builds the statement an owner confirms with a passkey to refresh a
// connection whose broker is in confirmed mode: the exact refreshed record, on the holding broker, under the
// connection's label. Nothing is stored: the refresh carries the statement back.
func (a *Admin) PrepareConnectionRefreshConfirmation(ctx context.Context, req gen.PrepareConnectionRefreshConfirmationRequestObject) (gen.PrepareConnectionRefreshConfirmationResponseObject, error) {
	p, c, err := a.refreshable(ctx, req.Connection)
	if err != nil {
		return nil, err
	}
	pl, err := a.planRefresh(a.toChange(c))
	if err != nil {
		return nil, err
	}
	if !pl.confirm {
		return nil, kelso.New(problem.InvalidInput, "this connection's broker needs no owner confirmation; refresh it with a step-up")
	}
	mine, err := a.approvers(ctx, p)
	if err != nil {
		return nil, err
	}
	brk := core.BrokerID(*c.BrokerID)
	if !connected(a.cfg.Hub, a.cfg.Workspace)[brk] {
		return nil, kelso.New(problem.BrokerUnavailable, "the broker holding the connection isn't connected")
	}
	pinned, _ := a.cfg.Hub.ApproverCreds(a.cfg.Workspace, brk)
	var allow [][]byte
	for _, ap := range mine.Approvers {
		if slices.ContainsFunc(pinned, func(c []byte) bool { return bytes.Equal(c, ap.Cred) }) {
			allow = append(allow, ap.Cred)
		}
	}
	if len(allow) == 0 {
		return nil, &kelso.Error{Code: problem.InvalidInput, Refusal: brokerlocal.CodeApproversUnpinned,
			Detail: "the broker holding the connection pins none of your passkeys: on its host, run kelso-broker approvers show, then kelso-broker approvers pin --expect <its digest>"}
	}
	out, err := a.statement(ctx, *c.BrokerID, c.Label, pl.next, pl.obj, allow)
	if err != nil {
		return nil, err
	}
	return gen.PrepareConnectionRefreshConfirmation200JSONResponse(out), nil
}
