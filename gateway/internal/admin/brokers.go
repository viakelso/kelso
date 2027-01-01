package admin

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/gatewayid"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

var (
	nameRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	labelKeyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
)

// MaxGroupLabels bounds a broker group's labels.
const MaxGroupLabels = 32

var b64 = base64.RawURLEncoding

// ListBrokerGroups lists the workspace's broker groups.
func (a *Admin) ListBrokerGroups(ctx context.Context, _ gen.ListBrokerGroupsRequestObject) (gen.ListBrokerGroupsResponseObject, error) {
	var out []gen.BrokerGroup
	err := a.tx(ctx, func(q *store.Queries) error {
		rows, err := q.BrokerGroupList(ctx, string(a.cfg.Workspace))
		for _, g := range rows {
			out = append(out, groupView(g))
		}
		return internal(err)
	})
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []gen.BrokerGroup{}
	}
	return gen.ListBrokerGroups200JSONResponse{Items: out, Complete: true}, nil
}

func groupView(g store.BrokerGroup) gen.BrokerGroup {
	return gen.BrokerGroup{Id: g.ID, Name: g.Name, Labels: ptr(labels(g.Labels)), AutoApprove: g.AutoApprove,
		RequiredAssurance: gen.BrokerGroupRequiredAssurance(g.RequiredAssurance)}
}

// CreateBrokerGroup creates a broker group. Brokers join it with its join tokens; new groups never auto-approve.
func (a *Admin) CreateBrokerGroup(ctx context.Context, req gen.CreateBrokerGroupRequestObject) (gen.CreateBrokerGroupResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil || !nameRe.MatchString(req.Body.Name) {
		return nil, kelso.New(problem.InvalidInput, "name: lower-case letters, digits and dashes, at most 63")
	}
	raw, err := groupLabels(req.Body.Labels)
	if err != nil {
		return nil, err
	}
	var out store.BrokerGroup
	err = a.tx(ctx, func(q *store.Queries) error {
		if rows, err := q.BrokerGroupGet(ctx, string(a.cfg.Workspace), req.Body.Name); err != nil {
			return internal(err)
		} else if len(rows) > 0 {
			return kelso.New(problem.Conflict, "a broker group with this name exists")
		}
		out, err = q.BrokerGroupInsert(ctx, store.BrokerGroupInsertParams{WorkspaceID: string(a.cfg.Workspace),
			ID: ids.New(ids.PrefixBrokerGroup), Name: req.Body.Name, Labels: raw, RequiredAssurance: "none", Now: a.now()})
		if err != nil {
			return internal(err)
		}
		return a.audit(ctx, q, "broker_group.created", p.ID, map[string]any{"broker_group": out.ID, "name": out.Name})
	})
	if err != nil {
		return nil, err
	}
	return gen.CreateBrokerGroup201JSONResponse(groupView(out)), nil
}

// groupLabels checks a group's labels and returns them as stored; nil is no labels.
func groupLabels(in *map[string]string) (json.RawMessage, error) {
	lbl := map[string]string{}
	if in != nil {
		lbl = *in
	}
	if len(lbl) > MaxGroupLabels {
		return nil, kelso.New(problem.InvalidInput, "labels: too many")
	}
	for k, v := range lbl {
		if !labelKeyRe.MatchString(k) || len(v) > 128 {
			return nil, kelso.New(problem.InvalidInput, "labels: invalid key or value")
		}
	}
	raw, err := json.Marshal(lbl)
	if err != nil {
		return nil, internal(err)
	}
	return raw, nil
}

// assuranceRank orders the assurance levels (06 Attestation).
var assuranceRank = map[string]int{"none": 0, "self-reported": 1, "platform-attested": 2}

// meetsAssurance reports whether a broker's assurance satisfies a group's requirement; an unknown level never does.
func meetsAssurance(have, required string) bool {
	h, ok1 := assuranceRank[have]
	r, ok2 := assuranceRank[required]
	return ok1 && ok2 && h >= r
}

// group returns a broker group by id or name, locked for update when lock is set.
func (a *Admin) group(ctx context.Context, q *store.Queries, ref string, lock bool) (store.BrokerGroup, error) {
	return groupOf(ctx, q, a.cfg.Workspace, ref, lock)
}

func groupOf(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, ref string, lock bool) (store.BrokerGroup, error) {
	get := q.BrokerGroupGet
	if lock {
		get = q.BrokerGroupGetForUpdate
	}
	rows, err := get(ctx, string(wsp), ref)
	if err != nil {
		return store.BrokerGroup{}, internal(err)
	}
	if len(rows) != 1 {
		return store.BrokerGroup{}, kelso.New(problem.NotFound, "broker group")
	}
	return rows[0], nil
}

// UpdateBrokerGroup changes a group's name, labels or required assurance (step-up, checked by the caller). Policy
// conditions read the group and its labels per call, so the change reaches the group's connections at once.
func (a *Admin) UpdateBrokerGroup(ctx context.Context, req gen.UpdateBrokerGroupRequestObject) (gen.UpdateBrokerGroupResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	b := req.Body
	if b.Name != nil && !nameRe.MatchString(*b.Name) {
		return nil, kelso.New(problem.InvalidInput, "name: lower-case letters, digits and dashes, at most 63")
	}
	var raw json.RawMessage
	if b.Labels != nil {
		if raw, err = groupLabels(b.Labels); err != nil {
			return nil, err
		}
	}
	var out store.BrokerGroup
	err = a.tx(ctx, func(q *store.Queries) error {
		g, err := a.group(ctx, q, req.Group, true)
		if err != nil {
			return err
		}
		next := store.BrokerGroupUpdateParams{Name: g.Name, Labels: g.Labels, RequiredAssurance: g.RequiredAssurance,
			WorkspaceID: string(a.cfg.Workspace), ID: g.ID}
		changes := map[string]any{}
		if b.Name != nil && *b.Name != g.Name {
			if rows, err := q.BrokerGroupGet(ctx, string(a.cfg.Workspace), *b.Name); err != nil {
				return internal(err)
			} else if len(rows) > 0 {
				return kelso.New(problem.Conflict, "a broker group with this name exists")
			}
			next.Name = *b.Name
			changes["name"] = map[string]string{"from": g.Name, "to": next.Name}
		}
		if raw != nil && !bytes.Equal(normalJSON(raw), normalJSON(g.Labels)) {
			next.Labels = raw
			changes["labels"] = map[string]any{"from": labels(g.Labels), "to": labels(raw)}
		}
		if b.RequiredAssurance != nil && string(*b.RequiredAssurance) != g.RequiredAssurance {
			want := string(*b.RequiredAssurance)
			// Pending brokers count too: approving one later must not bring an assurance below the group's in.
			bs, err := q.BrokerListLiveInGroup(ctx, string(a.cfg.Workspace), g.ID)
			if err != nil {
				return internal(err)
			}
			for _, x := range bs {
				if !meetsAssurance(x.Assurance, want) {
					return kelso.New(problem.Conflict, fmt.Sprintf("broker %s (%s) has assurance %s, below %s; move or revoke it first", x.ID, x.Status, x.Assurance, want))
				}
			}
			next.RequiredAssurance = want
			changes["required_assurance"] = map[string]string{"from": g.RequiredAssurance, "to": want}
		}
		if len(changes) == 0 {
			out = g
			return nil
		}
		if out, err = q.BrokerGroupUpdate(ctx, next); err != nil {
			if store.IsUniqueViolation(err) {
				return kelso.New(problem.Conflict, "a broker group with this name exists")
			}
			return internal(err)
		}
		changes["broker_group"] = g.ID
		return a.audit(ctx, q, "broker_group.updated", p.ID, changes)
	})
	if err != nil {
		return nil, err
	}
	a.changed(ctx, allStates)
	return gen.UpdateBrokerGroup200JSONResponse(groupView(out)), nil
}

// nonEmpty is nil for "", else a pointer to s.
func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// normalJSON re-encodes a JSON object so that two encodings of the same labels compare equal.
func normalJSON(raw json.RawMessage) []byte {
	var m map[string]string
	if json.Unmarshal(raw, &m) != nil {
		return raw
	}
	b, _ := json.Marshal(m)
	return b
}

// RenameBroker gives a broker a name for people (step-up, checked by the caller); empty clears it.
func (a *Admin) RenameBroker(ctx context.Context, req gen.RenameBrokerRequestObject) (gen.RenameBrokerResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil || (req.Body.Name != "" && !nameRe.MatchString(req.Body.Name)) {
		return nil, kelso.New(problem.InvalidInput, "name: lower-case letters, digits and dashes, at most 63, or empty")
	}
	var b store.Broker
	err = a.tx(ctx, func(q *store.Queries) error {
		if b, err = a.broker(ctx, q, req.Broker, true); err != nil {
			return err
		}
		if b.Name == req.Body.Name {
			return nil
		}
		if err := q.BrokerRename(ctx, req.Body.Name, string(a.cfg.Workspace), b.ID); err != nil {
			if store.IsUniqueViolation(err) {
				return kelso.New(problem.Conflict, "another broker has this name")
			}
			return internal(err)
		}
		from := b.Name
		b.Name = req.Body.Name
		return a.audit(ctx, q, "broker.renamed", p.ID, map[string]any{"broker": b.ID, "from": from, "to": b.Name})
	})
	if err != nil {
		return nil, err
	}
	return gen.RenameBroker200JSONResponse(a.brokerView(b, slices.Contains(a.cfg.Hub.Connected(a.cfg.Workspace), core.BrokerID(b.ID)))), nil
}

// MoveBroker moves a broker to another group (step-up, checked by the caller; 03 Broker groups and binding). The
// connections it holds go with it, so each stays bound to exactly one group, the one its broker is in; their
// credentials stay on the broker. Connections of the old group that no broker holds yet stay there. The broker's
// tunnel is closed so that its session reconnects into the new group.
func (a *Admin) MoveBroker(ctx context.Context, req gen.MoveBrokerRequestObject) (gen.MoveBrokerResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil || req.Body.Group == "" {
		return nil, kelso.New(problem.InvalidInput, "group")
	}
	var b store.Broker
	var from string
	var moved []string
	err = a.tx(ctx, func(q *store.Queries) error {
		if b, err = a.broker(ctx, q, req.Broker, true); err != nil {
			return err
		}
		if b.Status == "revoked" {
			return kelso.New(problem.Conflict, "the broker is revoked")
		}
		g, err := a.group(ctx, q, req.Body.Group, true)
		if err != nil {
			return err
		}
		from = b.GroupID
		if g.ID == b.GroupID {
			return nil
		}
		if !meetsAssurance(b.Assurance, g.RequiredAssurance) {
			return kelso.New(problem.Conflict, fmt.Sprintf("the broker's assurance %s is below the group's required %s", b.Assurance, g.RequiredAssurance))
		}
		if err := q.BrokerMove(ctx, g.ID, string(a.cfg.Workspace), b.ID); err != nil {
			return internal(err)
		}
		moved, err = q.ConnectionMoveWithBroker(ctx, &g.ID, a.now(), string(a.cfg.Workspace), b.ID)
		if err != nil {
			return internal(err)
		}
		b.GroupID = g.ID
		return a.audit(ctx, q, "broker.moved", p.ID, map[string]any{"broker": b.ID, "from": from, "to": g.ID,
			"connections": moved})
	})
	if err != nil {
		return nil, err
	}
	if moved == nil {
		moved = []string{}
	}
	if from != b.GroupID || len(moved) > 0 {
		a.cfg.Hub.Disconnect(a.cfg.Workspace, core.BrokerID(b.ID))
		a.changed(ctx, brokerStates(b.ID))
	}
	return gen.MoveBroker200JSONResponse{Broker: a.brokerView(b, slices.Contains(a.cfg.Hub.Connected(a.cfg.Workspace), core.BrokerID(b.ID))), From: from, Connections: moved}, nil
}

// CreateJoinToken issues a single-use join token for a group (06 Registration). The command it returns names the
// gateway identity and the trust bundle hash the broker pins; the token string itself carries neither.
func (a *Admin) CreateJoinToken(ctx context.Context, req gen.CreateJoinTokenRequestObject) (gen.CreateJoinTokenResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	ttl := time.Duration(0)
	if req.Body != nil && req.Body.Ttl != nil {
		ttl, err = time.ParseDuration(*req.Body.Ttl)
		if err != nil || ttl <= 0 || ttl > MaxJoinTokenTTL {
			return nil, kelso.New(problem.InvalidInput, "ttl: a Go duration up to 1h")
		}
	}
	tok, err := a.cfg.Hub.NewJoinToken(ctx, a.cfg.Workspace, req.Group, p.ID, ttl, func(q *store.Queries) error {
		return a.managesBrokersNow(ctx, q, p)
	})
	if err != nil {
		return nil, err
	}
	if err := a.tx(ctx, func(q *store.Queries) error {
		return a.audit(ctx, q, "broker.join_token_created", p.ID, map[string]any{"broker_group": tok.Group,
			"join_token": tok.ID, "expires_at": tok.ExpiresAt.UTC().Format(time.RFC3339)})
	}); err != nil {
		return nil, err
	}
	fp := gatewayid.Fingerprint(a.cfg.GID)
	bh := b64.EncodeToString(tok.TrustBundleHash)
	gw := a.cfg.Origin
	if a.cfg.TunnelOrigin != "" {
		gw = a.cfg.TunnelOrigin
	}
	return gen.CreateJoinToken201JSONResponse{
		Id: tok.ID, Token: tok.Token, ExpiresAt: tok.ExpiresAt.UTC(), GatewayUrl: gw,
		GatewayIdentity: b64.EncodeToString(a.cfg.GID), TrustBundleHash: bh,
		Command: fmt.Sprintf("kelso-broker join --gateway %s --token %s --gateway-identity %s --trust-bundle-hash %s",
			gw, tok.Token, fp, bh),
	}, nil
}

// MaxJoinTokenTTL is the longest join token lifetime.
const MaxJoinTokenTTL = time.Hour

// ListBrokers lists brokers, optionally by status.
func (a *Admin) ListBrokers(ctx context.Context, req gen.ListBrokersRequestObject) (gen.ListBrokersResponseObject, error) {
	if req.Params.Status != nil && !req.Params.Status.Valid() {
		return nil, kelso.New(problem.InvalidInput, "status")
	}
	conn := connected(a.cfg.Hub, a.cfg.Workspace)
	out := []gen.Broker{}
	err := a.tx(ctx, func(q *store.Queries) error {
		after := ""
		for {
			rows, err := q.BrokerList(ctx, string(a.cfg.Workspace), after, nil, 500)
			if err != nil {
				return internal(err)
			}
			for _, b := range rows {
				if req.Params.Status == nil || string(*req.Params.Status) == b.Status {
					out = append(out, a.brokerView(b, conn[core.BrokerID(b.ID)]))
				}
			}
			if len(rows) < 500 {
				return nil
			}
			after = rows[len(rows)-1].ID
		}
	})
	if err != nil {
		return nil, err
	}
	return gen.ListBrokers200JSONResponse{Items: out, Complete: true}, nil
}

type manifestRef struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Digest  []byte `json:"digest"`
}

func manifestsOf(raw json.RawMessage) []manifestRef {
	var ms []manifestRef
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &ms)
	}
	return ms
}

func (a *Admin) brokerView(b store.Broker, isConnected bool) gen.Broker {
	v := gen.Broker{
		Id: b.ID, Name: nonEmpty(b.Name), Group: b.GroupID, Status: gen.BrokerStatus(b.Status), Assurance: gen.BrokerAssurance(b.Assurance),
		CreatedAt: b.CreatedAt.UTC(), IdentityPub: b64.EncodeToString(b.IdentityPub), SealingPub: b64.EncodeToString(b.SealingPub),
		SealingPubSig: b64.EncodeToString(b.SealingPubSig), JoinGid: b64.EncodeToString(b.JoinGid),
		JoinTokenId: b.JoinTokenID, Sas: b.Sas, Connected: ptr(isConnected), Version: b.Version,
		LocalSettingsCommand: ptr("kelso-broker settings apply"),
	}
	if m, ok := a.cfg.Hub.Management(a.cfg.Workspace, core.BrokerID(b.ID)); ok && isConnected {
		v.ManagementMode = ptr(gen.BrokerManagementMode(m.Mode)) // 27: as the broker reports it
	}
	if !isConnected && b.Status == "active" { // any other status says itself why
		v.Refused = nonEmpty(a.cfg.Hub.Refused(a.cfg.Workspace, core.BrokerID(b.ID)))
	}
	if b.ApprovedAt != nil {
		v.ApprovedAt = ptr(b.ApprovedAt.UTC())
	}
	if b.LastSeen != nil {
		v.LastSeen = ptr(b.LastSeen.UTC())
	}
	if b.RegisteredFrom != "" {
		v.RegisteredFrom = ptr(b.RegisteredFrom)
	}
	if hc := labels(b.HostClaims); len(hc) > 0 {
		v.HostClaims = &hc
	}
	if b.StoreMode != "" {
		v.StoreMode = ptr(gen.BrokerStoreMode(b.StoreMode))
	}
	if ms := manifestsOf(b.Manifests); len(ms) > 0 {
		list := make([]struct {
			Digest  *gen.Hash `json:"digest,omitempty"`
			Id      string    `json:"id"`
			Version string    `json:"version"`
		}, len(ms))
		for i, m := range ms {
			list[i].Id, list[i].Version = m.ID, m.Version
			if len(m.Digest) == 32 {
				list[i].Digest = ptr(b64.EncodeToString(m.Digest))
			}
		}
		v.Manifests = &list
	}
	return v
}

func (a *Admin) broker(ctx context.Context, q *store.Queries, id string, lock bool) (store.Broker, error) {
	return brokerOf(ctx, q, a.cfg.Workspace, id, lock)
}

func brokerOf(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id string, lock bool) (store.Broker, error) {
	if ids.Check(ids.PrefixBroker, id) != nil {
		return store.Broker{}, kelso.New(problem.NotFound, "broker")
	}
	get := q.BrokerGet
	if lock {
		get = q.BrokerGetForUpdate
	}
	rows, err := get(ctx, string(wsp), id)
	if err != nil {
		return store.Broker{}, internal(err)
	}
	if len(rows) != 1 {
		return store.Broker{}, kelso.New(problem.NotFound, "broker")
	}
	return rows[0], nil
}

// GetBroker returns one broker.
func (a *Admin) GetBroker(ctx context.Context, req gen.GetBrokerRequestObject) (gen.GetBrokerResponseObject, error) {
	var b store.Broker
	err := a.tx(ctx, func(q *store.Queries) (err error) {
		b, err = a.broker(ctx, q, req.Broker, false)
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.GetBroker200JSONResponse(a.brokerView(b, slices.Contains(a.cfg.Hub.Connected(a.cfg.Workspace), core.BrokerID(b.ID)))), nil
}

// ApproveBroker approves a pending broker whose SAS the admin compared with what `kelso-broker join` printed. The
// broker's next Register poll receives its certificate.
func (a *Admin) ApproveBroker(ctx context.Context, req gen.ApproveBrokerRequestObject) (gen.ApproveBrokerResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil || req.Body.Sas == "" {
		return nil, kelso.New(problem.InvalidInput, "sas")
	}
	var b store.Broker
	err = a.tx(ctx, func(q *store.Queries) error {
		if err := a.managesBrokersNow(ctx, q, p); err != nil {
			return err
		}
		if b, err = ApprovePending(ctx, q, a.cfg.Workspace, req.Broker, req.Body.Sas, "", p.ID, a.now()); err != nil {
			return err
		}
		return a.audit(ctx, q, "broker.approved", p.ID, map[string]any{"broker": b.ID, "broker_group": b.GroupID})
	})
	if err != nil {
		return nil, err
	}
	a.changed(ctx, brokerStates(b.ID))
	return gen.ApproveBroker200JSONResponse(a.brokerView(b, false)), nil
}

// errNoBrokersNow refuses a person who may no longer manage brokers, as the workspace records them now.
var errNoBrokersNow = kelso.New(problem.LevelRequired, "whoever lets a broker in must still be an active member who may manage brokers")

// managesBrokersNow refuses, in q's transaction, unless the person behind p is still an active member with
// brokers.manage. What their session or token said when the request arrived doesn't count: a right taken away since
// must not let a machine in.
func (a *Admin) managesBrokersNow(ctx context.Context, q *store.Queries, p core.Principal) error {
	ok, err := store.HoldsNow(ctx, q, string(a.cfg.Workspace), string(p.Root()), store.PermBrokersManage)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if !ok {
		return errNoBrokersNow
	}
	return nil
}

// ApprovePending approves broker id of wsp in q's transaction, for by: the one check of a broker's approval, for the
// API and for the host's `kelso-gateway admin approve-broker`. The broker must be waiting, code must be the SAS of
// exactly this broker, and its assurance must meet its group's. group, when not empty, is the name or id of the group
// it must have joined. The caller appends the audit entry in the same transaction.
func ApprovePending(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id, code, group string, by core.PrincipalID, now time.Time) (store.Broker, error) {
	b, err := brokerOf(ctx, q, wsp, id, true)
	if err != nil {
		return store.Broker{}, err
	}
	if b.Status != "pending" {
		return store.Broker{}, kelso.New(problem.Conflict, "the broker is not pending")
	}
	if !equalString(normalSAS(code), normalSAS(b.Sas)) {
		return store.Broker{}, kelso.New(problem.InvalidInput, "sas: does not match this broker; type the SAS that kelso-broker join printed on its host")
	}
	// Policy sees a connection's broker assurance as its group's required assurance (routing.ConnectionOf), so
	// no broker below it may serve the group. The group is locked after the broker, as in MoveBroker.
	g, err := groupOf(ctx, q, wsp, b.GroupID, true)
	if err != nil {
		return store.Broker{}, err
	}
	if group != "" && group != g.ID && group != g.Name {
		return store.Broker{}, kelso.New(problem.Conflict, "the broker waits in another group")
	}
	if !meetsAssurance(b.Assurance, g.RequiredAssurance) {
		return store.Broker{}, kelso.New(problem.Conflict, fmt.Sprintf("the broker's assurance %s is below the group's required %s; it can't join %s", b.Assurance, g.RequiredAssurance, g.Name))
	}
	if err := q.BrokerApprove(ctx, string(by), now, string(wsp), b.ID); err != nil {
		return store.Broker{}, internal(err)
	}
	b.Status, b.ApprovedAt = "active", &now
	return b, nil
}

// ApprovedWith reports whether broker id of wsp is active in group with exactly this SAS: approved before, so that
// approving it again changes nothing. It holds the broker's row for the rest of q's transaction: an approval running at
// the same time is over by then, or waits, so a false can't turn into "not pending" in ApprovePending.
func ApprovedWith(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id, code, group string) (bool, error) {
	b, err := brokerOf(ctx, q, wsp, id, true)
	if err != nil {
		return false, err
	}
	g, err := groupOf(ctx, q, wsp, b.GroupID, false)
	if err != nil {
		return false, err
	}
	return b.Status == "active" && (group == g.Name || group == g.ID) && equalString(normalSAS(code), normalSAS(b.Sas)), nil
}

// normalSAS ignores case, spaces and dashes in a SAS someone typed.
func normalSAS(s string) string {
	out := make([]byte, 0, len(s))
	for _, c := range []byte(s) {
		switch {
		case c == ' ' || c == '-':
		case c >= 'A' && c <= 'Z':
			out = append(out, c+'a'-'A')
		default:
			out = append(out, c)
		}
	}
	return string(out)
}

// RevokeBroker revokes a broker: its certificate is no longer renewed or accepted, and its session ends.
func (a *Admin) RevokeBroker(ctx context.Context, req gen.RevokeBrokerRequestObject) (gen.RevokeBrokerResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	var b store.Broker
	err = a.tx(ctx, func(q *store.Queries) error {
		if b, err = a.broker(ctx, q, req.Broker, true); err != nil {
			return err
		}
		if b.Status == "revoked" {
			return nil
		}
		if err := q.BrokerRevoke(ctx, string(a.cfg.Workspace), b.ID); err != nil {
			return internal(err)
		}
		b.Status = "revoked"
		return a.audit(ctx, q, "broker.revoked", p.ID, map[string]any{"broker": b.ID})
	})
	if err != nil {
		return nil, err
	}
	a.cfg.Hub.Disconnect(a.cfg.Workspace, core.BrokerID(b.ID))
	a.changed(ctx, brokerStates(b.ID))
	return gen.RevokeBroker200JSONResponse(a.brokerView(b, false)), nil
}

// NarrowBrokerSettings sends the broker its settings, narrowed (06 Who can change it): the broker refuses anything
// that widens its creation cap or max_inflight; raising them is `kelso-broker settings apply` on the host.
func (a *Admin) NarrowBrokerSettings(ctx context.Context, req gen.NarrowBrokerSettingsRequestObject) (gen.NarrowBrokerSettingsResponseObject, error) {
	p, err := a.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil || req.Body.MaxInflight < 1 {
		return nil, kelso.New(problem.InvalidInput, "settings")
	}
	creationCap, err := localCeiling(req.Body.CreationCap)
	if err != nil {
		return nil, err
	}
	st := brokerlocal.BrokerSettings{V: brokerlocal.Version, CreationCap: creationCap, MaxInflight: uint(req.Body.MaxInflight)}
	if err := brokerlocal.ValidateSettings(st); err != nil {
		return nil, kelso.New(problem.InvalidInput, "settings: "+err.Error())
	}
	obj, err := brokerlocal.Marshal(st)
	if err != nil {
		return nil, internal(err)
	}
	var b store.Broker
	if err := a.tx(ctx, func(q *store.Queries) (err error) {
		b, err = a.broker(ctx, q, req.Broker, false)
		return err
	}); err != nil {
		return nil, err
	}
	if b.Status != "active" {
		return nil, kelso.New(problem.Conflict, "the broker is not active")
	}
	out, err := a.cfg.Hub.Propose(ctx, a.cfg.Workspace, core.BrokerID(b.ID), &brokerv1.ChangeProposal{
		ChangeId: ids.New(ids.PrefixChange), Kind: brokerv1.ChangeProposal_SETTINGS, Object: obj})
	if err == nil {
		err = outcomeErr(out)
	}
	if err != nil {
		a.recordUnknown(ctx, "broker.settings_narrowed", p.ID, map[string]any{"broker": b.ID}, err)
		return nil, err
	}
	if err := a.recordRan(ctx, func(ctx context.Context, q *store.Queries) error {
		return a.audit(ctx, q, "broker.settings_narrowed", p.ID, map[string]any{"broker": b.ID})
	}); err != nil {
		return nil, unrecorded(err)
	}
	v := a.brokerView(b, true)
	v.Settings = req.Body
	return gen.NarrowBrokerSettings200JSONResponse(v), nil
}

// outcomeErr maps a refused change outcome to broker_refused with its code.
func outcomeErr(o core.ChangeOutcome) error {
	switch o.GetStatus() {
	case brokerlocal.OutcomeApplied, brokerlocal.OutcomeClipped:
		return nil
	case brokerlocal.OutcomeRefused:
		code := o.GetCode()
		if code == "" || len(code) > 64 {
			code = brokerlocal.CodeInvalidObject
		}
		return &kelso.Error{Code: problem.BrokerRefused, Detail: code, Refusal: code}
	}
	return kelso.New(problem.UnknownOutcome, "unexpected change outcome")
}
