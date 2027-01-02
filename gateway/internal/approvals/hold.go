package approvals

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

var errBadRecord = errors.New("approvals: stored record is malformed")

// Audit event names of this package (12 What is logged). approval.decided carries the statement, the evidence and
// the credential id, so `kelso audit verify-approval` can re-check a decision offline.
const (
	EventRequested = "approval.requested"
	EventDecided   = audit.EventApprovalDecided // built by audit.ApprovalDecided
	EventExpired   = "approval.expired"
	EventCancelled = "approval.cancelled"
	EventExecuting = "approval.executing"
	EventFinished  = "approval.finished"
)

// opName is the op the approval names: op@version; a raw request is "http.raw@1" or "graphql.raw@1", whatever op route
// classified it, and a call of another tier without an op "<tier>.raw".
func opName(d core.Descriptor) string {
	if d.Tier == core.TierHTTP || d.Tier == core.TierGraphQL {
		return string(d.Tier) + ".raw@1"
	}
	if d.Tier == core.TierMCP && d.MCP != nil {
		return manifest.ToolOp + "@1" // 2r: a vendor tool call, whatever class its pattern gives (pipeline mcp.go)
	}
	if d.Op != nil {
		return d.Op.ID + "@" + strconv.Itoa(d.Op.Version)
	}
	return string(d.Tier) + ".raw"
}

// expiry clamps a rule's approval expiry to [MinExpiry, DefaultExpiry]; zero is the default.
func expiry(d time.Duration) time.Duration {
	switch {
	case d <= 0:
		return DefaultExpiry
	case d < MinExpiry:
		return MinExpiry
	case d > DefaultExpiry:
		return DefaultExpiry
	}
	return d
}

func invalid(detail string) *kelso.Error { return kelso.New(problem.InvalidInput, detail) }

// Hold implements core.ApprovalService (08 State machine: pending). It checks the held call, seals the input and the
// descriptor, and either joins an identical pending approval of the same chain root (same descriptor hash) or
// creates one, in a transaction serialised per chain root, so a burst of identical calls makes one approval and a
// burst of different calls stops exactly at the per-principal cap (too_many_pending).
func (s *Service) Hold(ctx context.Context, h core.HoldRequest) (core.Approval, error) {
	if h.Service != nil {
		h.N = 1
		h.Decision.NoBatch = true
		h.Decision.Approvers.Min = 1
		h.Decision.Floor = false
	}
	d := h.Descriptor
	wsp := d.Workspace
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil || d.Principal.Workspace != wsp {
		return core.Approval{}, invalid("workspace")
	}
	if h.Decision.Outcome != core.OutcomeAsk {
		return core.Approval{}, invalid("only an ask outcome is held")
	}
	chain := d.Principal.Chain
	if len(chain.IDs) == 0 || chain.Leaf() != d.Principal.ID {
		return core.Approval{}, invalid("requester chain")
	}
	// Only a change under the two-person rule is held for the workspace, without a connection.
	if d.Connection.ID == "" && !s.ruleOp(opName(d)) ||
		d.Connection.ID != "" && ids.Check(ids.PrefixConnection, string(d.Connection.ID)) != nil {
		return core.Approval{}, invalid("connection")
	}
	if ids.Check(ids.PrefixCall, string(h.Call)) != nil {
		return core.Approval{}, invalid("call")
	}
	if h.DH == ([32]byte{}) {
		return core.Approval{}, invalid("dh")
	}
	if h.RH != nil && len(h.RH) != 32 {
		return core.Approval{}, invalid("rh")
	}
	// A read op isn't planned: its statement names the call by dh alone.
	readOp := d.Tier == core.TierOp && d.Op != nil && d.Op.Kind == manifest.KindRead
	if d.Op != nil && d.Op.Wire == manifest.WireSingle && !readOp && h.RH == nil && h.Service == nil {
		return core.Approval{}, invalid("rh is required for wire:single ops")
	}
	n := h.N
	if n <= 0 {
		n = 1
	}
	if n > 1000 || (h.RH != nil && n != 1) {
		return core.Approval{}, invalid("n")
	}
	if len(h.Input) > MaxInputBytes {
		return core.Approval{}, kelso.New(problem.InvalidInput, "input too large to hold")
	}
	if !json.Valid(h.Input) {
		return core.Approval{}, invalid("input")
	}
	if h.Summary == "" {
		return core.Approval{}, invalid("summary")
	}
	op := opName(d)
	if !h.Origin.Stated() || !h.Origin.NoService && h.Origin.Connection != d.Connection.ID {
		return core.Approval{}, internal("hold", errors.New("what the preview came by isn't stated"))
	}
	// For op calls the descriptor hash is a function of the input: a dh that doesn't match the sealed input would
	// let the approver sign one request and the gateway run another.
	if d.Op != nil {
		dh, err := grant.DescriptorHash(string(wsp), core.ApprovalTarget(wsp, d.Connection.ID), op, h.Input)
		if err != nil || !bytes.Equal(dh, h.DH[:]) {
			return core.Approval{}, invalid("dh does not match the input")
		}
	}
	ch := chain.Hash
	if ch == ([32]byte{}) {
		ids := make([]string, len(chain.IDs))
		for i, x := range chain.IDs {
			ids[i] = string(x)
		}
		sum, err := grant.ChainHash(ids...)
		if err != nil {
			return core.Approval{}, invalid("requester chain")
		}
		ch = [32]byte(sum)
	}
	spec := h.Decision.Approvers
	if s.ruleOp(op) && (s.cfg.Approvers == nil || !s.internal(op)) {
		// A two-person change needs the resolver (its approvers, without the requester's user) and runs inside the
		// gateway; without them it could never be decided as the rule says.
		return core.Approval{}, internal("hold", errors.New("a two-person change needs Config.Approvers and InternalOps"))
	}
	var rule *core.ApproverSpec
	if s.cfg.Approvers != nil {
		// The resolver names the users who may decide, when the call is held (a personal connection's owner only,
		// whatever the spec says); the spec's other members (quorum, self, human only) stay. The rule's own spec is
		// kept, so the leave procedure can resolve it again (ReassignFor).
		users, err := s.resolveFor(ctx, d.Workspace, d.Connection.ID, op, chain, spec)
		if err != nil {
			return core.Approval{}, err
		}
		r := spec
		rule = &r
		spec.Roles, spec.ConnectionOwner, spec.Users = nil, false, users
	}
	quorum := min(max(1, spec.Min), 100)
	rc := recordContext{ActingUser: d.Principal.ActingUser,
		ServiceQuestion: h.Service != nil, Taint: d.Session.Taint, ConfMax: d.Session.ConfMax, Floor: h.Decision.Floor,
		ConnectionLabel: d.Connection.Label, ConnectionOwner: d.Connection.Owner, App: core.AppID(d.Principal.App),
		Access:  d.Principal.Access,
		NoBatch: h.Decision.NoBatch, Locks: h.Locks, Categories: slices.Clone(h.Decision.Categories),
		DecidedAs: slices.Clone(h.Decision.DecidedAs),
		Service:   d.Connection.Connector, Rule: rule, TwoPerson: s.ruleOp(op),
		LongRead: h.LongRead, Origin: &h.Origin,
	}
	if d.MCP != nil {
		rc.Tool = d.MCP.Tool
	}
	if h.Service != nil {
		rc.ServiceBrokerRun = h.Service.Question.Run
	}
	if !strings.HasPrefix(op, core.InternalOpPrefix) {
		rc.Use = &core.SlotUse{Connection: d.Connection.ID, Consumer: d.Principal.Consumer(), Slots: d.Slots, Scopes: h.Scopes, History: h.TiedHistory}
	}
	if h.LongRead {
		rc.ReadAccount = d.Connection.AccountKey
	}
	if len(h.Locks) > MaxLocks || slices.ContainsFunc(h.Locks, func(k string) bool { return k == "" || len(k) > 2048 }) {
		return core.Approval{}, invalid("locks")
	}
	if d.Op != nil {
		rc.Wire = d.Op.Wire
	}
	rc.File = newFileCard(d) // file_card.go
	// The re-decision at claim re-validates the requester through its token family (CheckLineage). A requester
	// without one must be a user in a web session, which is checked instead; anything else isn't held, so nothing
	// skips the check (08 rule 3).
	if d.Principal.Family == "" {
		if len(chain.IDs) != 1 || d.Principal.ID.Kind() != ids.KindUser ||
			ids.Check(ids.PrefixWebSession, d.Principal.WebSession) != nil {
			return core.Approval{}, invalid("requester has neither a token family nor a web session")
		}
		rc.WebSession = d.Principal.WebSession
	}
	var effects []string
	critical := false
	if d.Op != nil {
		effects, critical = append([]string{}, d.Op.Effects...), d.Op.Critical()
	}
	if effects == nil {
		effects = []string{}
	}
	bh := map[string][]byte{}
	for k, v := range h.BH {
		bh[k] = v[:]
	}
	bind := h.Bind
	if bind == nil {
		bind = map[string]string{}
	}
	if h.Service != nil && h.Service.OriginalApproval != "" {
		copied := make(map[string]string, len(bind)+1)
		for key, value := range bind {
			copied[key] = value
		}
		copied["kelso_approval"] = string(h.Service.OriginalApproval)
		bind = copied
	}
	enc := func(v any) ([]byte, error) { return json.Marshal(v) }
	bindJ, err1 := enc(bind)
	bhJ, err2 := enc(bh)
	ctxJ, err3 := enc(rc)
	specJ, err4 := enc(spec)
	prevJ, err5 := enc(h.Preview)
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil {
		return core.Approval{}, internal("encode record", err)
	}

	now := s.now()
	expires := now.Add(expiry(h.Decision.ExpiresIn))
	if h.Service != nil {
		if err := h.Service.Question.Pending.Validate(); err != nil || !json.Valid(h.Service.Payload) || len(h.Service.Payload) > MaxServiceCallBytes {
			return core.Approval{}, invalid("service_question_call_max_bytes or malformed service question")
		}
		expires = time.UnixMilli(h.Service.Question.Pending.Deadline)
		if !expires.After(now) {
			return core.Approval{}, kelso.New(problem.ApprovalExpired, "service question")
		}
	}
	id := core.ApprovalID(ids.New(ids.PrefixApproval))
	aad := sealAAD(wsp, id, d.Connection.ID, op, h.DH[:])
	ct, w, err := s.seal(ctx, wsp, aad, newSealedInput(h.Input, d))
	if err != nil {
		return core.Approval{}, internal("seal input", err)
	}
	var sess *string
	if d.Session.ID != "" {
		v := string(d.Session.ID)
		sess = &v
	}
	var rh []byte
	if h.RH != nil {
		rh = append([]byte{}, h.RH...)
	}
	kref := w.KeyRef
	var out record
	joined := false
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		if err := q.ApprovalLock(ctx, string(chain.Root()), string(wsp)); err != nil {
			return internal("lock", err)
		}
		set, err := core.ReadLimitSettings(ctx, q, wsp)
		if err != nil {
			return internal("limit settings", err)
		}
		limits := set.Or(core.LimitSettingDefaults)
		same, err := q.ApprovalFindPending(ctx, string(wsp), string(chain.Root()), h.DH[:], now)
		if err != nil {
			return internal("find pending", err)
		}
		for _, r := range same {
			if h.Service != nil {
				break
			}
			cand, err := decodeRecord(r)
			if err != nil {
				return internal("decode", err)
			}
			// One from before a stop or a lower ceiling never runs (redecide), so nothing joins it.
			if code, _ := cand.outdated(d.Principal); code != "" || !joinable(cand, rc, spec, quorum) {
				continue
			}
			if same, err := cand.sameSession(ctx, q, d); err != nil {
				return err
			} else if !same {
				continue
			}
			if !cand.joinedBy(chain) {
				if len(cand.ctx.Joiners) >= limits.JoinersPerApproval {
					continue
				}
				cand.ctx.Joiners = append(cand.ctx.Joiners, slices.Clone(chain.IDs))
				cj, err := json.Marshal(cand.ctx)
				if err != nil {
					return internal("encode record", err)
				}
				if n, err := q.ApprovalSetContext(ctx, cj, string(wsp), cand.row.ID); err != nil || n != 1 {
					return internal("join", err)
				}
			}
			out, joined = cand, true
			return nil
		}
		pending, err := q.ApprovalCountPending(ctx, string(wsp), string(chain.Leaf()), now)
		if err != nil {
			return internal("count pending", err)
		}
		if int(pending) >= limits.PendingApprovals {
			return &kelso.Error{Code: problem.TooManyPending, Detail: strconv.Itoa(limits.PendingApprovals),
				Setting: core.SettingPendingApprovals, Limit: limits.PendingApprovals}
		}
		h.Summary = summaryWithAccount(ctx, q, wsp, d.Connection, h.Summary) // Approvals name the account
		row, err := q.ApprovalInsert(ctx, store.ApprovalInsertParams{
			WorkspaceID: string(wsp), ID: string(id), CallID: string(h.Call), RequesterLeaf: string(chain.Leaf()),
			RequesterRoot: string(chain.Root()), Chain: principalStrings(chain.IDs), ChainHash: ch[:],
			FamilyID: string(d.Principal.Family), SessionID: sess, ConnectionID: string(d.Connection.ID), Op: op,
			Tier: string(d.Tier), Action: string(action(d)), Dh: h.DH[:], Rh: rh, Bind: bindJ, Bh: bhJ,
			N: int32(n), Effects: effects, Critical: critical, Summary: h.Summary, Preview: prevJ, Context: ctxJ, //nolint:gosec // n ≤ 1000
			InputEnc: ct, InputWdek: w.DEK, InputKref: &kref, Rules: nonNil(h.Decision.Rules),
			PolicyVersion: h.Decision.PolicyVersion[:], Approvers: specJ, Quorum: int32(quorum), //nolint:gosec // 1..100
			Now: now, ExpiresAt: expires, ManagedEpoch: d.Principal.ManagedEpoch,
			ManagedNarrowings: d.Principal.ManagedNarrowings,
		})
		if err != nil {
			return internal("insert", err)
		}
		if h.Service != nil {
			if err := s.holdService(ctx, q, wsp, id, h, expires); err != nil {
				return err
			}
		}
		if out, err = decodeRecord(row); err != nil {
			return err
		}
		return s.cfg.Audit.Append(ctx, q, core.AuditEntry{
			Workspace: wsp, Kind: core.AuditApproval, Event: EventRequested, Time: now,
			Fields: out.logged(map[string]any{
				"approval": string(id), "call": string(h.Call), "chain": principalStrings(chain.IDs),
				"connection": string(d.Connection.ID), "op": op, "summary": h.Summary, "rules": nonNil(h.Decision.Rules),
				"policy_version": hex.EncodeToString(h.Decision.PolicyVersion[:]), "dh": hex.EncodeToString(h.DH[:]),
				"expires_at": out.row.ExpiresAt, "quorum": quorum,
			}),
		})
	})
	clear(ct)
	if err != nil {
		return core.Approval{}, err
	}
	if !joined {
		s.notify(id)
		s.emit(ctx, wsp, out.audience(), SystemRequested, id, map[string]any{"op": op, "connection": string(d.Connection.ID),
			"call": string(h.Call)})
	}
	if h.Service != nil {
		s.endIfNoticed(ctx, wsp, h.Service.Question)
	}
	// The requester's view: never the preview, which on a join belongs to another leaf's request (08 Delivery).
	return out.view(nil, false), nil
}

// joinable reports whether a new call may join the pending approval rec instead of making its own (08 rule 4). The
// descriptor hash and chain root already match; the call must also come from the same session (sameSession) with the same
// taint, web session and app, for the same consumer, and ask under the same approver rule: spec, quorum and floor. A call
// under a stricter rule, or in a different session, gets its own approval, so it is never decided under the
// weaker rule of the one it would join.
func joinable(rec record, rc recordContext, spec core.ApproverSpec, quorum int) bool {
	return !rec.ctx.ServiceQuestion && !rc.ServiceQuestion && rec.ctx.Taint == rc.Taint && rec.ctx.WebSession == rc.WebSession && rec.ctx.App == rc.App &&
		rec.origin().Consumer == rc.Origin.Consumer &&
		rec.ctx.Floor == rc.Floor && rec.ctx.NoBatch == rc.NoBatch && int(rec.row.Quorum) == quorum && sameSpec(rec.spec, spec)
}

// sameSpec compares approver specs; an empty list and a missing one are the same.
func sameSpec(a, b core.ApproverSpec) bool {
	return slices.Equal(a.Roles, b.Roles) && slices.Equal(a.Users, b.Users) && a.ConnectionOwner == b.ConnectionOwner &&
		a.Reviewers == b.Reviewers && max(1, a.Min) == max(1, b.Min) && a.AllowSelf == b.AllowSelf &&
		a.HumanOnly == b.HumanOnly && a.OneTouch == b.OneTouch
}

func action(d core.Descriptor) core.Action {
	if d.Action == "" {
		return core.ActionCall
	}
	return d.Action
}

func principalStrings(xs []core.PrincipalID) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = string(x)
	}
	return out
}

func nonNil(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}
