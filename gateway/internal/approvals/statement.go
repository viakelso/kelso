package approvals

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
)

// Statement implements core.ApprovalService (06 Approval statement). It is built when the approver is asked to
// sign: the broker is picked now (BrokerRouter.Pick), iat is now, exp is StatementLifetime later (never past the
// approval's own expiry), and every item gets a fresh 16-byte nonce. Several ids (at most MaxBatch) make an
// approval-batch over exactly those requests, none of which may have a reason to be approved alone (30 Approving
// in bulk; groupable). The statement rows and a single-use WebAuthn challenge for p's user are stored; the
// challenge is SHA-256("kelso-approval-v2" || st).
//
// An approval is open for a statement while pending, and while approved but not yet executing when its last
// statement has expired (one more touch, 08 rule 3).
func (s *Service) Statement(ctx context.Context, p core.Principal, list []core.ApprovalID) (core.StatementToSign, error) {
	dec, err := ResolveDecider(p)
	if err != nil {
		return core.StatementToSign{}, err
	}
	wsp := p.Workspace
	if len(list) == 0 || len(list) > MaxBatch {
		return core.StatementToSign{}, invalid("approvals")
	}
	for i, id := range list {
		if ids.Check(ids.PrefixApproval, string(id)) != nil {
			return core.StatementToSign{}, kelso.New(problem.NotFound, "approval")
		}
		if slices.Contains(list[:i], id) {
			return core.StatementToSign{}, invalid("approvals repeat")
		}
	}
	now := s.now()
	recs := make([]record, len(list))
	for i, id := range list {
		rec, _, err := s.load(ctx, wsp, id)
		if err != nil {
			return core.StatementToSign{}, err
		}
		if err := CanDecide(dec, rec.subject(), true); err != nil {
			return core.StatementToSign{}, err
		}
		if err := s.openForTouch(ctx, rec, now); err != nil {
			return core.StatementToSign{}, err
		}
		if rec, err = s.prepareServiceRecord(ctx, p, rec); err != nil {
			return core.StatementToSign{}, err
		}
		recs[i] = rec
	}
	if len(recs) > 1 {
		if err := s.groupable(ctx, dec, recs); err != nil {
			return core.StatementToSign{}, err
		}
	}
	brk, err := s.statementBroker(ctx, wsp, recs)
	if err != nil {
		return core.StatementToSign{}, err
	}
	iat := now.Truncate(time.Second)
	items := make([]evidence.Statement, len(recs))
	exp := iat.Add(StatementLifetime)
	for _, rec := range recs {
		if e := rec.row.ExpiresAt.Truncate(time.Second); e.Before(exp) {
			exp = e
		}
	}
	if !exp.After(now) {
		return core.StatementToSign{}, kelso.New(problem.ApprovalExpired, "approval")
	}
	for i, rec := range recs {
		items[i], err = statementFor(rec, brk, iat, exp)
		if err != nil {
			return core.StatementToSign{}, internal("build statement", err)
		}
	}
	var st []byte
	if len(items) == 1 {
		st, err = items[0].Encode()
	} else {
		st, err = evidence.Batch{V: evidence.Version, Items: items}.Encode()
	}
	if err != nil {
		return core.StatementToSign{}, internal("encode statement", err)
	}
	if len(items) > 1 && len(st) > maxBatchBytes {
		return core.StatementToSign{}, invalid("these requests are too large to approve together: choose fewer")
	}
	if err := fitsAlone(st, false); err != nil {
		return core.StatementToSign{}, err
	}
	challenge := [32]byte(evidence.Challenge(st))
	aids := make([]string, len(items))
	for i, it := range items {
		aids[i] = it.Aid
	}
	ch, err := s.confirmer().Create(ctx, p, core.ConfirmApproval, strings.Join(aids, ","), challenge[:], exp)
	if err != nil {
		return core.StatementToSign{}, err
	}
	if err := fitsAlone(st, ch.Floor); err != nil { // only the challenge says whether two evidences will hold it
		return core.StatementToSign{}, err
	}
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		for i, it := range items {
			var bi *int32
			if len(items) > 1 {
				v := int32(i)
				bi = &v
			}
			if err := q.ApprovalInsertStatement(ctx, store.ApprovalInsertStatementParams{
				WorkspaceID: string(wsp), ApprovalID: it.Aid, Nonce: it.Nonce, Statement: st, BatchIndex: bi,
				BrokerID: string(brk), Iat: iat, Exp: exp, N: int32(it.N), //nolint:gosec // n ≤ 1000
			}); err != nil {
				return internal("insert statement", err)
			}
			if err := s.insertServiceAnswer(ctx, q, recs[i], it); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return core.StatementToSign{}, err
	}
	method := ch.Method
	if method == "" {
		method = core.ConfirmPasskey // the passkey confirmer, which names none
	}
	return core.StatementToSign{Statement: st, Challenge: challenge, ChallengeID: string(ch.ID), Broker: brk, ExpiresAt: exp,
		Method: method, Floor: ch.Floor}, nil
}

// fitsAlone refuses the statement of a request that the audit log couldn't hold with its evidence, before a person signs
// it. With floor two evidences hold the statement.
func fitsAlone(st []byte, floor bool) error {
	limit := 2 * maxBatchBytes
	if floor {
		limit = maxBatchBytes
	}
	if len(st) > limit {
		return invalid("this request can't be approved because it is too large; it can only be denied")
	}
	return nil
}

// openForTouch reports whether rec may be signed now: pending, or approved with its last statement expired, and for a caller who
// may use the connection's credential. Otherwise its call would be refused, and it can only be denied.
func (s *Service) openForTouch(ctx context.Context, rec record, now time.Time) error {
	switch rec.status() {
	case core.ApprovalPending:
		return s.tx(ctx, rec.workspace(), func(q *store.Queries) error { return approvable(ctx, q, rec) })
	case core.ApprovalApproved:
		live, err := s.liveStatement(ctx, rec.workspace(), rec.id())
		if err != nil {
			return err
		}
		if live != nil && live.Exp.After(now) {
			return kelso.New(problem.ApprovalClosed, "already approved")
		}
		return s.tx(ctx, rec.workspace(), func(q *store.Queries) error { return approvable(ctx, q, rec) })
	case core.ApprovalExpired:
		return kelso.New(problem.ApprovalExpired, "approval")
	}
	return kelso.New(problem.ApprovalClosed, string(rec.status()))
}

// liveStatement returns the newest consumed statement of an approval, or nil.
func (s *Service) liveStatement(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (*store.ApprovalStatement, error) {
	var out *store.ApprovalStatement
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ApprovalLiveStatement(ctx, string(wsp), string(id))
		if err != nil {
			return internal("live statement", err)
		}
		if len(rows) > 0 {
			out = &rows[0]
		}
		return nil
	})
	return out, err
}

// groupable checks a statement over several approvals (30 Approving in bulk): none of them has a reason to be
// approved on its own. The approvals may come from any of the decider's groups ("approve all"); what the touch
// covers is exactly the listed requests.
func (s *Service) groupable(ctx context.Context, dec Decider, recs []record) error {
	taints := map[string]core.Taint{}
	for _, r := range recs {
		why, err := s.singleReason(ctx, dec, r, taints)
		if err != nil {
			return err
		}
		if why != "" {
			return kelso.New(problem.NotGroupable, string(r.id())+": "+why)
		}
	}
	return nil
}

// singleReason says why rec is approved on its own, never in a group, or "" when it may join one (30 Approving in
// bulk): an internal op (a content release, approved after its own preview), a request rooted at another member,
// a call the protection against steering held or whose session is tainted now, or a risky action while the
// settings keep those to one touch each. taints caches current session taints across calls.
func (s *Service) singleReason(ctx context.Context, dec Decider, r record, taints map[string]core.Taint) (string, error) {
	switch {
	case r.ctx.ServiceQuestion:
		return core.SingleService, nil
	case s.internal(r.row.Op):
		return core.SingleInternal, nil
	case r.chain().Root() != core.PrincipalID(dec.User):
		return core.SingleNotOwn, nil
	case r.ctx.NoBatch || (r.ctx.Taint != core.TaintNone && r.ctx.Taint != ""):
		return core.SingleTaint, nil
	}
	if r.row.SessionID != nil {
		// The session's taint now (Config.Taints): taint never decreases, so a session tainted since the call was held
		// is tainted at decision time.
		sess := *r.row.SessionID
		taint, ok := taints[sess]
		if !ok && s.cfg.Taints != nil {
			cur, err := s.cfg.Taints.Current(ctx, r.workspace(), core.SessionID(sess))
			if err != nil {
				return "", internal("taint", err)
			}
			taint, taints[sess] = cur, cur
		}
		if taint != core.TaintNone && taint != "" {
			return core.SingleTaint, nil
		}
	}
	if r.spec.OneTouch {
		return core.SingleHighRisk, nil
	}
	return "", nil
}

// group is where the inbox shows rec: its connection, service and action (the op without its version). The key
// isn't a secret (the decider sees all three) but is hashed so a client treats it as opaque.
func (r record) group() core.ApprovalGroup {
	action, _, _ := strings.Cut(r.row.Op, "@")
	h := sha256.New()
	for _, part := range []string{string(r.connection()), r.ctx.Service, action} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return core.ApprovalGroup{Key: "grp_" + hex.EncodeToString(h.Sum(nil)[:12]), Connection: r.connection(),
		Service: r.ctx.Service, Action: action}
}

// statementFor builds the statement item of one approval, signed by broker brk between iat and exp.
func statementFor(rec record, brk core.BrokerID, iat, exp time.Time) (evidence.Statement, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return evidence.Statement{}, err
	}
	st := evidence.Statement{
		V: evidence.Version, Wsp: rec.row.WorkspaceID, Aid: rec.row.ID, Nonce: nonce,
		Iat: uint64(iat.Unix()), Exp: uint64(exp.Unix()), //nolint:gosec // times after 1970
		Brk: string(brk), Con: rec.target(), Op: rec.row.Op, Eff: append([]string{}, rec.row.Effects...),
		Root: rec.row.RequesterRoot, Ch: rec.row.ChainHash, DH: rec.row.Dh, RH: rec.row.Rh,
		Bind: map[string]string{}, N: uint(rec.row.N), Dec: rec.yes(), //nolint:gosec // n ≥ 1
		Floor: rec.ctx.Floor, // signed, so offline verification knows a floor action (ADR-0027 §7)
	}
	for k, v := range rec.bind {
		st.Bind[k] = v
	}
	if len(rec.bh) > 0 {
		st.BH = map[string][]byte{}
		for k, v := range rec.bh {
			st.BH[k] = bytes.Clone(v[:])
		}
	}
	return st, st.Validate()
}

// matches reports whether a signed statement item describes rec exactly (the decision it is, and the fields the grant and the broker
// later check: workspace, approval, connection, op, effects, chain, dh, rh, bind, bh, n) and whether it is a floor
// action.
func matches(st evidence.Statement, rec record) bool {
	if st.Floor != rec.ctx.Floor || st.Dec != rec.yes() {
		return false
	}
	if st.Wsp != rec.row.WorkspaceID || st.Aid != rec.row.ID || st.Con != rec.target() || st.Op != rec.row.Op ||
		st.Root != rec.row.RequesterRoot || !bytes.Equal(st.Ch, rec.row.ChainHash) || !bytes.Equal(st.DH, rec.row.Dh) ||
		!bytes.Equal(st.RH, rec.row.Rh) || st.N != uint(rec.row.N) || !slices.Equal(st.Eff, rec.row.Effects) || //nolint:gosec // n ≥ 1
		len(st.Bind) != len(rec.bind) || len(st.BH) != len(rec.bh) {
		return false
	}
	for k, v := range rec.bind {
		if w, ok := st.Bind[k]; !ok || w != v {
			return false
		}
	}
	for k, v := range rec.bh {
		if w, ok := st.BH[k]; !ok || !bytes.Equal(w, v[:]) {
			return false
		}
	}
	return true
}

// statementBroker is the broker a statement names: the connection's live broker, which checks the grant, or
// InternalBroker when every item is an internal op the gateway runs itself (no broker takes part, so none has to be
// connected).
func (s *Service) statementBroker(ctx context.Context, wsp core.WorkspaceID, recs []record) (core.BrokerID, error) {
	if len(recs) == 1 && recs[0].ctx.ServiceQuestion {
		var broker core.BrokerID
		err := s.tx(ctx, wsp, func(q *store.Queries) error {
			rows, err := q.ServiceQuestionGet(ctx, string(wsp), recs[0].row.ID)
			if err != nil {
				return err
			}
			if len(rows) != 1 {
				return kelso.New(problem.ApprovalClosed, "service question is unavailable")
			}
			broker = core.BrokerID(rows[0].BrokerID)
			return nil
		})
		return broker, err
	}
	for _, rec := range recs {
		if !s.internal(rec.row.Op) {
			return s.cfg.Brokers.Pick(ctx, wsp, rec.connection())
		}
	}
	return InternalBroker, nil
}

// internal reports whether op (op@version) is one the gateway runs itself: registered in Config.InternalOps, not
// merely named kelso.* (the catalog refuses a connector that would claim the prefix).
func (s *Service) internal(op string) bool {
	return strings.HasPrefix(op, core.InternalOpPrefix) && slices.Contains(s.cfg.InternalOps, op)
}
