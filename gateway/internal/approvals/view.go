package approvals

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/store"
)

// List limits.
const (
	DefaultListLimit = 50
	MaxListLimit     = 100
	MaxWait          = 60 * time.Second

	// listExpiry is how long a list waits for what is due to be ended. The sweep has more time.
	listExpiry = 2 * time.Second
)

// load reads one approval and its decisions; an approval past its expiry is expired first (in its own
// transaction), so every reader sees the state the machine is in.
func (s *Service) load(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (record, []store.ApprovalDecision, error) {
	if ids.Check(ids.PrefixApproval, string(id)) != nil || ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return record{}, nil, kelso.New(problem.NotFound, "approval")
	}
	rec, decs, err := s.read(ctx, wsp, id)
	if err != nil || !rec.due(s.now()) {
		return rec, decs, err
	}
	if err := s.expireIfDue(ctx, wsp, id); err != nil {
		return record{}, nil, err
	}
	return s.read(ctx, wsp, id)
}

// loadToShow is load for a reader who only looks: a pending approval that is over and can't be ended now is shown as expired, as
// in the list. Nothing is decided or carried out on what it returns. An approved one may be starting to run at this moment, and
// an app that hears that it expired sends its request again: that one is waited for, and is an error when it can't be ended.
func (s *Service) loadToShow(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (record, []store.ApprovalDecision, error) {
	lctx, cancel := context.WithTimeout(ctx, listExpiry)
	defer cancel()
	rec, decs, err := s.load(lctx, wsp, id)
	if err == nil || kelso.CodeOf(err) == problem.NotFound {
		return rec, decs, err
	}
	rec, decs, err = s.read(ctx, wsp, id)
	if err != nil || !rec.due(s.now()) {
		return rec, decs, err
	}
	if rec.status() != core.ApprovalPending {
		return s.load(ctx, wsp, id)
	}
	rec.row.Status = string(core.ApprovalExpired)
	return rec, decs, nil
}

// read is load without the expiry. It takes no lock: the transaction that ends a call holds the approval's row until it is
// over, and readers waiting for it would use up the database connections.
func (s *Service) read(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (rec record, decs []store.ApprovalDecision, err error) {
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ApprovalGet(ctx, string(wsp), string(id))
		if err != nil {
			return internal("get", err)
		}
		if len(rows) == 0 {
			return kelso.New(problem.NotFound, "approval")
		}
		if rec, err = decodeRecord(rows[0]); err != nil {
			return internal("decode", err)
		}
		decs, err = q.ApprovalDecisions(ctx, string(wsp), string(id))
		if err != nil {
			return internal("decisions", err)
		}
		return nil
	})
	return rec, decs, err
}

// Get implements core.ApprovalService for trusted callers (the pipeline, the audit view): the approval with its
// masked preview, never the sealed input. Request handlers use View, which checks who is asking.
func (s *Service) Get(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (core.Approval, error) {
	rec, decs, err := s.loadToShow(ctx, wsp, id)
	if err != nil {
		return core.Approval{}, err
	}
	a, err := s.shown(ctx, s.known(rec).view(decs, true))
	if err == nil {
		err = s.serviceState(ctx, rec, &a)
	}
	return a, err
}

// known is rec as its readers may be told: an end this gateway is still recording isn't one yet, so the call executes.
func (s *Service) known(rec record) record {
	if Terminal(rec.status()) && (!rec.ctx.ServiceQuestion || rec.status() != core.ApprovalDenied) && s.cfg.Recording(rec.workspace(), rec.id()) {
		rec.row.Status = string(core.ApprovalExecuting)
	}
	return rec
}

// see decides what p may see of rec: invisible (not_found), the record without its preview (the requester's
// chain), or everything (a decider; 08 Delivery: previews only for those who may decide). g: what p's app may do
// now when p is a client decider (Service.clientGrant).
func see(p core.Principal, rec record, g clientGrant) (visible, decider bool) {
	sub := rec.subject()
	if d, err := ResolveDecider(p); err == nil {
		switch err := CanDecide(d, sub, true); {
		case err == nil:
			return true, true
		case kelso.CodeOf(err) != problem.NotFound:
			// In the spec but barred (own request, own chain): sees it like a requester, decides nothing.
			return true, false
		}
	}
	if d, err := ResolveClientDecider(p); err == nil {
		// A client app's own token for the person, with approvals:decide, while its app may decide (the setting on
		// and approvals:decide in its scopes now): its own requests for the person and, with approvals:read_all,
		// every approval the person may decide, with their preview, as the person's approval surface (35
		// Eligibility). Otherwise it sees nothing more than any app, and isn't told it may decide.
		if g.decide && clientMayDecide(d, sub, true, g.all) == nil {
			return true, true
		}
		return visibleAsRequester(p, sub), false
	}
	if d, ok := ownClient(p); ok {
		// The user's own client without approvals:decide (the CLI's device login): it sees the user's inbox, the
		// approvals the user may decide or is barred from (own request), as a requester sees them: no preview, no
		// decision through this token (the passkey page decides).
		if err := CanDecide(d, sub, true); err == nil || kelso.CodeOf(err) != problem.NotFound {
			return true, false
		}
	}
	return visibleAsRequester(p, sub), false
}

// byPasskey reports whether p's user may decide rec on kelso's approval page with a passkey: p decides itself, or p
// is the user's own client whose token can't (the CLI's device login, ownClient). The page decides in the user's
// web session, so p's own token constraints (narrower than the user's) aren't asked; the page checks it again.
func byPasskey(p core.Principal, rec record) bool {
	d, err := ResolveDecider(p)
	if err != nil {
		var ok bool
		if d, ok = ownClient(p); !ok {
			return false
		}
	}
	d.Principal.Constraints = core.Constraints{}
	return CanDecide(d, rec.subject(), true) == nil
}

// View implements core.ApprovalService: an approval as p may see it, not_found when p is neither in the
// requester's chain nor allowed to decide it, and the preview only for deciders (08 Delivery).
func (s *Service) View(ctx context.Context, p core.Principal, id core.ApprovalID) (core.ApprovalView, error) {
	sn, err := s.look(ctx, p, id)
	return sn.view, err
}

// seen is an approval as a caller may see it, with what decided that.
type seen struct {
	view  core.ApprovalView
	rec   record
	grant clientGrant
}

func (s *Service) look(ctx context.Context, p core.Principal, id core.ApprovalID) (seen, error) {
	rec, decs, err := s.loadToShow(ctx, p.Workspace, id)
	if err != nil {
		return seen{}, err
	}
	rec = s.known(rec)
	grant := s.clientGrant(ctx, p)
	visible, decider := see(p, rec, grant)
	if !visible {
		return seen{}, kelso.New(problem.NotFound, "approval")
	}
	open := rec.status() == core.ApprovalPending || rec.status() == core.ApprovalApproved
	v, err := s.shown(ctx, rec.view(decs, decider))
	if err != nil {
		return seen{}, err
	}
	if err := s.serviceState(ctx, rec, &v); err != nil {
		return seen{}, err
	}
	if decider && rec.ctx.ServiceQuestion && v.Withheld == nil {
		s.serviceView(ctx, p, rec, &v)
		showAnswers(decs, &v)
	}
	if decider {
		if v.Withheld == nil {
			s.livePreview(ctx, p, &v)
		}
		if d, err := ResolveDecider(p); err == nil {
			s.viewerReason(ctx, d, &v)
		}
	}
	return seen{rec: rec, grant: grant,
		view: core.ApprovalView{Approval: v, CanDecide: decider && open, ByPasskey: open && byPasskey(p, rec)}}, nil
}

// shown is a without the service's content if whoever it came for withdrew from the connection's credential (40 Where it is
// decided): then a says so, and why.
func (s *Service) shown(ctx context.Context, a core.Approval) (core.Approval, error) {
	if a.Origin.NoService {
		return a, nil
	}
	return withhold(a, s.tx(ctx, a.Workspace, func(q *store.Queries) error { return consents.Kept(ctx, q, a.Workspace, a.Origin) }))
}

// approvable refuses, in q's transaction, a yes to rec whose content is withheld or whose call the broker would refuse. It can
// only be denied then.
func approvable(ctx context.Context, q *store.Queries, rec record) error {
	o := rec.origin()
	known, err := consents.Load(ctx, q, rec.workspace(), rec.connection())
	if err != nil {
		return err
	}
	if err := known.Kept(o); err != nil {
		return err
	}
	if rec.ctx.Use != nil {
		_, err = known.ToCome(*rec.ctx.Use)
	}
	return err
}

func withhold(a core.Approval, err error) (core.Approval, error) {
	w := consents.Withheld(err)
	if w == nil {
		return a, err
	}
	a.Withheld, a.Preview, a.File, a.ServiceQuestion = w, kit.Preview{}, nil, nil
	if a.Result != nil {
		r := *a.Result
		r.Summary, a.Result = "", &r
	}
	a.Escapes = slices.DeleteFunc(slices.Clone(a.Escapes), func(e string) bool {
		return strings.HasPrefix(e, "preview.") || strings.HasPrefix(e, "file.") || strings.HasPrefix(e, "result.")
	})
	return a, nil
}

// access is what p, who was shown sn, may be told of the approval. A right that can't be read isn't there.
func (s *Service) access(ctx context.Context, p core.Principal, sn seen) core.ApprovalAccess {
	decides, err := s.mayDecide(ctx, p, sn.rec, sn.grant)
	_, cerr := s.cfg.Connection(ctx, p, string(sn.rec.connection()))
	return core.ApprovalAccess{Principal: p, Decides: decides && err == nil, Connection: cerr == nil}
}

// MayDecide implements core.ApprovalService: the checks a decision of p would meet that don't depend on the approval's
// state or on what p signs. An app passes only for an approval its person may decide through it, now.
func (s *Service) MayDecide(ctx context.Context, p core.Principal, id core.ApprovalID) (bool, error) {
	if ids.Check(ids.PrefixApproval, string(id)) != nil {
		return false, nil
	}
	if _, _, ok := decides(p); !ok {
		return false, nil
	}
	rec, _, err := s.load(ctx, p.Workspace, id)
	if err != nil {
		return refusal(err)
	}
	g, err := s.clientGrantIn(ctx, nil, p)
	if err != nil {
		return refusal(err)
	}
	return s.mayDecide(ctx, p, rec, g)
}

// decides resolves p as one who decides, itself or, client, as an app for its person.
func decides(p core.Principal) (d Decider, client, ok bool) {
	d, err := ResolveDecider(p)
	if err == nil {
		return d, false, true
	}
	d, err = ResolveClientDecider(p)
	return d, true, err == nil
}

// mayDecide is MayDecide for the approval rec and the grant g of p's app.
func (s *Service) mayDecide(ctx context.Context, p core.Principal, rec record, g clientGrant) (bool, error) {
	d, client, ok := decides(p)
	switch {
	case !ok:
		return false, nil
	case client:
		if !g.decide || clientMayDecide(d, rec.subject(), true, g.all) != nil || clientPolicy(rec.spec, rec.ctx.Floor, nil) != nil {
			return false, nil
		}
	case CanDecide(d, rec.subject(), true) != nil:
		return false, nil
	}
	if err := s.resolvedNow(ctx, nil, d, rec); err != nil {
		return refusal(err)
	}
	return true, nil
}

// refusal is the answer of a check that ended with err: no, unless the check itself failed.
func refusal(err error) (bool, error) {
	if c := kelso.CodeOf(err); c == "" || c == problem.Internal {
		return false, err
	}
	return false, nil
}

// livePreview replaces a's stored preview with the one Config.Previews renders for viewer, display-escaped like any
// preview, when it renders one. It runs outside any transaction of this service.
func (s *Service) livePreview(ctx context.Context, viewer core.Principal, a *core.Approval) {
	if s.cfg.Previews == nil {
		return
	}
	pv, ok := s.cfg.Previews.ViewPreview(ctx, viewer, *a)
	if !ok {
		return
	}
	var dp display
	a.Preview = kit.Preview{Before: dp.text("preview.before", pv.Before), After: dp.text("preview.after", pv.After),
		Text: dp.text("preview.text", pv.Text)}
	for i, n := range pv.RiskNotes {
		a.Preview.RiskNotes = append(a.Preview.RiskNotes, dp.line(fmt.Sprintf("preview.risk_notes[%d]", i), n))
	}
	var kept []string
	for _, e := range a.Escapes {
		if !strings.HasPrefix(e, "preview.") {
			kept = append(kept, e)
		}
	}
	if es := append(kept, dp.escapes()...); len(es) > 0 {
		slices.Sort(es)
		a.Escapes = es
	} else {
		a.Escapes = nil
	}
}

// List implements core.ApprovalService: approvals visible to p (see View), newest first, with an opaque cursor,
// narrowed by f's history filters. Stored previews are included only where p may decide; live previews only in
// View. Each item says whether p may decide it now, its group (core.Approval.Group) and, for one p may decide, why
// it is approved on its own, if it is (core.ApprovalView.SingleReason).
func (s *Service) List(ctx context.Context, p core.Principal, f core.ApprovalFilter) ([]core.ApprovalView, string, error) {
	wsp := p.Workspace
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return nil, "", kelso.New(problem.Unauthenticated, "")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultListLimit
	}
	limit = min(limit, MaxListLimit)
	var sts []string
	for _, st := range f.Status {
		if !slices.Contains(statuses, st) {
			return nil, "", invalid("status")
		}
		sts = append(sts, string(st))
	}
	before, beforeID, err := parseCursor(f.Cursor)
	if err != nil {
		return nil, "", err
	}
	if !f.Until.IsZero() && f.Until.Before(before) {
		before, beforeID = f.Until, ""
	}
	if f.Connection != "" && ids.Check(ids.PrefixConnection, string(f.Connection)) != nil {
		return nil, "", invalid("connection")
	}
	if len(f.Op) > 200 || len(f.Requester) > 200 {
		return nil, "", invalid("filter")
	}
	s.expireForList(ctx, wsp)
	now := s.now()
	grant := s.clientGrant(ctx, p)
	type seen struct {
		rec     record
		decider bool
	}
	var page []seen
	var out []core.ApprovalView
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		// Read until one visible row past the page is found (so the cursor is only set when a next page exists).
	scan:
		for {
			rows, err := q.ApprovalList(ctx, store.ApprovalListParams{
				WorkspaceID: string(wsp), BeforeCreated: before, BeforeID: beforeID, Statuses: nonNil(sts), Lim: MaxListLimit,
				ConnectionID: string(f.Connection), Op: f.Op, Requester: string(f.Requester), Since: f.Since, Now: now,
			})
			if err != nil {
				return internal("list", err)
			}
			for _, r := range rows {
				before, beforeID = r.CreatedAt, r.ID
				rec, err := decodeRecord(r)
				if err != nil {
					return internal("decode", err)
				}
				if rec.due(now) { // it couldn't be ended
					rec.row.Status = string(core.ApprovalExpired)
				}
				if v, d := see(p, rec, grant); v {
					page = append(page, seen{rec, d})
					if len(page) > limit {
						break scan
					}
				}
			}
			if len(rows) < MaxListLimit {
				break
			}
		}
		cons := make([]core.ConnectionID, 0, len(page))
		for _, x := range page {
			cons = append(cons, x.rec.connection())
		}
		known, err := consents.Load(ctx, q, wsp, cons...)
		if err != nil {
			return err
		}
		for _, x := range page[:min(len(page), limit)] {
			decs, err := q.ApprovalDecisions(ctx, string(wsp), x.rec.row.ID)
			if err != nil {
				return internal("decisions", err)
			}
			pending := x.rec.status() == core.ApprovalPending
			a := x.rec.view(decs, x.decider)
			if a, err = withhold(a, known.Kept(a.Origin)); err != nil {
				return err
			}
			if x.decider && x.rec.ctx.ServiceQuestion && a.Withheld == nil {
				showAnswers(decs, &a)
			}
			out = append(out, core.ApprovalView{Approval: a,
				CanDecide: x.decider && pending, ByPasskey: pending && byPasskey(p, x.rec)})
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	// Why an approval is approved alone, outside the transaction: a session's current taint is its own read.
	dec, derr := ResolveDecider(p)
	taints := map[string]core.Taint{}
	for i, x := range page[:min(len(page), limit)] {
		if !out[i].CanDecide || derr != nil {
			continue
		}
		why, err := s.singleReason(ctx, dec, x.rec, taints)
		if err != nil {
			return nil, "", err
		}
		out[i].SingleReason = why
	}
	// Live previews (Config.Previews) are rendered in View only, when a decider opens an approval: a list shows the
	// stored preview, so a page costs no unwrap or screening per row.
	next := ""
	if len(page) > limit {
		last := page[limit-1].rec.row
		next = formatCursor(last.CreatedAt, last.ID)
	}
	if out == nil {
		out = []core.ApprovalView{}
	}
	return out, next, nil
}

// expireForList ends what is due. What can't be ended keeps nobody from the rest: it is listed as expired all the same, and the
// sweep goes on trying, and warns of it.
func (s *Service) expireForList(ctx context.Context, wsp core.WorkspaceID) {
	ctx, cancel := context.WithTimeout(ctx, listExpiry)
	defer cancel()
	if _, err := s.sweepExpired(ctx, wsp, new(jobs.Rows)); err != nil {
		s.cfg.Log.DebugContext(ctx, "approvals that are over couldn't be ended; the list shows them as expired", "workspace", string(wsp), "err", err)
	}
}

// farFuture is the cursor of the first page.
var farFuture = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// formatCursor encodes a (created_at, id) position. It isn't secret: it only names a row the caller has seen.
func formatCursor(t time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(t.UnixMicro(), 10) + "." + id))
}

// parseCursor reverses formatCursor; "" is the first page. Anything else is cursor_invalid.
func parseCursor(c string) (time.Time, string, error) {
	if c == "" {
		return farFuture, "", nil
	}
	bad := kelso.New(problem.CursorInvalid, "")
	if len(c) > 128 {
		return time.Time{}, "", bad
	}
	raw, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return time.Time{}, "", bad
	}
	us, id, ok := strings.Cut(string(raw), ".")
	if !ok || ids.Check(ids.PrefixApproval, id) != nil {
		return time.Time{}, "", bad
	}
	n, err := strconv.ParseInt(us, 10, 64)
	if err != nil || n < 0 || n > farFuture.UnixMicro() {
		return time.Time{}, "", bad
	}
	return time.UnixMicro(n).UTC(), id, nil
}

// waitScopes are the scopes that let a principal wait on an approval; one is enough.
var waitScopes = []string{core.ScopeApprovalsWait, core.ScopeOpsRead, core.ScopeOpsWrite}

func mayWait(p core.Principal) bool { return slices.ContainsFunc(waitScopes, p.HasScope) }

// Wait implements core.ApprovalService: it long-polls until the approval visible to p reaches a terminal status or
// the timeout (at most MaxWait) passes, and returns its state then. Changes made by this instance wake it at once;
// changes by other instances are seen within the poll interval. It ends with the caller's access, and every answer, also
// one that needed no wait, is what the caller may see by then: it comes with the access that says so.
func (s *Service) Wait(ctx context.Context, p core.Principal, id core.ApprovalID, timeout time.Duration) (core.Approval, core.ApprovalAccess, error) {
	sn, err := s.lookWithin(ctx, p, id)
	if err != nil {
		return core.Approval{}, core.ApprovalAccess{}, err
	}
	if s.cfg.Access == nil {
		return core.Approval{}, core.ApprovalAccess{}, kelso.Wrap(problem.Internal, errors.New("approvals: no access check"), "")
	}
	w, err := s.cfg.Access.WatchAccess(p)
	if err != nil {
		return core.Approval{}, core.ApprovalAccess{}, err
	}
	defer w.Close()
	scoped := mayWait(p)
	check := func(ctx context.Context) error {
		if p, err = w.Check(ctx); err != nil {
			return err
		}
		if scoped && !mayWait(p) {
			return core.MissingScope(p, core.ScopeApprovalsWait)
		}
		return nil
	}
	deadline := time.Now().Add(min(timeout, MaxWait))
	for timeout > 0 && (!Terminal(sn.view.Approval.Status) || serviceResponseWaiting(sn.view.Approval)) {
		changed, cancel := s.subscribe(id)
		sn, err = s.lookWithin(ctx, p, id)
		left := time.Until(deadline)
		if err != nil || Terminal(sn.view.Approval.Status) && !serviceResponseWaiting(sn.view.Approval) || left <= 0 {
			cancel()
			if err != nil {
				return core.Approval{}, core.ApprovalAccess{}, err
			}
			break
		}
		err = w.Wait(ctx, changed, min(left, s.cfg.Poll))
		cancel()
		if err != nil {
			return core.Approval{}, core.ApprovalAccess{}, err
		}
		if w.Stale() {
			if err := check(ctx); err != nil {
				return core.Approval{}, core.ApprovalAccess{}, err
			}
		}
	}
	// The check comes last: what a read took long to answer may be of an access that ended meanwhile. So a check that finds
	// another access than the read had means one more read, and one more check.
	settle, stop := context.WithTimeout(ctx, s.cfg.ReadTimeout)
	defer stop()
	for {
		read := s.access(settle, p, sn)
		if err := check(settle); err != nil {
			return core.Approval{}, core.ApprovalAccess{}, unsettled(ctx, settle, err)
		}
		if core.SameAccess(read.Principal, p) {
			read.Principal = p
			return sn.view.Approval, read, nil
		}
		if sn, err = s.lookWithin(settle, p, id); err != nil {
			return core.Approval{}, core.ApprovalAccess{}, unsettled(ctx, settle, err)
		}
	}
}

// lookWithin is look for a waiting caller: a database that hangs must not hold the wait past its timeout or its access.
func (s *Service) lookWithin(ctx context.Context, p core.Principal, id core.ApprovalID) (seen, error) {
	rctx, cancel := context.WithTimeout(ctx, s.cfg.ReadTimeout)
	defer cancel()
	sn, err := s.look(rctx, p, id)
	return sn, unsettled(ctx, rctx, err)
}

// unsettled is err, or transient when it came because bounded, a deadline of the wait's own inside ctx, was over. That one
// isn't wrapped: a caller takes an expired deadline for its own.
func unsettled(ctx, bounded context.Context, err error) error {
	if err != nil && bounded.Err() != nil && ctx.Err() == nil && !problem.TokenRefused(kelso.CodeOf(err)) {
		return kelso.New(problem.Transient, "")
	}
	return err
}

func serviceResponseWaiting(a core.Approval) bool {
	return a.Kind == "service" && a.Status == core.ApprovalDenied && (a.ServiceStatus == "pending" || a.ServiceStatus == "executing")
}
