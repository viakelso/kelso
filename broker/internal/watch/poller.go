package watch

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
	"viakelso.com/kelso/pkg/pollspec"
	"viakelso.com/kelso/pkg/watchwire"
)

// PollTimeout bounds one request of a poll (as a call's default lim.tmo).
const PollTimeout = 30 * time.Second

// ReceiptLog is the broker's receipt log (receipts.Log): every poll appends one receipt with src.
type ReceiptLog interface {
	Append(ctx context.Context, r grant.Receipt) ([]byte, uint64, error)
	Healthy() bool
}

// RefusalError is a poll request refused by a verification step; Code is the step's refusal code
// (grant.Refusal*), as a call would get it. Unsent marks a refusal before anything left the broker for the
// request (pollspec.ErrNotSent), so the poll doesn't count it as sent.
type RefusalError struct {
	Code   string
	Unsent bool
}

func (e *RefusalError) Error() string { return "watch: poll refused: " + e.Code }

// Is reports an unsent refusal as pollspec.ErrNotSent.
func (e *RefusalError) Is(target error) bool { return e.Unsent && target == pollspec.ErrNotSent }

func refused(code string) error { return &RefusalError{Code: code} }

// unsent is refused for a request refused before it was sent.
func unsent(code string) error { return &RefusalError{Code: code, Unsent: true} }

// pollRun is one poll's requests through verification steps 5–12 (06 Verification order), with the source record
// as the standing authority in place of a grant (23 Source records: "No grant per poll").
type pollRun struct {
	out   verify.Outbound
	mail  verify.Mail
	scan  verify.Scanner
	lim   PollLimiter
	src   string // the source's id
	rec   brokerlocal.ConnectionRecord
	m     *state.Manifest
	bound *manifest.Bound
	g     grant.Grant // the poll's description for the ceiling and the outbound; never signed
	spec  manifest.WatchSpec
	// now is the source as it is stored now, false once it was removed. Whom and what it is for can change while a poll with
	// several requests runs, and each request goes by what holds then.
	now func() (brokerlocal.SourceRecord, bool)
	// noFirst refuses the fan-out's recency request (each.first): the scheduler couldn't reserve it from its own
	// rate group (PollScheduler.reserveFirst), so the poll keeps to its turns.
	noFirst bool
	// firstSent says the poll has asked its recency request: one a poll, the one the scheduler reserved.
	firstSent bool

	rh     []byte // the first request's hash (the receipt's rh)
	status int
	scrub  int
	acct   string
}

// prepare runs steps 5 and 6 for a poll of src: the store and the receipt log are available, the connection
// exists and has the kind, and its ceiling allows the kind's read op for the source's root. It re-reads the
// record on every poll, so a narrowed ceiling or a disabled connection stops the next poll.
func prepare(st *state.State, rl ReceiptLog, rec brokerlocal.SourceRecord) (*pollRun, error) {
	if !st.Store().Available() || !rl.Healthy() {
		return nil, refused(grant.RefusalStoreUnavailable)
	}
	conn, ok, err := st.Record(rec.Con)
	if err != nil {
		return nil, refused(grant.RefusalStoreUnavailable)
	}
	if !ok {
		return nil, refused(grant.RefusalConnectionUnknown)
	}
	m, spec, ok := specOf(st.Manifests(), conn, rec.Kind)
	if !ok {
		return nil, refused(grant.RefusalRouteMismatch)
	}
	g := pollGrant(rec, spec.Op)
	if err := ceiling.Check(conn, g, false); err != nil {
		return nil, refused(grant.RefusalCeilingDenied)
	}
	bound, err := m.Router.Bind(conn.Config)
	if err != nil {
		return nil, refused(grant.RefusalRouteMismatch)
	}
	return &pollRun{rec: conn, m: m, bound: bound, g: g, spec: spec, acct: conn.Account}, nil
}

// present takes up whom and what the source is for now, before a request.
func (p *pollRun) present() error {
	if p.now == nil {
		return nil
	}
	rec, ok := p.now()
	if !ok {
		return unsent(grant.RefusalCanceled)
	}
	p.g = pollGrant(rec, p.spec.Op)
	return nil
}

// Do implements pollspec.Doer: steps 8 (manifest route), 10 and 11 (fence, SSRF guard, credential injection,
// through the Outbound) and 12 (size cap, coded bodies, account pin, leak scan) for one request.
func (p *pollRun) Do(ctx context.Context, r pollspec.Request) (pollspec.Response, error) {
	slot := r.Slot
	if slot == "" {
		slot = brokerlocal.SlotDefault
	}
	if err := p.present(); err != nil {
		return pollspec.Response{}, err
	}
	if r.Verb != "" {
		return p.doMail(ctx, r, slot) // mail.go
	}
	// Step 8: a slot of the record, a route of the kind's read op (under the base the request names), a read. A
	// fan-out's recency request (each.first) is a route of its own read op instead, which the ceiling must allow
	// for the source's root as it allows the kind's.
	if brokerlocal.IsAppSlot(slot) || !slices.Contains(p.rec.Slots, slot) {
		return pollspec.Response{}, unsent(grant.RefusalRouteMismatch)
	}
	op, g := p.spec.Op, p.g
	// The recency request is the one marked First or naming an op other than the kind's: either way it is charged
	// as one (one a poll, refused when its rate group had no budget), so its group's accounting can't be outrun.
	if first := r.First || (r.Op != "" && r.Op != op); first {
		if p.spec.Each == nil || p.spec.Each.First == nil {
			return pollspec.Response{}, unsent(grant.RefusalRouteMismatch)
		}
		if p.noFirst || p.firstSent {
			return pollspec.Response{}, unsent(grant.RefusalRateLimited)
		}
		p.firstSent = true
	}
	if r.Op != "" && r.Op != op {
		if e := p.spec.Each; e == nil || e.First == nil || e.First.Op != r.Op {
			return pollspec.Response{}, unsent(grant.RefusalRouteMismatch)
		}
		op = r.Op
		g.Act.Op = op
		if err := ceiling.Check(p.rec, g, false); err != nil {
			return pollspec.Response{}, unsent(grant.RefusalCeilingDenied)
		}
	}
	var t netguard.Target
	var err error
	if r.URL != "" {
		t, err = netguard.ParseURL(r.URL)
	} else {
		t, err = p.bound.URLAt(slot, r.Base, r.Path, r.Query)
	}
	if err != nil {
		return pollspec.Response{}, unsent(grant.RefusalRouteMismatch)
	}
	match, err := p.bound.MatchOp(op, r.Method, t)
	if err != nil || match.Slot != slot || manifest.OpClass(match.Op).Kind != manifest.KindRead ||
		(r.URL == "" && match.Route.Base != r.Base) {
		return pollspec.Response{}, unsent(grant.RefusalRouteMismatch)
	}
	h := http.Header{}
	for k, vs := range r.Header {
		if grant.ForbiddenHeader(k) {
			return pollspec.Response{}, unsent(grant.RefusalRequestMismatch)
		}
		for _, v := range vs {
			h.Add(k, v)
		}
	}
	url, err := grant.NormalizeURL(t.String())
	if err != nil {
		return pollspec.Response{}, unsent(grant.RefusalRouteMismatch)
	}
	if p.rh == nil {
		if p.rh, err = grant.RequestHash(r.Method, url, h, r.Body); err != nil {
			return pollspec.Response{}, unsent(grant.RefusalRequestMismatch)
		}
	}
	maxb := int64(watchwire.MaxPageBytes)
	if l := p.m.Manifest.Limits; l != nil && l.MaxResponseBytes > 0 {
		maxb = min(maxb, l.MaxResponseBytes)
	}
	g.Act.Slot = slot
	if p.lim != nil {
		release, err := p.lim.AcquirePoll(p.rec.ID, p.src, p.rec.Ceiling.Rate)
		if err != nil {
			return pollspec.Response{}, unsent(grant.RefusalRateLimited)
		}
		defer release()
	}
	ctx, cancel := context.WithTimeout(ctx, PollTimeout)
	defer cancel()
	// Steps 10 and 11.
	resp, err := p.out.Do(ctx, verify.Call{RateGroup: p.m.Manifest.CallRateGroup(match.Op, match.Route), Grant: g, Record: p.rec, Manifest: p.m, Route: &match, Slot: slot,
		Method: r.Method, URL: url, Header: h, Body: r.Body, MaxResponseBytes: maxb})
	if err != nil {
		var oe *verify.OutboundError
		if errors.As(err, &oe) {
			return pollspec.Response{}, refused(oe.Code)
		}
		return pollspec.Response{}, refused(grant.RefusalUpstreamError)
	}
	defer func() {
		for _, s := range resp.Injected {
			clear(s)
		}
	}()
	p.status = resp.Status
	if resp.Account != "" {
		p.acct = resp.Account
	}
	// Step 12. A fan-out's listing (Partial) over the cap is answered in part, its first maxb bytes marked
	// truncated: the poll reads the containers they hold whole and reports a gap (pollspec), instead of failing
	// every poll of an account in very many channels. The part loses any tail that starts a secret (the cut can
	// fall inside one, which the scan, matching whole forms, would miss) and is leak-scanned like any answer; only
	// container ids of whole elements leave it. Never for a route that pins the account: that check needs the whole
	// answer.
	truncated := resp.Truncated || int64(len(resp.Body)) > maxb
	if truncated && (!r.Partial || match.Route.Account != "") {
		return pollspec.Response{}, refused(grant.RefusalResponseTooLarge)
	}
	if truncated {
		resp.Body = leakscan.TrimPartial(resp.Injected, resp.Body[:min(int64(len(resp.Body)), maxb)])
	}
	for _, k := range []string{"Content-Encoding", "Transfer-Encoding"} {
		for _, v := range resp.Header.Values(k) {
			if v = strings.ToLower(strings.TrimSpace(v)); v != "" && v != "identity" && v != "chunked" {
				return pollspec.Response{}, refused(grant.RefusalUpstreamError) // polls take no coded bodies
			}
		}
	}
	if match.Route.Account != "" && p.rec.Account != "" && resp.Status >= 200 && resp.Status < 300 {
		got, ok := verify.AccountID(resp.Body, []string{match.Route.Account},
			p.m.Manifest.Account != nil && p.m.Manifest.Account.Lower)
		if !ok || got != p.rec.Account {
			return pollspec.Response{}, refused(grant.RefusalAccountMismatch)
		}
	}
	rh := resp.Header.Clone()
	if rh == nil {
		rh = http.Header{}
	}
	for _, k := range []string{"Set-Cookie", "Set-Cookie2", "Www-Authenticate", "Proxy-Authenticate",
		"Authentication-Info", "Proxy-Authentication-Info", "Content-Encoding", "Transfer-Encoding", "Content-Length"} {
		rh.Del(k)
	}
	rh, body, n := p.scan.Scan(resp.Injected, rh, resp.Body)
	p.scrub += max(n, 0)
	return pollspec.Response{Status: resp.Status, Header: rh, Body: body, URL: url, Truncated: truncated}, nil
}

// pollReceipt builds a poll's receipt v2 (api/cddl/receipt.cddl): call "poll", a random gid, op the kind's read
// op, con and src; rh the hash of the poll's first request (or of the source id when the poll was refused before
// a request); st the last status; respd SHA-256 of the batch's pages as watchwire.EncodePages encodes them (an
// empty poll: of no pages).
func pollReceipt(src brokerlocal.SourceRecord, op string, p *pollRun, pages [][]byte, out, ref string, t0, t1 time.Time) grant.Receipt {
	gid := make([]byte, 16)
	_, _ = rand.Read(gid)
	rh := []byte(nil)
	r := grant.Receipt{V: grant.ReceiptV2, Gid: gid, Call: grant.ReceiptCallPoll, Out: out, Ref: ref,
		T0: ms(t0), T1: max(ms(t1), ms(t0)), Op: op, Con: src.Con, Src: src.ID, Empty: len(pages) == 0}
	if p != nil {
		rh, r.St, r.Scrub, r.Acct = p.rh, uint(max(p.status, 0)), uint(p.scrub), p.acct
	}
	if len(rh) != 32 {
		h := sha256.Sum256([]byte("kelso-poll-v1\x00" + src.ID))
		rh = h[:]
	}
	r.RH = rh
	enc, err := watchwire.EncodePages(pages)
	if err != nil {
		enc = nil
	}
	d := sha256.Sum256(enc)
	r.RespD = d[:]
	if r.Out == "ok" {
		r.Ref = ""
	}
	return r
}

func ms(t time.Time) uint64 { return uint64(max(t.UnixMilli(), 0)) }
