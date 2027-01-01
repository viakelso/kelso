package opruntime

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/tlog"
)

// The file step (25 Grant and verification, Streaming): the request of the download op's file: true route, signed
// as an http grant of the download op with xfer, lim.maxb (the decoded cap, or the file's exact size where the
// metadata gives one) and lim.redir (the redirects the manifest allows after the first hop), the call's dh and
// decision, and for an approved call counted against the statement's n. It goes to the call's broker as a streamed
// execution; Transfer reads it, decodes json_base64, and checks the size and the broker's trailer at the end.

// fileRequest is a prepared file step request and its absolute URL, or (a mail download op) the prepared
// imap.fetch_part of the part.
type fileRequest struct {
	p      *kit.Prepared
	target string
	mail   *kit.PreparedMail
}

// prepareFile checks that req is the op's file: true route (kit.Prepare against the op, then Route.File) and makes
// it absolute: on the route's file host when it names one (manifest.ResolveFileHost), else under the slot's fence.
func (c *runCtx) prepareFile(req *kit.Request) (*fileRequest, error) {
	p, err := kit.Prepare(c.op, c.m.Headers, c.m.Limits, req)
	if err != nil {
		return nil, err
	}
	if !p.Route.File || p.Method != http.MethodGet || len(p.Body) > 0 {
		return nil, kelso.New(problem.Internal, "kit.Download with a request that is not the op's file route")
	}
	base, err := p.TargetBaseURL(*c.m, c.conn.Config)
	if err != nil {
		return nil, err
	}
	return &fileRequest{p: p, target: p.URL(base)}, nil
}

// errFileChanged is file_changed (409): the file is not the one the decision (or the handle, or the approval) saw.
func errFileChanged(detail string) error { return kelso.New(problem.FileChanged, detail) }

// fetchStep is a handle fetch's Download: the metadata just read must match the handle's fingerprint and the file
// route's bound parameters the handle's (or its approval's) bind; then the file step runs and its transfer is left
// in fs for the fetch to deliver.
func (c *runCtx) fetchStep(fs *FetchState, fr *fileRequest, meta kit.FileMeta, bind map[string]string) (*kit.Delivery, error) {
	fp := meta.Fingerprint()
	want := kit.Fingerprint{Size: fs.Fingerprint.Size, Type: fs.Fingerprint.Type, Version: fs.Fingerprint.Version}
	if !fp.Equal(want) {
		return nil, errFileChanged("the file's size, type or version changed since the call")
	}
	if fs.Bind != nil && !maps.Equal(fs.Bind, bind) {
		return nil, errFileChanged("the file is not the one the call named")
	}
	if c.rt.cfg.Files == nil {
		return nil, kelso.New(problem.BrokerUpgradeNeeded, "file downloads are not enabled on this gateway")
	}
	if err := c.rt.downloadGate(c, c.call.Descriptor.Workspace, c.call.Descriptor.Connection.ID, c.op, c.broker); err != nil {
		return nil, err
	}
	fs.Meta, fs.Binding = meta, c.op.File.Binding
	tr, err := c.fileStep(fr, meta, -1)
	fs.Transfer = tr
	if err != nil {
		return nil, err
	}
	return &kit.Delivery{Result: kit.FileResult{File: meta.Info(),
		Content: kit.FileContent{Deliver: kit.DeliverHandle, Handle: string(fs.Handle)}}}, nil
}

// fileStep signs and sends the file step and returns its transfer once the broker answered with a stream. The
// transfer is returned (with an error) also when the broker refused or failed the step: the grant reached it, and
// the caller audits it. It is nil only when nothing reached a broker. atMost, when 0 or more, is an inline step's
// bound on a file without an exact size (inlineSize): lim.maxb is no larger, so the broker never sends more than
// the memory the step reserved; a longer file is refused file_too_large, which the transfer marks bounded so the
// inline step falls back to a handle (the bound was the server's listing, wrong, not the cap).
func (c *runCtx) fileStep(fr *fileRequest, meta kit.FileMeta, atMost int64) (*Transfer, error) {
	f := c.rt.cfg.Files
	d := c.call.Descriptor
	wsp := d.Workspace
	capB := c.m.FileMaxBytes()
	if capB == 0 {
		capB = manifest.DefaultMaxBytes
	}
	if f.Policy != nil { // files.max_bytes: the smaller cap wins, a size the metadata doesn't give included
		mb, err := f.Policy.MaxBytes(c, wsp, d.Connection)
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "files policy")
		}
		if mb > 0 && uint64(mb) < capB {
			capB = uint64(mb)
		}
	}
	maxb, exact, bounded := capB, false, false
	if meta.Size >= 0 {
		if uint64(meta.Size) > capB {
			return nil, kelso.New(problem.FileTooLarge, "the file is larger than the cap (the connector's or files.max_bytes)")
		}
		maxb, exact = uint64(meta.Size), true
	} else if atMost >= 0 && uint64(atMost) < maxb {
		maxb, bounded = uint64(atMost), true
	}
	redir := uint64(c.m.FileMaxHops()) //nolint:gosec // 0..5
	xfer := manifest.Xfer(c.op)
	var (
		slot   string
		hash   []byte
		action func(*grant.Action)
		exec   func(*brokerv1.ExecRequest)
	)
	if m := fr.mail; m != nil { // a mail part (32 Attachments): an imap.fetch_part with xfer mime_part
		hash, slot, redir, xfer = m.RH, m.Slot, 0, grant.XferMimePart
		action = func(a *grant.Action) { a.K, a.Verb = grant.ActionMail, m.Verb }
		exec = func(ex *brokerv1.ExecRequest) {
			ex.Action = &brokerv1.ExecRequest_Mail{Mail: &brokerv1.MailRequest{Verb: m.Verb, Args: m.Args,
				CredentialSlot: m.Slot}}
		}
	} else {
		p := fr.p
		var err error
		if hash, err = grant.RequestHash(p.Method, fr.target, p.Header, p.Body); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "request hash")
		}
		slot = p.Slot
		exec = func(ex *brokerv1.ExecRequest) {
			ex.Action = &brokerv1.ExecRequest_Http{Http: &brokerv1.HttpRequest{Method: p.Method, Url: fr.target,
				Headers: protoHeaders(p.Header), CredentialSlot: p.Slot}}
		}
	}
	rh := hash
	if c.call.Approval != "" {
		// A grant of the statement's n is spent once the broker took the step (below): a step the router refuses
		// before sending (rate_limited, no broker) costs none. Check that one is left before signing.
		a, err := f.Approvals.FileApproval(c, wsp, c.call.Approval)
		if err != nil {
			return nil, err
		}
		if !a.Usable {
			return nil, kelso.New(problem.ApprovalClosed, "the approval has no file step grant left")
		}
	}
	c.mu.Lock()
	c.sent++
	n := c.sent
	c.mu.Unlock()
	if limit := c.requestCap(); n > limit {
		return nil, errRequestCap(c.op, limit)
	}
	gid := make([]byte, 16)
	_, _ = rand.Read(gid) // crypto/rand.Read never fails (Go 1.24+)
	signed, consumer, err := c.signFile(gid, slot, rh, xfer, maxb, redir, action)
	if err != nil {
		return nil, err
	}
	now := c.rt.cfg.Clock.Now()
	attempt := "1"
	if fs := fetchOf(c); fs != nil {
		attempt = strconv.Itoa(max(fs.Attempt, 1))
	}
	hold := c.hold() // an approved handle's step is held for its rate tokens as any approved request (06 Held requests)
	ex := &brokerv1.ExecRequest{
		ExecId: string(c.call.Call) + ".f" + attempt + "." + strconv.Itoa(n), Grant: signed,
		DeadlineUnixMs: now.Add(c.rt.cfg.Timeout + hold).UnixMilli(),
		HoldMs:         uint32(hold.Milliseconds()), //nolint:gosec // G115: approvedHold
	}
	exec(ex)
	st, err := f.Streams.ExecuteStream(c, core.ExecRequest{Workspace: wsp, Broker: c.broker, Exec: ex})
	tr := &Transfer{rt: c.rt, ctx: c, wsp: wsp, call: c.call.Call, broker: c.broker, gid: gid, rh: rh, xfer: xfer,
		op: manifest.OpRef(c.op), con: c.call.Descriptor.Connection.ID, pointer: transferPointer(c.op), maxb: maxb,
		exact: exact, bounded: bounded, consumer: consumer, sum: sha256.New()}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			// The grant may have reached the broker, which counts it against the approval's n: count it here too,
			// whatever that answers, as Do adds a grant the request may have left with.
			if c.call.Approval != "" {
				ctx, cancel := audit.Outlive(c)
				_ = f.Approvals.UseFileGrant(ctx, wsp, c.call.Approval)
				cancel()
			}
			tr.status, tr.code = "failed", problem.Transient
			return tr, kelso.Wrap(problem.Transient, err, "broker timeout")
		}
		// The router refused before sending (no broker, in-flight limit, a broker without the file protocol).
		c.openGrant(-1)
		return nil, err
	}
	// The file step's grant is logged on its file.fetched entry only, never in the call's grants (each grant on exactly
	// one entry).
	tr.st = st
	// A step the broker refused rate_limited ran nothing (06 Held requests): it spends none of the approval's n, as
	// one the router refused, so the caller's next attempt after retry_after still has its grant. The refusal must be
	// proved as an approved run's is (refusalProof): a frame whose receipt doesn't verify or says otherwise is counted.
	if r := st.Result(); c.call.Approval != "" && !c.fileStepRanNothing(r, gid, rh) {
		if err := f.Approvals.UseFileGrant(c, wsp, c.call.Approval); err != nil {
			st.Close()
			return tr, err
		}
	}
	if err := tr.head(); err != nil {
		st.Close()
		return tr, err
	}
	tr.r = io.Reader(st)
	if xfer == grant.XferJSONBase64 {
		tr.r = newJSONBase64Reader(st, tr.pointer, maxb)
	}
	return tr, nil
}

// fileStepRanNothing reports whether an approved file step's answer is a rate_limited refusal its receipt proves
// (refusalProof); one that isn't proved is told to OnGrantKept, and counted.
func (c *runCtx) fileStepRanNothing(r *brokerv1.ExecResult, gid, rh []byte) bool {
	if r == nil || r.GetStatus() != brokerv1.ExecResult_REFUSED || r.GetRefusal() != grant.RefusalRateLimited {
		return false
	}
	wsp := c.call.Descriptor.Workspace
	ctx, cancel := audit.Outlive(c)
	defer cancel()
	if err := c.rt.refusalProof(ctx, wsp, c.broker, c.call.Call, r, gid, rh); err != nil {
		if c.rt.cfg.OnGrantKept != nil {
			c.rt.cfg.OnGrantKept(wsp, c.broker, c.call.Call, r.GetRefusal(), err)
		}
		return false
	}
	c.openGrant(-1)
	return true
}

func transferPointer(op manifest.Op) string {
	if op.Transfer == nil {
		return ""
	}
	return op.Transfer.Pointer
}

// signFile signs the file step's grant: the download op, class read, the call's dh and decision, xfer and lim. It returns the
// consumer the grant names too.
func (c *runCtx) signFile(gid []byte, slot string, rh []byte, xfer string, maxb, redir uint64, action func(*grant.Action)) (signed []byte, consumer string, err error) {
	d := c.call.Descriptor
	now := c.rt.cfg.Clock.Now()
	pv := c.call.Decision.PolicyVersion
	g := grant.Grant{
		V: grant.Version, Iss: c.rt.cfg.Issuer, Aud: string(c.broker), Wsp: string(d.Workspace), Gid: gid,
		Iat: uint64(now.Unix()), Exp: uint64(now.Add(GrantLifetime).Unix()), //nolint:gosec // times after 1970
		Call: string(c.call.Call), Con: string(d.Connection.ID),
		Act: grant.Action{K: grant.ActionHTTP, Op: manifest.OpRef(c.op), Slot: slot, RH: rh,
			DH: append([]byte(nil), c.call.DH[:]...), Xfer: xfer},
		Cls:   grant.Class{Kind: manifest.KindRead, Eff: []grant.Effect{}, Crit: false},
		Chain: c.chain,
		Dec:   grant.Decision{Out: string(c.call.Decision.Outcome), PV: pv[:], Rules: append([]string{}, c.call.Decision.Rules...)},
		Lim:   &grant.Limits{MaxB: &maxb, Redir: &redir},
	}
	if action != nil {
		action(&g.Act)
	}
	if err := c.rt.name(&g.Act, c.m, d.Principal, d.Workspace, c.broker); err != nil {
		return nil, "", err
	}
	signed, err = grant.Sign(c, c.signer, g)
	if err != nil {
		return nil, "", notSigned(err)
	}
	c.openGrant(1)
	return signed, g.Act.Consumer, nil
}

// Transfer is one file step as the gateway reads it: the bytes of the file (decoded for json_base64) in order, an
// error instead of io.EOF when the transfer is cut, refused, failed, longer or shorter than the exact size the
// metadata gave (file_changed) or over the cap; and what the audit entry records of it. It implements
// core.FileSource: Trailer describes the delivered bytes (decoded size and digest, the broker's hosts) once Read
// returned io.EOF. Read is for one goroutine; the accessors may be called after it.
type Transfer struct {
	rt      *Runtime
	ctx     context.Context
	wsp     core.WorkspaceID
	call    core.CallID
	broker  core.BrokerID
	op      string            // the op ref the grant names (manifest.OpRef)
	con     core.ConnectionID // the connection the grant names
	gid, rh []byte
	xfer    string
	pointer string
	maxb    uint64
	exact   bool
	bounded bool // maxb is the metadata's bound on an unknown size (kit.FileMeta.SizeAtMost), below the cap

	st  FileStream
	r   io.Reader
	sum hash.Hash
	n   uint64

	mu       sync.Mutex
	done     bool
	err      error
	status   string // ok, failed, refused, unknown
	code     problem.Code
	refusal  string
	http     int
	receipt  []byte // SHA-256 of the receipt
	openings []tlog.Opening
	consumer string // for whom the grant was signed
	hosts    []string
	source   []byte // the broker's body_sha256 (the receipt's respd)
	digest   [32]byte
}

var _ core.FileSource = (*Transfer)(nil)

// fileCeilingDenied is a file step the broker refused at its ceiling (ceiling_denied): the broker says only the
// code, and for a file step the ceiling fields that bound downloads are these three besides access and ops (step 6
// checks the download op like any op), so the detail names them and the command that widens them on the broker host.
// Absent files is read (25 Broker-local state); the usual cause is files: deny or a rate.concurrency of 1.
func fileCeilingDenied(con core.ConnectionID) error {
	return &kelso.Error{Code: problem.BrokerRefused, Refusal: grant.RefusalCeilingDenied,
		Detail: "ceiling_denied: the broker's ceiling for this connection doesn't allow this download: ceiling.access " +
			"and ceiling.ops must allow the download op, ceiling.files " +
			"must be read or allow (absent is read), ceiling.rate.concurrency at least 2, and ceiling.max_file_bytes at " +
			"least the file's size; the broker host's operator widens them with kelso-broker ceiling apply --connection " +
			string(con)}
}

// head checks the broker's first answer: a stream, OK, with a 2xx upstream status.
func (t *Transfer) head() error {
	r := t.st.Result()
	if r == nil {
		return t.fail("unknown", kelso.New(problem.UnknownOutcome, "no result"))
	}
	t.refusal = r.GetRefusal()
	if h := r.GetHttp(); h != nil {
		t.http = int(h.GetStatus())
	}
	switch r.GetStatus() {
	case brokerv1.ExecResult_OK:
	case brokerv1.ExecResult_REFUSED:
		t.recordEnd(r)
		if r.GetRefusal() == grant.RefusalCeilingDenied {
			return t.fail("refused", fileCeilingDenied(t.con))
		}
		return t.fail("refused", t.rt.hostsApp(t.ctx, t.wsp, t.con, refusalOf(r)))
	case brokerv1.ExecResult_FAILED:
		t.recordEnd(r)
		return t.fail("failed", &kelso.Error{Code: problem.Transient, Detail: "broker: file step failed",
			Refusal: r.GetRefusal()})
	default:
		// A download is a read: an unknown outcome is a failure the caller may retry within its attempts.
		return t.fail("unknown", &kelso.Error{Code: problem.Transient, Detail: "broker", Refusal: r.GetRefusal()})
	}
	if !r.GetStream() {
		// A failure before the stream started: a plain result with its receipt, here an upstream status.
		t.recordEnd(r)
	}
	if m := r.GetMail(); m != nil {
		// A mail part (32 Attachments): the server answered the fetch; a NO is a message or part that is gone, or a
		// message an intake connection's check holds (withheld, as a read of it is).
		if m.GetStatus() != mailwire.StatusOK {
			if m.GetCode() == mailwire.CodeHeld {
				return t.fail("ok", kelso.New(problem.WithheldByFilter, "the message is held by the connection's intake check"))
			}
			// With the service's class as its cause: it is the service's not_found (pipeline.Gone).
			return t.fail("ok", kelso.Wrap(problem.NotFound, &kit.Error{Class: kit.ErrNotFound}, "the message or its part is gone"))
		}
		t.http = http.StatusOK
	}
	if t.http < 200 || t.http > 299 {
		header := http.Header{}
		for _, kv := range r.GetHttp().GetHeaders() {
			header.Add(kv.GetName(), kv.GetValue())
		}
		err := ErrorFor(kit.DecodeResponse(&kit.Response{Status: t.http, Header: header}, nil, t.rt.cfg.Clock.Now()))
		return t.fail("ok", err)
	}
	if !r.GetStream() {
		return t.fail("failed", kelso.New(problem.UpstreamError, "the broker did not stream the file step"))
	}
	return nil
}

func (t *Transfer) fail(status string, err error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.err == nil {
		t.status, t.err, t.done = status, err, true
		t.code = kelso.CodeOf(err)
	}
	return t.err
}

// recordEnd keeps the receipt's hash and verifies it against the broker's identity key when one is configured.
func (t *Transfer) recordEnd(a audit.SignedAnswer) {
	if len(a.GetReceipt()) == 0 {
		return
	}
	sum := sha256.Sum256(a.GetReceipt())
	t.receipt, t.openings = sum[:], audit.Openings(a)
	t.rt.verifyReceipt(t.ctx, t.wsp, t.broker, t.call, a, t.gid, t.rh)
}

// Read implements io.Reader.
func (t *Transfer) Read(p []byte) (int, error) {
	t.mu.Lock()
	if t.done {
		err := t.err
		t.mu.Unlock()
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	t.mu.Unlock()
	n, err := t.r.Read(p)
	if n > 0 {
		t.n += uint64(n)
		if t.n > t.maxb {
			t.st.Close()
			if t.exact {
				return 0, t.fail("failed", errFileChanged("the file is longer than its metadata says"))
			}
			return 0, t.fail("failed", kelso.New(problem.FileTooLarge, "the file is larger than its cap"))
		}
		t.sum.Write(p[:n])
	}
	switch {
	case err == nil:
		return n, nil
	case errors.Is(err, io.EOF):
		if ferr := t.finish(); ferr != nil {
			return n, ferr
		}
		return n, io.EOF
	case t.exact && kelso.CodeOf(err) == problem.FileTooLarge:
		// The json_base64 decoder's cap is the exact size: a longer decoded file is not the one the metadata described.
		t.st.Close()
		return n, t.fail("failed", errFileChanged("the file is longer than its metadata says"))
	default:
		return n, t.cut(err)
	}
}

// finish checks a transfer that reached its end: for json_base64 the rest of the JSON is drained, the broker's
// trailer must say OK, and the size must be the metadata's exact size.
func (t *Transfer) finish() error {
	if t.xfer == grant.XferJSONBase64 {
		// The decoder stopped after the file's string; the stream still holds the rest of the JSON (bounded by the
		// broker's encoded cap) and then the trailer.
		if _, err := io.Copy(io.Discard, t.st); err != nil {
			return t.cut(err)
		}
	}
	end := t.st.End()
	if end != nil {
		t.mu.Lock()
		t.hosts = append([]string(nil), end.GetHosts()...)
		t.source = append([]byte(nil), end.GetBodySha256()...)
		t.mu.Unlock()
		t.recordEnd(end)
	}
	if _, ok := t.st.Trailer(); !ok || end == nil {
		return t.fail("failed", kelso.New(problem.Transient, "the file step ended without its trailer"))
	}
	if t.exact && t.n != t.maxb {
		return t.fail("failed", errFileChanged("the file is shorter than its metadata says"))
	}
	t.mu.Lock()
	copy(t.digest[:], t.sum.Sum(nil))
	t.status, t.done = "ok", true
	t.mu.Unlock()
	return nil
}

// cut maps a failed read of the stream to the caller's error.
func (t *Transfer) cut(err error) error {
	t.st.Close()
	if end := t.st.End(); end != nil {
		t.mu.Lock()
		t.hosts = append([]string(nil), end.GetHosts()...)
		t.source = append([]byte(nil), end.GetBodySha256()...)
		t.mu.Unlock()
		t.recordEnd(end)
		code := end.GetRefusal()
		switch end.GetStatus() {
		case brokerv1.ExecResult_REFUSED:
			t.refusal = code
			if code == grant.RefusalResponseTooLarge && t.exact {
				// A longer body stops at maxb, the file's exact size: it is not the file the decision saw.
				return t.fail("refused", errFileChanged("the file is longer than its metadata says"))
			}
			if code == grant.RefusalResponseTooLarge {
				return t.fail("refused", &kelso.Error{Code: problem.FileTooLarge, Refusal: code})
			}
			if code == grant.RefusalCeilingDenied {
				return t.fail("refused", fileCeilingDenied(t.con))
			}
			return t.fail("refused", t.rt.hostsApp(t.ctx, t.wsp, t.con, refusal(code)))
		case brokerv1.ExecResult_FAILED:
			t.refusal = code
			return t.fail("failed", &kelso.Error{Code: problem.Transient, Detail: "broker: file step failed", Refusal: code})
		}
	}
	var ke *kelso.Error
	if errors.As(err, &ke) {
		return t.fail("failed", ke)
	}
	return t.fail("failed", &kelso.Error{Code: problem.Transient, Detail: "the file transfer was cut"})
}

// Trailer implements core.FileSource: the delivered bytes' size and digest and the broker's hosts, after io.EOF.
func (t *Transfer) Trailer() (core.FileTrailer, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.done || t.err != nil {
		return core.FileTrailer{}, false
	}
	return core.FileTrailer{Size: t.n, SHA256: t.digest, Hosts: append([]string(nil), t.hosts...)}, true
}

// Close ends the transfer; an unfinished one is cancelled at the broker.
func (t *Transfer) Close() {
	if t.st != nil {
		t.st.Close()
	}
}

// Err is the transfer's failure, nil while it runs or after it completed.
func (t *Transfer) Err() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

// Hosts are the hosts of every hop, as the broker reported them (after the end).
func (t *Transfer) Hosts() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.hosts...)
}

// SourceSHA256 is the broker's digest of the bytes it streamed (the receipt's respd; for json_base64 the JSON).
func (t *Transfer) SourceSHA256() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.source...)
}

// SHA256 is the digest of the file's bytes (decoded), valid after a complete transfer.
func (t *Transfer) SHA256() [32]byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.digest
}

// Bytes is how many file bytes were read.
func (t *Transfer) Bytes() int64 { return int64(t.n) } //nolint:gosec // bounded by maxb

// Step is the file step as its file.fetched entry records it (audit.FileFetched): a download is never "unknown",
// and a transfer the caller stopped reading early is "failed" (cut).
func (t *Transfer) Step() audit.FileStep {
	t.mu.Lock()
	defer t.mu.Unlock()
	status := t.status
	if status != "ok" && status != "refused" {
		status = "failed"
	}
	x := audit.FileStep{Broker: t.broker, Op: t.op, Connection: t.con, Grant: t.gid, Receipt: t.receipt, Openings: t.openings, Consumer: t.consumer,
		Status: status, BrokerRefusal: t.refusal}
	if t.err != nil {
		x.Refusal = string(t.code)
	}
	return x
}

// auditTransfer appends the file.fetched entry (or file.refused for a type or size refusal) of an inline transfer.
func (c *runCtx) auditTransfer(tr *Transfer, facts audit.FileFacts, cause error) error {
	if c.rt.cfg.Audit == nil || tr == nil {
		return nil
	}
	d := c.call.Descriptor
	var namer audit.FileNamer
	if c.rt.cfg.Files != nil {
		namer = c.rt.cfg.Files.Namer
	}
	obj := audit.FileObject(c, namer, d.Workspace, facts)
	now := c.rt.cfg.Clock.Now()
	// The file step reached a broker: file.fetched with the step, whatever the outcome, so reconcile matches its
	// receipt (a refusal before any step is file.refused).
	step := tr.Step()
	outcome := core.FileDelivered
	switch code := kelso.CodeOf(cause); {
	case cause == nil:
	case code == problem.FileTypeRefused || code == problem.FileTooLarge || code == problem.FileChanged:
		outcome = core.FileRefused
		step.Refusal = string(code)
	default:
		outcome = core.FileFailed
		step.Refusal = string(code)
	}
	e := audit.FileFetched(d.Workspace, c.call.Call, "", outcome, step, obj, now)
	e = audit.WithCaller(e, d.Principal, d.Connection.ID, manifest.OpRef(c.op))
	// The step ran: logged though the caller went.
	if err := audit.Step(c, e.Workspace, e.Kind, func(ctx context.Context) error { return c.rt.cfg.Audit(ctx, e) }); err != nil {
		return &kelso.Error{Code: problem.Internal, Call: string(c.call.Call), Err: err}
	}
	return nil
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

// ---------------------------------------------------------------------------------------------------------------
// json_base64 (25 Per connector: Gmail's attachments): the file is base64 (standard or URL alphabet, padded or
// not) in a JSON string at a pointer of the response body. The decoder streams: it walks the JSON to the pointer
// without holding more than one key, decodes the string's characters as they arrive, and enforces the decoded cap.
// It never panics on any input (fuzzed).
// ---------------------------------------------------------------------------------------------------------------

// errJSONBase64 is the decoder's error for a body that isn't the expected JSON: upstream_error.
func errJSONBase64(what string) error {
	return &kelso.Error{Code: problem.UpstreamError, Detail: "file body: " + what}
}

// Decoder limits.
const (
	jsonMaxDepth = 64
	jsonMaxKey   = 1024
)

type jsonBase64Reader struct {
	br    *bufio.Reader
	path  []string
	maxb  uint64
	out   uint64
	quad  [4]byte
	nq    int
	pad   int
	ready []byte // decoded bytes not yet returned
	state int    // 0: before the value, 1: inside the string, 2: done, 3: inside the string after padding
	err   error
}

func newJSONBase64Reader(src io.Reader, pointer string, maxb uint64) io.Reader {
	r := &jsonBase64Reader{br: bufio.NewReaderSize(src, 32<<10), maxb: maxb}
	path, err := parsePointer(pointer)
	if err != nil {
		r.err = errJSONBase64("bad pointer")
	}
	r.path = path
	return r
}

// parsePointer splits an RFC 6901 pointer of object members ("/data", "/a/b").
func parsePointer(p string) ([]string, error) {
	if p == "" || p[0] != '/' {
		return nil, errors.New("pointer")
	}
	parts := strings.Split(p[1:], "/")
	for i, s := range parts {
		s = strings.ReplaceAll(s, "~1", "/")
		parts[i] = strings.ReplaceAll(s, "~0", "~")
	}
	return parts, nil
}

func (r *jsonBase64Reader) Read(p []byte) (int, error) {
	if len(r.ready) > 0 {
		n := copy(p, r.ready)
		r.ready = r.ready[n:]
		return n, nil
	}
	if r.err != nil {
		return 0, r.err
	}
	if r.state == 0 {
		if err := r.seek(0); err != nil {
			r.err = err
			return 0, err
		}
		r.state = 1
	}
	if r.state == 2 {
		return 0, io.EOF
	}
	if err := r.decodeSome(len(p)); err != nil {
		r.err = err
		if len(r.ready) == 0 {
			return 0, err
		}
	}
	n := copy(p, r.ready)
	r.ready = r.ready[n:]
	if n == 0 && r.state == 2 {
		return 0, io.EOF
	}
	return n, nil
}

func (r *jsonBase64Reader) next() (byte, error) {
	b, err := r.br.ReadByte()
	if errors.Is(err, io.EOF) {
		return 0, errJSONBase64("truncated JSON")
	}
	if err != nil {
		return 0, err
	}
	return b, nil
}

func (r *jsonBase64Reader) skipSpace() (byte, error) {
	for {
		b, err := r.next()
		if err != nil {
			return 0, err
		}
		switch b {
		case ' ', '\t', '\n', '\r':
			continue
		}
		return b, nil
	}
}

// seek walks the object members along the pointer from depth d and stops right after the opening quote of the
// target string.
func (r *jsonBase64Reader) seek(d int) error {
	if d > jsonMaxDepth {
		return errJSONBase64("too deep")
	}
	b, err := r.skipSpace()
	if err != nil {
		return err
	}
	if d == len(r.path) {
		if b != '"' {
			return errJSONBase64("the file is not a string")
		}
		return nil
	}
	if b != '{' {
		return errJSONBase64("no object at the pointer")
	}
	for {
		b, err = r.skipSpace()
		if err != nil {
			return err
		}
		if b == '}' {
			return errJSONBase64("the pointer names no member")
		}
		if b == ',' {
			if b, err = r.skipSpace(); err != nil {
				return err
			}
		}
		if b != '"' {
			return errJSONBase64("bad member")
		}
		key, err := r.readKey()
		if err != nil {
			return err
		}
		if b, err = r.skipSpace(); err != nil {
			return err
		}
		if b != ':' {
			return errJSONBase64("bad member")
		}
		if key == r.path[d] {
			return r.seek(d + 1)
		}
		if err := r.skipValue(0); err != nil {
			return err
		}
	}
}

// readKey reads a member name after its opening quote (escapes decoded), at most jsonMaxKey bytes.
func (r *jsonBase64Reader) readKey() (string, error) {
	var sb strings.Builder
	for {
		b, err := r.next()
		if err != nil {
			return "", err
		}
		switch {
		case b == '"':
			return sb.String(), nil
		case b < 0x20:
			return "", errJSONBase64("control character in a string")
		case b == '\\':
			c, err := r.escape()
			if err != nil {
				return "", err
			}
			sb.WriteRune(c)
		default:
			sb.WriteByte(b)
		}
		if sb.Len() > jsonMaxKey {
			return "", errJSONBase64("member name too long")
		}
	}
}

// escape decodes one escape after its backslash.
func (r *jsonBase64Reader) escape() (rune, error) {
	b, err := r.next()
	if err != nil {
		return 0, err
	}
	switch b {
	case '"', '\\', '/':
		return rune(b), nil
	case 'b':
		return '\b', nil
	case 'f':
		return '\f', nil
	case 'n':
		return '\n', nil
	case 'r':
		return '\r', nil
	case 't':
		return '\t', nil
	case 'u':
		var v rune
		for range 4 {
			h, err := r.next()
			if err != nil {
				return 0, err
			}
			var x byte
			switch {
			case h >= '0' && h <= '9':
				x = h - '0'
			case h >= 'a' && h <= 'f':
				x = h - 'a' + 10
			case h >= 'A' && h <= 'F':
				x = h - 'A' + 10
			default:
				return 0, errJSONBase64("bad escape")
			}
			v = v<<4 | rune(x)
		}
		return v, nil
	}
	return 0, errJSONBase64("bad escape")
}

// skipValue skips one JSON value of any kind.
func (r *jsonBase64Reader) skipValue(depth int) error {
	if depth > jsonMaxDepth {
		return errJSONBase64("too deep")
	}
	b, err := r.skipSpace()
	if err != nil {
		return err
	}
	switch b {
	case '"':
		return r.skipString()
	case '{', '[':
		closing := byte('}')
		if b == '[' {
			closing = ']'
		}
		for first := true; ; first = false {
			c, err := r.skipSpace()
			if err != nil {
				return err
			}
			if c == closing {
				return nil
			}
			if !first {
				if c != ',' {
					return errJSONBase64("bad container")
				}
			} else if err := r.br.UnreadByte(); err != nil {
				return err
			}
			if b == '{' {
				k, err := r.skipSpace()
				if err != nil {
					return err
				}
				if k != '"' {
					return errJSONBase64("bad member")
				}
				if err := r.skipString(); err != nil {
					return err
				}
				if c, err = r.skipSpace(); err != nil {
					return err
				}
				if c != ':' {
					return errJSONBase64("bad member")
				}
			}
			if err := r.skipValue(depth + 1); err != nil {
				return err
			}
		}
	default:
		// A number, true, false or null: its characters up to a delimiter.
		for {
			c, err := r.next()
			if err != nil {
				return err
			}
			if c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
				return r.br.UnreadByte()
			}
			if (c < '0' || c > '9') && (c < 'a' || c > 'z') && c != '-' && c != '+' && c != '.' && c != 'E' {
				return errJSONBase64("bad literal")
			}
		}
	}
}

func (r *jsonBase64Reader) skipString() error {
	for {
		b, err := r.next()
		if err != nil {
			return err
		}
		switch {
		case b == '"':
			return nil
		case b < 0x20:
			return errJSONBase64("control character in a string")
		case b == '\\':
			if _, err := r.escape(); err != nil {
				return err
			}
		}
	}
}

// b64 maps a base64 character of either alphabet to its value; -1 for anything else.
func b64(c rune) int {
	switch {
	case c >= 'A' && c <= 'Z':
		return int(c - 'A')
	case c >= 'a' && c <= 'z':
		return int(c-'a') + 26
	case c >= '0' && c <= '9':
		return int(c-'0') + 52
	case c == '+', c == '-':
		return 62
	case c == '/', c == '_':
		return 63
	}
	return -1
}

// decodeSome decodes string characters until about want bytes are ready or the string ends.
func (r *jsonBase64Reader) decodeSome(want int) error {
	want = max(want, 3)
	for len(r.ready) < want {
		b, err := r.next()
		if err != nil {
			return err
		}
		c := rune(b)
		switch {
		case b == '"':
			return r.end()
		case r.state == 3:
			return errJSONBase64("data after the base64 padding")
		case b < 0x20:
			return errJSONBase64("control character in a string")
		case b == '\\':
			if c, err = r.escape(); err != nil {
				return err
			}
		}
		if c == '=' {
			r.pad++
			r.nq++
			if r.nq == 4 {
				if err := r.flush(); err != nil {
					return err
				}
			}
			continue
		}
		v := b64(c)
		if v < 0 || r.pad > 0 {
			return errJSONBase64("not base64")
		}
		r.quad[r.nq] = byte(v & 0x3f)
		r.nq++
		if r.nq == 4 {
			if err := r.flush(); err != nil {
				return err
			}
		}
	}
	return nil
}

// flush decodes a full quartet (with its padding).
func (r *jsonBase64Reader) flush() error {
	data := 4 - r.pad
	if data < 2 {
		return errJSONBase64("not base64")
	}
	if r.pad > 0 {
		r.state = 3 // padding seen: only the closing quote may follow
	}
	return r.emit(data)
}

// emit appends the bytes of the first data characters of the quartet.
func (r *jsonBase64Reader) emit(data int) error {
	q := r.quad
	v := uint32(q[0])<<18 | uint32(q[1])<<12 | uint32(q[2])<<6 | uint32(q[3])
	n := data - 1 // 2 chars: 1 byte, 3: 2, 4: 3
	if n > 0 && r.out+uint64(n) > r.maxb {
		return &kelso.Error{Code: problem.FileTooLarge, Detail: "the decoded file is larger than its cap"}
	}
	out := []byte{byte(v >> 16 & 0xff), byte(v >> 8 & 0xff), byte(v & 0xff)}
	r.ready = append(r.ready, out[:n]...)
	r.out += uint64(n) //nolint:gosec // 1..3
	r.quad, r.nq, r.pad = [4]byte{}, 0, 0
	return nil
}

// end handles the closing quote: an unpadded tail of 2 or 3 characters is decoded (the URL alphabet's raw form).
func (r *jsonBase64Reader) end() error {
	switch {
	case r.nq == 0:
	case r.pad > 0 || r.nq == 1:
		return errJSONBase64("not base64")
	default:
		if err := r.emit(r.nq); err != nil {
			return err
		}
	}
	r.state = 2
	return nil
}
