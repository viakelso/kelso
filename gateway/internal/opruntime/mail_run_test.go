package opruntime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	mailc "viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
)

// mailEnv runs the mail connector's ops through the runtime; answer plays the broker for each verb.
type mailEnv struct {
	capEnv
	audit     *auditSink
	verbs     []string
	refuse    map[string]brokerv1.ExecResult_Status // verbs the broker doesn't execute: refused, failed or unknown
	rateLimit map[string]int                        // verbs the broker refuses rate_limited this many times first
	notSent   map[string]error                      // verbs the router refuses before sending, once each
	down      map[string]string                     // verbs whose server the broker can't reach: the refusal detail
	holds     []uint32                              // each request's hold_ms
	approvals *statement
	// refusalReceipt alters the receipt the broker signs for a refusal (endpoint_unreachable, and rate_limited when
	// limitReceipt is set); nil keeps it genuine. noReceipt sends a refusal without one.
	refusalReceipt func(*grant.Receipt)
	limitReceipt   bool
	noReceipt      bool
	kept           []string // OnGrantKept: the refusal and why its grant stayed counted
	gpub           ed25519.PublicKey
	bpriv          ed25519.PrivateKey
}

// refusal answers req as the broker refusing it with code: with the receipt the broker signs for it (alterable by
// refusalReceipt) when signed, without one when not or when noReceipt is set.
func (e *mailEnv) refusal(req core.ExecRequest, code, detail string, signed bool) (core.ExecResult, error) { //nolint:unparam // the router's signature
	res := &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED, Refusal: code,
		RefusalDetail: detail}
	if code == grant.RefusalRateLimited {
		res.RetryAfterMs = 5
	}
	if !signed || e.noReceipt {
		return core.ExecResult{Result: res}, nil
	}
	g, err := grant.Verify(req.Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
		Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.gpub}}})
	if err != nil {
		panic(err) // a router error would read as a refusal before sending
	}
	now := uint64(time.Now().UnixMilli())
	rc := grant.Receipt{V: grant.ReceiptV1, Brk: g.Aud, Gid: g.Gid, Call: g.Call, RH: g.Act.RH, Out: "refused",
		Ref: code, RespD: make([]byte, 32), T0: now, T1: now}
	if e.refusalReceipt != nil {
		e.refusalReceipt(&rc)
	}
	if res.Receipt, err = grant.SignReceipt(context.Background(), signer{rc.Brk, e.bpriv}, rc); err != nil {
		panic(err) // a router error would read as a refusal before sending
	}
	return core.ExecResult{Result: res}, nil
}

// statement plays an approval's consumed statement: at most n grants counted (UseGrant), less those given back
// (ReturnGrant).
type statement struct {
	asked, silent int // the request the database is silent at, from 1
	core.ApprovalService
	n, used, returned int
}

func (s *statement) UseGrant(ctx context.Context, _ core.WorkspaceID, _ core.ApprovalID) error {
	if s.asked++; s.asked == s.silent {
		<-ctx.Done()
		return ctx.Err()
	}
	if s.used-s.returned >= s.n {
		return kelso.New(problem.ApprovalClosed, "grants used up or statement expired")
	}
	s.used++
	return nil
}

func (s *statement) ReturnGrant(context.Context, core.WorkspaceID, core.ApprovalID) error {
	if s.used-s.returned <= 0 {
		return kelso.New(problem.ApprovalClosed, "no grant counted")
	}
	s.returned++
	return nil
}

func newMailEnv(t *testing.T, c kit.Connector, answer func(verb string) mailwire.Result) *mailEnv {
	t.Helper()
	mf, err := manifests.Get("mail", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: c, Manifest: m})
	if err != nil {
		t.Fatal(err)
	}
	cs := conns{{Ref: core.ConnectionRef{ID: "con_c", Label: "c", Connector: c.ID, Scope: "shared"},
		Major: c.Major, Status: catalog.StatusActive, AccountID: "me@example.com",
		Config: map[string]string{"login": "me@example.com", "imap_host": "imap.example.com", "smtp_host": "smtp.example.com"}}}
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	bpub, bpriv, _ := ed25519.GenerateKey(rand.Reader)
	brk := core.BrokerID(grant.BrokerID(bpub))
	e := &mailEnv{audit: &auditSink{}, approvals: &statement{n: 3}, gpub: gpub, bpriv: bpriv}
	router := &fakes.BrokerRouter{Broker: brk, Func: func(req core.ExecRequest) (core.ExecResult, error) {
		verb := req.Exec.GetMail().GetVerb()
		e.verbs = append(e.verbs, verb)
		e.holds = append(e.holds, req.Exec.GetHoldMs())
		if err, ok := e.notSent[verb]; ok {
			delete(e.notSent, verb)
			return core.ExecResult{}, err
		}
		if e.rateLimit[verb] > 0 {
			e.rateLimit[verb]--
			return e.refusal(req, grant.RefusalRateLimited, "", e.limitReceipt)
		}
		if d, ok := e.down[verb]; ok {
			return e.refusal(req, grant.RefusalEndpointUnreachable, d, true)
		}
		if st, ok := e.refuse[verb]; ok {
			code := grant.RefusalStoreUnavailable
			if st != brokerv1.ExecResult_REFUSED {
				code = grant.RefusalUpstreamError // the transport's failure: a session cut off midway
			}
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: st,
				Refusal: code}}, nil
		}
		res := answer(verb)
		body, _ := json.Marshal(res)
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Mail: &brokerv1.MailResponse{Status: res.Status, Code: res.Code, SmtpCode: res.SMTP, BodySize: uint64(len(body))}},
			Body: body}, nil
	}}
	rt, err := opruntime.New(opruntime.Config{Registry: reg, Connections: cs, Router: router, Approvals: e.approvals,
		Signer: signer{"key_g", gpriv}, Issuer: "https://gw.test", Cursors: keyOf(make([]byte, 32)),
		Brokers: brokerKeys{brk: bpub},
		Audit:   e.audit.append,
		// A write's declared read of the message it changes (screened: download_reads.go) is allowed and bound.
		Authorize: opruntime.ReadAuthorizerFunc(func(context.Context, core.Principal, core.ConnectionID, string, int,
			json.RawMessage) error {
			return nil
		}),
		WriteReads: opruntime.WriteReadAuthorizerFunc(func(context.Context, core.Principal, core.ConnectionID, string, int,
			json.RawMessage, map[string][]string) (bool, error) {
			return true, nil
		}),
		OnGrantKept: func(_ core.WorkspaceID, _ core.BrokerID, _ core.CallID, refusal string, err error) {
			e.kept = append(e.kept, refusal+": "+err.Error())
		}})
	if err != nil {
		t.Fatal(err)
	}
	e.capEnv = capEnv{rt: rt, cat: catalog.New(reg, cs, nil), router: router, conn: "c"}
	return e
}

// mailServer answers verbs as a server with the special-use folders would; a fetch finds message 4, move answers no
// (the message is gone by then) and submit answers smtp.
func mailServer(smtp uint32) func(verb string) mailwire.Result {
	return func(verb string) mailwire.Result {
		switch verb {
		case mailwire.VerbList:
			return mailwire.Result{Status: mailwire.StatusOK, Folders: []mailwire.Folder{{Name: "INBOX"},
				{Name: "Sent", Attrs: []string{`\Sent`}}, {Name: "Trash", Attrs: []string{`\Trash`}}}}
		case mailwire.VerbSubmit:
			st := mailwire.StatusOK
			if smtp >= 400 {
				st = mailwire.StatusNo
			}
			return mailwire.Result{Status: st, SMTP: smtp}
		case mailwire.VerbAppend:
			return mailwire.Result{Status: mailwire.StatusOK, Appended: &mailwire.Appended{UIDValidity: 7, UID: 3}}
		case mailwire.VerbMove:
			return mailwire.Result{Status: mailwire.StatusNo, Code: "NONEXISTENT"}
		case mailwire.VerbFetchMeta: // the message a write reads first, gone by its move
			return mailwire.Result{Status: mailwire.StatusOK, Messages: []mailwire.Message{{UID: 4,
				Envelope: &mailwire.Envelope{Subject: "Invoice", From: []mailwire.Address{{Address: "ann@example.org"}}}}}}
		}
		return mailwire.Result{Status: mailwire.StatusOK}
	}
}

// runApproved runs an op as a held call's approved run (approval apr_x).
func (e *mailEnv) runApproved(t *testing.T, opID, input string) (core.RunResult, error) {
	t.Helper()
	ctx := context.Background()
	def, op, err := e.cat.Resolve(ctx, principal, e.conn, opID, 0)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := e.rt.Describe(ctx, principal, def, op, json.RawMessage(input))
	if err != nil {
		t.Fatal(err)
	}
	return e.rt.Run(ctx, core.RunRequest{Call: "call_1", Descriptor: d, Decision: core.Decision{Outcome: core.OutcomeAsk,
		Rules: []string{"r"}}, Def: def, Op: op, Input: json.RawMessage(input), DH: [32]byte{1}, Approval: "apr_x"})
}

const sendInput = `{"to":["ann@example.com"],"subject":"Hi","body":"Hello."}`

// The read of the message a mail write changes has its entry also when the caller went away while the broker read it.
func TestMailReadIsAuditedWhenTheCallerIsGone(t *testing.T) {
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	answer := mailServer(250)
	e := newMailEnv(t, mailc.Connector(), func(verb string) mailwire.Result {
		defer leave()
		return answer(verb)
	})
	def, op, err := e.cat.Resolve(ctx, principal, e.conn, "mail.message.trash", 0)
	if err != nil {
		t.Fatal(err)
	}
	in := json.RawMessage(`{"id":"INBOX/9/4"}`)
	d, _, err := e.rt.Describe(ctx, principal, def, op, in)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = e.rt.Run(ctx, core.RunRequest{Call: "call_1", Descriptor: d, Decision: core.Decision{Outcome: core.OutcomeAllow}, Def: def, Op: op,
		Input: in, DH: [32]byte{1}})
	en := e.audit.all()
	if len(e.verbs) == 0 || e.verbs[0] != mailwire.VerbFetchMeta || len(en) != 1 || en[0].Event != opruntime.EventRead {
		t.Fatalf("verbs %v, entries %+v", e.verbs, en)
	}
}

// A mail call's entry names the last verb's answer: after a submission and the append of the sent copy, status 0
// (an IMAP answer has no code); a submission the server refused, its SMTP code; and a call that fails after the
// server answered its last verb says it was answered, so reconcile counts that verb's receipt as executed.
func TestMailRunAnswered(t *testing.T) {
	e := newMailEnv(t, mailc.Connector(), mailServer(250))
	res, err := e.run(t, "mail.message.send", sendInput, core.OutcomeAllow)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != 0 || !res.Answered || len(res.Grants) != 3 {
		t.Fatalf("send: status %d, answered %v, %d grants (verbs %v)", res.Status, res.Answered, len(res.Grants), e.verbs)
	}

	e = newMailEnv(t, mailc.Connector(), mailServer(550))
	res, err = e.run(t, "mail.message.send", sendInput, core.OutcomeAllow)
	if err == nil || res.Status != 550 || !res.Answered || len(res.Grants) != 1 {
		t.Fatalf("a refused submission: %v, status %d, answered %v, %d grants", err, res.Status, res.Answered, len(res.Grants))
	}

	e = newMailEnv(t, mailc.Connector(), mailServer(250))
	res, err = e.run(t, "mail.message.trash", `{"id":"INBOX/9/4"}`, core.OutcomeAllow)
	var ke *kelso.Error
	if !asKelso(err, &ke) || ke.Code != problem.NotFound || ke.Refusal != "" || !res.Answered || res.Status != 0 || len(res.Grants) != 2 {
		t.Fatalf("trash of a gone message: %v, status %d, answered %v, %d grants", err, res.Status, res.Answered, len(res.Grants))
	}
}

// An SMTP server's temporary refusal (451) says the message wasn't taken: it stays the refusal it is, never the
// unknown outcome of an unconfirmed at_most_once write (TestUnconfirmedWrites).
func TestMailTemporaryRefusalIsNotUnknown(t *testing.T) {
	e := newMailEnv(t, mailc.Connector(), mailServer(451))
	res, err := e.run(t, "mail.message.send", sendInput, core.OutcomeAllow)
	if kelso.CodeOf(err) != problem.UpstreamError || res.Status != 451 || len(res.Grants) != 1 {
		t.Fatalf("%v, status %d, %d grants; want upstream_error", err, res.Status, len(res.Grants))
	}
}

// A mail write's run sends each verb at most once, as its approval allows one grant per verb it declares: a second
// send of a verb is refused before a grant is signed.
func TestMailRunVerbOnce(t *testing.T) {
	twice := kit.Op[mailc.TrashIn, mailc.Moved]{ID: "mail.message.trash", Version: 1, Title: "Trash",
		Summary: "Trash {id}", Targets: kit.Targets{"id": func(_ kit.Ctx, v string) (string, error) { return v, nil }},
		Preview: func(kit.Ctx, mailc.TrashIn) (kit.Preview, error) { return kit.Preview{Text: "x"}, nil },
		Run: func(ctx kit.Ctx, _ mailc.TrashIn) (mailc.Moved, error) {
			for range 2 {
				if _, err := kit.Mail(ctx, kit.VerbList, kit.MailArgs{}, nil); err != nil {
					return mailc.Moved{}, err
				}
			}
			return mailc.Moved{}, nil
		}}
	c := mailc.Connector()
	for i, op := range c.Ops {
		if op.Definition().ID == twice.ID {
			c.Ops[i] = twice
		}
	}
	e := newMailEnv(t, c, mailServer(250))
	res, err := e.run(t, "mail.message.trash", `{"id":"INBOX/9/4"}`, core.OutcomeAllow)
	if err == nil || len(res.Grants) != 1 || len(e.verbs) != 1 {
		t.Fatalf("a verb sent twice: %v, %d grants, verbs %v", err, len(res.Grants), e.verbs)
	}
}

// A send succeeds when the broker doesn't execute the append of its sent copy (its last verb): the mail is sent, the
// result says the copy wasn't saved, and the entry names how the append's grant ended (last), so reconcile
// compares it with the append's receipt and not with the call's ok. A verb the server answered clears it.
func TestMailRunLastVerbNotAnswered(t *testing.T) {
	for st, want := range map[brokerv1.ExecResult_Status]string{
		brokerv1.ExecResult_REFUSED: "refused", brokerv1.ExecResult_FAILED: "failed",
		brokerv1.ExecResult_UNKNOWN_OUTCOME: "unknown",
	} {
		e := newMailEnv(t, mailc.Connector(), mailServer(250))
		e.refuse = map[string]brokerv1.ExecResult_Status{mailwire.VerbAppend: st}
		res, err := e.run(t, "mail.message.send", sendInput, core.OutcomeAllow)
		if err != nil {
			t.Fatalf("%s: %v", want, err)
		}
		if res.Last != want || res.Answered || res.Status != 0 || len(res.Grants) != 3 {
			t.Fatalf("%s: last %q, answered %v, status %d, %d grants", want, res.Last, res.Answered, res.Status, len(res.Grants))
		}
	}
	e := newMailEnv(t, mailc.Connector(), mailServer(250))
	res, err := e.run(t, "mail.message.send", sendInput, core.OutcomeAllow)
	if err != nil || res.Last != "" || !res.Answered {
		t.Fatalf("an answered send: %v, last %q, answered %v", err, res.Last, res.Answered)
	}
}

// 32 Drafts item 9: an approved send on a busy connection. Each verb of the approved run asks the broker to hold it
// for its rate tokens (hold_ms) rather than refuse it; one the broker refuses rate_limited all the same executed
// nothing, so its grant goes back to the statement and the run sends it again under a fresh grant, as any run's
// pacing does: the mail is sent and its sent copy saved, within the statement's three grants. An unapproved run
// asks for no hold.
func TestMailRunApprovedRateRefusal(t *testing.T) {
	for _, verb := range []string{mailwire.VerbSubmit, mailwire.VerbAppend} {
		e := newMailEnv(t, mailc.Connector(), mailServer(250))
		e.rateLimit = map[string]int{verb: 2}
		res, err := e.runApproved(t, "mail.message.send", sendInput)
		if err != nil {
			t.Fatalf("%s refused twice: %v (verbs %v)", verb, err, e.verbs)
		}
		var out struct {
			Saved bool     `json:"saved"`
			Notes []string `json:"notes"`
		}
		if jerr := json.Unmarshal(res.Output, &out); jerr != nil || !out.Saved || len(out.Notes) != 0 {
			t.Fatalf("%s refused twice: output %s", verb, res.Output)
		}
		st := e.approvals
		if len(e.verbs) != 5 || st.used != 5 || st.returned != 2 || st.used-st.returned != 3 || len(res.Grants) != 5 || res.Last != "" {
			t.Fatalf("%s refused twice: verbs %v, %d used, %d returned, %d grants, last %q", verb, e.verbs, st.used,
				st.returned, len(res.Grants), res.Last)
		}
		for i, h := range e.holds {
			if h != 20000 {
				t.Fatalf("request %d (%s) asks a hold of %d ms, want 20000", i, e.verbs[i], h)
			}
		}
	}
	e := newMailEnv(t, mailc.Connector(), mailServer(250))
	if _, err := e.run(t, "mail.message.send", sendInput, core.OutcomeAllow); err != nil {
		t.Fatal(err)
	}
	for i, h := range e.holds {
		if h != 0 {
			t.Fatalf("unapproved request %d (%s) asks a hold of %d ms", i, e.verbs[i], h)
		}
	}
}

// A grant the broker may have executed stays counted: an approved send whose sent copy failed at the broker isn't
// given back, nor sent again.
func TestMailRunApprovedKeepsExecutedGrants(t *testing.T) {
	e := newMailEnv(t, mailc.Connector(), mailServer(250))
	e.refuse = map[string]brokerv1.ExecResult_Status{mailwire.VerbAppend: brokerv1.ExecResult_FAILED}
	res, err := e.runApproved(t, "mail.message.send", sendInput)
	if err != nil || res.Last != "failed" || e.approvals.used != 3 || e.approvals.returned != 0 {
		t.Fatalf("%v: last %q, %d used, %d returned (verbs %v)", err, res.Last, e.approvals.used, e.approvals.returned, e.verbs)
	}
}

// 06 Held requests: a grant the router refused before sending (the gateway's in-flight limit, no broker) reached no
// broker, so it goes back to the statement. A paced refusal is sent again under a fresh grant within the
// statement's three; one that isn't paced fails the call with nothing counted for it.
func TestMailRunApprovedRouterRefusal(t *testing.T) {
	e := newMailEnv(t, mailc.Connector(), mailServer(250))
	e.notSent = map[string]error{mailwire.VerbAppend: &kelso.Error{Code: problem.RateLimited, Detail: "in-flight limit",
		RetryAfter: 5 * time.Millisecond}}
	res, err := e.runApproved(t, "mail.message.send", sendInput)
	st := e.approvals
	if err != nil || len(e.verbs) != 4 || st.used != 4 || st.returned != 1 || len(res.Grants) != 3 {
		t.Fatalf("in-flight limit: %v (verbs %v, %d used, %d returned, %d grants)", err, e.verbs, st.used, st.returned,
			len(res.Grants))
	}

	e = newMailEnv(t, mailc.Connector(), mailServer(250))
	e.notSent = map[string]error{mailwire.VerbSubmit: kelso.New(problem.BrokerUnavailable, "the broker disconnected")}
	if res, err := e.runApproved(t, "mail.message.send", sendInput); kelso.CodeOf(err) != problem.BrokerUnavailable || !res.NothingSent {
		t.Fatalf("no broker: %v, nothing sent %v (verbs %v)", err, res.NothingSent, e.verbs)
	}
	if st := e.approvals; st.used != 1 || st.returned != 1 {
		t.Fatalf("no broker: %d used, %d returned (verbs %v)", st.used, st.returned, e.verbs)
	}
}

// 32 Unreachable servers: an approved send to a mail server the broker can't reach is refused endpoint_unreachable
// before any byte left, so each such grant goes back to the statement: with both servers down the statement counts
// none, and the caller learns which endpoint failed and that nothing was sent.
func TestMailRunApprovedUnreachable(t *testing.T) {
	imapDown := "imap://imap.example.com:993: connection refused; check the host, the port and the broker host's network"
	smtpDown := "submission://smtp.example.com:465: connect timeout (no answer in 8s); check the host, the port and the broker host's network"
	e := newMailEnv(t, mailc.Connector(), mailServer(250))
	e.down = map[string]string{mailwire.VerbList: imapDown, mailwire.VerbSubmit: smtpDown, mailwire.VerbAppend: imapDown}
	_, err := e.runApproved(t, "mail.message.send", sendInput)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.BrokerRefused || ke.Refusal != grant.RefusalEndpointUnreachable ||
		ke.Detail != "Nothing was sent: the broker could not reach "+smtpDown {
		t.Fatalf("both down: %#v", err)
	}
	if st := e.approvals; st.used == 0 || st.used != st.returned {
		t.Fatalf("both down: %d used, %d returned (verbs %v)", st.used, st.returned, e.verbs)
	}

	// The IMAP server goes down after the submission: the mail is sent and stays counted, the sent copy's append
	// ran nothing and goes back.
	e = newMailEnv(t, mailc.Connector(), mailServer(250))
	e.down = map[string]string{mailwire.VerbAppend: imapDown}
	res, err := e.runApproved(t, "mail.message.send", sendInput)
	if err != nil || res.Last != "refused" {
		t.Fatalf("imap down after the submission: %v, last %q", err, res.Last)
	}
	if st := e.approvals; st.returned != 1 || st.used-st.returned != len(e.verbs)-1 {
		t.Fatalf("imap down after the submission: %d used, %d returned (verbs %v)", st.used, st.returned, e.verbs)
	}

	// A detail that isn't short printable text isn't shown.
	e = newMailEnv(t, mailc.Connector(), mailServer(250))
	e.down = map[string]string{mailwire.VerbList: "imap://x:993: \x1b[2J", mailwire.VerbSubmit: "bad\ndetail"}
	_, err = e.runApproved(t, "mail.message.send", sendInput)
	if !errors.As(err, &ke) || ke.Detail != "Nothing was sent: the broker could not connect to the mail server" {
		t.Fatalf("bad detail: %#v", err)
	}
}

// A failure after the connect (the session cut off during DATA, or after its end) may have reached the server: the
// grant stays counted and the run doesn't send it again.
func TestMailRunApprovedMidTransfer(t *testing.T) {
	for _, st := range []brokerv1.ExecResult_Status{brokerv1.ExecResult_FAILED, brokerv1.ExecResult_UNKNOWN_OUTCOME} {
		e := newMailEnv(t, mailc.Connector(), mailServer(250))
		e.refuse = map[string]brokerv1.ExecResult_Status{mailwire.VerbSubmit: st}
		if res, err := e.runApproved(t, "mail.message.send", sendInput); err == nil || res.NothingSent {
			t.Fatalf("%s: %v, nothing sent %v", st, err, res.NothingSent)
		}
		if a := e.approvals; a.returned != 0 || a.used != len(e.verbs) {
			t.Fatalf("%s: %d used, %d returned (verbs %v)", st, a.used, a.returned, e.verbs)
		}
	}
}

// 06 Held requests: a refusal gives its grant back only when the broker's signed receipt proves it, the receipt
// verifying under the broker's key and naming the grant, the request and the call, with out "refused" and the
// frame's code as its ref. A forged or mismatched frame leaves the grant counted and says why (OnGrantKept). A
// rate_limited refusal without a receipt (the broker's busy refusal before it verifies the grant, or one over its
// receipt budget) goes back; one with a receipt must be proved like any other.
func TestMailRunGrantReturnProof(t *testing.T) {
	smtpDown := "submission://smtp.example.com:465: connection refused"
	other, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	for name, tc := range map[string]struct {
		code     string // the refusal of the first submission
		receipt  bool   // rate_limited only: the refusal carries a receipt
		none     bool   // the refusal carries no receipt
		forge    bool   // the receipt is signed by another key
		mutate   func(*grant.Receipt)
		returned bool
	}{
		"unreachable genuine":       {code: grant.RefusalEndpointUnreachable, returned: true},
		"unreachable no receipt":    {code: grant.RefusalEndpointUnreachable, none: true},
		"unreachable forged":        {code: grant.RefusalEndpointUnreachable, forge: true},
		"unreachable ran":           {code: grant.RefusalEndpointUnreachable, mutate: func(r *grant.Receipt) { r.Out, r.Ref = "ok", "" }},
		"unreachable other code":    {code: grant.RefusalEndpointUnreachable, mutate: func(r *grant.Receipt) { r.Ref = grant.RefusalRateLimited }},
		"unreachable other request": {code: grant.RefusalEndpointUnreachable, mutate: func(r *grant.Receipt) { r.RH = make([]byte, 32) }},
		"unreachable other grant":   {code: grant.RefusalEndpointUnreachable, mutate: func(r *grant.Receipt) { r.Gid = make([]byte, 16) }},
		"unreachable other broker":  {code: grant.RefusalEndpointUnreachable, mutate: func(r *grant.Receipt) { r.Brk = grant.BrokerID(other) }},
		"unreachable other call":    {code: grant.RefusalEndpointUnreachable, mutate: func(r *grant.Receipt) { r.Call = "call_2" }},
		"busy, unsigned":            {code: grant.RefusalRateLimited, returned: true},
		"rate limited genuine":      {code: grant.RefusalRateLimited, receipt: true, returned: true},
		"rate limited forged":       {code: grant.RefusalRateLimited, receipt: true, forge: true},
		"rate limited failed":       {code: grant.RefusalRateLimited, receipt: true, mutate: func(r *grant.Receipt) { r.Out = "failed" }},
		"rate limited other code":   {code: grant.RefusalRateLimited, receipt: true, mutate: func(r *grant.Receipt) { r.Ref = grant.RefusalEndpointUnreachable }},
	} {
		t.Run(name, func(t *testing.T) {
			e := newMailEnv(t, mailc.Connector(), mailServer(250))
			e.refusalReceipt, e.limitReceipt, e.noReceipt = tc.mutate, tc.receipt, tc.none
			if tc.forge {
				e.bpriv = otherPriv
			}
			if tc.code == grant.RefusalRateLimited {
				e.rateLimit = map[string]int{mailwire.VerbSubmit: 1}
			} else {
				e.down = map[string]string{mailwire.VerbSubmit: smtpDown}
			}
			_, err := e.runApproved(t, "mail.message.send", sendInput)
			if tc.code == grant.RefusalRateLimited && err != nil {
				t.Fatalf("paced send: %v (verbs %v)", err, e.verbs)
			}
			want := 0
			if tc.returned {
				want = 1
			}
			if st := e.approvals; st.returned != want {
				t.Fatalf("%d used, %d returned, want %d returned (verbs %v, kept %v)", st.used, st.returned, want, e.verbs, e.kept)
			}
			if tc.returned != (len(e.kept) == 0) || (!tc.returned && len(e.kept) != 1) {
				t.Fatalf("kept %v, returned %v", e.kept, tc.returned)
			}
		})
	}
}
