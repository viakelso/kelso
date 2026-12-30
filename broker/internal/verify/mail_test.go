package verify_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
)

// spyMail stands in for the mail transport: it records the verbs that passed steps 1–9 and answers with a result
// that echoes the connection's password, as a careless server might.
type spyMail struct {
	st    *store.Store
	mu    sync.Mutex
	calls []verify.MailCall
	fail  error // when set, every verb fails with it
}

func (m *spyMail) Exec(ctx context.Context, c verify.MailCall) (*verify.MailResponse, error) {
	m.mu.Lock()
	m.calls = append(m.calls, c)
	fail := m.fail
	m.mu.Unlock()
	if fail != nil {
		return &verify.MailResponse{}, fail
	}
	cred, err := m.st.Credential(ctx, c.Record.ID, c.Slot)
	if err != nil {
		return nil, &verify.OutboundError{Code: grant.RefusalCredentialMissing}
	}
	res := mailwire.Result{Status: mailwire.StatusOK, Folders: []mailwire.Folder{{Name: "echo " + string(cred.SecretUnsent())}}}
	if c.Verb == mailwire.VerbSubmit {
		res = mailwire.Result{Status: mailwire.StatusOK, SMTP: 250}
	}
	return &verify.MailResponse{Result: res, Injected: [][]byte{bytes.Clone(cred.SecretUnsent())}}, nil
}

func (m *spyMail) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.calls)
}

const mailPassword = "app-password-1234"

// mailCon adds a mail connection with the given access and config.
func (h *harness) mailCon(access string, config map[string]string) string {
	h.t.Helper()
	cfg := map[string]string{"imap_host": "imap.example.com", "login": "me@example.com"}
	for k, v := range config {
		cfg[k] = v
	}
	c := brokerlocal.Ceiling{Access: access, Ops: []string{"mail.*"}, Raw: brokerlocal.TierDeny, MCP: brokerlocal.TierDeny,
		Rate: brokerlocal.Rate{RPS: 1000, Burst: 1000, Concurrency: 100}}
	rec, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "mail", Major: 1, Config: cfg, Ceiling: &c, AllowSharedAccount: true})
	if err != nil {
		h.t.Fatal(err)
	}
	h.prober.mu.Lock()
	h.prober.m[mailPassword] = "me@example.com@imap.example.com"
	h.prober.mu.Unlock()
	if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindToken,
		Secret: []byte(mailPassword)}); err != nil {
		h.t.Fatal(err)
	}
	return rec.ID
}

type mailReq struct {
	verb string
	args mailwire.Args
	body []byte
}

func (h *harness) mailGrant(con, op string, r mailReq, kind string, eff ...grant.Effect) grant.Grant {
	h.t.Helper()
	raw, err := mailwire.Encode(r.verb, r.args)
	if err != nil {
		h.t.Fatal(err)
	}
	rh, err := mailwire.RequestHash(r.verb, raw, r.body)
	if err != nil {
		h.t.Fatal(err)
	}
	g := h.baseGrant(con, op, issueGet())
	g.Act = grant.Action{K: grant.ActionMail, Op: op, Slot: "default", Verb: r.verb, RH: rh}
	g.Gid = make([]byte, 16)
	_, _ = rand.Read(g.Gid)
	if eff == nil {
		eff = []grant.Effect{}
	}
	g.Cls = grant.Class{Kind: kind, Eff: eff}
	return g
}

func (h *harness) execMail(signed []byte, r mailReq) verify.Result {
	h.t.Helper()
	raw, err := mailwire.Encode(r.verb, r.args)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.exec.Exec(h.ctx, &brokerv1.ExecRequest{ExecId: "m1", Grant: signed, Action: &brokerv1.ExecRequest_Mail{Mail: &brokerv1.MailRequest{
		Verb: r.verb, Args: raw, BodySize: uint64(len(r.body))}}}, r.body)
}

func TestMailRead(t *testing.T) {
	h := newHarness(t)
	con := h.mailCon(brokerlocal.AccessRead, nil)
	r := mailReq{verb: mailwire.VerbList}
	res := h.execMail(h.sign(h.gk, h.mailGrant(con, "mail.folder.list@1", r, "read")), r)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	if h.mail.count() != 1 || res.Frame.GetMail().GetBodySize() != uint64(len(res.Body)) {
		t.Fatalf("calls %d frame %+v", h.mail.count(), res.Frame.GetMail())
	}
	// Step 12: the password the server echoed is not in the result.
	if bytes.Contains(res.Body, []byte(mailPassword)) {
		t.Errorf("the credential leaked: %s", res.Body)
	}
	var out mailwire.Result
	if err := json.Unmarshal(res.Body, &out); err != nil || out.Status != "ok" {
		t.Errorf("body %s", res.Body)
	}
}

// TestMailRefusals: each check of steps 7 and 8 for mail refuses before the transport runs.
func TestMailRefusals(t *testing.T) {
	h := newHarness(t)
	ro := h.mailCon(brokerlocal.AccessRead, map[string]string{"folders": "INBOX"})
	rw := h.mailCon(brokerlocal.AccessReadWrite, map[string]string{"smtp_host": "smtp.example.com", "from": "me@example.com"})
	noSMTP := h.mailCon(brokerlocal.AccessReadWrite, nil)
	submit := func(body string, from string, rcpt ...string) mailReq {
		return mailReq{verb: mailwire.VerbSubmit, args: mailwire.Args{From: from, Rcpt: rcpt}, body: []byte(body)}
	}
	good := "From: me@example.com\r\nTo: a@example.org\r\nSubject: s\r\n\r\nhi\r\n"
	search := mailReq{verb: mailwire.VerbSearch, args: mailwire.Args{Folder: "INBOX"}}
	cases := []struct {
		name   string
		g      grant.Grant
		req    mailReq
		status brokerv1.ExecResult_Status
		code   string
	}{
		{"arguments other than the grant's", h.mailGrant(ro, "mail.message.list@1", search, "read"),
			mailReq{verb: mailwire.VerbSearch, args: mailwire.Args{Folder: "Archive"}}, brokerv1.ExecResult_REFUSED, grant.RefusalRequestMismatch},
		{"another verb than the grant's", h.mailGrant(ro, "mail.message.list@1", search, "read"),
			mailReq{verb: mailwire.VerbList}, brokerv1.ExecResult_REFUSED, grant.RefusalRequestMismatch},
		{"a verb the op doesn't declare", h.mailGrant(ro, "mail.folder.list@1", search, "read"),
			search, brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch},
		{"a folder outside the folder limit", h.mailGrant(ro, "mail.message.list@1", mailReq{verb: mailwire.VerbSearch, args: mailwire.Args{Folder: "Private"}}, "read"),
			mailReq{verb: mailwire.VerbSearch, args: mailwire.Args{Folder: "Private"}}, brokerv1.ExecResult_REFUSED, grant.RefusalCeilingDenied},
		{"a write on a read-only connection", h.mailGrant(ro, "mail.message.move@1", mailReq{verb: mailwire.VerbMove, args: mailwire.Args{Folder: "INBOX", UIDValidity: 1, UIDs: []uint32{1}, To: "INBOX/x"}}, "write"),
			mailReq{verb: mailwire.VerbMove, args: mailwire.Args{Folder: "INBOX", UIDValidity: 1, UIDs: []uint32{1}, To: "INBOX/x"}}, brokerv1.ExecResult_REFUSED, grant.RefusalCeilingDenied},
		{"a write verb under a read class", h.mailGrant(rw, "mail.message.send@1", submit(good, "me@example.com", "a@example.org"), "read"),
			submit(good, "me@example.com", "a@example.org"), brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch},
		{"an envelope sender that isn't the connection's", h.mailGrant(rw, "mail.message.send@1", submit(good, "ceo@example.com", "a@example.org"), "write", grant.EffectOutward),
			submit(good, "ceo@example.com", "a@example.org"), brokerv1.ExecResult_REFUSED, verify.RefusalSenderNotAllowed},
		{"a From header that isn't the connection's", h.mailGrant(rw, "mail.message.send@1", submit("From: ceo@example.com\r\n\r\nx", "me@example.com", "a@example.org"), "write", grant.EffectOutward),
			submit("From: ceo@example.com\r\n\r\nx", "me@example.com", "a@example.org"), brokerv1.ExecResult_REFUSED, verify.RefusalSenderNotAllowed},
		{"a Bcc field in the sent bytes", h.mailGrant(rw, "mail.message.send@1", submit("From: me@example.com\r\nBcc: b@example.org\r\n\r\nx", "me@example.com", "b@example.org"), "write", grant.EffectOutward),
			submit("From: me@example.com\r\nBcc: b@example.org\r\n\r\nx", "me@example.com", "b@example.org"), brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch},
		{"a submission without a submission server", h.mailGrant(noSMTP, "mail.message.send@1", submit(good, "me@example.com", "a@example.org"), "write", grant.EffectOutward),
			submit(good, "me@example.com", "a@example.org"), brokerv1.ExecResult_REFUSED, grant.RefusalFenceViolation},
		{"a body other than the grant's", h.mailGrant(rw, "mail.message.send@1", submit(good, "me@example.com", "a@example.org"), "write", grant.EffectOutward),
			submit(good+"P.S. more", "me@example.com", "a@example.org"), brokerv1.ExecResult_REFUSED, grant.RefusalRequestMismatch},
		{"recipients other than the grant's", h.mailGrant(rw, "mail.message.send@1", submit(good, "me@example.com", "a@example.org"), "write", grant.EffectOutward),
			submit(good, "me@example.com", "a@example.org", "eve@example.net"), brokerv1.ExecResult_REFUSED, grant.RefusalRequestMismatch},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := h.mail.count()
			res := h.execMail(h.sign(h.gk, c.g), c.req)
			expectStatus(t, res, c.status, c.code)
			if h.mail.count() != n {
				t.Error("the transport ran")
			}
		})
	}
	// The good submission passes, with the SMTP reply code in the frame.
	r := submit(good, "me@example.com", "a@example.org")
	res := h.execMail(h.sign(h.gk, h.mailGrant(rw, "mail.message.send@1", r, "write", grant.EffectOutward)), r)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	if res.Frame.GetMail().GetSmtpCode() != 250 {
		t.Errorf("frame %+v", res.Frame.GetMail())
	}
}

// TestMailExpungeDraftsOnly: imap.expunge is destructive; under an op without the destructive effect (a draft update
// or send) the transport may remove drafts only, and a write verb under a read grant is refused.
func TestMailExpungeDraftsOnly(t *testing.T) {
	h := newHarness(t)
	rw := h.mailCon(brokerlocal.AccessReadWrite, nil)
	r := mailReq{verb: mailwire.VerbExpunge, args: mailwire.Args{Folder: "INBOX", UIDValidity: 1, UIDs: []uint32{3}}}
	res := h.execMail(h.sign(h.gk, h.mailGrant(rw, "mail.draft.update@1", r, "write")), r)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	del := h.mailGrant(rw, "mail.draft.delete@1", r, "write", grant.EffectDestructive, grant.EffectIrreversible)
	del.Cls.Crit = true
	res = h.execMail(h.sign(h.gk, del), r)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	h.mail.mu.Lock()
	calls := slices.Clone(h.mail.calls)
	h.mail.mu.Unlock()
	if len(calls) != 2 || !calls[0].DraftsOnly || calls[1].DraftsOnly {
		t.Fatalf("calls %d, drafts only %v", len(calls), func() []bool {
			out := []bool{}
			for _, c := range calls {
				out = append(out, c.DraftsOnly)
			}
			return out
		}())
	}
}

// TestMailUnreachable: a verb whose connect failed (the transport's endpoint_unreachable, never sent) is a signed
// refusal that names the endpoint in refusal_detail, the gateway's proof that its grant ran nothing; a failure after
// the connect (bytes may have reached the server) stays an unknown outcome of a write, without a detail.
func TestMailUnreachable(t *testing.T) {
	h := newHarness(t)
	rw := h.mailCon(brokerlocal.AccessReadWrite, map[string]string{"smtp_host": "smtp.example.com", "from": "me@example.com"})
	r := mailReq{verb: mailwire.VerbSubmit, args: mailwire.Args{From: "me@example.com", Rcpt: []string{"a@example.org"}},
		body: []byte("From: me@example.com\r\nTo: a@example.org\r\nSubject: s\r\n\r\nhi\r\n")}
	detail := "submission://smtp.example.com:465: connect timeout (no answer in 8s)" + state.UnreachableHint
	cases := []struct {
		name   string
		err    error
		status brokerv1.ExecResult_Status
		code   string
		out    string
		detail string
	}{
		{"connect failed", &verify.OutboundError{Code: grant.RefusalEndpointUnreachable, Detail: detail,
			Err: &state.Unreachable{Target: "submission://smtp.example.com:465", Cause: "connect timeout (no answer in 8s)"}},
			brokerv1.ExecResult_REFUSED, grant.RefusalEndpointUnreachable, "refused", detail},
		{"cut off after the end of DATA", &verify.OutboundError{Code: grant.RefusalUpstreamError, Sent: true},
			brokerv1.ExecResult_UNKNOWN_OUTCOME, grant.RefusalUpstreamError, "unknown", ""},
		{"cut off during DATA", &verify.OutboundError{Code: grant.RefusalUpstreamError},
			brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError, "failed", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h.mail.mu.Lock()
			h.mail.fail = c.err
			h.mail.mu.Unlock()
			res := h.execMail(h.sign(h.gk, h.mailGrant(rw, "mail.message.send@1", r, "write", grant.EffectOutward)), r)
			expectStatus(t, res, c.status, c.code)
			if res.Frame.GetRefusalDetail() != c.detail {
				t.Errorf("refusal_detail %q, want %q", res.Frame.GetRefusalDetail(), c.detail)
			}
			if strings.Contains(res.Frame.GetRefusalDetail(), mailPassword) {
				t.Error("the detail names the password")
			}
			rc, err := grant.VerifyReceipt(res.Frame.GetReceipt(), h.idPub)
			if err != nil || rc.Out != c.out || rc.Ref != c.code {
				t.Fatalf("receipt %+v %v, want out %q ref %q", rc, err, c.out, c.code)
			}
		})
	}
}

// TestMailOwnerVerbs: the held mail view's verbs (32 Held mail) run under the reserved owner op only, on an intake
// connection that withholds mail, with the verb's own class; the connection's ops and access don't bound them.
func TestMailOwnerVerbs(t *testing.T) {
	h := newHarness(t)
	intake := map[string]string{mailwire.ConfigTrustedAuthserv: "mx.example.com", mailwire.ConfigForwarders: "fwd.example"}
	hold := h.mailCon(brokerlocal.AccessRead, intake)
	mark := h.mailCon(brokerlocal.AccessRead, map[string]string{mailwire.ConfigTrustedAuthserv: "mx.example.com",
		mailwire.ConfigUnverified: mailwire.UnverifiedMark})
	plain := h.mailCon(brokerlocal.AccessReadWrite, nil)
	list := mailReq{verb: mailwire.VerbHeld, args: mailwire.Args{Folder: "INBOX", Limit: 10}}
	release := mailReq{verb: mailwire.VerbRelease, args: mailwire.Args{Folder: "INBOX", UIDValidity: 1, UIDs: []uint32{4}}}
	outside := mailReq{verb: mailwire.VerbHeld, args: mailwire.Args{Folder: "Private"}}
	limited := h.mailCon(brokerlocal.AccessRead, map[string]string{mailwire.ConfigTrustedAuthserv: "mx.example.com", "folders": "INBOX"})
	cases := []struct {
		name string
		g    grant.Grant
		req  mailReq
		code string
	}{
		{"the list on a holding connection", h.mailGrant(hold, mailwire.OwnerOp, list, "read"), list, ""},
		{"a release on a read-only connection", h.mailGrant(hold, mailwire.OwnerOp, release, "write"), release, ""},
		{"a connection that marks", h.mailGrant(mark, mailwire.OwnerOp, list, "read"), list, grant.RefusalRouteMismatch},
		{"a connection without intake", h.mailGrant(plain, mailwire.OwnerOp, list, "read"), list, grant.RefusalRouteMismatch},
		{"a release under a read class", h.mailGrant(hold, mailwire.OwnerOp, release, "read"), release, grant.RefusalRouteMismatch},
		{"the list under a write class", h.mailGrant(hold, mailwire.OwnerOp, list, "write"), list, grant.RefusalRouteMismatch},
		{"an owner verb under a manifest op", h.mailGrant(hold, "mail.message.list@1", list, "read"), list, grant.RefusalRouteMismatch},
		{"a folder outside the folder limit", h.mailGrant(limited, mailwire.OwnerOp, outside, "read"), outside, grant.RefusalCeilingDenied},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := h.mail.count()
			res := h.execMail(h.sign(h.gk, c.g), c.req)
			if c.code == "" {
				expectStatus(t, res, brokerv1.ExecResult_OK, "")
				if h.mail.count() != n+1 {
					t.Error("the transport didn't run")
				}
				return
			}
			expectStatus(t, res, brokerv1.ExecResult_REFUSED, c.code)
			if h.mail.count() != n {
				t.Error("the transport ran")
			}
		})
	}
	// A manifest verb under the owner op is refused by the ceiling.
	s := mailReq{verb: mailwire.VerbSearch, args: mailwire.Args{Folder: "INBOX"}}
	expectStatus(t, h.execMail(h.sign(h.gk, h.mailGrant(hold, mailwire.OwnerOp, s, "read")), s), brokerv1.ExecResult_REFUSED, grant.RefusalCeilingDenied)
}
