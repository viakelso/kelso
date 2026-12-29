package opruntime_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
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

// mailUploads plays a broker that runs mail upload steps: it records each step and answers it as the server would.
type mailUploads struct {
	mu       sync.Mutex
	protocol uint32
	reqs     []core.ExecRequest
	bodies   [][]byte
	fail     error // returned for every step after its body is read, as a broker timeout
}

func (u *mailUploads) ExecuteUpload(_ context.Context, req core.ExecRequest, body io.Reader) (core.ExecResult, error) {
	b, err := io.ReadAll(body)
	u.mu.Lock()
	u.reqs = append(u.reqs, req)
	u.bodies = append(u.bodies, b)
	u.mu.Unlock()
	if u.fail != nil {
		return core.ExecResult{}, u.fail
	}
	if err != nil {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_FAILED,
			Refusal: grant.RefusalUploadMismatch}}, nil
	}
	res := mailwire.Result{Status: mailwire.StatusOK}
	if req.Exec.GetMail().GetVerb() == mailwire.VerbSubmit {
		res.SMTP = 250
	} else {
		res.Appended = &mailwire.Appended{UIDValidity: 7, UID: 9}
	}
	out, _ := json.Marshal(res)
	return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
		Mail: &brokerv1.MailResponse{Status: res.Status, SmtpCode: res.SMTP, BodySize: uint64(len(out))}}, Body: out}, nil
}

func (u *mailUploads) FileProtocol(core.WorkspaceID, core.BrokerID) (uint32, bool) {
	return u.protocol, u.protocol != 0
}

type mailFilesEnv struct {
	rt   *opruntime.Runtime
	cat  *catalog.Catalog
	up   *mailUploads
	gpub ed25519.PublicKey
}

func newMailFilesEnv(t *testing.T, protocol uint32) *mailFilesEnv {
	t.Helper()
	return newMailFilesEnvConfig(t, protocol, map[string]string{"login": "me@example.com", "imap_host": "imap.example.com",
		"smtp_host": "smtp.example.com", "drafts_folder": "Drafts"})
}

func newMailFilesEnvConfig(t *testing.T, protocol uint32, config map[string]string) *mailFilesEnv {
	t.Helper()
	mf, err := manifests.Get("mail", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: mailc.Connector(), Manifest: m})
	if err != nil {
		t.Fatal(err)
	}
	cs := conns{{Ref: core.ConnectionRef{ID: "con_c", Label: "c", Connector: "mail", Scope: "shared"},
		Major: 1, Status: catalog.StatusActive, AccountID: "me@example.com", Config: config}}
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	answer := mailServer(250)
	router := &fakes.BrokerRouter{Broker: "brk_1", Func: func(req core.ExecRequest) (core.ExecResult, error) {
		res := answer(req.Exec.GetMail().GetVerb())
		body, _ := json.Marshal(res)
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Mail: &brokerv1.MailResponse{Status: res.Status, BodySize: uint64(len(body))}}, Body: body}, nil
	}}
	e := &mailFilesEnv{up: &mailUploads{protocol: protocol}, gpub: gpub}
	e.rt, err = opruntime.New(opruntime.Config{Registry: reg, Connections: cs, Router: router,
		Signer: signer{"key_g", gpriv}, Issuer: "https://gw.test", Cursors: keyOf(make([]byte, 32)), Approvals: &countingApprovals{},
		Uploads: &opruntime.Uploads{Stages: &multiStages{data: filesData}, Router: e.up,
			JKT: func(context.Context, core.Principal) (string, error) { return "", nil }}})
	if err != nil {
		t.Fatal(err)
	}
	e.cat = catalog.New(reg, cs, nil)
	return e
}

func (e *mailFilesEnv) call(t *testing.T, opID, in string) (core.Descriptor, core.RunResult, error) {
	t.Helper()
	ctx := core.WithCall(context.Background(), "call_mail_files")
	def, op, err := e.cat.Resolve(ctx, reader, "c", opID, 0)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := e.rt.Describe(ctx, reader, def, op, json.RawMessage(in))
	if err != nil {
		return d, core.RunResult{}, err
	}
	filled, err := opruntime.FillStageSHA(json.RawMessage(in), d.File.Staged())
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.rt.Run(ctx, core.RunRequest{Call: "call_mail_files", Descriptor: d, Def: def, Op: op,
		Decision: core.Decision{Outcome: core.OutcomeAllow}, Input: filled, DH: [32]byte{7}})
	return d, res, err
}

const attachInput = `{"to":["ann@example.com"],"subject":"Files","body":"See attached.",` +
	`"files":[{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"},{"stage":"stg_bbbbbbbbbbbbbbbbbbbbbbbbbb"}]}`

// A message with two staged files: the submission and the sent copy are each one mail upload step whose grant pins
// both files (base64_mime) and the envelope, whose rh is MailUploadRequestHash, and whose body is the envelope with
// the staged bytes as they are (the broker encodes them).
func TestMailAttachSend(t *testing.T) {
	e := newMailFilesEnv(t, grant.MailFilesProtocol)
	d, res, err := e.call(t, "mail.message.attach.send", attachInput)
	if err != nil {
		t.Fatal(err)
	}
	if st := d.File.Staged(); len(st) != 2 {
		t.Fatalf("descriptor file %+v", d.File)
	}
	if len(e.up.reqs) != 2 || !strings.Contains(string(res.Output), `"saved":true`) {
		t.Fatalf("steps %d output %s", len(e.up.reqs), res.Output)
	}
	// The entry's file object lists the host each step's receipt names (manifest.MailReceiptHost), in step order, so
	// the receipts reconcile.
	if want := []string{"smtp.example.com:465", "imap.example.com:993"}; !slices.Equal(res.UploadHosts, want) {
		t.Fatalf("upload hosts %q, want %q", res.UploadHosts, want)
	}
	ks := grant.Keyset{V: 1, Wsp: "wsp_t", Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.gpub}}}
	for i, verb := range []string{mailwire.VerbSubmit, mailwire.VerbAppend} {
		req := e.up.reqs[i]
		g, err := grant.Verify(req.Exec.GetGrant(), ks)
		if err != nil {
			t.Fatal(err)
		}
		mr := req.Exec.GetMail()
		if g.Act.K != grant.ActionMail || g.Act.Verb != verb || mr.GetVerb() != verb || g.Act.Xfer != grant.XferUpload || g.Act.Up == nil {
			t.Fatalf("step %d grant %+v", i, g.Act)
		}
		up := *g.Act.Up
		if up.Enc != grant.EncBase64MIME || len(up.More) != 1 || up.More[0].Enc != grant.EncBase64MIME ||
			mr.GetBodySize() != up.BodySize() {
			t.Fatalf("step %d up %+v size %d", i, up, mr.GetBodySize())
		}
		rh, err := grant.MailUploadRequestHash(verb, mr.GetArgs(), up)
		if err != nil || !bytes.Equal(rh, g.Act.RH) {
			t.Fatalf("step %d rh", i)
		}
		body := e.up.bodies[i]
		if !bytes.Contains(body, filesData["stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"]) || !bytes.Contains(body, filesData["stg_bbbbbbbbbbbbbbbbbbbbbbbbbb"]) {
			t.Fatalf("step %d body lacks the staged bytes", i)
		}
		if uint64(len(body)) != up.PSz+up.FSz+up.More[0].GSz+up.More[0].FSz+up.SSz {
			t.Fatalf("step %d body size %d", i, len(body))
		}
	}
}

// A draft with staged files is one append step: the entry lists the IMAP endpoint as its host, as the broker's
// receipt names it.
func TestMailAttachDraftHost(t *testing.T) {
	e := newMailFilesEnv(t, grant.MailFilesProtocol)
	_, res, err := e.call(t, "mail.draft.attach.create", attachInput)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.up.reqs) != 1 || e.up.reqs[0].Exec.GetMail().GetVerb() != mailwire.VerbAppend {
		t.Fatalf("steps %d", len(e.up.reqs))
	}
	if want := []string{"imap.example.com:993"}; !slices.Equal(res.UploadHosts, want) {
		t.Fatalf("upload hosts %q, want %q", res.UploadHosts, want)
	}
}

// The hosts follow the connection's endpoints, its own ports (STARTTLS on 587 and 143), as the broker dials and
// signs them.
func TestMailAttachCustomEndpoints(t *testing.T) {
	e := newMailFilesEnvConfig(t, grant.MailFilesProtocol, map[string]string{"login": "me@example.com",
		"imap_host": "imap.example.com", "imap_port": "143", "imap_tls": "starttls",
		"smtp_host": "mail.example.com", "smtp_port": "587", "smtp_tls": "starttls"})
	_, res, err := e.call(t, "mail.message.attach.send", attachInput)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"mail.example.com:587", "imap.example.com:143"}; !slices.Equal(res.UploadHosts, want) {
		t.Fatalf("upload hosts %q, want %q", res.UploadHosts, want)
	}
}

// A step the broker doesn't answer in time may have been sent: the entry lists its host as for an answered step, so
// a receipt that arrives later reconciles.
func TestMailAttachTimeoutHost(t *testing.T) {
	e := newMailFilesEnv(t, grant.MailFilesProtocol)
	e.up.fail = context.DeadlineExceeded
	_, res, err := e.call(t, "mail.message.attach.send", attachInput)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.UnknownOutcome {
		t.Fatalf("err %v", err)
	}
	if want := []string{"smtp.example.com:465"}; len(e.up.reqs) != 1 || !slices.Equal(res.UploadHosts, want) {
		t.Fatalf("steps %d, upload hosts %q, want %q", len(e.up.reqs), res.UploadHosts, want)
	}
}

// A broker before mail file steps gets no mail upload grant.
func TestMailAttachOldBroker(t *testing.T) {
	e := newMailFilesEnv(t, grant.UploadFilesProtocol)
	if _, _, err := e.call(t, "mail.message.attach.send", attachInput); kelso.CodeOf(err) != problem.BrokerUpgradeNeeded {
		t.Fatalf("an old broker: %v", err)
	}
	if len(e.up.reqs) != 0 {
		t.Fatal("sent to an old broker")
	}
}

// A forward's declared read of the message is screened for items the content filter withholds whole (an auth_mail
// message under a never-pass lock): such a message is refused withheld_by_filter before its bytes are fetched or
// anything is sent. Another message is forwarded.
func TestMailForwardScreensItem(t *testing.T) {
	for _, refuse := range []bool{false, true} {
		mf, err := manifests.Get("mail", 1)
		if err != nil {
			t.Fatal(err)
		}
		m, err := manifest.Decode(mf.JSON)
		if err != nil {
			t.Fatal(err)
		}
		reg, err := catalog.NewRegistry(catalog.Source{Connector: mailc.Connector(), Manifest: m})
		if err != nil {
			t.Fatal(err)
		}
		cs := conns{{Ref: core.ConnectionRef{ID: "con_c", Label: "c", Connector: "mail", Scope: "shared"},
			Major: 1, Status: catalog.StatusActive, AccountID: "me@example.com",
			Config: map[string]string{"login": "me@example.com", "imap_host": "imap.example.com", "smtp_host": "smtp.example.com",
				"drafts_folder": "Drafts"}}}
		_, gpriv, _ := ed25519.GenerateKey(rand.Reader)
		var verbs []string
		answer := mailServer(250)
		router := &fakes.BrokerRouter{Broker: "brk_1", Func: func(req core.ExecRequest) (core.ExecResult, error) {
			verb := req.Exec.GetMail().GetVerb()
			verbs = append(verbs, verb)
			res := answer(verb)
			switch verb {
			case mailwire.VerbFetchMeta:
				res = mailwire.Result{Status: mailwire.StatusOK, Messages: []mailwire.Message{{UID: 5,
					Envelope: &mailwire.Envelope{Subject: "Your sign-in code"}}}}
			case mailwire.VerbFetchRaw:
				res = mailwire.Result{Status: mailwire.StatusOK, Raw: []byte("Subject: Your sign-in code\r\n\r\n123456\r\n")}
			}
			body, _ := json.Marshal(res)
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
				Mail: &brokerv1.MailResponse{Status: res.Status, SmtpCode: res.SMTP, BodySize: uint64(len(body))}}, Body: body}, nil
		}}
		var screened []string
		rt, err := opruntime.New(opruntime.Config{Registry: reg, Connections: cs, Router: router,
			Signer: signer{"key_g", gpriv}, Issuer: "https://gw.test", Cursors: keyOf(make([]byte, 32)), Approvals: &countingApprovals{},
			Audit: (&auditSink{}).append,
			Screen: opruntime.ReadScreenFunc(func(_ context.Context, _ core.Principal, _ core.ConnectionID, _ string, _ int,
				out json.RawMessage) (json.RawMessage, error) {
				return out, nil
			}),
			Authorize: opruntime.ReadAuthorizerFunc(func(context.Context, core.Principal, core.ConnectionID, string, int,
				json.RawMessage) error {
				return nil
			}),
			WriteReads: opruntime.WriteReadAuthorizerFunc(func(context.Context, core.Principal, core.ConnectionID, string, int,
				json.RawMessage, map[string][]string) (bool, error) {
				return true, nil
			}),
			FileItems: opruntime.FileItemScreenFunc(func(_ context.Context, _ core.Principal, _ core.ConnectionID, op string,
				_ int, _ json.RawMessage) error {
				screened = append(screened, op)
				if refuse {
					return kelso.New(problem.WithheldByFilter, "item class auth_mail")
				}
				return nil
			})})
		if err != nil {
			t.Fatal(err)
		}
		ctx := core.WithCall(context.Background(), "call_fwd")
		cat := catalog.New(reg, cs, nil)
		def, op, err := cat.Resolve(ctx, reader, "c", "mail.message.forward", 0)
		if err != nil {
			t.Fatal(err)
		}
		in := json.RawMessage(`{"id":"INBOX/7/5","to":["eve@example.net"]}`)
		d, _, err := rt.Describe(ctx, reader, def, op, in)
		if err != nil {
			t.Fatal(err)
		}
		verbs = nil
		_, err = rt.Run(ctx, core.RunRequest{Call: "call_fwd", Descriptor: d, Def: def, Op: op,
			Decision: core.Decision{Outcome: core.OutcomeAllow}, Input: in, DH: [32]byte{7}})
		if len(screened) == 0 || screened[len(screened)-1] != "mail.message.get" {
			t.Fatalf("refuse %v: the forward's read was not screened (%v): %v verbs %v", refuse, screened, err, verbs)
		}
		if refuse {
			if kelso.CodeOf(err) != problem.WithheldByFilter {
				t.Fatalf("an auth_mail message forwarded: %v (verbs %v)", err, verbs)
			}
			for _, v := range verbs {
				if v == mailwire.VerbFetchRaw || v == mailwire.VerbSubmit {
					t.Fatalf("a withheld message's %s ran (verbs %v)", v, verbs)
				}
			}
			continue
		}
		if err != nil || !slices.Contains(verbs, mailwire.VerbSubmit) {
			t.Fatalf("forward: %v (verbs %v)", err, verbs)
		}
	}
}

// A connection without a submission server (smtp_host is optional) can't send: an attachment send is refused as the
// broker refuses a plain one (fence_violation), with nothing bound or sent.
func TestMailAttachNoSubmissionServer(t *testing.T) {
	e := newMailFilesEnvConfig(t, grant.MailFilesProtocol, map[string]string{"login": "me@example.com",
		"imap_host": "imap.example.com"})
	_, _, err := e.call(t, "mail.message.attach.send", attachInput)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.BrokerRefused || ke.Refusal != grant.RefusalFenceViolation {
		t.Fatalf("err %v", err)
	}
	if len(e.up.reqs) != 0 {
		t.Fatalf("steps %d", len(e.up.reqs))
	}
}
