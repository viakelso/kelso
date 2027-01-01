package opruntime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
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
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// mailFieldMaps serves the mail manifest's field maps (item maps included) to the pipeline.
type mailFieldMaps struct{ m *manifest.Manifest }

func (f mailFieldMaps) FieldMap(_ context.Context, _ core.WorkspaceID, def core.OpDef) (*manifest.ContentMap, error) {
	for _, o := range f.m.Ops {
		if o.ID == def.Op.ID && o.Content != nil {
			return o.Content, nil
		}
	}
	return nil, nil
}

// neverPassAuthMail is a mail connection under a never-pass lock on sign-in mail.
type neverPassAuthMail struct{}

func (neverPassAuthMail) FilterConnection(_ context.Context, _ core.Principal, def core.OpDef) (screen.Connection, error) {
	return screen.Connection{ID: string(def.Connection.ID), Label: def.Connection.Label, Connector: "mail", Mode: "enforce",
		Locks: []screen.Lock{{Connection: def.Connection.Label,
			NeverPass: []string{screen.KindOTP, screen.KindAuthLink, screen.ItemAuthMail}}}}, nil
}

// A mail message as the fake server holds it; held: the server is an intake connection's whose check holds it,
// so the broker refuses every verb naming it with the code held (32 Held mail).
type heldMessage struct {
	from, subject, body string
	held                bool
}

func (m heldMessage) raw() []byte {
	return []byte("From: " + m.from + "\r\nTo: me@example.com\r\nSubject: " + m.subject +
		"\r\nMessage-ID: <m1@example.com>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + m.body + "\r\n")
}

// Every mail write that addresses an existing message reads it first, and the gateway screens a write's declared
// reads for items the content filter withholds whole: under a never-pass lock a sign-in message is refused
// withheld_by_filter before any verb of the write's own, so it can't be moved (into the drafts folder, say), flagged,
// trashed, restored, changed or deleted as a draft, or sent as one. The real content filter decides, on the mail
// manifest's item maps; an ordinary message goes through every op.
func TestMailWritesScreenWithheldMessage(t *testing.T) {
	signIn := heldMessage{from: "no-reply@accounts.example.com", subject: "Your sign-in code", body: "Your code is 482913."}
	plain := heldMessage{from: "ann@example.org", subject: "Invoice 42", body: "The invoice is attached."}
	for _, tc := range []struct {
		op, in string
		own    string // the write's own verb, which must not run for a withheld message
	}{
		{"mail.message.move", `{"id":"INBOX/7/5","to":"Drafts"}`, mailwire.VerbMove},
		{"mail.message.flags.update", `{"id":"INBOX/7/5","add":["\\Seen"]}`, mailwire.VerbStoreFlags},
		{"mail.message.trash", `{"id":"INBOX/7/5"}`, mailwire.VerbMove},
		{"mail.message.untrash", `{"id":"Trash/7/5"}`, mailwire.VerbMove},
		{"mail.draft.update", `{"id":"Drafts/7/5","to":["ann@example.org"],"subject":"x","body":"y"}`, mailwire.VerbAppend},
		{"mail.draft.delete", `{"id":"Drafts/7/5"}`, mailwire.VerbExpunge},
		{"mail.draft.send", `{"id":"Drafts/7/5","to":["me@example.com"],"sha256":"%s"}`, mailwire.VerbSubmit},
		{"mail.message.forward", `{"id":"INBOX/7/5","to":["eve@example.net"]}`, mailwire.VerbSubmit},
		{"mail.draft.attach.update", `{"id":"Drafts/7/5","to":["ann@example.org"],"subject":"x","body":"y",` +
			`"files":[{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}]}`, mailwire.VerbAppend},
	} {
		for _, msg := range []heldMessage{signIn, plain} {
			withheld := msg == signIn
			verbs, previewErr, planErr, err := runOnMessage(t, tc.op, tc.in, msg)
			if withheld {
				if kelso.CodeOf(err) != problem.WithheldByFilter {
					t.Errorf("%s of a sign-in message: %v (verbs %v)", tc.op, err, verbs)
				}
				// A held call's plan and preview are refused with the same code, not as a failed preview.
				if kelso.CodeOf(planErr) != problem.WithheldByFilter || kelso.CodeOf(previewErr) != problem.WithheldByFilter {
					t.Errorf("%s of a sign-in message, planned: %v, previewed: %v", tc.op, planErr, previewErr)
				}
				if slices.Contains(verbs, tc.own) || (slices.Contains(verbs, mailwire.VerbFetchRaw) && tc.op != "mail.draft.send") {
					t.Errorf("%s of a sign-in message ran its own verbs: %v", tc.op, verbs)
				}
				continue
			}
			if err != nil || planErr != nil || previewErr != nil || !slices.Contains(verbs, tc.own) {
				t.Errorf("%s of an ordinary message: %v, planned %v, previewed %v (verbs %v)", tc.op, err, planErr, previewErr, verbs)
			}
		}
	}
}

// TestMailWritesRefuseHeldMessage: a message an intake connection's check holds is refused by the broker with the code
// held; a write addressing it (forward, flags, move, trash) is refused withheld_by_filter at its preview and plan,
// before an approval is made, and at its run, as a never-pass sign-in message is, never as a preview that could not
// read the current state.
func TestMailWritesRefuseHeldMessage(t *testing.T) {
	held := heldMessage{from: "spoof@shop.example", subject: "Pay now", body: "Pay.", held: true}
	for _, tc := range []struct{ op, in, own string }{
		{"mail.message.forward", `{"id":"INBOX/7/5","to":["eve@example.net"]}`, mailwire.VerbSubmit},
		{"mail.message.flags.update", `{"id":"INBOX/7/5","add":["\\Seen"]}`, mailwire.VerbStoreFlags},
		{"mail.message.move", `{"id":"INBOX/7/5","to":"Archive"}`, mailwire.VerbMove},
		{"mail.message.trash", `{"id":"INBOX/7/5"}`, mailwire.VerbMove},
	} {
		verbs, previewErr, planErr, err := runOnMessage(t, tc.op, tc.in, held)
		for what, e := range map[string]error{"preview": previewErr, "plan": planErr, "run": err} {
			if kelso.CodeOf(e) != problem.WithheldByFilter {
				t.Errorf("%s of a held message, %s: %v", tc.op, what, e)
			}
		}
		if slices.Contains(verbs, tc.own) {
			t.Errorf("%s of a held message ran its own verb: %v", tc.op, verbs)
		}
	}
}

// mailRuntime is an op runtime of the mail connector on a server that holds one message.
type mailRuntime struct {
	rt      *opruntime.Runtime
	cat     *catalog.Catalog
	screens *pipeline.Pipeline // the content pipeline, for the read ops' output
	verbs   *[]string          // the verbs the broker was sent
	up      *mailUploads
}

// runOnMessage plans op on input (its %s the sha256 mail.draft.raw.get gives of the message), as for a held call, then
// runs it against a server holding msg as UID 5 in every folder (flagged \Draft), with the content filter of a
// never-pass lock screening the op's declared reads. It returns the verbs the run sent, the preview's error, the plan's
// and the run's.
func runOnMessage(t *testing.T, opID, input string, msg heldMessage) ([]string, error, error, error) { //nolint:revive // three errors: the preview's, the plan's, the run's
	t.Helper()
	m := newMailRuntime(t, msg, neverPassAuthMail{})
	if before, after, ok := strings.Cut(input, "%s"); ok {
		input = before + m.rawDraft(t).SHA256 + after
	}
	return m.run(t, opID, input)
}

// rawDraft is mail.draft.raw.get's output before the filter.
func (m mailRuntime) rawDraft(t *testing.T) (d mailc.RawDraft) {
	t.Helper()
	if err := json.Unmarshal(m.read(t), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func (m mailRuntime) read(t *testing.T) json.RawMessage {
	t.Helper()
	ctx := core.WithCall(context.Background(), "call_r")
	def, op, err := m.cat.Resolve(ctx, reader, "c", "mail.draft.raw.get", 0)
	if err != nil {
		t.Fatal(err)
	}
	in := json.RawMessage(`{"id":"Drafts/7/5"}`)
	d, _, err := m.rt.Describe(ctx, reader, def, op, in)
	if err != nil {
		t.Fatal(err)
	}
	res, err := m.rt.Run(ctx, core.RunRequest{Call: "call_r", Descriptor: d, Def: def, Op: op,
		Decision: core.Decision{Outcome: core.OutcomeAllow}, Input: in, DH: [32]byte{8}})
	if err != nil {
		t.Fatal(err)
	}
	return res.Output
}

// A draft with a code the filter removes is sent as it is, and the sha256 beside its filtered text is not the plain
// digest of its bytes: neither what mail.draft.raw.get gives nor what mail.draft.send takes.
func TestMailDraftWithARemovedCode(t *testing.T) {
	msg := heldMessage{from: "me@example.com", subject: "Access", body: "Your verification code is 482913"}
	m := newMailRuntime(t, msg, nil)
	out := m.read(t)
	def, _, err := m.cat.Resolve(context.Background(), reader, "c", "mail.draft.raw.get", 0)
	if err != nil {
		t.Fatal(err)
	}
	scr, err := m.screens.ScreenItems(context.Background(), reader, core.SessionRef{}, def, out, pipeline.ScreenOpts{})
	if err != nil {
		t.Fatal(err)
	}
	var shown mailc.RawDraft
	if err := json.Unmarshal(scr.Output, &shown); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(shown.Raw, "482913") || !strings.Contains(shown.Raw, "[kelso:removed otp]") {
		t.Fatalf("raw %q", shown.Raw)
	}
	sum := sha256.Sum256(msg.raw())
	plain := hex.EncodeToString(sum[:])
	if len(shown.SHA256) != 64 || strings.Contains(string(scr.Output), plain) {
		t.Fatalf("sha256 %q of the draft's bytes %q", shown.SHA256, plain)
	}
	const in = `{"id":"Drafts/7/5","to":["me@example.com"],"sha256":"%s"}`
	verbs, previewErr, planErr, err := m.run(t, "mail.draft.send", strings.Replace(in, "%s", plain, 1))
	if previewErr != nil || kelso.CodeOf(planErr) != problem.Conflict || kelso.CodeOf(err) != problem.Conflict || slices.Contains(verbs, mailwire.VerbSubmit) {
		t.Errorf("with the plain digest: previewed %v, planned %v, ran %v (verbs %v)", previewErr, planErr, err, verbs)
	}
	verbs, previewErr, planErr, err = m.run(t, "mail.draft.send", strings.Replace(in, "%s", shown.SHA256, 1))
	if previewErr != nil || planErr != nil || err != nil || !slices.Contains(verbs, mailwire.VerbSubmit) {
		t.Errorf("with the draft's sha256: previewed %v, planned %v, ran %v (verbs %v)", previewErr, planErr, err, verbs)
	}
}

// newMailRuntime wires the mail connector's op runtime to a server holding msg. filters nil: the filter's defaults.
func newMailRuntime(t *testing.T, msg heldMessage, filters pipeline.FilterConfigs) mailRuntime {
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
		Major: 1, Status: catalog.StatusActive, AccountID: "me@example.com",
		Config: map[string]string{"login": "me@example.com", "imap_host": "imap.example.com", "smtp_host": "smtp.example.com"}}}
	cat := catalog.New(reg, cs, nil)
	screens, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: cat, Runtime: pipelineRuntime{}, Policy: &fakes.PolicyEngine{},
		Approvals: &fakes.ApprovalService{}, Filter: filter.New(), FieldMaps: mailFieldMaps{&m}, Filters: filters,
		Audit: &fakes.AuditLog{},
		Tx:    func(_ context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) }})
	if err != nil {
		t.Fatal(err)
	}
	_, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	var verbs []string
	up := &mailUploads{protocol: grant.MailFilesProtocol} // the upload steps of an op with staged files (mail.draft.attach.update)
	router := &fakes.BrokerRouter{Broker: "brk_1", Func: func(req core.ExecRequest) (core.ExecResult, error) {
		verb := req.Exec.GetMail().GetVerb()
		verbs = append(verbs, verb)
		res := mailwire.Result{Status: mailwire.StatusOK}
		switch verb {
		case mailwire.VerbFetchMeta, mailwire.VerbFetchText, mailwire.VerbFetchRaw, mailwire.VerbStoreFlags,
			mailwire.VerbMove, mailwire.VerbExpunge:
			if msg.held {
				res = mailwire.Result{Status: mailwire.StatusNo, Code: mailwire.CodeHeld}
				body, _ := json.Marshal(res)
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
					Mail: &brokerv1.MailResponse{Status: res.Status, BodySize: uint64(len(body))}}, Body: body}, nil
			}
		}
		switch verb {
		case mailwire.VerbList:
			res.Folders = []mailwire.Folder{{Name: "INBOX"}, {Name: "Drafts", Attrs: []string{`\Drafts`}},
				{Name: "Sent", Attrs: []string{`\Sent`}}, {Name: "Trash", Attrs: []string{`\Trash`}}}
		case mailwire.VerbStatus:
			res.Caps = []string{"UIDPLUS"}
			res.Mailbox = &mailwire.Mailbox{UIDValidity: 7}
		case mailwire.VerbFetchMeta:
			res.Messages = []mailwire.Message{{UID: 5, Flags: []string{`\Draft`}, Size: int64(len(msg.raw())),
				Envelope: &mailwire.Envelope{Subject: msg.subject, From: []mailwire.Address{{Address: msg.from}},
					To: []mailwire.Address{{Address: "me@example.com"}}, MessageID: "<m1@example.com>"},
				Structure: &mailwire.Part{Section: "1", Type: "text/plain", Params: map[string]string{"charset": "utf-8"}}}}
		case mailwire.VerbFetchText:
			res.Texts = []mailwire.Text{{Part: "1", Data: []byte(msg.body)}}
		case mailwire.VerbFetchRaw:
			res.Raw = msg.raw()
		case mailwire.VerbAppend:
			res.Appended = &mailwire.Appended{UIDValidity: 7, UID: 6}
		case mailwire.VerbMove:
			res.Moved = []mailwire.UIDPair{{From: 5, To: 9}}
		case mailwire.VerbExpunge:
			res.Expunged = []uint32{5}
		case mailwire.VerbSubmit:
			res.SMTP = 250
		}
		body, _ := json.Marshal(res)
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Mail: &brokerv1.MailResponse{Status: res.Status, SmtpCode: res.SMTP, BodySize: uint64(len(body))}}, Body: body}, nil
	}}
	rt, err := opruntime.New(opruntime.Config{Registry: reg, Connections: cs, Router: router,
		Signer: signer{"key_g", gpriv}, Issuer: "https://gw.test", Cursors: keyOf(make([]byte, 32)), Approvals: &countingApprovals{},
		ContentTags: keyOf("a key of content tags, 32 bytes.."), Audit: (&auditSink{}).append,
		Uploads: &opruntime.Uploads{Stages: &multiStages{data: filesData}, Router: up,
			JKT: func(context.Context, core.Principal) (string, error) { return "", nil }},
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
		FileItems: screens})
	if err != nil {
		t.Fatal(err)
	}
	return mailRuntime{rt: rt, cat: cat, screens: screens, verbs: &verbs, up: up}
}

// run previews, plans and runs op on input, as runOnMessage says.
func (m mailRuntime) run(t *testing.T, opID, input string) ([]string, error, error, error) { //nolint:revive // three errors: the preview's, the plan's, the run's
	t.Helper()
	rt := m.rt
	ctx := core.WithCall(context.Background(), "call_w")
	def, op, err := m.cat.Resolve(ctx, reader, "c", opID, 0)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := rt.Describe(ctx, reader, def, op, json.RawMessage(input))
	if err != nil {
		t.Fatal(err)
	}
	in := json.RawMessage(input)
	if st := d.File.Staged(); len(st) > 0 {
		if in, err = opruntime.FillStageSHA(in, st); err != nil {
			t.Fatal(err)
		}
	}
	_, previewErr := rt.Preview(opruntime.WithWriteTargets(ctx, d.Targets), reader, def, op, in)
	_, planErr := rt.Plan(opruntime.WithWriteTargets(ctx, d.Targets), reader, def, op, in)
	*m.verbs = nil
	_, err = rt.Run(ctx, core.RunRequest{Call: "call_w", Descriptor: d, Def: def, Op: op,
		Decision: core.Decision{Outcome: core.OutcomeAllow}, Input: in, DH: [32]byte{7}})
	verbs := *m.verbs
	for _, r := range m.up.reqs {
		verbs = append(verbs, r.Exec.GetMail().GetVerb())
	}
	return verbs, previewErr, planErr, err
}

// pipelineRuntime stands in for the op runtime the pipeline needs to be built: only its screening is used here.
type pipelineRuntime struct{ core.OpRuntime }
