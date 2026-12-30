package mail_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime"
	"mime/multipart"
	"net/mail"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/kit"
	mailc "viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/pkg/manifest"
)

// fakeBox is an in-memory mailbox that runs the mail verbs the way the broker's transport answers them, closely
// enough for the connector's ops: refs, UIDVALIDITY, flags, MOVE and UIDPLUS profiles, and a submission log.
type fakeBox struct {
	folders   map[string]*fakeFolder
	order     []string
	roles     map[string]string // folder → special-use attribute
	noUIDPlus bool
	noMove    bool
	submitted []submission
	verbs     []string
	sections  []kit.MailSection // the sections of the last fetch_text
	failVerb  string            // a verb that answers NO
	// keepExpunged: an expunge answers OK but keeps the messages (flagged \Deleted), as Gmail keeps a draft that became
	// one message with its sent copy; the answer lists none of them as expunged, as the broker's check after UID
	// EXPUNGE does.
	keepExpunged bool
}

type fakeFolder struct {
	uidValidity uint32
	next        uint32
	msgs        []*fakeMsg
}

type fakeMsg struct {
	uid   uint32
	flags []string
	raw   []byte
	date  time.Time
	held  bool // an intake connection's check holds it: a verb naming it is refused held, as the broker does
}

type submission struct {
	from string
	rcpt []string
	data []byte
}

func newBox() *fakeBox {
	b := &fakeBox{folders: map[string]*fakeFolder{}, roles: map[string]string{}}
	for _, f := range []string{"INBOX", "Drafts", "Sent", "Trash", "Archive"} {
		b.addFolder(f)
	}
	b.roles["Drafts"], b.roles["Sent"], b.roles["Trash"] = `\Drafts`, `\Sent`, `\Trash`
	return b
}

func (b *fakeBox) addFolder(name string) {
	b.folders[name] = &fakeFolder{uidValidity: uint32(1000 + len(b.order)), next: 1}
	b.order = append(b.order, name)
}

func (b *fakeBox) deliver(folder string, raw string, flags ...string) uint32 {
	f := b.folders[folder]
	m := &fakeMsg{uid: f.next, flags: append([]string{}, flags...), raw: []byte(strings.ReplaceAll(raw, "\n", "\r\n")),
		date: time.Date(2026, 12, 1, 10, 0, int(f.next), 0, time.UTC)}
	f.next++
	f.msgs = append(f.msgs, m)
	return m.uid
}

func (b *fakeBox) find(folder string, uid uint32) *fakeMsg {
	f := b.folders[folder]
	if f == nil {
		return nil
	}
	for _, m := range f.msgs {
		if m.uid == uid {
			return m
		}
	}
	return nil
}

func ok(res kit.MailResult) (*kit.MailResult, error) {
	if res.Status == "" {
		res.Status = kit.MailOK
	}
	return &res, nil
}

func (b *fakeBox) exec(verb string, a kit.MailArgs, body []byte) (*kit.MailResult, error) {
	b.verbs = append(b.verbs, verb)
	if verb == b.failVerb {
		return ok(kit.MailResult{Status: kit.MailNo})
	}
	if verb == kit.VerbList {
		var out []kit.MailFolder
		for _, n := range b.order {
			f := kit.MailFolder{Name: n, Delim: "/", Status: &kit.MailMailbox{Name: n, UIDValidity: b.folders[n].uidValidity, Messages: uint32(len(b.folders[n].msgs))}}
			if r := b.roles[n]; r != "" {
				f.Attrs = []string{r}
			}
			out = append(out, f)
		}
		return ok(kit.MailResult{Folders: out})
	}
	if verb == kit.VerbSubmit {
		b.submitted = append(b.submitted, submission{from: a.From, rcpt: a.Rcpt, data: body})
		return ok(kit.MailResult{SMTP: 250})
	}
	f := b.folders[a.Folder]
	if f == nil {
		return ok(kit.MailResult{Status: kit.MailNo, Code: "NONEXISTENT"})
	}
	mb := &kit.MailMailbox{Name: a.Folder, UIDValidity: f.uidValidity, UIDNext: f.next, Messages: uint32(len(f.msgs))}
	if a.UIDValidity != 0 && a.UIDValidity != f.uidValidity {
		return ok(kit.MailResult{Code: kit.MailCodeUIDValid, Mailbox: mb})
	}
	var named []*fakeMsg
	held := false
	for _, u := range a.UIDs {
		if m := b.find(a.Folder, u); m != nil {
			if m.held {
				held = true
				continue
			}
			named = append(named, m)
		}
	}
	// As the broker: fetch_meta reads the messages that pass and leaves a held one out; any other verb naming a
	// held message, or a fetch_meta naming only held or gone ones, is refused held.
	if held && (verb != kit.VerbFetchMeta || len(named) == 0) {
		return ok(kit.MailResult{Status: kit.MailNo, Code: kit.MailCodeHeld})
	}
	switch verb {
	case kit.VerbStatus:
		caps := []string{}
		if !b.noUIDPlus {
			caps = append(caps, kit.MailCapUIDPlus)
		}
		if !b.noMove {
			caps = append(caps, kit.MailCapMove)
		}
		return ok(kit.MailResult{Mailbox: mb, Caps: caps})
	case kit.VerbSearch:
		var uids []uint32
		for _, m := range f.msgs {
			if a.Criteria == nil || match(*a.Criteria, m) {
				uids = append(uids, m.uid)
			}
		}
		if a.Limit > 0 && len(uids) > int(a.Limit) {
			uids = uids[len(uids)-int(a.Limit):]
		}
		return ok(kit.MailResult{Mailbox: mb, UIDs: uids})
	case kit.VerbChanges:
		res := kit.MailResult{Mailbox: mb}
		if a.SinceUID != 0 {
			for _, m := range f.msgs {
				if m.uid >= a.SinceUID {
					res.UIDs = append(res.UIDs, m.uid)
				}
			}
		}
		return ok(res)
	case kit.VerbFetchMeta:
		res := kit.MailResult{Mailbox: mb}
		for _, m := range named {
			res.Messages = append(res.Messages, meta(m))
		}
		return ok(res)
	case kit.VerbFetchText:
		if len(named) == 0 {
			return ok(kit.MailResult{Mailbox: mb, Code: kit.MailCodeNotFound})
		}
		res := kit.MailResult{Mailbox: mb}
		b.sections = slices.Clone(a.Sections)
		for _, s := range a.Sections {
			data := sectionBody(named[0].raw, s.Part)
			t := kit.MailText{Part: s.Part, Data: data}
			if s.Max > 0 && uint32(len(data)) > s.Max {
				t.Data, t.Truncated = data[:s.Max], true
			}
			res.Texts = append(res.Texts, t)
		}
		return ok(res)
	case kit.VerbFetchRaw:
		if len(named) == 0 {
			return ok(kit.MailResult{Mailbox: mb, Code: kit.MailCodeNotFound})
		}
		return ok(kit.MailResult{Mailbox: mb, Raw: named[0].raw})
	case kit.VerbStoreFlags:
		res := kit.MailResult{Mailbox: mb}
		for _, m := range named {
			for _, fl := range a.Add {
				if !slices.Contains(m.flags, fl) {
					m.flags = append(m.flags, fl)
				}
			}
			m.flags = slices.DeleteFunc(m.flags, func(x string) bool { return slices.Contains(a.Remove, x) })
			res.Flags = append(res.Flags, kit.MailFlagChange{UID: m.uid, Flags: slices.Clone(m.flags)})
		}
		return ok(res)
	case kit.VerbMove:
		if b.noMove && b.noUIDPlus {
			return ok(kit.MailResult{Code: kit.MailCodeUnsupport, Missing: "UIDPLUS"})
		}
		to := b.folders[a.To]
		if to == nil {
			return ok(kit.MailResult{Status: kit.MailNo, Code: "TRYCREATE"})
		}
		res := kit.MailResult{Mailbox: mb}
		for _, m := range named {
			nu := to.next
			to.next++
			to.msgs = append(to.msgs, &fakeMsg{uid: nu, flags: m.flags, raw: m.raw, date: m.date})
			f.msgs = slices.DeleteFunc(f.msgs, func(x *fakeMsg) bool { return x == m })
			res.Moved = append(res.Moved, kit.MailPair{From: m.uid, To: nu})
			res.Expunged = append(res.Expunged, m.uid)
		}
		if !b.noUIDPlus {
			res.Appended = &kit.MailAppended{UIDValidity: to.uidValidity}
		}
		return ok(res)
	case kit.VerbAppend:
		uid := f.next
		f.next++
		f.msgs = append(f.msgs, &fakeMsg{uid: uid, flags: slices.Clone(a.Flags), raw: slices.Clone(body), date: time.Now()})
		res := kit.MailResult{Mailbox: mb}
		if !b.noUIDPlus {
			res.Appended = &kit.MailAppended{UIDValidity: f.uidValidity, UID: uid}
		}
		return ok(res)
	case kit.VerbExpunge:
		if b.noUIDPlus {
			return ok(kit.MailResult{Code: kit.MailCodeUnsupport, Missing: "UIDPLUS"})
		}
		res := kit.MailResult{Mailbox: mb}
		for _, m := range named {
			if b.keepExpunged {
				m.flags = append(m.flags, `\Deleted`)
				continue
			}
			f.msgs = slices.DeleteFunc(f.msgs, func(x *fakeMsg) bool { return x == m })
			res.Expunged = append(res.Expunged, m.uid)
		}
		return ok(res)
	}
	return nil, errors.New("fake: unknown verb " + verb)
}

func header(raw []byte) textproto.MIMEHeader {
	h, _ := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw))).ReadMIMEHeader()
	return h
}

func headerSection(raw []byte) []byte {
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		return raw[:i+4]
	}
	return raw
}

func match(c kit.MailCriteria, m *fakeMsg) bool {
	h := header(m.raw)
	has := func(name, v string) bool {
		return v == "" || strings.Contains(strings.ToLower(h.Get(name)), strings.ToLower(v))
	}
	okv := has("From", c.From) && has("To", c.To) && has("Cc", c.Cc) && has("Subject", c.Subject) &&
		(c.Text == "" || bytes.Contains(bytes.ToLower(m.raw), []byte(strings.ToLower(c.Text)))) &&
		(c.Flag == "" || slices.Contains(m.flags, c.Flag)) && (c.NoFlag == "" || !slices.Contains(m.flags, c.NoFlag)) &&
		(c.UIDFrom == 0 || m.uid >= c.UIDFrom)
	if c.Header != nil {
		okv = okv && strings.Contains(h.Get(c.Header.Name), c.Header.Value)
	}
	for _, s := range c.All {
		okv = okv && match(s, m)
	}
	if len(c.Any) > 0 {
		anyOK := false
		for _, s := range c.Any {
			anyOK = anyOK || match(s, m)
		}
		okv = okv && anyOK
	}
	if c.Not != nil {
		okv = okv && !match(*c.Not, m)
	}
	return okv
}

func addrs(h textproto.MIMEHeader, name string) []kit.MailAddress {
	l, err := mail.ParseAddressList(h.Get(name))
	if err != nil {
		return nil
	}
	var out []kit.MailAddress
	for _, a := range l {
		out = append(out, kit.MailAddress{Name: a.Name, Address: a.Address})
	}
	return out
}

func meta(m *fakeMsg) kit.MailMessage {
	h := header(m.raw)
	dec := new(mime.WordDecoder)
	subj, err := dec.DecodeHeader(h.Get("Subject"))
	if err != nil {
		subj = h.Get("Subject")
	}
	return kit.MailMessage{UID: m.uid, Flags: slices.Clone(m.flags), InternalDate: m.date.Format(time.RFC3339), Size: int64(len(m.raw)),
		Envelope: &kit.MailEnvelope{Subject: subj, From: addrs(h, "From"), To: addrs(h, "To"), Cc: addrs(h, "Cc"),
			ReplyTo: addrs(h, "Reply-To"), MessageID: h.Get("Message-Id")},
		Structure: structure(h, m.raw), Header: headerSection(m.raw)}
}

func partOf(h textproto.MIMEHeader, section string) kit.MailPart {
	mt, params, _ := mime.ParseMediaType(h.Get("Content-Type"))
	if mt == "" {
		mt = "text/plain"
	}
	p := kit.MailPart{Section: section, Type: mt, Params: params, Encoding: strings.ToLower(h.Get("Content-Transfer-Encoding"))}
	if d, dp, err := mime.ParseMediaType(h.Get("Content-Disposition")); err == nil {
		p.Disposition, p.Filename = d, dp["filename"]
	}
	return p
}

// structure reads one level of multipart, enough for the tests.
func structure(h textproto.MIMEHeader, raw []byte) *kit.MailPart {
	root := partOf(h, "")
	if !strings.HasPrefix(root.Type, "multipart/") {
		return &root
	}
	r := multipart.NewReader(bytes.NewReader(raw[len(headerSection(raw)):]), root.Params["boundary"])
	for i := 1; ; i++ {
		p, err := r.NextRawPart()
		if err != nil {
			break
		}
		part := partOf(p.Header, strconv.Itoa(i))
		var body bytes.Buffer
		_, _ = body.ReadFrom(p)
		part.Size = uint32(body.Len())
		root.Parts = append(root.Parts, part)
	}
	return &root
}

func sectionBody(raw []byte, section string) []byte {
	body := raw[len(headerSection(raw)):]
	if section == "" {
		return body
	}
	h := header(raw)
	_, params, _ := mime.ParseMediaType(h.Get("Content-Type"))
	r := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	n, _ := strconv.Atoi(section)
	for i := 1; ; i++ {
		p, err := r.NextRawPart()
		if err != nil {
			return nil
		}
		if i == n {
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(p)
			return buf.Bytes()
		}
	}
}

// fakeCtx runs one op against a fakeBox. Every verb is checked against the op's declared routes (kit.PrepareMail,
// as the runtime does), a submission against the connection's senders and the Bcc rule (as the broker does), and a
// declared read against the op's reads.
type fakeCtx struct {
	context.Context
	t    *testing.T
	box  *fakeBox
	m    manifest.Manifest
	op   manifest.Op
	conn kit.Connection
	// verbs are the verbs a write op's run sent: each at most once, as the runtime allows (an approved run has one
	// grant per verb the op declares).
	verbs map[string]bool
}

func (c *fakeCtx) Request(string, string, ...kit.RequestOption) *kit.Request {
	c.t.Fatal("a mail op built an HTTP request")
	return nil
}
func (c *fakeCtx) Do(*kit.Request, any) error { return errors.New("no HTTP") }
func (c *fakeCtx) DoRaw(*kit.Request) (*kit.Response, error) {
	return nil, errors.New("no HTTP")
}
func (c *fakeCtx) Connection() kit.Connection { return c.conn }

// SealCursor and OpenCursor make the fake a cursor sealer that seals nothing (the runtime's real sealing is tested
// in the kit).
func (c *fakeCtx) SealCursor(p, _ []byte) ([]byte, error) { return slices.Clone(p), nil }
func (c *fakeCtx) OpenCursor(s, _ []byte) ([]byte, error) { return slices.Clone(s), nil }

// ContentTag and CheckContentTag make the fake a content tagger with a fixed key.
func (c *fakeCtx) ContentTag(label string, content []byte) (string, error) {
	m := hmac.New(sha256.New, []byte("test key"))
	m.Write([]byte(label + "\x00"))
	m.Write(content)
	return hex.EncodeToString(m.Sum(nil)), nil
}
func (c *fakeCtx) CheckContentTag(label string, content []byte, tag string) (bool, error) {
	want, err := c.ContentTag(label, content)
	return want == tag, err
}

func (c *fakeCtx) Mail(req *kit.MailRequest) (*kit.MailResult, error) {
	p, err := kit.PrepareMail(c.op, c.m.Limits, req)
	if err != nil {
		c.t.Errorf("%s: verb %s refused: %v", c.op.ID, req.Verb, err)
		return nil, err
	}
	if manifest.MailWrites(c.op) > 0 {
		if c.verbs[p.Verb] {
			c.t.Errorf("%s: sends %s twice; an approved run has one grant per verb", c.op.ID, p.Verb)
		}
		if c.verbs == nil {
			c.verbs = map[string]bool{}
		}
		c.verbs[p.Verb] = true
	}
	if p.Verb == kit.VerbSubmit {
		if rule, ok := kit.CheckSubmitBody(req.Body, req.Args.From, kit.MailSenders(c.conn.Config)); !ok {
			return nil, &kit.CallError{Code: "invalid_input", Reason: "broker: " + rule}
		}
	}
	return c.box.exec(req.Verb, req.Args, req.Body)
}

func (c *fakeCtx) ReadOp(readOp string, input json.RawMessage) (json.RawMessage, error) {
	if !slices.Contains(c.op.Reads, readOp) {
		c.t.Errorf("%s: undeclared read of %s", c.op.ID, readOp)
		return nil, kit.ErrNoReader
	}
	sub := c.with(readOp)
	out, err := opByID(readOp).Invoke(sub, input)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

func (c *fakeCtx) with(opID string) *fakeCtx {
	n := *c
	n.op, n.verbs = manifestOp(c.t, c.m, opID), nil
	return &n
}

func manifestOp(t *testing.T, m manifest.Manifest, id string) manifest.Op {
	for _, o := range m.Ops {
		if o.ID == id {
			return o
		}
	}
	t.Fatalf("no manifest op %s", id)
	return manifest.Op{}
}

func opByID(id string) kit.AnyOp {
	for _, op := range mailc.Ops() {
		if op.Definition().ID == id {
			return op
		}
	}
	return nil
}

// env is a test mailbox with a connection.
type env struct {
	t    *testing.T
	box  *fakeBox
	m    manifest.Manifest
	conn kit.Connection
}

func newEnv(t *testing.T) *env {
	return &env{t: t, box: newBox(), m: loadManifest(t),
		conn: kit.Connection{ID: "con_1", Connector: "mail", Config: map[string]string{"login": "me@example.com", "imap_host": "imap.example.com"}}}
}

func (e *env) ctx(opID string) *fakeCtx {
	return &fakeCtx{Context: context.Background(), t: e.t, box: e.box, m: e.m, op: manifestOp(e.t, e.m, opID), conn: e.conn}
}

// run invokes an op with input and decodes its output into out.
func (e *env) run(opID string, input any, out any) error {
	e.t.Helper()
	in, err := json.Marshal(input)
	if err != nil {
		e.t.Fatal(err)
	}
	res, err := opByID(opID).Invoke(e.ctx(opID), in)
	if err != nil {
		return err
	}
	b, err := json.Marshal(res)
	if err != nil {
		e.t.Fatal(err)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			e.t.Fatal(err)
		}
	}
	return nil
}

func (e *env) must(opID string, input any, out any) {
	e.t.Helper()
	if err := e.run(opID, input, out); err != nil {
		e.t.Fatalf("%s: %v", opID, err)
	}
}

func (e *env) preview(opID string, input any) kit.Preview {
	e.t.Helper()
	in, _ := json.Marshal(input)
	p, err := opByID(opID).RenderPreview(e.ctx(opID), in)
	if err != nil {
		e.t.Fatalf("%s preview: %v", opID, err)
	}
	return p
}
