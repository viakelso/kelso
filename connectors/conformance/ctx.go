package conformance

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// Backend is the service a suite runs against: an HTTP client that reaches the connector's fake (normally
// conformance/fakes: env.Client()) and the credential the conformance Ctx injects in the broker's place. Credential
// must be a canary (conformance/testkit/canary).
type Backend struct {
	Client     *http.Client
	Credential string
	Tools      ToolServer // the service's MCP servers, for a connector whose ops use their tools; nil without
	Variant    string     // auth variant to inject with; "" means the manifest's first. A token variant must be the one the broker picks for Credential (manifest.PastedVariant)
}

// Exchange is one request a Ctx sent, as golden files record it. Credentials are never recorded.
type Exchange struct {
	Method string            `json:"method"`
	URL    string            `json:"url"`
	Header map[string]string `json:"header,omitempty"`
	Body   any               `json:"body,omitempty"`
	Status int               `json:"status,omitempty"`
}

// responder replaces the backend for one request (secrets tests); nil means send.
type responder func(req *http.Request) *http.Response

// Ctx is the conformance kit's kit.Ctx: it plays the gateway's op runtime and the broker. It builds requests with
// kit.NewRequest, records what op code asked for, checks each request with kit.Prepare against the op's manifest
// entry, makes it absolute against the fence, checks the fence, injects the credential per the manifest's auth
// variant, sends it to the backend, keeps only the response headers the manifest allows, caps the body, leak-scans
// the response for the injected secret (06 Broker checks: leak scan) and seals cursors with TestSealer.
type Ctx struct {
	context.Context
	TestSealer

	Manifest manifest.Manifest
	Op       manifest.Op
	Conn     kit.Connection
	Backend  *Backend
	Time     time.Time

	// Asked lists every request op code built, before any check. Sent lists what was sent.
	Asked []*kit.Request
	Sent  []Exchange
	// Violations lists requests that broke the fence or their route template after Prepare accepted them (a kit
	// bug if ever non-empty).
	Violations []string
	// Scrubbed counts leak-scan replacements, as a receipt would.
	Scrubbed int
	// NoLeakScan turns the broker's leak scan off, so the secrets check can test op code's own error hygiene.
	NoLeakScan bool
	// Ops are the connector's ops, for declared op reads (kit.ReadOp); the suite runner sets them. A Ctx without
	// them refuses ReadOp.
	Ops []kit.AnyOp
	// Reads lists the declared reads op code sent (kit.Read), as "<read op> <method> <path template>", in
	// order; their requests are in Asked and Sent like any other.
	Reads []string
	// Tentatives lists what op code recorded with kit.Tentative, in order, each with the number of requests sent
	// before it (so a test sees it came before the service call); TentativeErr, set, fails the next one.
	Tentatives   []Tentative
	TentativeErr error
	// Retracted counts kit.Retract calls.
	Retracted int
	// Previewing is set while the suite renders a preview. A preview reads service content only with kit.ReadOp
	// (the gateway screens it as the read op's output); a raw kit.Read then is refused and recorded in Violations,
	// as the gateway refuses it.
	Previewing bool
	// ReadLimit bounds the declared-read requests of each Describe, preview and Run (kit.ReadBudget), as the
	// gateway's per-run limit does; 0 sets no bound. A read past it is refused with limit_exceeded.
	ReadLimit int
	readBase  int // len(Reads) when the current Describe, preview or Run began

	// Tools makes an op with both ways take its tool, as a provider's rule does for some callers (ByTool).
	Tools bool
	// Unfiltered is a connection that lets sensitive text through (kit.HoldsBack).
	Unfiltered bool
	calls      []string // the tools called, by address

	respond responder

	// Staged is an upload op's staged file (upload.go); uploaded is set once its upload step ran.
	Staged *StagedFile
	// StagedFiles are the call's staged files of an op of several (kit.FilesField); they take the place of Staged.
	StagedFiles []*StagedFile
	sentStages  map[string]bool // the stages sent in this run

	// runSent counts the op's own requests since BeginRun (declared reads count apart, as at the gateway); the
	// request past kit.RequestCap is refused unsent and recorded in Violations. inRead is set while a raw declared
	// read sends.
	runSent int
	inRead  bool
}

// BeginRun starts counting a new op run against kit.MaxRequests, as the gateway's op runtime counts each Run. The
// suite runner calls it before each Invoke; a Ctx made for one Invoke needs no call.
func (c *Ctx) BeginRun() { c.runSent, c.sentStages, c.readBase = 0, nil, len(c.Reads) }

// BeginPreview starts counting a preview's declared reads against ReadLimit; the suite runner calls it.
func (c *Ctx) BeginPreview() { c.readBase = len(c.Reads) }

// ReadsLeft implements kit.ReadBudget when ReadLimit is set; with none it reports a large number.
func (c *Ctx) ReadsLeft() int {
	if c.ReadLimit == 0 {
		return math.MaxInt32
	}
	return c.ReadLimit - (len(c.Reads) - c.readBase)
}

// overReads refuses a declared read past ReadLimit (left is the reads it may still send: 0 before one is sent, -1
// after a read op sent one too many), as the gateway refuses one past its per-run limit.
func (c *Ctx) overReads(left int) error {
	if c.ReadLimit != 0 && c.ReadsLeft() <= left {
		return &kit.CallError{Code: problem.LimitExceeded, Reason: "declared reads per op run"}
	}
	return nil
}

var _ kit.Ctx = (*Ctx)(nil)
var _ kit.CursorSealer = (*Ctx)(nil)
var _ kit.ContentTagger = (*Ctx)(nil)
var _ kit.ValueSealer = (*Ctx)(nil)
var _ kit.Clock = (*Ctx)(nil)
var _ kit.Reader = (*Ctx)(nil)
var _ kit.OpReader = (*Ctx)(nil)
var _ kit.ReadBudget = (*Ctx)(nil)

// Tentative is one kit.Tentative call: its fields and how many requests were sent before it.
type Tentative struct {
	Fields json.RawMessage
	After  int
}

// Tentative implements kit.Tentativer: it records the fields, or fails with TentativeErr.
func (c *Ctx) Tentative(fields json.RawMessage) error {
	if err := c.TentativeErr; err != nil {
		c.TentativeErr = nil
		return err
	}
	c.Tentatives = append(c.Tentatives, Tentative{Fields: fields, After: len(c.Sent)})
	return nil
}

// Retract implements kit.Tentativer: it counts the call.
func (c *Ctx) Retract() error {
	c.Retracted++
	return nil
}

// NewCtx returns a Ctx for one manifest op.
func NewCtx(ctx context.Context, m manifest.Manifest, op manifest.Op, conn kit.Connection, b *Backend, now time.Time) *Ctx {
	return &Ctx{Context: ctx, Manifest: m, Op: op, Conn: conn, Backend: b, Time: now}
}

// Request builds a request (kit.NewRequest).
func (c *Ctx) Request(method, pathTemplate string, opts ...kit.RequestOption) *kit.Request {
	return kit.NewRequest(method, pathTemplate, opts...)
}

// Now returns the run's time (kit.Clock).
func (c *Ctx) Now() time.Time { return c.Time }

// Connection returns the connection.
func (c *Ctx) Connection() kit.Connection { return c.Conn }

// Do sends and decodes (kit.DecodeResponse).
func (c *Ctx) Do(req *kit.Request, out any) error {
	resp, err := c.DoRaw(req)
	if err != nil {
		return err
	}
	return kit.DecodeResponse(resp, out, c.Time)
}

// Read sends a declared read (kit.Reader) as the gateway does, without the audit and the rate limit: readOp
// must be a read op the Ctx's op declares in its manifest reads (manifest.DeclaredRead), and the request one of
// that read op's routes (kit.Prepare against it). Anything else is refused before sending, as a connector bug.
func (c *Ctx) Read(readOp string, req *kit.Request) (*kit.Response, error) {
	ro, err := c.Manifest.DeclaredRead(c.Op, readOp)
	if err != nil {
		c.Asked = append(c.Asked, req)
		return nil, &kit.CallError{Code: problem.Internal, Reason: "declared read not in the op's manifest reads"}
	}
	if c.Previewing {
		c.Violations = append(c.Violations, "raw declared read of "+readOp+" in a preview (use kit.ReadOp)")
		return nil, &kit.CallError{Code: problem.Internal, Reason: "a preview reads content with kit.ReadOp"}
	}
	if err := c.overReads(0); err != nil {
		return nil, err
	}
	c.Reads = append(c.Reads, readOp+" "+req.Method+" "+req.PathTemplate)
	op := c.Op
	c.Op, c.inRead = ro, true
	defer func() { c.Op, c.inRead = op, false }()
	return c.DoRaw(req)
}

// ReadOp runs a declared read op (kit.OpReader) as the gateway does, without the audit, the rate limit and the
// preview's screening (the gateway screens a preview's op reads with the read op's field map and data rules; the
// suite checks connector code, not those rules): readOp must be declared by the Ctx's op, and its requests are
// checked against its own routes. They are recorded in Asked, Sent and Reads.
func (c *Ctx) ReadOp(readOp string, input json.RawMessage) (json.RawMessage, error) {
	ro, err := c.Manifest.DeclaredRead(c.Op, readOp)
	var impl kit.AnyOp
	for _, o := range c.Ops {
		if d := o.Definition(); err == nil && d.ID == ro.ID && d.Version == ro.Version {
			impl = o
		}
	}
	if impl == nil {
		return nil, &kit.CallError{Code: problem.Internal, Reason: "declared read not in the op's manifest reads"}
	}
	if err := c.overReads(0); err != nil {
		return nil, err
	}
	sub := *c
	sub.Op, sub.Asked, sub.Sent, sub.Violations, sub.Reads, sub.Ops, sub.Previewing = ro, nil, nil, nil, nil, nil, false
	sub.calls = nil
	sub.runSent, sub.inRead = 0, false // the read op runs as its own execution, as at the gateway
	out, err := impl.Invoke(&sub, input)
	c.Asked = append(c.Asked, sub.Asked...)
	c.Sent = append(c.Sent, sub.Sent...)
	c.Violations = append(c.Violations, sub.Violations...)
	c.Scrubbed = sub.Scrubbed
	for _, a := range sub.Asked {
		c.Reads = append(c.Reads, readOp+" "+a.Method+" "+a.PathTemplate)
	}
	for _, tool := range sub.calls {
		c.Reads = append(c.Reads, readOp+" "+MethodTool+" "+tool)
	}
	if err != nil {
		return nil, err
	}
	if err := c.overReads(-1); err != nil {
		return nil, err
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, &kit.CallError{Code: problem.Internal, Reason: "declared read output can't be encoded"}
	}
	return b, nil
}

// countRequest counts a request of the op's own against its cap.
func (c *Ctx) countRequest() error {
	if c.inRead {
		return nil
	}
	limit := kit.RequestCap(c.Op, len(c.stagedFiles()))
	if c.runSent++; c.runSent <= limit {
		return nil
	}
	c.Violations = append(c.Violations, "more than "+strconv.Itoa(limit)+" requests in one op run")
	if c.Op.Kind == manifest.KindRead {
		return kit.ErrRequestCap
	}
	return &kit.CallError{Code: problem.UnknownOutcome, Reason: "request_cap: the write needed more than " +
		strconv.Itoa(limit) + " requests in one op run; some were sent"}
}

// DoRaw checks and sends one request.
func (c *Ctx) DoRaw(req *kit.Request) (*kit.Response, error) {
	return c.doRaw(req, nil)
}

// doRaw checks and sends one request; up, when set, is an upload step's body (upload.go).
func (c *Ctx) doRaw(req *kit.Request, up *uploadStep) (*kit.Response, error) {
	c.Asked = append(c.Asked, req)
	if err := c.countRequest(); err != nil {
		return nil, err
	}
	if err := c.noAPI(req); err != nil {
		return nil, err
	}
	p, err := kit.Prepare(c.Op, c.Manifest.Headers, c.Manifest.Limits, req)
	if err != nil {
		return nil, err
	}
	if err := up.apply(p); err != nil {
		return nil, err
	}
	base, err := p.TargetBaseURL(c.Manifest, c.Conn.Config)
	if err != nil {
		return nil, err
	}
	target := p.URL(base)
	fence, err := ResolvedFence(c.Manifest, c.Conn.Config)
	if err != nil {
		return nil, err
	}
	// Both the kit's restatement and the broker's own matchers must accept the request.
	entries := fence[slotName(p.Slot)]
	if p.Route.Host != "" { // an upload route on a files host: the host is its fence
		entries = []string{strings.TrimSuffix(base, "/") + "/"}
	}
	if !InFence(entries, target) || !manifest.FenceHolds(entries, target) ||
		!MatchTemplate(p.Route.Path, p.Path) || !manifest.MatchTemplate(p.Route.Path, p.Path) {
		c.Violations = append(c.Violations, p.Method+" "+target)
		return nil, errors.New("conformance: request outside the fence or its route")
	}
	var wanted manifest.Wanted
	sent := p.Body
	if f := p.Route.Find; f != nil { // as the broker: the body is for it, and it cuts the answer down
		if wanted, err = f.Wants(p.Body); err != nil {
			return nil, err
		}
		sent = nil
		p.Header.Del("Content-Type")
	}
	hreq, err := http.NewRequestWithContext(c, p.Method, target, bytes.NewReader(sent))
	if err != nil {
		return nil, err
	}
	ex := Exchange{Method: p.Method, URL: target, Header: map[string]string{}}
	for k, vs := range p.Header {
		hreq.Header[k] = vs
		ex.Header[k] = strings.Join(vs, ", ")
	}
	if len(ex.Header) == 0 {
		ex.Header = nil
	}
	ex.Body = bodyForRecord(p.Header.Get("Content-Type"), sent)
	if up != nil {
		ex.Body, ex.Header = up.record(ex.Header)
	}
	// The broker sets the manifest's fixed headers (headers.fixed) on every request, replacing the gateway's values;
	// like the credential, they are not part of what the gateway sent, so the record leaves them out.
	for _, kv := range manifest.FixedHeaderList(c.Manifest.Headers) {
		hreq.Header.Set(kv[0], kv[1])
	}
	// The broker's per-hop rule: a route on a files host gets the credential only when the host is cred: inject
	// (an upload URL Slack signed for one file gets none).
	if h, ok := c.Manifest.FileHost(p.Route.Host); p.Route.Host == "" || ok && h.Inject() {
		if err := c.inject(hreq); err != nil {
			return nil, err
		}
	}
	var hresp *http.Response
	if c.respond != nil {
		hresp = c.respond(hreq)
	} else {
		if c.Backend == nil || c.Backend.Client == nil {
			return nil, &kit.Error{Class: kit.ErrTransient, Message: "no backend"}
		}
		hresp, err = c.Backend.Client.Do(hreq)
		if err != nil {
			c.Sent = append(c.Sent, ex)
			return nil, &kit.Error{Class: kit.ErrTransient, Message: "service unreachable"}
		}
	}
	defer func() { _ = hresp.Body.Close() }()
	ex.Status = hresp.StatusCode
	c.Sent = append(c.Sent, ex)
	limit := int64(kit.DefaultMaxResponseBytes)
	if l := c.Manifest.Limits; l != nil && l.MaxResponseBytes > 0 {
		limit = l.MaxResponseBytes
	}
	body, err := io.ReadAll(io.LimitReader(hresp.Body, limit+1))
	if err != nil {
		return nil, &kit.Error{Class: kit.ErrTransient, Message: "reading the response failed"}
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%w: %w", &kit.Error{Class: kit.ErrTransient, Status: hresp.StatusCode,
			Message: "response larger than the connector's limit"}, kit.ErrResponseTooLarge)
	}
	if p.Route.Find != nil {
		body = p.Route.Find.Answer(body, wanted)
	}
	header := c.keepHeaders(hresp.Header)
	if !c.NoLeakScan {
		body = c.leakScan(body, hreq.Header.Get("Authorization"), header)
	}
	return &kit.Response{Status: hresp.StatusCode, Header: header, Body: body}, nil
}

// leakScan replaces every injected secret in the response body and kept headers with kit.Redacted, in raw, base64,
// base64url, hex and URL-encoded forms, as the broker does. The secrets are the backend credential and the one in the
// Authorization header that was sent.
func (c *Ctx) leakScan(body []byte, sent string, h http.Header) []byte {
	var secrets []string
	if c.Backend != nil && c.Backend.Credential != "" {
		secrets = append(secrets, c.Backend.Credential)
	}
	if _, tok, ok := strings.Cut(sent, " "); ok {
		secrets = append(secrets, tok)
	}
	var forms [][]byte
	for _, s := range secrets {
		b := []byte(s)
		forms = append(forms, b,
			[]byte(base64.StdEncoding.EncodeToString(b)), []byte(base64.RawStdEncoding.EncodeToString(b)),
			[]byte(base64.URLEncoding.EncodeToString(b)), []byte(base64.RawURLEncoding.EncodeToString(b)),
			[]byte(hex.EncodeToString(b)), []byte(strings.ToUpper(hex.EncodeToString(b))),
			[]byte(url.QueryEscape(s)), []byte(url.PathEscape(s)))
	}
	red := []byte(kit.Redacted)
	scrub := func(b []byte) []byte {
		for _, f := range forms {
			if len(f) == 0 {
				continue
			}
			if n := bytes.Count(b, f); n > 0 {
				c.Scrubbed += n
				b = bytes.ReplaceAll(b, f, red)
			}
		}
		return b
	}
	for k, vs := range h {
		for i, v := range vs {
			h[k][i] = string(scrub([]byte(v)))
		}
	}
	return scrub(body)
}

// ResolvedFence returns the manifest's fence filled with a connection's config (manifest.ResolveFence), per slot,
// as fence strings: prefix entries end in "/".
func ResolvedFence(m manifest.Manifest, config map[string]string) (map[string][]string, error) {
	f, err := manifest.ResolveFence(m, config)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]string, len(f))
	for slot, entries := range f {
		for _, e := range entries {
			t := netguard.Target{Host: e.Host, Path: e.PathPrefix}
			if e.Port != nil {
				t.Port = *e.Port
			}
			out[slot] = append(out[slot], t.String())
		}
	}
	return out, nil
}

// keepHeaders keeps Content-Type, Retry-After and the manifest's response allow-list, as the broker does.
func (c *Ctx) keepHeaders(h http.Header) http.Header {
	keep := []string{"Content-Type", "Retry-After"}
	if c.Manifest.Headers != nil {
		keep = append(keep, c.Manifest.Headers.Response...)
	}
	out := http.Header{}
	for _, k := range keep {
		ck := http.CanonicalHeaderKey(k)
		if vs := h.Values(ck); len(vs) > 0 {
			out[ck] = vs
		}
	}
	return out
}

// inject places the credential as the manifest's auth variant says.
func (c *Ctx) inject(r *http.Request) error {
	if c.Backend == nil || c.Backend.Credential == "" || len(c.Manifest.Auth.Variants) == 0 {
		return nil
	}
	v := c.Manifest.Auth.Variants[0]
	for _, x := range c.Manifest.Auth.Variants {
		if x.ID == c.Backend.Variant {
			v = x
		}
	}
	cred := c.Backend.Credential
	// A pasted token records no variant: the broker picks one by the token (manifest.PastedVariant), so a test that
	// names a token variant must name that one, or it passes where the broker would send the token another way.
	if v.Kind != manifest.AuthOAuth2 {
		if p, ok := manifest.PastedVariant(c.Manifest, []byte(cred)); !ok || p.ID != v.ID {
			return errors.New("conformance: the broker doesn't inject this credential as variant " + v.ID)
		}
	}
	switch v.Kind {
	case manifest.AuthOAuth2, manifest.AuthBearer, manifest.AuthHeader:
		name, scheme := "Authorization", "Bearer"
		if v.Header != nil {
			name, scheme = v.Header.Name, v.Header.Scheme
		} else if v.Kind == manifest.AuthHeader {
			return errors.New("conformance: header auth without a header")
		}
		val := cred
		if scheme != "" {
			val = scheme + " " + cred
		}
		r.Header.Set(name, val)
	case manifest.AuthBasic:
		r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cred)))
	case manifest.AuthQuery:
		q := r.URL.Query()
		q.Set(v.Query.Name, cred)
		r.URL.RawQuery = q.Encode()
	case manifest.AuthPath:
		// As the broker: the secret becomes the path's first segment after the prefix, after the route check.
		if v.Path == nil || !manifest.ValidPathPrefix(v.Path.Prefix) || !manifest.PathSecretOK([]byte(cred)) {
			return errors.New("conformance: path auth without a valid path block, or a credential the broker refuses")
		}
		r.URL.Path = "/" + v.Path.Prefix + cred + r.URL.Path
		r.URL.RawPath = ""
	default:
		return errors.New("conformance: unknown auth kind " + v.Kind)
	}
	return nil
}

// bodyForRecord decodes a JSON or form body for golden files; other bodies are recorded as text.
func bodyForRecord(ct string, b []byte) any {
	if len(b) == 0 {
		return nil
	}
	switch {
	case strings.HasPrefix(ct, "application/json"):
		var v any
		if json.Unmarshal(b, &v) == nil {
			return v
		}
	case strings.HasPrefix(ct, "application/x-www-form-urlencoded"):
		if v, err := url.ParseQuery(string(b)); err == nil {
			return v
		}
	}
	return string(b)
}
