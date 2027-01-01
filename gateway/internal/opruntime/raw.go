package opruntime

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"mime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// ClassifyRaw classifies a raw request on a connection (reach): by the manifest the connection runs, its op routes and
// patterns and the owner's patterns, and returns the request exactly as the broker will receive it, with its full URL
// and request hash. A request of p that a provider's rule keeps off the API is refused.
func (r *Runtime) ClassifyRaw(ctx context.Context, p core.Principal, con core.ConnectionID, tier core.Tier,
	in reach.Input, owner []manifest.Pattern) (reach.Call, core.RawRequest, error) {
	conn, m, rt, err := r.rawEntry(ctx, p.Workspace, con)
	if err != nil {
		return reach.Call{}, core.RawRequest{}, err
	}
	if err := ruleRefusal(m.Forbids(string(p.Use()), manifest.WayAPI, r.cfg.Clock.Now()), p); err != nil {
		return reach.Call{}, core.RawRequest{}, err // provider_rule.go
	}
	var call reach.Call
	switch tier {
	case core.TierHTTP:
		call, err = reach.HTTP(m, rt, owner, in.HTTPRequest())
	case core.TierGraphQL:
		call, err = reach.GraphQL(m, owner, in.GraphQLRequest())
	default:
		err = kelso.New(problem.InvalidInput, "tier")
	}
	if err != nil {
		return reach.Call{}, core.RawRequest{}, err
	}
	bound, err := rt.Bind(conn.Config)
	if err != nil {
		return reach.Call{}, core.RawRequest{}, kelso.Wrap(problem.Internal, err, "connection config")
	}
	var target string
	if tier == core.TierHTTP {
		t, err := bound.RawURL(call.Path, call.RawQuery)
		if err != nil {
			return reach.Call{}, core.RawRequest{}, kelso.New(problem.InvalidInput, "the path is refused")
		}
		target = t.String()
	} else {
		t, err := bound.GraphQLURL()
		if err != nil {
			return reach.Call{}, core.RawRequest{}, kelso.Wrap(problem.Internal, err, "graphql url")
		}
		target = t.String()
	}
	rh, err := grant.RequestHash(call.Method, target, call.Header, call.Body)
	if err != nil {
		return reach.Call{}, core.RawRequest{}, kelso.New(problem.InvalidInput, "the request can't be hashed")
	}
	raw := core.RawRequest{Method: call.Method, URL: target, Header: call.Header, Body: call.Body, RH: rh,
		GrantOp: call.GrantOp, GrantKind: call.GrantKind}
	if tier == core.TierHTTP {
		raw.Content = m.Raw.ContentFor(call.Method, call.Path)
	}
	raw.Answers = r.answers(conn, call.Op)
	return call, raw, nil
}

// answers returns the reads whose items the service's answer to a raw request can show, by the ops it may be.
func (r *Runtime) answers(conn catalog.Connection, op core.OpRef) []core.OpRef {
	if op.Near != nil {
		op = *op.Near
	}
	refs := op.Candidates
	if len(refs) == 0 && op.ClassifiedBy == manifest.ByOp {
		refs = []string{op.ID + "@" + strconv.Itoa(op.Version)}
	}
	var out []core.OpRef
	for _, ref := range refs {
		id, v, err := manifest.ParseOpRef(ref)
		if err != nil {
			continue
		}
		e, ok := r.cfg.Registry.Op(conn.Ref.Connector, conn.Major, id, v)
		if !ok {
			continue
		}
		for _, a := range []*core.OpRef{e.AnswersWith, e.RawAnswersWith} {
			if a == nil || slices.ContainsFunc(out, func(o core.OpRef) bool { return o.ID == a.ID }) {
				continue
			}
			read := *a
			read.ClassifiedBy = manifest.ByOp
			out = append(out, read)
		}
	}
	return out
}

func (r *Runtime) rawEntry(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) (catalog.Connection,
	*manifest.Manifest, *manifest.Router, error) {
	conn, err := r.cfg.Connections.Get(ctx, wsp, string(con))
	if err != nil {
		return catalog.Connection{}, nil, nil, err
	}
	m, ok := r.cfg.Registry.Manifest(conn.Ref.Connector, conn.Major)
	rt, ok2 := r.cfg.Registry.Router(conn.Ref.Connector, conn.Major)
	if !ok || !ok2 {
		return catalog.Connection{}, nil, nil, kelso.New(problem.NotFound, "connector")
	}
	return conn, m, rt, nil
}

// runRaw sends an allowed (or approved) raw request as one request to the broker and returns its response as
// {status, content_type, body} (RawOutput). A binary body goes to the caller base64-encoded only when the
// connection's files rules let binary content through (FilePolicy.CheckBinary); otherwise withheld says why.
func (r *Runtime) runRaw(ctx context.Context, call core.RunRequest) (core.RunResult, error) {
	d := call.Descriptor
	switch call.Decision.Outcome {
	case core.OutcomeAllow, core.OutcomeAsk, core.OutcomeAskJudge:
	default:
		return core.RunResult{}, kelso.New(problem.PolicyDenied, "")
	}
	if call.Decision.Outcome != core.OutcomeAllow && call.Approval == "" {
		return core.RunResult{}, kelso.New(problem.PolicyDenied, "not approved")
	}
	if d.Op == nil || len(d.Principal.Chain.IDs) == 0 {
		return core.RunResult{}, kelso.New(problem.Internal, "raw call without a class")
	}
	conn, m, _, err := r.rawEntry(ctx, d.Workspace, d.Connection.ID)
	if err != nil {
		return core.RunResult{}, err
	}
	brk := call.Broker
	if brk == "" {
		if brk, err = r.cfg.Router.Pick(ctx, d.Workspace, conn.Ref.ID); err != nil {
			return core.RunResult{}, err
		}
	}
	signer, err := r.cfg.Signer.GrantSigner(ctx, d.Workspace, d.Principal)
	if err != nil {
		return core.RunResult{}, kelso.Wrap(problem.Internal, err, "")
	}
	chainIDs := make([]string, len(d.Principal.Chain.IDs))
	for i, id := range d.Principal.Chain.IDs {
		chainIDs[i] = string(id)
	}
	ch, err := grant.ChainHash(chainIDs...)
	if err != nil {
		return core.RunResult{}, kelso.Wrap(problem.Internal, err, "chain")
	}
	rc := &runCtx{
		describeCtx: describeCtx{Context: ctx, conn: kitConnection(conn), now: r.cfg.Clock.Now()},
		rt:          r, call: call, conn: conn, m: m, broker: brk, signer: signer,
		chain: grant.Chain{Root: chainIDs[0], Leaf: chainIDs[len(chainIDs)-1], H: ch},
	}
	raw := call.Raw
	p := &kit.Prepared{Method: raw.Method, Slot: brokerlocal.SlotDefault, Header: raw.Header, Body: raw.Body}
	rc.sent = 1
	resp, err := rc.sendPaced(p, raw.URL, raw.RH, 1)
	grants, receipts := rc.executions()
	res := core.RunResult{Grants: grants, Receipts: receipts, Broker: brk, Status: rc.status}
	rc.addOpenings(&res)
	if err != nil {
		return res, ErrorFor(err)
	}
	ro := RawOutput(resp)
	if ro.Bytes != nil {
		ro.Withheld = string(problem.FileTypeRefused)
		if f := r.cfg.Files; f != nil && f.Policy != nil {
			ro.Withheld = ""
			switch text, isText, err := f.Policy.CheckBinary(ctx, d.Workspace, d.Connection, ro.ContentType, resp.Body); {
			case err != nil:
				ro.Withheld = string(kelso.CodeOf(err))
			case isText:
				ro.Body, ro.Bytes = text, nil
			default:
				// Bytes no screening reads: the screening lists them, and the read taints the session high, as an
				// unscreened binary file does (25 Binary files).
				ro.BodyBase64 = base64.StdEncoding.EncodeToString(resp.Body)
				res.Unscreened = []string{rawBinaryPath}
			}
		}
	}
	if js, ok := ro.Body.(json.RawMessage); ok && raw.Content != nil && len(raw.Content.Encoded) > 0 {
		var check binaryCheck
		if f := r.cfg.Files; f != nil && f.Policy != nil {
			check = func(mt string, b []byte) (string, bool, error) {
				return f.Policy.CheckBinary(ctx, d.Workspace, d.Connection, mt, b)
			}
		}
		ro.Body, ro.WithheldFields = checkEncoded(js, raw.Content.Encoded, check, "body")
	}
	out, err := json.Marshal(ro)
	if err != nil {
		return res, kelso.Wrap(problem.Internal, err, "output")
	}
	res.Output = out
	return res, nil
}

// binaryCheck is FilePolicy.CheckBinary for one value and its declared media type ("" when none); nil when the
// gateway has no files policy.
type binaryCheck func(mediaType string, b []byte) (text string, isText bool, err error)

// checkEncoded runs the files tier's binary check (FilePolicy.CheckBinary, as for a binary body) on every encoded
// field of a JSON body (manifest raw.encoded) whose value decodes to bytes that aren't UTF-8 text: a Gmail part in
// UTF-16, an attachment, a thumbnail. Text the check decodes (a byte order mark) replaces the value, encoded again,
// for the content filter to screen; a value the files rules refuse (type, size, binary not allowed, a code or link
// in its printable runs) is emptied and named in withheld_fields with the code. A value the rules let through, and
// one that isn't the encoding at all, is left for the content filter, which withholds it under a never_pass lock and
// lists it unscreened elsewhere (screen/filter encoded.go). The declared media type is the holding object's mimeType
// (an MCP image or resource names it). Paths start at root ("" for the output's top). With no files policy (check
// nil) nothing changes here.
func checkEncoded(body json.RawMessage, enc []manifest.EncodedField, check binaryCheck, root string) (json.RawMessage, map[string]string) {
	if check == nil {
		return body, nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return body, nil
	}
	withheld := map[string]string{}
	changed := false
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch x := v.(type) {
		case map[string]any:
			for k, c := range x {
				p := screenChild(path, k)
				s, isStr := c.(string)
				if _, ok := manifest.EncodingAt(enc, x, k); !ok || !isStr {
					walk(c, p)
					continue
				}
				b, alpha, ok := decodeBase64(s)
				if !ok || utf8.Valid(b) && !bytes.ContainsRune(b, 0) {
					continue // the content filter decodes and screens it, or withholds what isn't the encoding
				}
				mt, _ := x["mimeType"].(string)
				switch text, isText, err := check(mt, b); {
				case err != nil:
					x[k], withheld[p], changed = "", string(kelso.CodeOf(err)), true
				case isText:
					x[k], changed = alpha.EncodeToString([]byte(text)), true
				}
			}
		case []any:
			for i, c := range x {
				walk(c, path+"["+strconv.Itoa(i)+"]")
			}
		}
	}
	walk(tree, root)
	if !changed {
		return body, nil
	}
	out, err := json.Marshal(tree)
	if err != nil {
		return body, nil
	}
	if len(withheld) == 0 {
		withheld = nil
	}
	return out, withheld
}

// decodeBase64 decodes s as base64url or base64, padded or not, and returns the alphabet it used.
func decodeBase64(s string) ([]byte, *base64.Encoding, bool) {
	t := strings.TrimRight(s, "=")
	for _, e := range []*base64.Encoding{base64.URLEncoding, base64.StdEncoding} {
		if b, err := e.WithPadding(base64.NoPadding).DecodeString(t); err == nil {
			return b, e, true
		}
	}
	return nil, nil, false
}

// screenChild is the concrete path of key k under parent in the content filter's path syntax (screen/filter): a
// key the grammar can't spell is written as ["<JSON string>"].
func screenChild(parent, k string) string {
	plain := k != ""
	for _, c := range k {
		if c == '.' || c == '[' || c == ']' || c == '=' || c == '"' {
			plain = false
		}
	}
	if !plain {
		b, _ := json.Marshal(k)
		return parent + "[" + string(b) + "]"
	}
	if parent == "" {
		return k
	}
	return parent + "." + k
}

// rawBinaryPath is where a raw response's binary body sits in its output (screen path syntax).
const rawBinaryPath = "body_base64"

// RawResponse is the output of a raw call. Every string in it is screened as free text, body_base64 included.
type RawResponse struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	Body        any    `json:"body"`
	// BodyBase64 is a binary body, base64 (standard alphabet, padded), when the files rules let it through.
	BodyBase64 string `json:"body_base64,omitempty"`
	Bytes      *int   `json:"bytes,omitempty"` // set when the body is binary
	// Withheld is the problem code of the files rule that kept a binary body out (file_type_refused,
	// file_too_large); the body was fetched, and not passed on.
	Withheld string `json:"withheld,omitempty"`
	// WithheldFields names, by path, the encoded fields of a JSON body (manifest raw.encoded) the files rules kept
	// out, with the problem code (checkEncoded); each such field is empty.
	WithheldFields map[string]string `json:"withheld_fields,omitempty"`
}

// RawOutput turns a service response into a raw call's output: body is the JSON value of a JSON response and the
// text of any other body that is text (UTF-8 without control characters other than tab and line breaks), whatever
// its media type (application/vnd.github.raw is a file's text); a binary body sets bytes, and runRaw decides
// whether it goes out as body_base64.
func RawOutput(resp *kit.Response) RawResponse {
	ct := resp.Header.Get("Content-Type")
	out := RawResponse{Status: resp.Status, ContentType: ct}
	mt, _, _ := mime.ParseMediaType(ct)
	switch {
	case len(resp.Body) == 0:
	case isJSONType(mt) && json.Valid(resp.Body):
		out.Body = json.RawMessage(resp.Body)
	case isText(resp.Body):
		out.Body = string(resp.Body)
	default:
		n := len(resp.Body)
		out.Bytes = &n
	}
	return out
}

// isText reports whether a body reads as text: valid UTF-8 with no control character but tab, line feed, carriage
// return and form feed.
func isText(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, c := range b {
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' && c != '\f' || c == 0x7f {
			return false
		}
	}
	return true
}

func isJSONType(mt string) bool {
	sub, ok := strings.CutPrefix(mt, "application/")
	return ok && (sub == "json" || strings.HasSuffix(sub, "+json"))
}
