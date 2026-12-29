package conformance

import (
	"bytes"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// File downloads (docs/design/25-files.md). This file adds to the conformance kit:
//
//   - MatchFileTemplate, an independent restatement of the broker's matcher for templates ending in a multi-segment
//     placeholder "{name+}" (manifest.MatchTemplate); a differential test holds them equal;
//   - LintFiles: fence coverage of the manifest's files hosts and of the first hop of every file route, and the
//     shape of download ops (one file: true route, a declared read, a bind naming every path parameter);
//   - FileCtx, a Ctx that records file steps (kit.Download) instead of running them, and CheckBinding, the binding
//     test helper: a metadata answer that puts the file outside the target refuses with file_not_in_target before
//     any file step;
//   - the canary signed URL (SignedURLCanary, FindSignedURL): a signed storage URL a fake hands out must never reach
//     op output, an error, a preview or a record.

// MatchFileTemplate reports whether a concrete escaped path is an instance of a template whose last segment is a
// multi-segment placeholder "{name+}": the path is canonical (CanonicalPath), equals the literal segments before
// the placeholder exactly, fills each single placeholder with one non-empty segment, and fills "{name+}" with one or
// more segments, none empty, "." or "..", none holding a backslash or "%2F", "%2E" or "%5C" in either case. A
// template without "{name+}" is matched as MatchTemplate does.
func MatchFileTemplate(tpl, path string) bool {
	if !strings.HasPrefix(tpl, "/") {
		return false
	}
	ts := strings.Split(tpl[1:], "/")
	last := ts[len(ts)-1]
	if !isMultiPlaceholder(last) {
		return MatchTemplate(tpl, path)
	}
	if !CanonicalPath(path) {
		return false
	}
	ps := strings.Split(path[1:], "/")
	if len(ps) < len(ts) {
		return false
	}
	for i, t := range ts[:len(ts)-1] {
		switch {
		case isMultiPlaceholder(t):
			return false // "{name+}" is allowed as the last segment only
		case len(t) > 2 && t[0] == '{' && t[len(t)-1] == '}':
			if ps[i] == "" {
				return false
			}
		case t != ps[i]:
			return false
		}
	}
	for _, seg := range ps[len(ts)-1:] {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsRune(seg, '\\') {
			return false
		}
		u := strings.ToUpper(seg)
		if strings.Contains(u, "%2F") || strings.Contains(u, "%2E") || strings.Contains(u, "%5C") {
			return false
		}
	}
	return true
}

func isMultiPlaceholder(seg string) bool {
	return len(seg) > 3 && strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "+}") &&
		!strings.ContainsAny(seg[1:len(seg)-2], "{}+")
}

// FileHostBase returns the base URL of a declared file host, "https://host[:port]" and its path prefix ending in
// "/", with {config.*} placeholders filled with a sample value as lint fills the fence.
func FileHostBase(m manifest.Manifest, id string) (string, bool) {
	if m.Files == nil {
		return "", false
	}
	for _, h := range m.Files.Hosts {
		if h.ID != id {
			continue
		}
		host := configTemplate.ReplaceAllString(h.Host, "config-sample")
		if host == "" || strings.ContainsAny(host, "*/:@?#\\ ") || host != strings.ToLower(host) {
			return "", false
		}
		if h.Port != 0 && h.Port != 443 {
			if h.Port < 1 || h.Port > 65535 {
				return "", false
			}
			host += ":" + strconv.Itoa(h.Port)
		}
		prefix := h.PathPrefix
		if prefix == "" {
			prefix = "/"
		}
		if !strings.HasPrefix(prefix, "/") || !strings.HasSuffix(prefix, "/") || !CanonicalPath(prefix) {
			return "", false
		}
		return "https://" + host + prefix, true
	}
	return "", false
}

// LintFiles checks the files section and the download ops of a manifest, independently of manifest.Lint:
//
//   - every files host has a unique id, an exact lower-case host and a path prefix, is not in the oauth slot, and an
//     inject host carries a note and shares the registrable domain of its slot's fence (checked with
//     manifest.InjectDomainOK, the one rule a restatement can't make without the public suffix list);
//   - fence coverage: the first hop of every file route lies under its file host's base when it names one, and
//     inside its slot's fence otherwise;
//   - host, query: signed and "{name+}" appear only on file: true routes; an inject host only for routes of its
//     slot;
//   - a download op is a read whose only route is one file: true route, declares at least one read, binds every path
//     parameter of the file route and names its file.binding; a file: true route only on a download op.
func LintFiles(m manifest.Manifest) []string {
	m.Fence = sampleFence(m.Fence)
	var out []string
	hosts := map[string]manifest.FileHost{}
	if m.Files != nil {
		for _, h := range m.Files.Hosts {
			at := "files host " + h.ID + ": "
			if h.ID == "" || hosts[h.ID].ID != "" {
				out = append(out, at+"id is empty or repeated")
				continue
			}
			hosts[h.ID] = h
			if _, ok := FileHostBase(m, h.ID); !ok {
				out = append(out, at+"host, port or path prefix is not exact")
			}
			if slotName(h.Slot) == "oauth" {
				out = append(out, at+"a file host is never in the oauth slot")
			}
			switch h.Cred {
			case manifest.CredNone:
			case manifest.CredInject:
				if strings.TrimSpace(h.Note) == "" {
					out = append(out, at+"an inject host carries a note")
				}
				if !strings.Contains(h.Host, "{config.") && !manifest.InjectDomainOK(m, slotName(h.Slot), h.Host) {
					out = append(out, at+"an inject host shares the registrable domain of its slot's fence")
				}
			default:
				out = append(out, at+"cred is none or inject")
			}
		}
		if mh := m.Files.MaxHops; mh != nil && (*mh < 0 || *mh > manifest.MaxHopsLimit) {
			out = append(out, "files: max_hops is 0.."+strconv.Itoa(manifest.MaxHopsLimit))
		}
	}
	for _, o := range m.Ops {
		out = append(out, lintFileOp(m, o, hosts)...)
	}
	return out
}

func lintFileOp(m manifest.Manifest, o manifest.Op, hosts map[string]manifest.FileHost) []string {
	at := o.ID + "@" + strconv.Itoa(o.Version) + ": "
	var out []string
	// The declared intent, not manifest.IsDownload (which also needs a read), so a download declared on a write is
	// named as such below.
	download := o.Transfer != nil && o.Transfer.Download != ""
	files := 0
	for _, r := range o.Routes {
		rt := "route " + r.Method + " " + r.Path + ": "
		multi := strings.Contains(r.Path, "+}")
		if r.Upload { // an upload route may be on a files host, with a signed path and query
			out = append(out, lintUploadHost(m, at+rt, r, hosts)...)
			continue
		}
		if !r.File {
			if r.Host != "" || r.Query != "" || multi {
				out = append(out, at+rt+"host, query and {name+} are for file: true routes only (and upload: true routes)")
			}
			continue
		}
		files++
		if !download {
			out = append(out, at+rt+"file: true on an op that is not transfer: download")
		}
		if r.Query != "" && r.Query != manifest.QuerySigned {
			out = append(out, at+rt+"query is signed or absent")
		}
		if multi && !MatchFileTemplate(r.Path, sampleMulti(r.Path)) {
			out = append(out, at+rt+"{name+} is the last segment only")
		}
		u := sampleMulti(r.Path)
		if r.Host == "" {
			continue // the first hop is on the API: lintOp checks it against the slot's fence
		}
		h, ok := hosts[r.Host]
		if !ok {
			out = append(out, at+rt+"names an undeclared files host "+r.Host)
			continue
		}
		if h.Cred == manifest.CredInject && slotName(h.Slot) != slotName(r.Slot) {
			out = append(out, at+rt+"an inject host serves routes of its own slot only")
		}
		base, ok := FileHostBase(m, r.Host)
		if !ok || !InFence([]string{base}, strings.TrimSuffix(base, "/")+u) {
			out = append(out, at+rt+"first hop outside its files host")
		}
	}
	if !download {
		return out
	}
	if o.Kind != manifest.KindRead {
		out = append(out, at+"a download op is a read")
	}
	if files != 1 || len(o.Routes) != 1 {
		out = append(out, at+"a download op's only route is one file: true route")
	}
	if len(o.Reads) == 0 {
		out = append(out, at+"a download op declares a read (its metadata step)")
	}
	if o.File == nil || o.File.Binding == "" {
		out = append(out, at+"a download op names its file.binding")
	}
	if r, ok := manifest.FileRoute(o); ok {
		for _, p := range placeholders(r.Path) {
			if !slices.Contains(o.Bind, p) && !slices.Contains(o.Resolve, p) { // resolve parameters are never bound
				out = append(out, at+"bind misses the file route's path parameter "+p)
			}
		}
	}
	return out
}

// placeholders lists a route path's placeholder names, "{name+}" as name.
func placeholders(p string) []string {
	var out []string
	for seg := range strings.SplitSeq(p, "/") {
		if len(seg) > 2 && seg[0] == '{' && seg[len(seg)-1] == '}' {
			out = append(out, strings.TrimSuffix(seg[1:len(seg)-1], "+"))
		}
	}
	return out
}

// sampleMulti fills every placeholder with "x" and a "{name+}" with "x/x".
func sampleMulti(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		switch {
		case isMultiPlaceholder(s):
			segs[i] = "x/x"
		case strings.HasPrefix(s, "{"):
			segs[i] = "x"
		}
	}
	return strings.Join(segs, "/")
}

// FileStep is one file step op code asked for through kit.Download.
type FileStep struct {
	Request *kit.Request
	Meta    kit.FileMeta
}

// FileCtx is a conformance Ctx that can run file steps: it checks that the request is the op's file: true route
// (method, template and a path that MatchFileTemplate accepts), records it and answers deliver metadata, as the
// gateway does before it can read files (and for deliver: metadata always). It fetches no bytes.
type FileCtx struct {
	*Ctx
	Steps []FileStep
}

var _ kit.Downloader = (*FileCtx)(nil)

// ErrNotFileRoute: op code asked for a file step that is not its op's file: true route.
var ErrNotFileRoute = kit.ErrRouteNotDeclared

// Download implements kit.Downloader.
func (c *FileCtx) Download(req *kit.Request, meta kit.FileMeta) (*kit.Delivery, error) {
	r, ok := manifest.FileRoute(c.Op)
	if !ok || req == nil || req.Method != r.Method || req.PathTemplate != r.Path || slotName(req.Slot) != slotName(r.Slot) {
		c.Violations = append(c.Violations, "file step outside the op's file: true route")
		return nil, ErrNotFileRoute
	}
	path, err := fillPath(r.Path, req.PathParams)
	if err != nil || !MatchFileTemplate(r.Path, path) {
		c.Violations = append(c.Violations, "file step path refused: "+r.Path)
		return nil, ErrNotFileRoute
	}
	c.Steps = append(c.Steps, FileStep{Request: req, Meta: meta})
	return &kit.Delivery{Result: kit.FileResult{File: meta.Info(), Content: kit.FileContent{Deliver: kit.DeliverMetadata}}}, nil
}

// fillPath escapes the path parameters into a template; a "{name+}" value keeps its "/" separators.
func fillPath(tpl string, params map[string]string) (string, error) {
	segs := strings.Split(tpl, "/")
	for i, s := range segs {
		if len(s) < 3 || s[0] != '{' {
			continue
		}
		name := strings.TrimSuffix(s[1:len(s)-1], "+")
		v, ok := params[name]
		if !ok {
			return "", errors.New("missing path parameter " + name)
		}
		if isMultiPlaceholder(s) {
			parts := strings.Split(v, "/")
			for j, p := range parts {
				parts[j] = url.PathEscape(p)
			}
			segs[i] = strings.Join(parts, "/")
			continue
		}
		segs[i] = url.PathEscape(v)
	}
	return strings.Join(segs, "/"), nil
}

// CheckBinding is the binding test helper: it invokes a download op on input with a FileCtx whose backend's
// metadata answer puts the file outside the input's target, and fails t unless the op refuses with
// file_not_in_target naming field, without a file step.
func CheckBinding(t testing.TB, op kit.AnyOp, ctx *FileCtx, input []byte, field string) {
	t.Helper()
	_, err := op.Invoke(ctx, input)
	got, ok := kit.IsNotInTarget(err)
	switch {
	case !ok:
		t.Errorf("%s: a file outside the target was not refused with file_not_in_target: %v", op.Definition().ID, err)
	case got != field:
		t.Errorf("%s: file_not_in_target names %q, want %q", op.Definition().ID, got, field)
	}
	if len(ctx.Steps) != 0 {
		t.Errorf("%s: a file step was asked for before the binding check", op.Definition().ID)
	}
}

// signedURLCanary marks the signed URLs fakes hand out; FindSignedURL looks for it.
const signedURLCanary = "kelso-signed-canary-7f3a"

// SignedURLCanary returns a signed storage URL on host for a fake's metadata answer. It must never appear in op
// output, errors, previews, records or logs: the gateway and the broker pass it to the file step only.
func SignedURLCanary(host, path string) string {
	return "https://" + host + path + "?X-Kelso-Signature=" + signedURLCanary + "&X-Kelso-Expires=60"
}

// FindSignedURL reports whether any of data holds a canary signed URL (or its signature alone), in plain,
// JSON-escaped or percent-encoded form.
func FindSignedURL(data ...[]byte) bool {
	for _, d := range data {
		if bytes.Contains(d, []byte(signedURLCanary)) {
			return true
		}
		if u, err := url.QueryUnescape(string(d)); err == nil && strings.Contains(u, signedURLCanary) {
			return true
		}
	}
	return false
}

// lintUploadHost checks an upload route's first hop: on the API (lintOp checks the fence), or inside a declared
// files host; a signed query only on a files host, and {name+} only as the last segment.
func lintUploadHost(m manifest.Manifest, at string, r manifest.Route, hosts map[string]manifest.FileHost) []string {
	var out []string
	if r.Query != "" && (r.Query != manifest.QuerySigned || r.Host == "") {
		out = append(out, at+"a signed query belongs to an upload route on a files host")
	}
	if strings.Contains(r.Path, "+}") && !MatchFileTemplate(r.Path, sampleMulti(r.Path)) {
		out = append(out, at+"{name+} is the last segment only")
	}
	if r.Host == "" {
		return out
	}
	h, ok := hosts[r.Host]
	if !ok {
		return append(out, at+"names an undeclared files host "+r.Host)
	}
	if h.Cred == manifest.CredInject && slotName(h.Slot) != slotName(r.Slot) {
		out = append(out, at+"an inject host serves routes of its own slot only")
	}
	if base, ok := FileHostBase(m, r.Host); !ok || !InFence([]string{base}, strings.TrimSuffix(base, "/")+sampleMulti(r.Path)) {
		out = append(out, at+"first hop outside its files host")
	}
	return out
}
