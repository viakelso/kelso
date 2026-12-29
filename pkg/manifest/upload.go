package manifest

// File uploads in the manifest (docs/design/25-files.md#ops-and-the-manifest).
//
// An upload op is a write op with transfer: upload (effect outward). Exactly one of its routes says upload: true:
// the upload step, whose body carries a staged file (grant xfer upload). That route may name a files.hosts id
// (Slack's upload URL on files.slack.com) and take a signed query; it is a POST or a PUT, ends in a {name+}
// placeholder only on the fence after two segments (a repository file's path) or with a signed path on a file host
// (a storage URL), and the broker follows no redirect from it. The op's other routes are ordinary write requests (open an upload
// slot, attach the file, post a message).

import (
	"fmt"
	"slices"
	"strings"

	"viakelso.com/kelso/pkg/mailwire"
)

// Lint codes of upload ops (Finding.Code).
const (
	LintUploadRoute    = "upload_route"     // upload: true outside an upload op, not exactly one, or a bad method
	LintUploadKind     = "upload_kind"      // transfer: upload on a read, or without effect outward
	LintUploadMaxBytes = "upload_max_bytes" // files.max_upload_bytes outside 0..100 MiB
)

// UploadWrites is the number of writes an upload op declares for each staged file it sends: one per route, or one
// per GraphQL document of a route that names several (Linear: fileUpload, then attachmentCreate). Zero for any
// other op.
func UploadWrites(op Op) int {
	if !IsUpload(op) {
		return 0
	}
	n := 0
	for _, rt := range op.Routes {
		n += max(1, len(rt.Documents))
	}
	return n
}

// IsUpload reports whether op is an upload op: a write whose transfer.upload is body.
func IsUpload(op Op) bool {
	return op.Kind == KindWrite && op.Transfer != nil && op.Transfer.Upload == TransferBody &&
		op.Transfer.Download == ""
}

// UploadRoute returns an upload op's upload: true route.
func UploadRoute(op Op) (Route, bool) {
	i := slices.IndexFunc(op.Routes, func(rt Route) bool { return rt.Upload })
	if i < 0 || !IsUpload(op) {
		return Route{}, false
	}
	return op.Routes[i], true
}

// FileMaxUploadBytes is the manifest's files.max_upload_bytes after its default (DefaultMaxBytes), never above
// MaxBytesLimit.
func (m *Manifest) FileMaxUploadBytes() int64 {
	if m.Files == nil || m.Files.MaxUploadBytes <= 0 {
		return DefaultMaxBytes
	}
	return min(m.Files.MaxUploadBytes, MaxBytesLimit)
}

// uploadOp lints one op against the upload rules. It reports whether it handled the op (an upload op, or an op
// with an upload route).
func (l *linter) uploadOp(p string, op Op) bool {
	up := op.Transfer != nil && op.Transfer.Upload != ""
	hasRoute := slices.ContainsFunc(op.Routes, func(rt Route) bool { return rt.Upload })
	if !up && !hasRoute {
		return false
	}
	switch {
	case !up:
		l.add(p+".routes", LintUploadRoute, "upload: true belongs to upload ops")
		return true
	case op.Kind != KindWrite:
		l.add(p+".transfer", LintUploadKind, "transfer: upload marks write ops only")
	case op.Transfer.Upload != TransferBody || op.Transfer.Download != "" || op.Transfer.Pointer != "":
		l.add(p+".transfer", LintUploadKind, "transfer.upload is %q, alone", TransferBody)
	case !slices.Contains(op.Effects, "outward"):
		l.add(p+".effects", LintUploadKind, "an upload op has effect outward")
	}
	if op.File != nil || len(op.Resolve) > 0 {
		l.add(p+".file", LintFilesBinding, "file maps and resolve belong to download ops")
	}
	if op.Wire == WireSingle {
		l.add(p+".wire", LintUploadRoute, "an upload op is never wire: single")
	}
	if l.m.IsMail() {
		// A mail upload op's message goes in its submission and in its saved copy (append): each verb route with a
		// body is an upload route, checked with the other verb routes by lintMail.
		for j, rt := range op.Routes {
			if mailwire.HasBody(rt.Verb) != rt.Upload {
				l.add(fmt.Sprintf("%s.routes[%d]", p, j), LintUploadRoute, "a mail upload op marks each append and submit route upload: true, and only those")
			}
		}
		if !slices.ContainsFunc(op.Routes, func(rt Route) bool { return rt.Upload }) {
			l.add(p+".routes", LintUploadRoute, "an upload op has an upload: true route")
		}
		return true
	}
	n := 0
	for j, rt := range op.Routes {
		rp := fmt.Sprintf("%s.routes[%d]", p, j)
		if rt.File || (isMultiTemplate(rt.Path) && (!rt.Upload || !uploadMultiOK(rt, strings.Count(rt.Path, "/")))) {
			l.add(rp, LintFilesRoute, "file and {name+} belong to the file route of a download op ({name+} also ends an upload route on the fence after two segments, or a signed one on a file host)")
		}
		if !rt.Upload {
			if rt.Host != "" || rt.Query != "" {
				l.add(rp, LintFilesRoute, "host and query belong to file and upload routes")
			}
			continue
		}
		n++
		if rt.Method != "POST" && rt.Method != "PUT" {
			l.add(rp+".method", LintUploadRoute, "an upload route is a POST or a PUT")
		}
		if rt.Query != "" && rt.Query != QuerySigned {
			l.add(rp+".query", LintFilesRoute, "query is %q", QuerySigned)
		}
		if rt.Query != "" && rt.Host == "" {
			l.add(rp+".query", LintFilesRoute, "a signed query belongs to a route on a file host")
		}
		if rt.Host != "" {
			h, ok := l.m.FileHost(rt.Host)
			switch {
			case !ok:
				l.add(rp+".host", LintFilesHostUnknown, "host %q names no declared file host", rt.Host)
			case h.Inject() && h.SlotOf() != slotOf(rt):
				l.add(rp+".host", LintFilesHostSlot, "inject host %q belongs to slot %q, the route to %q", rt.Host, h.SlotOf(), slotOf(rt))
			}
		}
	}
	if n != 1 {
		l.add(p+".routes", LintUploadRoute, "an upload op has exactly one upload: true route")
	}
	return true
}

// uploadFiles lints the files section's upload fields.
func (l *linter) uploadFiles(f *Files) {
	if f != nil && (f.MaxUploadBytes < 0 || f.MaxUploadBytes > MaxBytesLimit) {
		l.add("files.max_upload_bytes", LintUploadMaxBytes, "max_upload_bytes is at most %d", MaxBytesLimit)
	}
}
