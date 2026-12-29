package manifest

// Lint and compatibility of the files section and download ops
// (docs/design/25-files.md#the-manifest-file-hosts-and-download-routes).

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/netguard"
)

// Lint codes of the files section (Finding.Code).
const (
	LintFilesHostInvalid  = "files_host_invalid"  // a file host's id, host, port, prefix, slot or cred is invalid
	LintFilesHostUnknown  = "files_host_unknown"  // a route's host names no declared host
	LintFilesHostSlot     = "files_host_slot"     // an inject host on a route of another slot
	LintFilesInjectDomain = "files_inject_domain" // an inject host shares no registrable domain with its slot's fence, or has no note
	LintFilesMaxHops      = "files_max_hops"      // max_hops outside 0..5
	LintFilesMaxBytes     = "files_max_bytes"     // max_bytes outside 0..100 MiB
	LintFilesPath         = "files_path"          // files.path without a path auth variant, or with an invalid prefix
	LintFilesRoute        = "files_route"         // download op routes, declared reads, host/query/{name+} placement
	LintFilesBind         = "files_bind"          // a download op's bind misses a path parameter of its file route
	LintFilesResolve      = "files_resolve"       // resolve outside a download op, or not resolvable from bound values
	LintFilesTransferKind = "files_transfer_kind" // transfer on a write, or an invalid transfer
	LintFilesBinding      = "files_binding"       // no or an invalid file.binding on a download op, or file on another op
)

var fileHostIDRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// filePathPrefixRE: literal segments before the secret in its segment ("file/bot").
var filePathPrefixRE = regexp.MustCompile(`^([A-Za-z0-9_-]{1,16}/){0,2}[A-Za-z0-9_-]{0,16}$`)

// ValidFilePathPrefix reports whether s may be files.path.prefix: up to three literal parts of [A-Za-z0-9_-]
// separated by "/", the last one directly before the secret ("file/bot").
func ValidFilePathPrefix(s string) bool { return filePathPrefixRE.MatchString(s) }

// files lints the files section and every download op.
func (l *linter) files() {
	f := l.m.Files
	if f != nil {
		l.fileHosts(f)
		if f.MaxHops != nil && (*f.MaxHops < 0 || *f.MaxHops > MaxHopsLimit) {
			l.add("files.max_hops", LintFilesMaxHops, "max_hops is 0..%d", MaxHopsLimit)
		}
		if f.MaxBytes < 0 || f.MaxBytes > MaxBytesLimit {
			l.add("files.max_bytes", LintFilesMaxBytes, "max_bytes is at most %d", MaxBytesLimit)
		}
		if f.Path != nil {
			hasPath := slices.ContainsFunc(l.m.Auth.Variants, func(v AuthVariant) bool { return v.Kind == AuthPath })
			if !hasPath || !ValidFilePathPrefix(f.Path.Prefix) {
				l.add("files.path", LintFilesPath, "files.path needs a path auth variant and a prefix like \"file/bot\"")
			}
			// The download prefix differs from the API's, or a file path would reach any API method.
			if filesPathCollides(l.m) {
				l.add("files.path", LintFilesPath, "files.path.prefix must differ from the path auth variant's prefix")
			}
			// A path credential follows no redirect (the next hop would see the secret in its path), and where a
			// path credential goes on a file host is not defined.
			if f.MaxHops != nil && *f.MaxHops > 0 {
				l.add("files.max_hops", LintFilesPath, "a path credential follows no redirects: max_hops is 0")
			}
			if len(f.Hosts) > 0 || l.anyFileRoute(func(rt Route) bool { return rt.Host != "" }) {
				l.add("files.path", LintFilesPath, "a path credential is not used with file hosts")
			}
		}
	}
	// A file route on the API of a path-credential connector sits in the credentialed path space: it needs
	// files.path, which says where the credential goes for downloads.
	pathAuth := slices.ContainsFunc(l.m.Auth.Variants, func(v AuthVariant) bool { return v.Kind == AuthPath })
	if pathAuth && (f == nil || f.Path == nil) && l.anyFileRoute(func(rt Route) bool { return rt.Host == "" }) {
		l.add("files.path", LintFilesPath, "a file route on a path-credential API needs files.path")
	}
	l.uploadFiles(f)
	for i, op := range l.m.Ops {
		if l.uploadOp(fmt.Sprintf("ops[%d]", i), op) { // upload.go
			continue
		}
		l.fileOp(fmt.Sprintf("ops[%d]", i), op)
	}
}

// anyFileRoute reports whether a file: true route of any op satisfies pred.
func (l *linter) anyFileRoute(pred func(Route) bool) bool {
	for _, op := range l.m.Ops {
		for _, rt := range op.Routes {
			if rt.File && pred(rt) {
				return true
			}
		}
	}
	return false
}

func (l *linter) fileHosts(f *Files) {
	ids := map[string]bool{}
	for i, h := range f.Hosts {
		p := fmt.Sprintf("files.hosts[%d]", i)
		slot := h.SlotOf()
		_, slotOK := l.m.Fence[slot]
		prefix := h.PathPrefix
		if prefix == "" {
			prefix = "/"
		}
		switch {
		case !fileHostIDRE.MatchString(h.ID) || ids[h.ID]:
			l.add(p+".id", LintFilesHostInvalid, "file host ids are distinct lower-case identifiers")
		case h.Cred != CredNone && h.Cred != CredInject:
			l.add(p+".cred", LintFilesHostInvalid, "cred is %q or %q", CredNone, CredInject)
		case slot == brokerlocal.SlotOAuth || !slotOK:
			l.add(p+".slot", LintFilesHostInvalid, "a file host belongs to a fence slot other than oauth")
		case h.Port < 0 || h.Port > 65535 || h.Port == 443:
			l.add(p+".port", LintFilesHostInvalid, "port is 1..65535, omitted for 443")
		case !strings.HasPrefix(prefix, "/") || !strings.HasSuffix(prefix, "/") || netguard.CheckPath(prefix) != nil:
			l.add(p+".path_prefix", LintFilesHostInvalid, "path_prefix is a directory path ending in \"/\"")
		case CheckFenceTemplate(h.template(), l.m.Config) != nil || strings.ContainsAny(h.Host, "*/:@?#") ||
			strings.ToLower(h.Host) != h.Host:
			l.add(p+".host", LintFilesHostInvalid, "host is an exact lower-case host name (config placeholders allowed)")
		case h.Cred == CredInject && h.Note == "":
			l.add(p+".note", LintFilesInjectDomain, "an inject host carries a note saying why it is the same service")
		case h.Cred == CredInject && !strings.Contains(h.Host, "{config.") && !InjectDomainOK(l.m, slot, h.Host):
			l.add(p+".host", LintFilesInjectDomain, "an inject host shares a registrable domain with its slot's fence")
		}
		ids[h.ID] = true
	}
}

// fileOp lints one op against the files rules.
func (l *linter) fileOp(p string, op Op) {
	dl := IsDownload(op)
	if op.Transfer != nil {
		switch {
		case op.Kind != KindRead:
			l.add(p+".transfer", LintFilesTransferKind, "transfer marks read ops only")
		case op.Transfer.Download == TransferMimePart:
			if !l.m.IsMail() {
				l.add(p+".transfer", LintFilesTransferKind, "transfer.download %q belongs to mail manifests", TransferMimePart)
			}
		case op.Transfer.Download != TransferBody && op.Transfer.Download != TransferJSONBase64:
			l.add(p+".transfer", LintFilesTransferKind, "transfer.download is %q, %q or %q", TransferBody, TransferJSONBase64, TransferMimePart)
		case (op.Transfer.Download == TransferJSONBase64) != (op.Transfer.Pointer != ""):
			l.add(p+".transfer.pointer", LintFilesTransferKind, "json_base64 needs a pointer, body none")
		case op.Transfer.Pointer != "" && !validPointer(op.Transfer.Pointer):
			l.add(p+".transfer.pointer", LintFilesTransferKind, "pointer is a JSON pointer")
		}
	}
	if !dl || op.Kind != KindRead {
		if len(op.Resolve) > 0 {
			l.add(p+".resolve", LintFilesResolve, "resolve belongs to download ops")
		}
		if op.File != nil {
			l.add(p+".file", LintFilesBinding, "file maps belong to download ops")
		}
		for j, rt := range op.Routes {
			rp := fmt.Sprintf("%s.routes[%d]", p, j)
			if rt.File || rt.Host != "" || rt.Query != "" || isMultiTemplate(rt.Path) {
				l.add(rp, LintFilesRoute, "file, host, query and {name+} belong to the file route of a download op")
			}
		}
		return
	}
	if IsMailDownload(op) {
		l.mailFileOp(p, op)
		return
	}
	files := 0
	for j, rt := range op.Routes {
		rp := fmt.Sprintf("%s.routes[%d]", p, j)
		if !rt.File {
			if rt.Host != "" || rt.Query != "" || isMultiTemplate(rt.Path) {
				l.add(rp, LintFilesRoute, "host, query and {name+} belong to file: true routes")
			}
			continue
		}
		files++
		if rt.Method != "GET" {
			l.add(rp+".method", LintFilesRoute, "a file route is a GET")
		}
		if rt.Query != "" && rt.Query != QuerySigned {
			l.add(rp+".query", LintFilesRoute, "query is %q", QuerySigned)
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
		tpl, err := ParsePathTemplate(rt.Path)
		if err != nil {
			continue // route_path_invalid already
		}
		for _, name := range tpl.Params() {
			if !slices.Contains(op.Bind, name) && !slices.Contains(op.Resolve, name) {
				l.add(p+".bind", LintFilesBind, "bind lists every path parameter of the file route; %q is missing", name)
			}
		}
		l.fileResolve(p, op, tpl.Params())
	}
	if files != 1 || len(op.Routes) != 1 {
		l.add(p+".routes", LintFilesRoute, "a download op has exactly one route, its file: true route")
	}
	if len(op.Reads) == 0 {
		l.add(p+".reads", LintFilesRoute, "a download op declares its metadata step's read ops in reads")
	}
	if op.Wire == WireSingle {
		l.add(p+".wire", LintFilesRoute, "a download op is never wire: single")
	}
	if l.m.Files == nil {
		l.add(p+".transfer", LintFilesRoute, "a download op needs a files section")
	}
	switch {
	case op.File == nil || op.File.Binding == "":
		l.add(p+".file.binding", LintFilesBinding, "a download op declares file.binding")
	case !slices.Contains([]string{BindingRoute, BindingMetadata, BindingConnection}, op.File.Binding):
		l.add(p+".file.binding", LintFilesBinding, "binding is route, metadata or connection")
	}
	if op.File != nil {
		for name, ptr := range map[string]string{"name": op.File.Name, "size": op.File.Size, "type": op.File.Type,
			"author": op.File.Author, "version": op.File.Version} {
			if ptr != "" && !validPointer(ptr) {
				l.add(p+".file."+name, LintFilesBinding, "%s is a JSON pointer", name)
			}
		}
	}
}

// mailFileOp lints a mail download op (transfer.download mime_part): its one route is the verb imap.fetch_part with
// file: true; it reads its metadata step through reads, binds what names the part (no path parameters to list) and
// caps its size through the manifest's files section (max_bytes) and the broker's ceiling.
func (l *linter) mailFileOp(p string, op Op) {
	if len(op.Routes) != 1 || !op.Routes[0].File || op.Routes[0].Verb != mailwire.VerbFetchPart {
		l.add(p+".routes", LintFilesRoute, "a mail download op has exactly one route, {verb: %s, file: true}", mailwire.VerbFetchPart)
	}
	if len(op.Reads) == 0 {
		l.add(p+".reads", LintFilesRoute, "a download op declares its metadata step's read ops in reads")
	}
	if op.Wire == WireSingle {
		l.add(p+".wire", LintFilesRoute, "a download op is never wire: single")
	}
	if len(op.Bind) == 0 {
		l.add(p+".bind", LintFilesBind, "a mail download op binds the fields that name the part")
	}
	if len(op.Resolve) > 0 {
		l.add(p+".resolve", LintFilesResolve, "a mail download op resolves nothing")
	}
	switch {
	case op.File == nil || op.File.Binding == "":
		l.add(p+".file.binding", LintFilesBinding, "a download op declares file.binding")
	case op.File.Binding != BindingRoute:
		l.add(p+".file.binding", LintFilesBinding, "a mail download binds by route: the message ref and the part")
	}
}

// fileResolve lints a download op's resolve against the path parameters of its file route: each is one of them
// and not bound, and bind holds a field that is not a path parameter, the stable value the op resolves them from
// (an approval then signs that value, through dh and bind, instead of the one the service changes).
func (l *linter) fileResolve(p string, op Op, params []string) {
	if len(op.Resolve) == 0 {
		return
	}
	if !uniqueNonEmpty(op.Resolve) {
		l.add(p+".resolve", LintFilesResolve, "resolve names are unique and non-empty")
	}
	for _, name := range op.Resolve {
		switch {
		case !slices.Contains(params, name):
			l.add(p+".resolve", LintFilesResolve, "%q is not a path parameter of the file route", name)
		case slices.Contains(op.Bind, name):
			l.add(p+".resolve", LintFilesResolve, "%q is both bound and resolved", name)
		}
	}
	if !slices.ContainsFunc(op.Bind, func(b string) bool { return !slices.Contains(params, b) }) {
		l.add(p+".resolve", LintFilesResolve, "a resolved parameter needs a bound field that is not a path parameter to resolve it from")
	}
	if op.File != nil && op.File.Binding == BindingConnection {
		l.add(p+".resolve", LintFilesResolve, "resolve needs binding route or metadata")
	}
}

func isMultiTemplate(path string) bool {
	tpl, err := ParsePathTemplate(path)
	return err == nil && tpl.Multi()
}

// InjectDomainOK reports whether an inject file host shares a registrable domain (public suffix + 1) with some
// entry of its slot's fence. Fence templates with placeholders in the host are skipped: for a self-hosted
// connector the broker checks the filled hosts at connection add (CheckInjectDomains).
func InjectDomainOK(m Manifest, slot, host string) bool {
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return false
	}
	for _, tpl := range m.Fence[slot] {
		rest, _ := strings.CutPrefix(tpl, "https://")
		h, _, _ := strings.Cut(rest, "/")
		if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h, "]") {
			h = h[:i]
		}
		if strings.Contains(h, "{") {
			continue
		}
		if fd, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil && fd == d {
			return true
		}
	}
	return false
}

// CheckInjectDomains is the broker's check at connection add for connectors whose file hosts or fence take
// config (lint can't check them): every inject host, filled with the config, shares a registrable domain with an
// entry of its slot's filled fence. It fails with an error naming the host id (refused as files_inject_domain).
func CheckInjectDomains(m Manifest, config map[string]string) error {
	if m.Files == nil {
		return nil
	}
	fence, err := ResolveFence(m, config)
	if err != nil {
		return err
	}
	for _, h := range m.Files.Hosts {
		if !h.Inject() {
			continue
		}
		e, _, err := ResolveFileHost(m, config, h.ID)
		if err != nil {
			return err
		}
		d, err := publicsuffix.EffectiveTLDPlusOne(e.Host)
		ok := err == nil && h.Note != "" && slices.ContainsFunc(fence[h.SlotOf()], func(f brokerlocal.FenceEntry) bool {
			fd, err := publicsuffix.EffectiveTLDPlusOne(f.Host)
			return err == nil && fd == d
		})
		if !ok {
			return fmt.Errorf("%w: %s: inject host %q shares no registrable domain with its slot's fence", ErrFileHost, LintFilesInjectDomain, h.ID)
		}
	}
	return nil
}

// compatFiles checks the files section and download ops of next against prev (25 Compatibility): a minor may add
// cred: none hosts; adding an inject host, changing none to inject, changing an existing host's host, port, prefix
// or slot, raising max_bytes or max_hops, or changing files.path needs a new major. Adding host to an existing
// route is caught by compat_op_route (sameRoute compares host, file and query). An existing op's transfer or file
// map must not change.
func (l *linter) compatFiles(prev Manifest) {
	var pf, nf Files
	if prev.Files != nil {
		pf = *prev.Files
	}
	if l.m.Files != nil {
		nf = *l.m.Files
	}
	for i, h := range nf.Hosts {
		p := fmt.Sprintf("files.hosts[%d]", i)
		j := slices.IndexFunc(pf.Hosts, func(o FileHost) bool { return o.ID == h.ID })
		switch {
		case j < 0 && h.Inject():
			l.add(p, "compat_files_inject", "a new inject host needs a new major")
		case j < 0:
		case h.Inject() && !pf.Hosts[j].Inject():
			l.add(p+".cred", "compat_files_inject", "none to inject needs a new major")
		case h.Host != pf.Hosts[j].Host || h.Port != pf.Hosts[j].Port || h.PathPrefix != pf.Hosts[j].PathPrefix ||
			h.SlotOf() != pf.Hosts[j].SlotOf():
			l.add(p, "compat_files_host", "a changed file host needs a new major")
		}
	}
	pm, nm := Manifest{Files: prev.Files}, Manifest{Files: l.m.Files}
	if nm.FileMaxBytes() > pm.FileMaxBytes() && prev.Files != nil {
		l.add("files.max_bytes", "compat_files_limit", "max_bytes raised")
	}
	if nm.FileMaxUploadBytes() > pm.FileMaxUploadBytes() && prev.Files != nil {
		l.add("files.max_upload_bytes", "compat_files_limit", "max_upload_bytes raised")
	}
	if l.m.Files != nil && prev.Files != nil && nm.FileMaxHops() > pm.FileMaxHops() {
		l.add("files.max_hops", "compat_files_limit", "max_hops raised")
	}
	if !jsonEqual(pf.Path, nf.Path) {
		l.add("files.path", "compat_files_path", "the path credential of downloads changed")
	}
	for _, o := range prev.Ops {
		i := slices.IndexFunc(l.m.Ops, func(n Op) bool { return OpRef(n) == OpRef(o) })
		if i < 0 {
			continue // compat_op_removed
		}
		n := l.m.Ops[i]
		if !jsonEqual(o.Transfer, n.Transfer) || !jsonEqual(o.File, n.File) {
			l.add(fmt.Sprintf("ops[%d]", i), "compat_op_file", "transfer or file map of an existing op changed")
		}
		if IsDownload(o) && !sameSet(o.Reads, n.Reads) {
			l.add(fmt.Sprintf("ops[%d].reads", i), "compat_op_file", "the metadata step of an existing download op changed")
		}
	}
}
