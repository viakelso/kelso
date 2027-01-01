package policy

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// The files section and the download matchers (docs/design/25-files.md, Policy).
//
//	files:                          # workspace-wide; connections.<label>.files overrides it field by field
//	  types: { allow: [text, documents, images] }   # families, or exact media types
//	  max_bytes: 26214400           # at most the broker ceiling; the smaller wins
//	  binary: allow                 # allow | ask | deny: binary content to agents
//
// Rules match download ops with op.transfer ([download]) and file.deliver ([metadata, inline, handle]). The files
// section is decided after the rules, the floor and the taint gate (filesGate), for a download that delivers
// content (inline or handle), from what Describe's metadata read declared: a declared type outside types.allow is
// refused (file_type_refused) and a declared size over max_bytes too (file_too_large), both before any byte; a
// binary or unknown declared class asks under binary: ask and is refused under binary: deny. After the bytes
// arrive the files service checks the sniffed type against the same rules (FileRules), and cuts a declared text
// file that sniffs binary under binary: ask or deny.

// File type families (25 Types and the allowlist). DefaultFileTypes are allowed when a document says nothing.
const (
	FamilyText        = "text"
	FamilyDocuments   = "documents"
	FamilyImages      = "images"
	FamilyArchives    = "archives"
	FamilyExecutables = "executables"
	FamilyActive      = "active"
	// FamilyOther is every type no family names (legacy office formats, disk images, unknown binaries): only an
	// explicit media type in types.allow allows it. It can't be named in a document.
	FamilyOther = "other"
)

// FileFamilies are the families a document may name in files.types.allow.
var FileFamilies = []string{FamilyText, FamilyDocuments, FamilyImages, FamilyArchives, FamilyExecutables, FamilyActive}

// DefaultFileTypes is types.allow when no section sets it.
var DefaultFileTypes = []string{FamilyText, FamilyDocuments, FamilyImages}

// MaxFileBytes is the largest max_bytes (the broker's absolute ceiling, 100 MiB).
const MaxFileBytes = 100 << 20

// FileBinary is files.binary.
type FileBinary string

// files.binary values.
const (
	BinaryAllow FileBinary = "allow"
	BinaryAsk   FileBinary = "ask"
	BinaryDeny  FileBinary = "deny"
)

func (b FileBinary) rank() int {
	switch b {
	case BinaryAllow:
		return 0
	case BinaryAsk:
		return 1
	}
	return 2
}

// Files is the files section (25 Files). Absent fields take the workspace-wide value, then the default.
type Files struct {
	Types    *FileTypes `yaml:"types" json:"types,omitempty"`
	MaxBytes *int64     `yaml:"max_bytes" json:"max_bytes,omitempty"`
	Binary   FileBinary `yaml:"binary" json:"binary,omitempty"`
}

// FileTypes is files.types.
type FileTypes struct {
	Allow List `yaml:"allow" json:"allow"`
}

// FileMatch is a rule's file matcher (25 The descriptor): file.deliver.
type FileMatch struct {
	Deliver List `yaml:"deliver" json:"deliver,omitempty"`
}

var (
	validTransfers = []string{"download", "upload"}
	validDelivers  = []string{"metadata", "inline", "handle"}
)

func (f *Files) isEmpty() bool {
	return f == nil || f.Types == nil && f.MaxBytes == nil && f.Binary == ""
}

// normaliseFiles checks and normalises a files section in place; an empty one becomes nil, so it hashes as absent.
func normaliseFiles(path string, fp **Files) error {
	f := *fp
	if f.isEmpty() {
		*fp = nil
		return nil
	}
	if f.Types != nil {
		if f.Types.Allow == nil {
			return perr(path+".types.allow", "required (an empty list allows no type)")
		}
		allow := List{}
		if len(f.Types.Allow) > MaxListItems {
			return perr(path+".types.allow", "more than %d values", MaxListItems)
		}
		for i, v := range f.Types.Allow {
			v = strings.ToLower(strings.TrimSpace(v))
			if !slices.Contains(FileFamilies, v) && !validFileType(v) {
				return perr(fmt.Sprintf("%s.types.allow[%d]", path, i),
					"a family (%s) or a media type (type/subtype)", strings.Join(FileFamilies, ", "))
			}
			allow = append(allow, v)
		}
		slices.Sort(allow)
		f.Types.Allow = slices.Compact(allow)
	}
	if f.MaxBytes != nil && (*f.MaxBytes < 1 || *f.MaxBytes > MaxFileBytes) {
		// 0 is refused, not read as "no limit": leave max_bytes out for the broker's ceiling.
		return perr(path+".max_bytes", "between 1 and %d (leave it out for the broker's ceiling)", MaxFileBytes)
	}
	switch f.Binary {
	case "", BinaryAllow, BinaryAsk, BinaryDeny:
	default:
		return perr(path+".binary", "must be allow, ask or deny")
	}
	return nil
}

// validFileType reports whether t is a lower-case type/subtype of RFC 6838 restricted-name characters.
func validFileType(t string) bool {
	if len(t) > 255 {
		return false
	}
	typ, sub, ok := strings.Cut(t, "/")
	if !ok {
		return false
	}
	tok := func(s string) bool {
		if s == "" || len(s) > 127 {
			return false
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && !strings.ContainsRune("!#$&-^_.+", rune(c)) {
				return false
			}
		}
		return true
	}
	return tok(typ) && tok(sub)
}

func (m *FileMatch) normalise(path string) error {
	if m == nil {
		return nil
	}
	var err error
	m.Deliver, err = normList(path+".deliver", m.Deliver, validDelivers)
	return err
}

// fileMatcher is the compiled op.transfer and file.deliver matchers; nil matches everything.
type fileMatcher struct {
	transfer set
	hasFile  bool
	deliver  set
}

func compileFileMatch(m Match) *fileMatcher {
	var fm fileMatcher
	if m.Op != nil && m.Op.Transfer != nil {
		fm.transfer = newSet(m.Op.Transfer)
	}
	if m.File != nil {
		fm.hasFile = true
		fm.deliver = newSet(m.File.Deliver)
	}
	if fm.transfer == nil && !fm.hasFile {
		return nil
	}
	return &fm
}

// holds reports whether the matchers hold for d: op.transfer needs an op with that transfer, and a file matcher
// needs a file descriptor (a download op) whose delivery is listed.
func (m *fileMatcher) holds(d *core.Descriptor) bool {
	if m == nil {
		return true
	}
	if m.transfer != nil && (d.Op == nil || !m.transfer[d.Op.Transfer]) {
		return false
	}
	if m.hasFile && (d.File == nil || !m.deliver.ok(d.File.Deliver)) {
		return false
	}
	return true
}

// FileRules are the files section in force on one connection.
type FileRules struct {
	allow    map[string]bool // families and media types
	MaxBytes int64           // 0: no limit beyond the broker's ceiling
	Binary   FileBinary
	// LetsSensitiveThrough: a file with a recognised sign-in code, link or key is delivered, marked, not withheld.
	LetsSensitiveThrough bool
}

// Allows reports whether a media type of a family passes types.allow: the family or the exact type is listed.
func (r FileRules) Allows(family, mediaType string) bool {
	return family != FamilyOther && r.allow[family] || mediaType != "" && r.allow[mediaType]
}

// AllowList returns types.allow, sorted.
func (r FileRules) AllowList() []string {
	out := make([]string, 0, len(r.allow))
	for k := range r.allow {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// FileRulesFor returns the files rules in force on a connection: the connection's section over
// the workspace-wide one, field by field, over the defaults. binary defaults to ask on a connection with a lock
// (masking.locks, the never-pass classes of mail) and to allow elsewhere.
func (p *Policy) FileRulesFor(con core.ConnectionRef) FileRules {
	var doc *Document
	if p != nil {
		doc = p.doc
	}
	r := fileRules(doc, con)
	r.LetsSensitiveThrough = p != nil && p.LetsSensitiveThrough(con)
	return r
}

func fileRules(doc *Document, con core.ConnectionRef) FileRules {
	r := FileRules{allow: map[string]bool{}}
	var layers []*Files
	if doc != nil {
		layers = append(layers, doc.Files)
		if cp, ok := doc.Connections[entryKey(con)]; ok {
			layers = append(layers, cp.Files)
		}
	}
	types := DefaultFileTypes
	for _, f := range layers {
		if f == nil {
			continue
		}
		if f.Types != nil {
			types = f.Types.Allow
		}
		if f.MaxBytes != nil {
			r.MaxBytes = *f.MaxBytes
		}
		if f.Binary != "" {
			r.Binary = f.Binary
		}
	}
	for _, t := range types {
		r.allow[t] = true
	}
	if r.Binary == "" {
		r.Binary = BinaryAllow
		if doc != nil && doc.Masking != nil {
			for _, l := range doc.Masking.Locks {
				if len(l.NeverPass) > 0 && namesConnection(l.Connection, con) {
					r.Binary = BinaryAsk
				}
			}
		}
	}
	return r
}

// FileFamily returns the family of a media type (normalised: lower case, no parameters), FamilyOther for any type
// no family names, and "" for "" or application/octet-stream (no declaration).
func FileFamily(t string) string {
	switch {
	case t == "" || t == "application/octet-stream":
		return ""
	case activeTypes[t]:
		return FamilyActive
	case executableTypes[t]: // before the text/ prefix: text/x-shellscript is an executable
		return FamilyExecutables
	case archiveTypes[t]:
		return FamilyArchives
	case textTypes[t], strings.HasPrefix(t, "text/"), strings.HasSuffix(t, "+json"),
		strings.HasSuffix(t, "+xml"):
		return FamilyText
	case documentTypes[t], strings.HasPrefix(t, "application/vnd.openxmlformats-officedocument."),
		strings.HasPrefix(t, "application/vnd.oasis.opendocument."):
		return FamilyDocuments
	case imageTypes[t]:
		return FamilyImages
	case archiveTypes[t]:
		return FamilyArchives
	case executableTypes[t]:
		return FamilyExecutables
	}
	return FamilyOther
}

// FileClassOf is the content class of a family: text for text and active content (HTML, SVG and scripts are text,
// screened as such), binary for every other family and for an unknown type.
func FileClassOf(family string) string {
	if family == FamilyText || family == FamilyActive {
		return string(core.FileClassText)
	}
	return string(core.FileClassBinary)
}

var (
	activeTypes = map[string]bool{"text/html": true, "application/xhtml+xml": true, "image/svg+xml": true,
		"application/javascript": true, "text/javascript": true, "application/ecmascript": true,
		"text/ecmascript": true, "application/x-javascript": true}
	textTypes = map[string]bool{"application/json": true, "application/xml": true, "application/x-yaml": true,
		"application/yaml": true, "application/toml": true, "application/sql": true, "application/x-ndjson": true,
		// source code services declare under application/; scripts a shell runs stay executables
		"application/x-python": true, "application/x-python-script": true, "application/typescript": true,
		"application/x-typescript": true, "application/x-httpd-php": true, "application/x-php": true,
		"application/x-ruby": true, "application/x-java-source": true, "application/x-csrc": true,
		"application/x-c": true, "application/x-c++src": true, "application/x-go": true, "application/x-rust": true,
		"application/x-tex": true, "application/x-latex": true, "application/x-subrip": true,
		"application/graphql": true, "application/x-toml": true}
	documentTypes = map[string]bool{"application/pdf": true}
	imageTypes    = map[string]bool{"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true}
	archiveTypes  = map[string]bool{"application/zip": true, "application/x-tar": true, "application/gzip": true,
		"application/x-gzip": true, "application/x-7z-compressed": true, "application/x-rar-compressed": true,
		"application/vnd.rar": true, "application/x-bzip2": true, "application/x-xz": true,
		"application/zstd": true, "application/java-archive": true}
	executableTypes = map[string]bool{"application/x-msdownload": true,
		"application/vnd.microsoft.portable-executable": true, "application/x-executable": true,
		"application/x-elf": true, "application/x-mach-binary": true, "application/x-sh": true,
		"application/x-shellscript": true, "text/x-shellscript": true, "application/wasm": true,
		"application/x-msi": true, "application/x-sharedlib": true, "application/java-vm": true}
)

// Decision rule ids of the files section. The "policy." prefix is reserved, so no document rule can take them.
const (
	RuleFilesTypes    = "policy.files.types"
	RuleFilesMaxBytes = "policy.files.max_bytes"
	RuleFilesBinary   = "policy.files.binary"
)

// filesGate decides the files section for a download that delivers content, from the declared type, class and
// size of Describe's metadata read. It only ever raises the outcome; a deny carries file_type_refused or
// file_too_large.
func filesGate(p *Policy, d *core.Descriptor, outcome core.Outcome, dec *core.Decision, x *core.Explanation) core.Outcome {
	f := d.File
	if f != nil && d.Op != nil && d.Op.Transfer == core.TransferUpload && outcome != core.OutcomeDeny {
		return uploadGate(p, d, outcome, dec, x)
	}
	if f == nil || d.Op == nil || d.Op.Transfer != "download" || f.Deliver == "metadata" || f.Deliver == "" ||
		outcome == core.OutcomeDeny {
		return outcome
	}
	r := p.FileRulesFor(d.Connection)
	deny := func(code problem.Code, rule, why string) core.Outcome {
		x.Floor = append(x.Floor, why)
		dec.Relaxed = false
		dec.DenyCode = string(code)
		dec.Rules = []string{rule}
		dec.Reasons = []string{why}
		return core.OutcomeDeny
	}
	if fam := FileFamily(f.Type); fam != "" && !r.Allows(fam, f.Type) {
		return deny(problem.FileTypeRefused, RuleFilesTypes, "the declared file type is not allowed (files.types)")
	}
	if r.MaxBytes > 0 && f.Size != nil && *f.Size > r.MaxBytes {
		return deny(problem.FileTooLarge, RuleFilesMaxBytes, "the declared file size is over files.max_bytes")
	}
	if f.Class == string(core.FileClassText) {
		return outcome
	}
	switch r.Binary {
	case BinaryDeny:
		return deny(problem.FileTypeRefused, RuleFilesBinary, "binary file content is refused on this connection (files.binary)")
	case BinaryAsk:
		why := "binary file content needs approval on this connection (files.binary)"
		x.Floor = append(x.Floor, why)
		if outcome.Restrictiveness() < core.OutcomeAsk.Restrictiveness() {
			dec.Relaxed = false
			dec.Rules = []string{RuleFilesBinary}
			dec.Reasons = []string{why}
			return core.OutcomeAsk
		}
	}
	return outcome
}

// Decision rule ids of uploads.
const (
	RuleUploadFindings  = "policy.files.upload.findings"
	RuleUploadUnscanned = "policy.files.upload.unscanned"
)

// uploadGate decides the files section for an upload (25 Policy) from the staged file's facts, which kelso computed
// from the bytes: the safe type against types.allow (file_type_refused), the size against max_bytes (file_too_large),
// binary content under files.binary, and content findings or a text file too large to scan, which ask whatever the
// rules said (like a floor). It only ever raises the outcome.
//
// Uploads take the same files section as downloads; a files.upload subsection with its own types, binary and findings
// settings isn't supported.
func uploadGate(p *Policy, d *core.Descriptor, outcome core.Outcome, dec *core.Decision, x *core.Explanation) core.Outcome {
	f := d.File
	r := p.FileRulesFor(d.Connection)
	deny := func(code problem.Code, rule, why string) core.Outcome {
		x.Floor = append(x.Floor, why)
		dec.Relaxed = false
		dec.DenyCode = string(code)
		dec.Rules = []string{rule}
		dec.Reasons = []string{why}
		return core.OutcomeDeny
	}
	ask := func(rule, why string) {
		x.Floor = append(x.Floor, why)
		if outcome.Restrictiveness() < core.OutcomeAsk.Restrictiveness() {
			dec.Relaxed = false
			dec.Rules = []string{rule}
			dec.Reasons = []string{why}
			outcome = core.OutcomeAsk
		}
	}
	// Types and max_bytes hold for each staged file of the call; the descriptor's own type and size summarise
	// several files ("" and their total) and decide only a descriptor without its stages.
	type file struct {
		typ  string
		size *int64
	}
	each := []file{{f.Type, f.Size}}
	if st := f.Staged(); len(st) > 0 {
		each = each[:0]
		for _, s := range st {
			each = append(each, file{s.Type, &s.Size})
		}
	}
	for _, e := range each {
		if fam := FileFamily(e.typ); !r.Allows(fam, e.typ) {
			return deny(problem.FileTypeRefused, RuleFilesTypes, "the staged file's type is not allowed (files.types)")
		}
	}
	for _, e := range each {
		if r.MaxBytes > 0 && e.size != nil && *e.size > r.MaxBytes {
			return deny(problem.FileTooLarge, RuleFilesMaxBytes, "the staged file is over files.max_bytes")
		}
	}
	if f.Class != string(core.FileClassText) {
		switch r.Binary {
		case BinaryDeny:
			return deny(problem.FileTypeRefused, RuleFilesBinary, "binary file content is refused on this connection (files.binary)")
		case BinaryAsk:
			ask(RuleFilesBinary, "binary file content needs approval on this connection (files.binary)")
		}
	}
	if len(f.Findings) > 0 {
		ask(RuleUploadFindings, "the staged file holds what looks like secrets")
	}
	if f.Unscanned == core.UnscannedSize {
		ask(RuleUploadUnscanned, "the staged text file is too large to scan")
	}
	return outcome
}

// FileRules returns the files rules in force on a connection under the workspace's active policy, for the checks after
// the sniff (files.CheckSniffed). Without an active policy it fails: content is never delivered under defaults
// because the policy failed to load.
func (e *Engine) FileRules(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef) (FileRules, error) {
	p, err := e.policyFor(ctx, wsp, core.DecisionContext{})
	if err != nil {
		return FileRules{}, err
	}
	return p.FileRulesFor(con), nil
}

// Pins returns the vendor MCP tools the owner pinned for a connection under the workspace's active policy (31
// Custom MCP servers), read from the database if latest. Without an active policy it fails: no tool is known then.
func (e *Engine) Pins(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, latest bool) (map[string][]byte, bool, error) {
	p, err := e.policyFor(ctx, wsp, core.DecisionContext{Latest: latest})
	if err != nil {
		return nil, false, err
	}
	return p.Pins(con), p.AnyToolDefinition(con), nil
}

// HoldsSensitive reports whether a connection holds recognised sensitive text back, by its setting or by a lock or data rule,
// read from the database if latest.
func (e *Engine) HoldsSensitive(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, latest bool) (bool, error) {
	p, err := e.policyFor(ctx, wsp, core.DecisionContext{Latest: latest})
	if err != nil {
		return false, err
	}
	return p.HoldsSensitive(con), nil
}

// Patterns returns the owner's request patterns for a connection's service under the workspace's active policy (31
// Classify), in order, read from the database if latest. Without an active policy it fails: a raw request is then not classified at all.
func (e *Engine) Patterns(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef, latest bool) ([]manifest.Pattern, error) {
	p, err := e.policyFor(ctx, wsp, core.DecisionContext{Latest: latest})
	if err != nil {
		return nil, err
	}
	return p.Patterns(con), nil
}
