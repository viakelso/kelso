package manifest

// File downloads in the manifest (docs/design/25-files.md#the-manifest-file-hosts-and-download-routes).
//
// A download op is a read op with transfer: download. Its only own route is one file: true route, the file step:
// the broker streams its answer and may follow redirects to the manifest's file hosts. Its metadata step is the
// declared reads it lists in reads (read ops of the same manifest), sent in Describe and again before every file
// step; download ops are the one kind of read op that may declare reads. Its bind lists every path parameter of the
// file route, so an approval names the file the approver saw. file says how the op binds the file to its target
// and where the metadata answer holds name, size, type, author and version.
//
// files.hosts declares the hosts other than the API's that serve file bytes, by id, each in one credential slot
// with cred none or inject. A file route may name one in host: its path is then matched on that host (under its
// path_prefix) instead of under the slot's fence, so a first hop can go to a file host. An inject host receives the
// slot's credential and must share a registrable domain with the slot's fence.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"viakelso.com/kelso/pkg/brokerlocal"
)

// Files is the manifest's files section.
type Files struct {
	Hosts []FileHost `json:"hosts,omitempty"`
	// MaxHops is the number of redirects followed after the first hop: absent DefaultMaxHops, at most MaxHopsLimit;
	// 0 follows none. A pointer, so that 0 differs from absent.
	MaxHops  *int  `json:"max_hops,omitempty"`
	MaxBytes int64 `json:"max_bytes,omitempty"` // decoded; default DefaultMaxBytes, at most MaxBytesLimit
	// Path is the path credential of download routes ({prefix: "file/bot"}): the broker injects
	// "/<prefix><secret>" in front of a download route's path, as auth.path does for the API.
	Path *PathAuth `json:"path,omitempty"`
	// MaxUploadBytes (upload.go) is the service's limit on one uploaded file: default DefaultMaxBytes, at most
	// MaxBytesLimit.
	MaxUploadBytes int64 `json:"max_upload_bytes,omitempty"`
}

// FileHost is a host other than the API's that serves file bytes.
type FileHost struct {
	ID         string `json:"id"`                    // referenced by Route.Host
	Host       string `json:"host"`                  // exact, lower case; "{config.*}" placeholders allowed
	Port       int    `json:"port,omitempty"`        // default 443
	PathPrefix string `json:"path_prefix,omitempty"` // default "/"
	Slot       string `json:"slot,omitempty"`        // credential slot; default "default"
	Cred       string `json:"cred"`                  // CredNone | CredInject
	Note       string `json:"note,omitempty"`        // required for inject: why this host is the same service
}

// Transfer marks a read op as a download. In YAML (and the generated JSON) the string "download" is shorthand for
// {download: body}.
type Transfer struct {
	Download string `json:"download,omitempty"` // TransferBody | TransferJSONBase64 (grant xfer)
	Pointer  string `json:"pointer,omitempty"`  // json_base64: the JSON pointer of the base64 text ("/data")
	// Upload (upload.go) marks a write op as an upload op: TransferBody (the file is sent as is). The YAML
	// shorthand "upload" is {upload: body}.
	Upload string `json:"upload,omitempty"`
}

// FileMap binds a download op's file to its target and points into the metadata step's answer.
type FileMap struct {
	Binding string `json:"binding"`           // BindingRoute | BindingMetadata | BindingConnection
	Name    string `json:"name,omitempty"`    // JSON pointers into the metadata answer
	Size    string `json:"size,omitempty"`    // the exact decoded byte count; left out where the service estimates
	Type    string `json:"type,omitempty"`    // the declared media type
	Author  string `json:"author,omitempty"`  // the uploader: source trust for screening
	Version string `json:"version,omitempty"` // the service's version of the file, for the fingerprint
}

// Values of the files section.
const (
	CredNone   = "none"
	CredInject = "inject"

	TransferDownload   = "download" // the YAML shorthand
	TransferUpload     = "upload"   // the YAML shorthand of {upload: body}
	TransferBody       = "body"
	TransferJSONBase64 = "json_base64"
	// TransferMimePart (mail, 32 Attachments) is a download whose file route is the verb imap.fetch_part: the broker
	// streams one MIME part, decoded from its transfer encoding (grant xfer mime_part).
	TransferMimePart = "mime_part"

	BindingRoute      = "route"
	BindingMetadata   = "metadata"
	BindingConnection = "connection"

	DefaultMaxHops  = 2
	MaxHopsLimit    = 5
	DefaultMaxBytes = 25 << 20
	MaxBytesLimit   = 100 << 20

	// QuerySigned on a file route: the service's signed query is carried unchanged (Notion's file URLs).
	QuerySigned = "signed"
)

// UnmarshalJSON accepts the shorthand "download" and the object form; any other string is refused.
func (t *Transfer) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		switch s {
		case TransferDownload:
			*t = Transfer{Download: TransferBody}
		case TransferUpload:
			*t = Transfer{Upload: TransferBody}
		default:
			return fmt.Errorf("manifest: transfer %q: want %q, %q or an object", s, TransferDownload, TransferUpload)
		}
		return nil
	}
	type plain Transfer
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p plain
	if err := dec.Decode(&p); err != nil {
		return err
	}
	*t = Transfer(p)
	return nil
}

// IsDownload reports whether op is a download op: a read whose transfer.download is body or json_base64. It is
// the guard of the declared-read exemption (DeclaredRead) even on an unlinted manifest, so any other value is not a
// download.
func IsDownload(op Op) bool {
	return op.Kind == KindRead && op.Transfer != nil &&
		(op.Transfer.Download == TransferBody || op.Transfer.Download == TransferJSONBase64 ||
			op.Transfer.Download == TransferMimePart)
}

// Xfer returns the grant's xfer marker for a download op's file step ("" for any other op).
func Xfer(op Op) string {
	if !IsDownload(op) {
		return ""
	}
	return op.Transfer.Download
}

// IsMailDownload reports whether op is a mail download op: its file route is the verb imap.fetch_part.
func IsMailDownload(op Op) bool { return IsDownload(op) && op.Transfer.Download == TransferMimePart }

// FileRoute returns a download op's file: true route.
func FileRoute(op Op) (Route, bool) {
	i := slices.IndexFunc(op.Routes, func(rt Route) bool { return rt.File })
	if i < 0 {
		return Route{}, false
	}
	return op.Routes[i], true
}

// FileMaxHops is the manifest's files.max_hops after its default (DefaultMaxHops), and 0 for a manifest without
// a files section or with a path credential (a path credential refuses every redirect).
func (m *Manifest) FileMaxHops() int {
	switch {
	case m.Files == nil || m.Files.Path != nil:
		return 0
	case m.Files.MaxHops == nil:
		return DefaultMaxHops
	}
	return max(0, min(*m.Files.MaxHops, MaxHopsLimit))
}

// FileMaxBytes is the manifest's files.max_bytes after its default (DefaultMaxBytes), never above MaxBytesLimit;
// 0 without a files section.
func (m *Manifest) FileMaxBytes() uint64 {
	switch {
	case m.Files == nil:
		return 0
	case m.Files.MaxBytes <= 0:
		return DefaultMaxBytes
	}
	return uint64(min(m.Files.MaxBytes, MaxBytesLimit))
}

// FileHost returns the declared file host with id.
func (m *Manifest) FileHost(id string) (FileHost, bool) {
	if m.Files == nil || id == "" {
		return FileHost{}, false
	}
	i := slices.IndexFunc(m.Files.Hosts, func(h FileHost) bool { return h.ID == id })
	if i < 0 {
		return FileHost{}, false
	}
	return m.Files.Hosts[i], true
}

// SlotOf returns the host's credential slot ("default" when it names none).
func (h FileHost) SlotOf() string {
	if h.Slot == "" {
		return brokerlocal.SlotDefault
	}
	return h.Slot
}

// Inject reports whether the broker sends the slot's credential to this host.
func (h FileHost) Inject() bool { return h.Cred == CredInject }

// ErrFileHost is wrapped by file host resolution errors.
var ErrFileHost = errors.New("manifest: file host")

// template returns the host as a fence template ("https://host[:port]/prefix").
func (h FileHost) template() string {
	prefix := h.PathPrefix
	if prefix == "" {
		prefix = "/"
	}
	hp := h.Host
	if h.Port != 0 && h.Port != 443 {
		hp = fmt.Sprintf("%s:%d", h.Host, h.Port)
	}
	return "https://" + hp + prefix
}

// ResolveFileHost fills a file host's {config.*} placeholders with a connection's config and returns it as a
// fence entry (https, exact host, port, path prefix). The values are checked as fence values are.
func ResolveFileHost(m Manifest, config map[string]string, id string) (brokerlocal.FenceEntry, FileHost, error) {
	h, ok := m.FileHost(id)
	if !ok {
		return brokerlocal.FenceEntry{}, FileHost{}, fmt.Errorf("%w: %q is not declared", ErrFileHost, id)
	}
	if err := CheckConfig(m, config); err != nil {
		return brokerlocal.FenceEntry{}, FileHost{}, fmt.Errorf("%w: %w", ErrFileHost, err)
	}
	e, err := fillTemplate(h.template(), func(name string) (string, error) {
		if !slices.ContainsFunc(m.Config, func(f ConfigField) bool { return f.Name == name }) {
			return "", fmt.Errorf("%w: config %q is not declared", ErrFileHost, name)
		}
		v, ok := config[name]
		if !ok || !configValueRE.MatchString(v) {
			return "", fmt.Errorf("%w: config %q is missing or invalid", ErrFileHost, name)
		}
		return v, nil
	})
	if err != nil {
		return brokerlocal.FenceEntry{}, FileHost{}, fmt.Errorf("%w: %w", ErrFileHost, err)
	}
	if brokerlocal.ValidateFenceEntry(e) != nil {
		return brokerlocal.FenceEntry{}, FileHost{}, fmt.Errorf("%w: %q does not resolve to a valid host", ErrFileHost, id)
	}
	return e, h, nil
}

// InjectHosts returns, per slot, the file hosts that get the slot's credential (cred: inject), resolved with a
// connection's config: what the servers of a connection are besides its fence (brokerlocal.ConnectionRecord.Servers). A
// host the config doesn't resolve is left out: nothing is sent there, since a file step refuses it too.
func InjectHosts(m Manifest, config map[string]string) brokerlocal.FileServers {
	if m.Files == nil {
		return nil
	}
	out := brokerlocal.FileServers{}
	for _, h := range m.Files.Hosts {
		if !h.Inject() {
			continue
		}
		if e, _, err := ResolveFileHost(m, config, h.ID); err == nil {
			out[h.SlotOf()] = append(out[h.SlotOf()], e)
		}
	}
	return out
}
