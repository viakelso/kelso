package grant

// Upload steps (docs/design/25-files.md#grant-and-broker). An http action whose Xfer is XferUpload is the upload
// step of a transfer: upload op: its body is prefix ‖ file ‖ suffix, where the file is a stage the gateway holds and
// the prefix and suffix are small bytes the op built (multipart headers). Up pins the stage id, the file's SHA-256
// and size, and the digests and sizes of the prefix and suffix; the request hash covers them through UploadDigest
// in place of SHA-256(body), so the grant is signed before the bytes flow. The broker hashes the three parts as they
// pass and releases the end of the request only when they match.

import (
	"crypto/sha256"
	"net/http"

	"viakelso.com/kelso/pkg/grant/dcbor"
)

// XferUpload marks an http action as an upload step.
const XferUpload = "upload"

// UploadProtocol is the Hello.file_protocol of a broker that runs upload steps (and everything of FileProtocol).
const UploadProtocol = 2

// UploadPartsProtocol is the Hello.file_protocol of a broker that also encodes file parts (Upload.Enc).
const UploadPartsProtocol = 3

// UploadFilesProtocol is the Hello.file_protocol of a broker that also runs upload steps of several staged files
// (Upload.More).
const UploadFilesProtocol = 4

// UploadDigestTag is the domain tag of UploadDigest for one file; UploadFilesDigestTag for several (Upload.More).
const (
	UploadDigestTag      = "kelso-upload-v1"
	UploadFilesDigestTag = "kelso-upload-v2"
)

// MaxUploadFrame bounds the prefix and the suffix of an upload body (multipart headers and trailers).
const MaxUploadFrame = 64 << 10

// MaxMailEnvelope bounds each envelope piece of a mail upload (the prefix with the message's header and text, a
// gap with a part's headers, the suffix): the broker reads the prefix whole to check the header, so a piece is
// bounded as an assembled request body is (the broker's 10 MiB); the manifest's request limit bounds the envelope
// further.
const MaxMailEnvelope = 10 << 20

// uploadFrame is the bound of one envelope piece of an upload on an action of kind k.
func uploadFrame(k string) uint64 {
	if k == ActionMail {
		return MaxMailEnvelope
	}
	return MaxUploadFrame
}

// MaxStageIDBytes bounds Upload.Stg.
const MaxStageIDBytes = 64

// RefusalUploadMismatch (FAILED): the streamed body differs from the grant's upload spec (a size or a digest), or
// the body was cut before its end; the broker reset the upstream request before its last bytes.
const RefusalUploadMismatch = "upload_mismatch"

// Upload is the upload step's spec (grant.cddl upload).
type Upload struct {
	Stg string `cbor:"stg"`           // the stage id ("stg_…")
	FH  []byte `cbor:"fh"`            // SHA-256 of the staged bytes
	FSz uint64 `cbor:"fsz"`           // their size
	Enc string `cbor:"enc,omitempty"` // "" (raw), EncBase64 or EncBase64MIME: the broker encodes the file part (upload_enc.go)
	PH  []byte `cbor:"ph"`            // SHA-256 of the prefix
	PSz uint64 `cbor:"psz"`           // its size
	SH  []byte `cbor:"sh"`            // SHA-256 of the suffix
	SSz uint64 `cbor:"ssz"`           // its size
	// More are the step's further staged files, in body order after the first, each after its own gap (the
	// envelope bytes between the previous file and it: a part's headers). Empty for a one-file step, whose
	// encoding and digest are then exactly those of file_protocol 2 and 3.
	More []UploadPart `cbor:"more,omitempty"`
}

// UploadPart is a further staged file of an upload step (grant.cddl upload-part).
type UploadPart struct {
	GH  []byte `cbor:"gh"`            // SHA-256 of the gap before the file
	GSz uint64 `cbor:"gsz"`           // its size
	Stg string `cbor:"stg"`           // the stage id
	FH  []byte `cbor:"fh"`            // SHA-256 of the staged bytes
	FSz uint64 `cbor:"fsz"`           // their size
	Enc string `cbor:"enc,omitempty"` // as Upload.Enc
}

// UploadSegment is one piece of an upload body in order: an envelope piece (the prefix, a gap, the suffix) or a
// staged file.
type UploadSegment struct {
	Size uint64
	Hash []byte // the SHA-256 the piece must have
	File bool   // a staged file
	Stg  string // its stage id (File)
	Enc  string // its encoding (File)
}

// Segments returns the body's pieces in order: prefix, file, then for each further file its gap and the file, and
// the suffix.
func (u Upload) Segments() []UploadSegment {
	out := make([]UploadSegment, 0, 3+2*len(u.More))
	out = append(out, UploadSegment{Size: u.PSz, Hash: u.PH},
		UploadSegment{Size: u.FSz, Hash: u.FH, File: true, Stg: u.Stg, Enc: u.Enc})
	for _, p := range u.More {
		out = append(out, UploadSegment{Size: p.GSz, Hash: p.GH},
			UploadSegment{Size: p.FSz, Hash: p.FH, File: true, Stg: p.Stg, Enc: p.Enc})
	}
	return append(out, UploadSegment{Size: u.SSz, Hash: u.SH})
}

// Stages returns the stage ids the step sends, in body order.
func (u Upload) Stages() []string {
	out := []string{u.Stg}
	for _, p := range u.More {
		out = append(out, p.Stg)
	}
	return out
}

// Encoded reports whether any file of the step is encoded.
func (u Upload) Encoded() bool {
	if u.Enc != "" {
		return true
	}
	for _, p := range u.More {
		if p.Enc != "" {
			return true
		}
	}
	return false
}

// BodySize is the size of the body as streamed to the broker: the envelope pieces and the raw files.
func (u Upload) BodySize() uint64 {
	var n uint64
	for _, s := range u.Segments() {
		n += s.Size
	}
	return n
}

// SentSize is the size of the body as the broker sends it to the service: each file encoded under its Enc.
func (u Upload) SentSize() uint64 {
	var n uint64
	for _, s := range u.Segments() {
		if s.File {
			n += EncodedSize(s.Enc, s.Size)
		} else {
			n += s.Size
		}
	}
	return n
}

// NewUpload returns the spec of an upload body made of prefix, a file of size fsz with SHA-256 fh, and suffix.
func NewUpload(stage string, fh []byte, fsz uint64, prefix, suffix []byte) Upload {
	ph, sh := sha256.Sum256(prefix), sha256.Sum256(suffix)
	return Upload{Stg: stage, FH: append([]byte(nil), fh...), FSz: fsz, PH: ph[:], PSz: uint64(len(prefix)),
		SH: sh[:], SSz: uint64(len(suffix))}
}

// UploadDigest is the body element of an upload step's request hash:
//
//	SHA-256(dCBOR(["kelso-upload-v1", ph, psz, fh, fsz, enc, sh, ssz]))
//
// and for a step with further files (more):
//
//	SHA-256(dCBOR(["kelso-upload-v2", ph, psz, fh, fsz, enc, [[gh, gsz, fh, fsz, enc], …], sh, ssz]))
func UploadDigest(u Upload) ([]byte, error) {
	v := []any{UploadDigestTag, u.PH, u.PSz, u.FH, u.FSz, u.Enc, u.SH, u.SSz}
	if len(u.More) > 0 {
		more := make([]any, len(u.More))
		for i, p := range u.More {
			more[i] = []any{p.GH, p.GSz, p.FH, p.FSz, p.Enc}
		}
		v = []any{UploadFilesDigestTag, u.PH, u.PSz, u.FH, u.FSz, u.Enc, more, u.SH, u.SSz}
	}
	enc, err := dcbor.Marshal(v)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(enc)
	return h[:], nil
}

// UploadRequestHash computes rh for an upload step: RequestHash with UploadDigest(u) in place of SHA-256(body).
func UploadRequestHash(method, rawURL string, header http.Header, u Upload) ([]byte, error) {
	d, err := UploadDigest(u)
	if err != nil {
		return nil, err
	}
	return requestHash(method, rawURL, header, d)
}

// validUpload is the structural check of a spec: every file well formed and named once, every envelope piece within
// MaxUploadFrame.
func validUpload(u *Upload, frame uint64) bool {
	if u == nil || len(u.PH) != 32 || len(u.SH) != 32 || u.PSz > frame || u.SSz > frame ||
		!validUploadFile(u.Stg, u.FH, u.FSz, u.Enc) {
		return false
	}
	seen := map[string]bool{u.Stg: true}
	for _, p := range u.More {
		if len(p.GH) != 32 || p.GSz > frame || !validUploadFile(p.Stg, p.FH, p.FSz, p.Enc) || seen[p.Stg] {
			return false
		}
		seen[p.Stg] = true
	}
	return true
}

func validUploadFile(stg string, fh []byte, fsz uint64, enc string) bool {
	return stg != "" && len(stg) <= MaxStageIDBytes && len(fh) == 32 && fsz <= MaxFileBytes && ValidEnc(enc)
}

// validateUpload is Validate's check of an upload marker: xfer upload and up together, on an http action, well
// formed, without download limits.
func validateUpload(g Grant) error {
	switch {
	case g.Act.K != ActionHTTP && g.Act.K != ActionMail:
		return invalid("upload on an action that is neither http nor mail")
	case g.Act.Xfer != XferUpload || !validUpload(g.Act.Up, uploadFrame(g.Act.K)):
		return invalid("xfer upload needs a well-formed up, and up needs xfer upload")
	case g.Cls.Kind != "write":
		return invalid("an upload step is a write")
	case g.Lim != nil && g.Lim.Redir != nil && *g.Lim.Redir != 0:
		return invalid("an upload step follows no redirect")
	}
	return nil
}

// CheckUploadXfer is the upload part of step 8: uploadRoute says whether the request matched an upload: true route
// of a transfer: upload op. Such a route needs xfer upload; any other route must not carry it. It fails with
// RefusalXferMismatch.
func CheckUploadXfer(g Grant, uploadRoute bool) error {
	switch {
	case uploadRoute && g.Act.Xfer != XferUpload:
		return refuse(RefusalXferMismatch, "upload route without xfer upload", nil)
	case !uploadRoute && g.Act.Xfer == XferUpload:
		return refuse(RefusalXferMismatch, "xfer upload on a route that is not an upload route", nil)
	}
	return nil
}

// IsUpload reports whether g is an upload step.
func IsUpload(g Grant) bool { return g.Act.Xfer == XferUpload && g.Act.Up != nil }
