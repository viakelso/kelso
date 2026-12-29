package grant

// File steps (docs/design/25-files.md#grant-and-verification). An http action whose Xfer is set is the file
// step of a transfer: download op: the broker streams its answer, may follow redirects to the manifest's file
// hosts, and ends it with an ExecTrailer that carries a receipt v3. The marker reuses the existing limits: with it,
// lim.maxb is the decoded file cap (required) and lim.redir the number of redirects after the first hop.

import (
	"math"

	"viakelso.com/kelso/pkg/grant/cose"
)

// Xfer kinds (grant.cddl http-action xfer).
const (
	// XferBody: the file is the response body.
	XferBody = "body"
	// XferJSONBase64: the file is base64 (standard or URL alphabet) at a JSON pointer of the response body
	// (Gmail's attachments). lim.maxb is still the decoded cap; the broker caps the encoded body at EncodedCap.
	XferJSONBase64 = "json_base64"
)

// FileProtocol is the Hello.file_protocol of a broker that understands xfer grants, ExecResult.stream,
// ExecTrailer, BodyCredit and receipt v3. A gateway sends a grant with Xfer only to such a broker (CheckFilePeer).
const FileProtocol = 1

// MaxFileBytes is the largest decoded file cap any ceiling may allow (100 MiB); DefaultFileBytes is the manifest
// default (25 MiB).
const (
	MaxFileBytes     = 100 << 20
	DefaultFileBytes = 25 << 20
)

// MaxFileHops is the largest number of redirects a file step may follow after its first hop (the manifest's
// files.max_hops is at most this).
const MaxFileHops = 5

// Refusal codes of file steps (06 Verification order, 25 Following redirects, 25 Streaming). The reused codes keep
// their steps: ceiling_denied (no files, maxb or redir over the ceiling), fence_violation (a first hop outside both
// the fence and the route's file host) and response_too_large (the cap).
const (
	// RefusalXferMismatch (step 8): xfer on a route that isn't file: true, missing on one, or lim.maxb absent.
	RefusalXferMismatch = "xfer_mismatch"
	// RefusalRedirectRefused (step 11, FAILED): a downgrade, userinfo, a Location that holds an injected secret, a
	// target outside the fence and file hosts, or a method other than GET or HEAD.
	RefusalRedirectRefused = "redirect_refused"
	// RefusalRedirectLimit (step 11, FAILED): more redirects than lim.redir.
	RefusalRedirectLimit = "redirect_limit"
	// RefusalStalled (FAILED): no credit for 60 s, below the minimum throughput, or over the total time.
	RefusalStalled = "stalled"
	// RefusalSecretInFile (step 12, REFUSED): the streaming leak scan found an injected secret in the body.
	RefusalSecretInFile = "secret_in_file"
	// RefusalCanceled (FAILED): the gateway sent Cancel for a streaming execution.
	RefusalCanceled = "canceled"
)

// IsXfer reports whether x is a known xfer kind.
func IsXfer(x string) bool { return x == XferBody || x == XferJSONBase64 }

// validateXfer is Validate's structural check of the marker: a known kind, on an http action only. Whether the
// route is a file route and lim.maxb is present is step 8 (CheckXfer), refused as xfer_mismatch, not here.
func validateXfer(g Grant) error {
	if g.Act.Xfer == XferUpload || g.Act.Up != nil {
		return validateUpload(g)
	}
	if g.Act.Xfer == XferMimePart || (g.Act.K == ActionMail && g.Act.Xfer != "") {
		return validateMimePart(g)
	}
	switch {
	case g.Act.Xfer == "":
		return nil
	case g.Act.K != ActionHTTP:
		return invalid("xfer on a non-http action")
	case !IsXfer(g.Act.Xfer):
		return invalid("unknown xfer kind")
	case g.Lim != nil && g.Lim.MaxB != nil && *g.Lim.MaxB > MaxFileBytes:
		return invalid("xfer lim.maxb above the file cap")
	case g.Lim != nil && g.Lim.Redir != nil && *g.Lim.Redir > MaxFileHops:
		return invalid("xfer lim.redir above the hop limit")
	}
	return nil
}

// CheckXfer is the file-step part of step 8: fileRoute says whether the request matched a file: true route of a
// transfer: download op. A file route needs xfer and lim.maxb; any other route must not carry xfer. It fails with
// RefusalXferMismatch.
func CheckXfer(g Grant, fileRoute bool) error {
	switch {
	case fileRoute && g.Act.Xfer == "":
		return refuse(RefusalXferMismatch, "file route without xfer", nil)
	case !fileRoute && g.Act.Xfer != "":
		return refuse(RefusalXferMismatch, "xfer on a route that is not a file route", nil)
	case fileRoute && (g.Lim == nil || g.Lim.MaxB == nil):
		return refuse(RefusalXferMismatch, "file step without lim.maxb", nil)
	}
	return nil
}

// FileLimits returns a file step's decoded cap and its redirects after the first hop (0 when lim.redir is absent).
// ok is false when g is not a file step or lim.maxb is absent.
func FileLimits(g Grant) (maxb, redir uint64, ok bool) {
	if g.Act.Xfer == "" || g.Lim == nil || g.Lim.MaxB == nil {
		return 0, 0, false
	}
	if g.Lim.Redir != nil {
		redir = *g.Lim.Redir
	}
	return *g.Lim.MaxB, redir, true
}

// EncodedCap is the broker's cap on the encoded body of a json_base64 file step whose decoded cap is maxb:
// ceil(maxb / 3) × 4 + 4096 (the base64 text and room for the JSON around it). It saturates at math.MaxUint64.
func EncodedCap(maxb uint64) uint64 {
	q := maxb / 3
	if maxb%3 != 0 {
		q++
	}
	if q > (math.MaxUint64-4096)/4 {
		return math.MaxUint64
	}
	return q*4 + 4096
}

// CheckFilePeer is the gateway's rule for sending a grant (25 Grant and verification): a grant with xfer goes only
// to a broker whose Hello.file_protocol is at least FileProtocol, because a broker before file support decodes grants
// strictly and refuses the unknown key as grant_invalid. It fails with RefusalGrantInvalid (the gateway maps it to
// broker_upgrade_needed before anything is sent).
func CheckFilePeer(g Grant, fileProtocol uint32) error {
	if g.Act.K == ActionMail && g.Act.Xfer != "" && fileProtocol < MailFilesProtocol {
		return refuse(RefusalGrantInvalid, "mail file step for a broker without mail file steps", nil)
	}
	if g.Act.Xfer == XferUpload && g.Act.Up != nil && len(g.Act.Up.More) > 0 && fileProtocol < UploadFilesProtocol {
		return refuse(RefusalGrantInvalid, "upload grant of several files for a broker without them", nil)
	}
	if g.Act.Xfer == XferUpload && g.Act.Up != nil && g.Act.Up.Encoded() && fileProtocol < UploadPartsProtocol {
		return refuse(RefusalGrantInvalid, "encoded upload grant for a broker without encoded parts", nil)
	}
	if g.Act.Xfer == XferUpload && fileProtocol < UploadProtocol {
		return refuse(RefusalGrantInvalid, "upload grant for a broker without upload support", nil)
	}
	if g.Act.Xfer != "" && fileProtocol < FileProtocol {
		return refuse(RefusalGrantInvalid, "xfer grant for a broker without file_protocol", nil)
	}
	return nil
}

// SignedXfer returns the xfer marker of a signed grant without verifying its signature: the gateway's last check
// before it hands a grant it signed itself to a broker session (CheckFilePeer). A grant that doesn't parse is an
// error; the gateway then sends nothing.
func SignedXfer(signed []byte) (string, error) {
	g, err := signedGrant(signed)
	if err != nil {
		return "", err
	}
	return g.Act.Xfer, nil
}

// CheckSignedFilePeer is CheckFilePeer of a signed grant, decoded without verifying its signature: the gateway's
// last check before it hands a grant it signed itself to a broker session. A grant that doesn't parse passes; the
// broker refuses it.
func CheckSignedFilePeer(signed []byte, fileProtocol uint32) error {
	g, err := signedGrant(signed)
	if err != nil {
		return nil
	}
	return CheckFilePeer(g, fileProtocol)
}

func signedGrant(signed []byte) (Grant, error) {
	m, err := cose.Parse(signed, ContentType)
	if err != nil {
		return Grant{}, refuse(RefusalGrantInvalid, "malformed COSE_Sign1", err)
	}
	return Decode(m.Payload)
}
