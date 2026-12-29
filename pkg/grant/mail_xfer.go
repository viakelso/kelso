package grant

// Mail file steps (32 Attachments; 25 Files). A mail action carries the file markers too:
//
//   - xfer "mime_part" on an imap.fetch_part: the broker streams one MIME part of a message, decoded from its transfer
//     encoding, as a download's file step (lim.maxb the decoded cap, required; no redirects), and ends it with an
//     ExecTrailer carrying a receipt v3 that names the IMAP server;
//   - xfer "upload" with up on an imap.append or an smtp.submit: the message streams from the gateway as an upload
//     body (the envelope the op built, with each staged file encoded base64_mime by the broker), verified against
//     up before its end, as an http upload step is. Its rh is MailUploadRequestHash.
//
// The verbs a marker may go with are pkg/mailwire's to say (it imports this package); the broker checks them at step 7.
// A gateway sends a mail grant with a marker only to a broker whose Hello.file_protocol is MailFilesProtocol or more.

import (
	"crypto/sha256"

	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/grant/jcs"
)

// XferMimePart marks a mail action as a MIME part download (imap.fetch_part).
const XferMimePart = "mime_part"

// MailFilesProtocol is the Hello.file_protocol of a broker that runs mail file steps (XferMimePart downloads and
// mail uploads), and everything of UploadFilesProtocol.
const MailFilesProtocol = 5

// validateMimePart is Validate's check of a mail download marker: on a mail action, a read, without up and without
// redirects; lim.maxb within the file cap. A missing lim.maxb is step 8's (xfer_mismatch), as for http.
func validateMimePart(g Grant) error {
	switch {
	case g.Act.K != ActionMail || g.Act.Xfer != XferMimePart:
		return invalid("mime_part marks mail actions only, and a mail action's only download marker is mime_part")
	case g.Act.Up != nil:
		return invalid("mime_part with up")
	case g.Cls.Kind != "read":
		return invalid("a mime_part step is a read")
	case g.Lim != nil && g.Lim.MaxB != nil && *g.Lim.MaxB > MaxFileBytes:
		return invalid("xfer lim.maxb above the file cap")
	case g.Lim != nil && g.Lim.Redir != nil && *g.Lim.Redir != 0:
		return invalid("a mime_part step follows no redirect")
	}
	return nil
}

// MailUploadRequestHash is the rh of a mail upload step: MailRequestHash with UploadDigest(u) in place of
// SHA-256(body),
//
//	rh = SHA-256(dCBOR(["kelso-mail-v1", verb, JCS(args), UploadDigest(u)]))
//
// so the grant is signed before the message's bytes flow and binds every staged file's SHA-256 and size and the
// digests of the envelope around them.
func MailUploadRequestHash(verb string, args []byte, u Upload) ([]byte, error) {
	if verb == "" {
		return nil, ErrInvalidRequest
	}
	canon, err := jcs.Canonicalize(args)
	if err != nil {
		return nil, err
	}
	d, err := UploadDigest(u)
	if err != nil {
		return nil, err
	}
	enc, err := dcbor.Marshal([]any{MailHashTag, verb, canon, d})
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(enc)
	return h[:], nil
}

// IsMailFileStep reports whether g is a mail action with a file marker (a part download or an upload).
func IsMailFileStep(g Grant) bool { return g.Act.K == ActionMail && g.Act.Xfer != "" }
