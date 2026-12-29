package kit

import (
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
)

// Mail requests (ADR-0060; 32 The broker's mail transport). A mail connector's routes are verbs of the broker's
// mail transport, not HTTP requests: op code sends one with Mail, which the runtime signs as a mail grant
// ({k: mail, verb, rh}) and the broker runs over IMAP or SMTP against the connection's own servers. The verbs, their
// arguments and their results are pkg/mailwire's, re-exported here so connector code imports only the kit.
//
//	res, err := kit.Mail(ctx, kit.VerbFetchMeta, kit.MailArgs{Folder: "INBOX", UIDValidity: v, UIDs: []uint32{7}}, nil)
//
// A tagged NO or BAD of the server is a result (res.Status "no" or "bad", res.Code the server's response code),
// never an error: op code decides what it means. Errors are refusals and failures of the gateway or the broker.

// Mail verb names.
const (
	VerbList       = mailwire.VerbList
	VerbStatus     = mailwire.VerbStatus
	VerbSearch     = mailwire.VerbSearch
	VerbFetchMeta  = mailwire.VerbFetchMeta
	VerbFetchText  = mailwire.VerbFetchText
	VerbFetchRaw   = mailwire.VerbFetchRaw
	VerbFetchPart  = mailwire.VerbFetchPart
	VerbChanges    = mailwire.VerbChanges
	VerbStoreFlags = mailwire.VerbStoreFlags
	VerbMove       = mailwire.VerbMove
	VerbAppend     = mailwire.VerbAppend
	VerbExpunge    = mailwire.VerbExpunge
	VerbSubmit     = mailwire.VerbSubmit
)

// Mail argument and result types (pkg/mailwire).
type (
	MailArgs       = mailwire.Args
	MailCriteria   = mailwire.Criteria
	MailHeader     = mailwire.HeaderMatch
	MailSection    = mailwire.Section
	MailResult     = mailwire.Result
	MailFolder     = mailwire.Folder
	MailMailbox    = mailwire.Mailbox
	MailMessage    = mailwire.Message
	MailEnvelope   = mailwire.Envelope
	MailAddress    = mailwire.Address
	MailPart       = mailwire.Part
	MailText       = mailwire.Text
	MailFlagChange = mailwire.FlagChange
	MailPair       = mailwire.UIDPair
	MailAppended   = mailwire.Appended
	MailPollPage   = mailwire.PollPage
	MailPollItem   = mailwire.PollItem
	MailIntake     = mailwire.Intake
	MailVerdict    = mailwire.Verdict
	MailSenderAuth = mailwire.SenderAuth
	MailAuthResult = mailwire.AuthResult
)

// Message refs, poll tokens and intake checks (pkg/mailwire).
var (
	MailRef        = mailwire.Ref
	ParseMailRef   = mailwire.ParseRef
	MailToken      = mailwire.Token
	ParseMailToken = mailwire.ParseToken
	// ParseMailIntake reads an intake connection's settings; CheckMailIntake checks one message's header section
	// against them, as the broker does before any verb names the message.
	ParseMailIntake = mailwire.ParseIntake
	CheckMailIntake = mailwire.CheckIntake
)

// Mail capability names in MailResult.Caps.
const (
	MailCapUIDPlus = mailwire.CapUIDPlus
	MailCapMove    = mailwire.CapMove
)

// Mail result statuses and codes.
const (
	MailOK             = mailwire.StatusOK
	MailNo             = mailwire.StatusNo
	MailBad            = mailwire.StatusBad
	MailCodeUIDValid   = mailwire.CodeUIDValidity
	MailCodeUnsupport  = mailwire.CodeUnsupported
	MailCodeTooLarge   = mailwire.CodeTooLarge
	MailCodeNotFound   = mailwire.CodeNotFound
	MailCodeHeld       = mailwire.CodeHeld
	MailCodeRejected   = mailwire.CodeRejected
	MailCodeDeferred   = mailwire.CodeDeferred
	MailConfigFolders  = mailwire.ConfigFolders
	MailConfigFrom     = mailwire.ConfigFrom
	MailConfigLogin    = mailwire.ConfigLogin
	MailMaxArgsBytes   = mailwire.MaxArgsBytes
	MailCodeTryCreate  = "TRYCREATE"
	MailCodeNonExist   = "NONEXISTENT"
	MailCodeOverQuota  = "OVERQUOTA"
	MailCodeCannot     = "CANNOT"
	MailCodeAlreadyExi = "ALREADYEXISTS"
)

// CheckMailFolder, CheckMailAddress and CheckMailFlag are mailwire's checks, for op input validation.
var (
	CheckMailFolder  = mailwire.CheckFolder
	CheckMailAddress = mailwire.CheckAddress
	CheckMailFlag    = mailwire.CheckFlag
	CheckMailPart    = mailwire.CheckPart
	SameMailFolder   = mailwire.SameFolder
	ParseMailLimit   = mailwire.ParseLimit
	MailSenders      = mailwire.Senders
	CheckSubmitBody  = mailwire.CheckSubmitBody
)

// MailRequest is one mail verb an op wants to run.
type MailRequest struct {
	Verb string
	Args MailArgs
	Body []byte // imap.append's message, smtp.submit's DATA
	Slot string // credential slot; "" means "default"
}

// Mailer is implemented by a Ctx that runs mail verbs. Connector code calls the package function Mail.
type Mailer interface {
	Mail(req *MailRequest) (*MailResult, error)
}

// ErrNoMailer: Mail on a Ctx that runs no mail verbs (a test Ctx, a lookup before the policy decision).
var ErrNoMailer = &CallError{Code: problem.Internal, Reason: "this runtime runs no mail verbs"}

// Mail runs one mail verb of the op's routes. It fails with ErrNoMailer when ctx is not a Mailer.
func Mail(ctx Ctx, verb string, args MailArgs, body []byte) (*MailResult, error) {
	m, ok := ctx.(Mailer)
	if !ok {
		return nil, ErrNoMailer
	}
	return m.Mail(&MailRequest{Verb: verb, Args: args, Body: body})
}

// PreparedMail is a mail request checked against its op: the canonical argument bytes, the route's slot and the
// request hash the grant binds.
type PreparedMail struct {
	Verb  string
	Args  []byte
	Body  []byte
	Slot  string
	RH    []byte
	Route manifest.Route
}

// PrepareMail checks req against op: the op declares the verb as a route (on the request's slot), the arguments are
// valid for it, the body is present exactly when the verb takes one and within the manifest's request limit.
func PrepareMail(op manifest.Op, lim *manifest.Limits, req *MailRequest) (*PreparedMail, error) {
	if req == nil {
		return nil, ErrRouteNotDeclared
	}
	rt, ok := manifest.OpVerb(op, req.Verb)
	if !ok || rt.Upload { // an upload: true route carries staged files: MailUpload
		return nil, ErrRouteNotDeclared
	}
	slot := rt.Slot
	if slot == "" {
		slot = "default"
	}
	if req.Slot != "" && req.Slot != slot {
		return nil, ErrRouteNotDeclared
	}
	if mailwire.HasBody(req.Verb) != (len(req.Body) > 0) {
		return nil, &CallError{Code: problem.InvalidInput, Reason: "a mail message body is required for append and submit only"}
	}
	maxBytes := int64(DefaultMaxRequestBytes)
	if lim != nil && lim.MaxRequestBytes > 0 {
		maxBytes = lim.MaxRequestBytes
	}
	if int64(len(req.Body)) > maxBytes {
		return nil, &CallError{Code: problem.InvalidInput, Reason: "the message is larger than this connector sends"}
	}
	args, err := mailwire.Encode(req.Verb, req.Args)
	if err != nil {
		return nil, &CallError{Code: problem.InvalidInput, Reason: "mail arguments: " + err.Error()}
	}
	rh, err := mailwire.RequestHash(req.Verb, args, req.Body)
	if err != nil {
		return nil, &CallError{Code: problem.Internal, Reason: "mail request hash"}
	}
	return &PreparedMail{Verb: req.Verb, Args: args, Body: req.Body, Slot: slot, RH: rh, Route: rt}, nil
}

// Mail attachments (32 Attachments; 25 Files). A mail connector's download op (transfer: {download: mime_part})
// runs its metadata step as declared reads and then MailDownload with the imap.fetch_part arguments of the part:
// the runtime delivers it as the call's deliver field asks, through the file protocol (handles, inline text,
// screening, the files policy's caps), exactly as Download does for an HTTP file route. A mail upload op (transfer:
// upload) sends a message that carries the call's staged files with MailUpload: the message is the body's prefix,
// each staged file encoded base64_mime after its gap (a part's headers), and the suffix; the broker encodes the
// files and checks every piece against the grant before the end of the APPEND literal or the DATA.

// MailDownloader is implemented by a Ctx that runs mail file steps. Connector code calls MailDownload.
type MailDownloader interface {
	MailDownload(req *MailRequest, meta FileMeta) (*Delivery, error)
}

// MailDownload runs the file step of a mail download op: req's verb is imap.fetch_part. It checks meta first
// (ErrFileMeta) and fails with ErrNoDownloader when ctx runs no mail file steps.
func MailDownload(ctx Ctx, args MailArgs, meta FileMeta) (*Delivery, error) {
	if err := meta.Validate(); err != nil {
		return nil, err
	}
	d, ok := ctx.(MailDownloader)
	if !ok {
		return nil, ErrNoDownloader
	}
	return d.MailDownload(&MailRequest{Verb: VerbFetchPart, Args: args}, meta)
}

// MailUploader is implemented by a Ctx that runs mail upload steps. Connector code calls MailUpload.
type MailUploader interface {
	MailUpload(req *MailRequest, body UploadBody) (*MailResult, error)
}

// MailUpload sends one mail verb with a body (imap.append or smtp.submit) whose message carries staged files:
// body.Prefix, then each of body.Files (the first right after the prefix, each further one after its Gap), then
// body.Suffix. Each file must be encoded EncBase64MIME (a MIME part's body). The envelope (prefix, gaps and suffix)
// is bounded by the manifest's request limit, as a whole message without files is. A tagged NO of the server is a
// result, as for Mail.
func MailUpload(ctx Ctx, verb string, args MailArgs, body UploadBody) (*MailResult, error) {
	if !mailwire.HasBody(verb) || len(body.Files) == 0 || body.Encoding != "" || body.ContentType != "" {
		return nil, &CallError{Code: problem.Internal, Reason: "kit.MailUpload: an append or submit with its files"}
	}
	for i, f := range body.Files {
		if f.Stage == "" || f.Encoding != EncBase64MIME || (i == 0 && len(f.Gap) > 0) {
			return nil, &CallError{Code: problem.Internal, Reason: "kit.MailUpload: files are base64_mime parts"}
		}
	}
	u, ok := ctx.(MailUploader)
	if !ok {
		return nil, ErrNoUploader
	}
	return u.MailUpload(&MailRequest{Verb: verb, Args: args}, body)
}

// MailEnvelopeSize is the size of an upload body's envelope: the prefix, every gap and the suffix.
func MailEnvelopeSize(body UploadBody) int64 {
	n := int64(len(body.Prefix) + len(body.Suffix))
	for _, f := range body.Files {
		n += int64(len(f.Gap))
	}
	return n
}

// PrepareMailUpload checks a mail upload against op as PrepareMail checks a verb: the op declares the verb as an
// upload: true route, the arguments are valid, and the envelope is within the manifest's request limit. Args are
// the canonical argument bytes; the request hash is the runtime's (it needs the stages' digests).
func PrepareMailUpload(op manifest.Op, lim *manifest.Limits, req *MailRequest, body UploadBody) (*PreparedMail, error) {
	if req == nil {
		return nil, ErrRouteNotDeclared
	}
	rt, ok := manifest.OpVerb(op, req.Verb)
	if !ok || !rt.Upload || !manifest.IsUpload(op) {
		return nil, ErrRouteNotDeclared
	}
	slot := rt.Slot
	if slot == "" {
		slot = "default"
	}
	maxBytes := int64(DefaultMaxRequestBytes)
	if lim != nil && lim.MaxRequestBytes > 0 {
		maxBytes = lim.MaxRequestBytes
	}
	if MailEnvelopeSize(body) > maxBytes {
		return nil, &CallError{Code: problem.InvalidInput, Reason: "the message without its files is larger than this connector sends"}
	}
	args, err := mailwire.Encode(req.Verb, req.Args)
	if err != nil {
		return nil, &CallError{Code: problem.InvalidInput, Reason: "mail arguments: " + err.Error()}
	}
	return &PreparedMail{Verb: req.Verb, Args: args, Slot: slot, Route: rt}, nil
}
