package telegram

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// File uploads (docs/design/25-files.md, Uploads). telegram.document.send sends a staged file to a chat as
// a document: one POST /sendDocument whose chat_id and caption are query parameters (the Bot API takes a method's
// parameters in the query as well as in the body), so they are in the request hash and the approval's bind, and
// whose multipart body holds only the file, as the part named document. The Bot API's limit for a file a bot sends
// is 50 MB.

// MaxCaption is a caption's limit in UTF-16 code units.
const MaxCaption = 1024

// MaxDocumentBytes is the Bot API's limit on a file a bot sends.
const MaxDocumentBytes = 50 << 20

// DocumentSendIn sends a staged file to a chat.
type DocumentSendIn struct {
	ChatRef
	Caption string `json:"caption,omitempty" kelso:"summary_trim=60,free_text" doc:"A caption shown under the file, plain text, up to 1024 characters." jsonschema:"maxLength=1024"`
	kit.FileField
}

// DocumentSend sends a file to a chat.
var DocumentSend = kit.Op[DocumentSendIn, Sent]{
	ID: "telegram.document.send", Version: 1, Title: "Send a file",
	Summary: `Send a file to Telegram chat {chat_id}`, Targets: chatTargets,
	Preview: func(ctx kit.Ctx, in DocumentSendIn) (kit.Preview, error) {
		if err := checkDocument(in); err != nil {
			return kit.Preview{}, err
		}
		p := kit.Preview{Text: "Send a file to " + chatName(in.ChatID), After: in.Caption,
			RiskNotes: []string{"Everyone in the chat can download the file, and Telegram notifies them."}}
		if st, err := kit.StageOf(ctx); err == nil {
			p.Text += ": " + strconv.Quote(st.Name) + " (" + strconv.FormatInt(st.Size, 10) + " bytes, " + st.Type + ")"
		}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in DocumentSendIn) (Sent, error) {
		if err := checkDocument(in); err != nil {
			return Sent{}, err
		}
		st, err := kit.StageOf(ctx)
		if err != nil {
			return Sent{}, err
		}
		if st.Size > MaxDocumentBytes {
			return Sent{}, &kit.CallError{Code: problem.FileTooLarge, Reason: "Telegram takes files a bot sends up to 50 MB"}
		}
		opts := []kit.RequestOption{kit.Query("chat_id", in.ChatID)}
		if in.Caption != "" {
			opts = append(opts, kit.Query("caption", in.Caption))
		}
		prefix, suffix, ctype := kit.Multipart("document", st.Name, st.Type, nil)
		resp, err := kit.Upload(ctx, ctx.Request("POST", "/sendDocument", opts...),
			kit.UploadBody{Prefix: prefix, Suffix: suffix, ContentType: ctype})
		if err != nil {
			return Sent{}, err
		}
		var m rawMessage
		if err := answer(ctx, resp, &m); err != nil {
			return Sent{}, err
		}
		s, ok := projectSent(m)
		if !ok || s.Chat.ID != in.ChatID {
			return Sent{}, &kit.CallError{Code: problem.UnknownOutcome, Reason: "Telegram did not confirm the message"}
		}
		return s, nil
	},
}

// checkDocument refuses a chat or caption Telegram would refuse or interpret, as checkText does for a message.
func checkDocument(in DocumentSendIn) error {
	if err := checkChat(in.ChatID); err != nil {
		return err
	}
	c := in.Caption
	switch {
	case c == "":
		return nil
	case len(utf16.Encode([]rune(c))) > MaxCaption:
		return invalid("the caption is longer than 1024 UTF-16 code units")
	case strings.ContainsFunc(c, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' && r != '\r' }):
		return invalid("the caption has a control character")
	case HasCommand(c):
		return invalid("the caption has a word starting with \"/\", which Telegram makes a tappable bot command; commands are refused")
	case HasStartLink(c):
		return invalid("the caption has a Telegram link that starts a bot or app with a payload; such links are refused")
	}
	return nil
}
