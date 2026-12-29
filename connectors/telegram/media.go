package telegram

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Media groups (docs/design/25-files.md, Uploads). telegram.media.group.send sends staged files to a chat
// as one album: one POST /sendMediaGroup whose chat_id and media list are query parameters (in the request hash and
// the approval's bind) and whose multipart body holds the files, each as the part file<i> that its media entry
// names (attach://file<i>), all in the one upload step. The caption goes on the first item, as Telegram shows an
// album's caption.
//
// Telegram groups photos and videos together and documents only with documents: when every file is a JPEG or PNG
// image of at most 10 MB (Telegram's limit for a photo) or an MP4 video, they go as photos and videos; otherwise
// every file goes as a document. as: document sends every file as a document whatever its type: Telegram keeps a
// document's bytes as sent, while it re-encodes a photo. kelso checks neither the number of items nor their sizes beyond the staging
// limits: Telegram applies its own (an album of 2 to 10 items, 50 MB a file a bot sends), and its refusal ends the
// call with a message that names them.

// MaxPhotoBytes is the Bot API's limit on a photo a bot sends.
const MaxPhotoBytes = 10 << 20

// MediaGroupSendIn sends staged files to a chat as one album.
type MediaGroupSendIn struct {
	ChatRef
	Caption string `json:"caption,omitempty" kelso:"summary_trim=60,free_text" doc:"A caption shown under the album, plain text, up to 1024 characters." jsonschema:"maxLength=1024"`
	As      string `json:"as,omitempty" kelso:"summary" doc:"How the files go: media (default: as photos and videos when every file is a JPEG or PNG image of at most 10 MB or an MP4 video, which Telegram re-encodes; as documents otherwise) or document (every file as a document, kept byte for byte)." jsonschema:"enum=media|document"`
	kit.FilesField
}

// Values of MediaGroupSendIn.As.
const (
	AsMedia    = "media"
	AsDocument = "document"
)

// GroupSent is the album as sent: one message per file, in order.
type GroupSent struct {
	Messages []Sent `json:"messages"`
}

// mediaKinds decides each file's media type (see above).
func mediaKinds(files []kit.StageInfo, as string) []string {
	kinds := make([]string, len(files))
	for i, f := range files {
		switch {
		case as == AsDocument:
			kinds[i] = "document"
		case (f.Type == "image/jpeg" || f.Type == "image/png") && f.Size <= MaxPhotoBytes:
			kinds[i] = "photo"
		case f.Type == "video/mp4":
			kinds[i] = "video"
		default:
			for j := range kinds {
				kinds[j] = "document"
			}
			return kinds
		}
	}
	return kinds
}

// checkGroup checks the chat and caption as for a document, and as, and returns the staged files.
func checkGroup(ctx kit.Ctx, in MediaGroupSendIn) ([]kit.StageInfo, error) {
	if err := checkDocument(DocumentSendIn{ChatRef: in.ChatRef, Caption: in.Caption}); err != nil {
		return nil, err
	}
	if in.As != "" && in.As != AsMedia && in.As != AsDocument {
		return nil, &kit.CallError{Code: problem.InvalidInput, Reason: "input.as: media or document"}
	}
	return kit.StagesOf(ctx)
}

// albumError explains Telegram's refusal of an album, whose limits are Telegram's to apply (see above): a request
// too large is file_too_large, and a refusal Telegram doesn't describe in known terms names the album's rules.
func albumError(err error) error {
	var ke *kit.Error
	if !errors.As(err, &ke) {
		return err
	}
	switch {
	case ke.Status == statusTooLarge:
		return &kit.CallError{Code: problem.FileTooLarge, Reason: "Telegram refused the album as too large (status 413): " +
			"a bot sends files up to 50 MB each, photos up to 10 MB"}
	case ke.Class == kit.ErrInvalidInput && strings.HasPrefix(ke.Message, msgUnknownPrefix):
		e := *ke
		e.Message += "; an album takes 2 to 10 files, and documents don't group with photos or videos"
		return &e
	}
	return err
}

// MediaGroupSend sends files to a chat as one album.
var MediaGroupSend = kit.Op[MediaGroupSendIn, GroupSent]{
	ID: "telegram.media.group.send", Version: 1, Title: "Send several files as an album",
	Summary: `Send files to Telegram chat {chat_id} as an album`, Targets: chatTargets,
	Preview: func(ctx kit.Ctx, in MediaGroupSendIn) (kit.Preview, error) {
		files, err := checkGroup(ctx, in)
		if errors.Is(err, kit.ErrNoUploader) {
			files, err = nil, nil // a preview without the stages' facts lists no files
		}
		if err != nil {
			return kit.Preview{}, err
		}
		var b strings.Builder
		b.WriteString("Send " + strconv.Itoa(len(in.Files)) + " files to " + chatName(in.ChatID) + " as an album")
		kinds := mediaKinds(files, in.As)
		for i, f := range files {
			b.WriteString("\n" + kinds[i] + ": " + strconv.Quote(f.Name) + " (" + strconv.FormatInt(f.Size, 10) + " bytes, " + f.Type + ")")
		}
		return kit.Preview{Text: b.String(), After: in.Caption,
			RiskNotes: []string{"Everyone in the chat can download the files, and Telegram notifies them."}}, nil
	},
	Run: func(ctx kit.Ctx, in MediaGroupSendIn) (GroupSent, error) {
		files, err := checkGroup(ctx, in)
		if err != nil {
			return GroupSent{}, err
		}
		kinds := mediaKinds(files, in.As)
		media := make([]map[string]string, len(files))
		for i := range files {
			media[i] = map[string]string{"type": kinds[i], "media": "attach://file" + strconv.Itoa(i)}
		}
		if in.Caption != "" {
			media[0]["caption"] = in.Caption
		}
		mj, err := json.Marshal(media)
		if err != nil {
			return GroupSent{}, err
		}
		body := kit.MultipartFiles(files, func(i int) string { return "file" + strconv.Itoa(i) }, nil)
		resp, err := kit.Upload(ctx, ctx.Request("POST", "/sendMediaGroup", kit.Query("chat_id", in.ChatID),
			kit.Query("media", string(mj))), body)
		if err != nil {
			return GroupSent{}, err
		}
		var ms []rawMessage
		unconfirmed := &kit.CallError{Code: problem.UnknownOutcome, Reason: "Telegram did not confirm the album"}
		if err := answer(ctx, resp, &ms); err != nil {
			return GroupSent{}, albumError(err)
		}
		if len(ms) != len(files) {
			return GroupSent{}, unconfirmed
		}
		out := GroupSent{Messages: make([]Sent, 0, len(ms))}
		for _, m := range ms {
			s, ok := projectSent(m)
			if !ok || s.Chat.ID != in.ChatID {
				return GroupSent{}, unconfirmed
			}
			out.Messages = append(out.Messages, s)
		}
		return out, nil
	},
}
