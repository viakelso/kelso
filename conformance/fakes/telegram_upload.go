package fakes

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// Telegram document uploads (docs/design/25-files.md, Per connector): sendDocument with a multipart body
// whose file part is named document, chat_id and caption in the query or as text parts. The file is stored (getFile
// and the file route serve it back), and the message carries it as its document. A body that doesn't parse (cut
// short) sends nothing.

// TelegramMaxUpload is the Bot API's limit on a file a bot sends.
const TelegramMaxUpload = 50 << 20

// sendDocument serves sendDocument for the main bot.
func (g *Telegram) sendDocument(w http.ResponseWriter, r *http.Request, main bool) {
	r.Body = http.MaxBytesReader(w, r.Body, TelegramMaxUpload+1<<20)
	r.Body = http.MaxBytesReader(nil, r.Body, maxUploadBody)
	if err := r.ParseMultipartForm(1 << 20); err != nil { //nolint:gosec // G120: the body is bounded by MaxBytesReader just above; a test fake
		tgFail(w, http.StatusBadRequest, "Bad Request: there is no document in the request")
		return
	}
	defer func() { _ = r.MultipartForm.RemoveAll() }()
	get := func(k string) string {
		if v := r.URL.Query().Get(k); v != "" {
			return v
		}
		if vs := r.MultipartForm.Value[k]; len(vs) > 0 {
			return vs[0]
		}
		return ""
	}
	fhs := r.MultipartForm.File["document"]
	if len(fhs) != 1 {
		tgFail(w, http.StatusBadRequest, "Bad Request: there is no document in the request")
		return
	}
	f, err := fhs[0].Open()
	if err != nil {
		tgFail(w, http.StatusBadRequest, "Bad Request: there is no document in the request")
		return
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || len(data) > TelegramMaxUpload {
		tgFail(w, http.StatusRequestEntityTooLarge, "Request Entity Too Large")
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	c := g.chatByRef(get("chat_id"))
	if c == nil || !main {
		tgFail(w, http.StatusBadRequest, tgChatNotFound)
		return
	}
	if !writable(w, c) {
		return
	}
	sum := sha256.Sum256(data)
	id := "BQACAgIAAxkBAAI" + base64.RawURLEncoding.EncodeToString(sum[:12])
	ctype := fhs[0].Header.Get("Content-Type")
	g.PutFile(TGFile{FileID: id, UniqueID: "AgAD" + base64.RawURLEncoding.EncodeToString(sum[12:21]),
		Path: "documents/file_" + strconv.FormatInt(c.nextMessage, 10), Data: data})
	m := &TGMessage{MessageID: c.nextMessage, Date: g.clock.Now().Unix(), Chat: c.chat, Caption: get("caption"),
		Document: &TGDocument{FileID: id, FileUniqueID: "AgAD" + base64.RawURLEncoding.EncodeToString(sum[12:21]),
			FileName: fhs[0].Filename, MimeType: ctype}}
	if c.chat.Type == "channel" {
		sc := c.chat
		m.SenderChat = &sc
	} else {
		m.From = g.bot()
	}
	c.nextMessage++
	c.messages[m.MessageID] = m
	c.own[m.MessageID] = true
	tgOK(w, m)
}

// TelegramFileData returns a stored file's bytes by its file_id (tests of uploads).
func (g *Telegram) TelegramFileData(id string) ([]byte, bool) {
	s := g.fileStore()
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.files[id]
	if f == nil {
		return nil, false
	}
	return append([]byte(nil), f.Data...), true
}

// TelegramMaxPhoto is the Bot API's limit on a photo a bot sends.
const TelegramMaxPhoto = 10 << 20

// sendMediaGroup serves sendMediaGroup for the main bot: chat_id and media (a JSON list of InputMedia whose media is
// attach://<part>) in the query or as text parts, one multipart file part per item. Telegram's rules: 2 to 10
// items, each part named once, documents only with documents, a photo at most 10 MB, a file at most 50 MB. Every
// item becomes a message of the same media_group_id.
func (g *Telegram) sendMediaGroup(w http.ResponseWriter, r *http.Request, main bool) {
	r.Body = http.MaxBytesReader(nil, r.Body, maxUploadBody)
	if err := r.ParseMultipartForm(1 << 20); err != nil { //nolint:gosec // G120: bounded just above; a test fake
		tgFail(w, http.StatusBadRequest, "Bad Request: wrong file identifier/HTTP URL specified")
		return
	}
	defer func() { _ = r.MultipartForm.RemoveAll() }()
	get := func(k string) string {
		if v := r.URL.Query().Get(k); v != "" {
			return v
		}
		if vs := r.MultipartForm.Value[k]; len(vs) > 0 {
			return vs[0]
		}
		return ""
	}
	var media []struct {
		Type    string `json:"type"`
		Media   string `json:"media"`
		Caption string `json:"caption"`
	}
	if err := json.Unmarshal([]byte(get("media")), &media); err != nil {
		tgFail(w, http.StatusBadRequest, "Bad Request: can't parse InputMedia JSON object")
		return
	}
	if len(media) < 2 || len(media) > 10 {
		tgFail(w, http.StatusBadRequest, "Bad Request: wrong number of media items")
		return
	}
	docs, visual := false, false
	type item struct {
		data           []byte
		name, ctype, k string
		caption        string
	}
	items := make([]item, 0, len(media))
	used := map[string]bool{}
	for _, m := range media {
		part, ok := strings.CutPrefix(m.Media, "attach://")
		fhs := r.MultipartForm.File[part]
		if !ok || len(fhs) != 1 || used[part] {
			tgFail(w, http.StatusBadRequest, "Bad Request: wrong file identifier/HTTP URL specified")
			return
		}
		used[part] = true
		f, err := fhs[0].Open()
		if err != nil {
			tgFail(w, http.StatusBadRequest, "Bad Request: wrong file identifier/HTTP URL specified")
			return
		}
		data, err := io.ReadAll(f)
		_ = f.Close()
		switch {
		case err != nil || len(data) > TelegramMaxUpload || m.Type == "photo" && len(data) > TelegramMaxPhoto:
			tgFail(w, http.StatusRequestEntityTooLarge, "Request Entity Too Large")
			return
		case m.Type == "document":
			docs = true
		case m.Type == "photo" || m.Type == "video":
			visual = true
		default:
			tgFail(w, http.StatusBadRequest, "Bad Request: unsupported media type")
			return
		}
		items = append(items, item{data: data, name: fhs[0].Filename, ctype: fhs[0].Header.Get("Content-Type"), k: m.Type,
			caption: m.Caption})
	}
	if docs && visual {
		tgFail(w, http.StatusBadRequest, "Bad Request: documents can't be mixed with other media types")
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	c := g.chatByRef(get("chat_id"))
	if c == nil || !main {
		tgFail(w, http.StatusBadRequest, tgChatNotFound)
		return
	}
	if !writable(w, c) {
		return
	}
	group := strconv.FormatInt(13000000000000000+c.nextMessage, 10)
	out := make([]*TGMessage, 0, len(items))
	for _, it := range items {
		sum := sha256.Sum256(it.data)
		id := "AgACAgIAAxkBAAI" + base64.RawURLEncoding.EncodeToString(sum[:12])
		uniq := "AQAD" + base64.RawURLEncoding.EncodeToString(sum[12:21])
		g.PutFile(TGFile{FileID: id, UniqueID: uniq, Path: it.k + "s/file_" + strconv.FormatInt(c.nextMessage, 10), Data: it.data})
		m := &TGMessage{MessageID: c.nextMessage, Date: g.clock.Now().Unix(), Chat: c.chat, Caption: it.caption,
			MediaGroupID: group}
		switch it.k {
		case "photo":
			m.Photo = []TGPhotoSize{{FileID: id, FileUniqueID: uniq, Width: 1, Height: 1}}
		case "video":
			m.Video = &TGDocument{FileID: id, FileUniqueID: uniq, FileName: it.name, MimeType: it.ctype}
		default:
			m.Document = &TGDocument{FileID: id, FileUniqueID: uniq, FileName: it.name, MimeType: it.ctype}
		}
		if c.chat.Type == "channel" {
			sc := c.chat
			m.SenderChat = &sc
		} else {
			m.From = g.bot()
		}
		c.nextMessage++
		c.messages[m.MessageID] = m
		c.own[m.MessageID] = true
		out = append(out, m)
	}
	tgOK(w, out)
}
