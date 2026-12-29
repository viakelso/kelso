package fakes

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// Telegram files (docs/design/25-files.md, Per connector). The fake serves, as the Bot API does,
// getFile (file_id → file_size, file_unique_id and a file_path, or "Bad Request: file is too big" over 20 MB) and the
// bytes at GET /file/bot<token>/<file_path>, only to the bot the file belongs to. A file's path is fixed at
// TGFile.Path, so a test can store a file whose path a download must refuse ("..", an encoded slash, a backslash).
// Every request to /file/ is recorded by Env like any other; the token is in its path.

// TGFile is a stored file of one bot.
type TGFile struct {
	FileID   string
	UniqueID string
	Path     string // the file_path getFile answers; "" answers none
	Size     int64  // getFile's file_size; 0 means len(Data), -1 answers none
	Data     []byte
	Bot      int64 // the bot it belongs to (TelegramBotID when 0)
	// NoLimit answers file_size even over 20 MB instead of "file is too big", as a self-hosted Bot API server does.
	NoLimit bool
}

// Telegram file fixtures (file ids as the Bot API's: base64url).
const (
	TelegramFileDoc   = "BQACAgIAAxkBAAIBY2fakeDocument01" // a text document of the main bot
	TelegramFilePhoto = "AgACAgIAAxkBAAIBZGfakePhoto00001" // a photo of the main bot
	TelegramFileBig   = "BQACAgIAAxkBAAIBZWfakeBigFile001" // a file over 20 MB: getFile refuses it
	TelegramFileOther = "BQACAgIAAxkBAAIBZmfakeOtherBot01" // a file of the other bot
)

// TelegramFileDocData is the bytes of TelegramFileDoc.
const TelegramFileDocData = "Shift handover: the cold room is at 4 degrees.\n"

// tgFileStore holds a fake Telegram's files (Telegram.files), filled with the fixtures on first use.
type tgFileStore struct {
	mu    sync.Mutex
	files map[string]*TGFile // file_id → file
}

func (g *Telegram) fileStore() *tgFileStore {
	s := &g.files
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.files != nil {
		return s
	}
	s.files = map[string]*TGFile{}
	for _, f := range []TGFile{
		{FileID: TelegramFileDoc, UniqueID: "AgADfakeDoc01", Path: "documents/file_7.txt", Data: []byte(TelegramFileDocData)},
		{FileID: TelegramFilePhoto, UniqueID: "AQADfakePhoto1", Path: "photos/file_8.jpg", Data: []byte("\xff\xd8\xff\xe0fake jpeg")},
		{FileID: TelegramFileBig, UniqueID: "AgADfakeBig001", Path: "documents/file_9.zip", Size: 21 << 20},
		{FileID: TelegramFileOther, UniqueID: "AgADfakeOther1", Path: "documents/file_1.txt", Data: []byte("other"), Bot: TelegramOtherBotID},
	} {
		s.files[f.FileID] = &f
	}
	return s
}

// PutFile stores a file (replacing one with the same id).
func (g *Telegram) PutFile(f TGFile) {
	s := g.fileStore()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[f.FileID] = &f
}

func (f *TGFile) bot() int64 {
	if f.Bot == 0 {
		return TelegramBotID
	}
	return f.Bot
}

// getFile answers the Bot API's getFile for the bot of account.
func (g *Telegram) getFile(w http.ResponseWriter, p url.Values, account string) {
	s := g.fileStore()
	s.mu.Lock()
	f := s.files[p.Get("file_id")]
	s.mu.Unlock()
	if f == nil || strconv.FormatInt(f.bot(), 10) != account {
		tgFail(w, http.StatusBadRequest, "Bad Request: invalid file_id")
		return
	}
	size := f.Size
	if size == 0 {
		size = int64(len(f.Data))
	}
	if size > 20<<20 && !f.NoLimit {
		tgFail(w, http.StatusBadRequest, "Bad Request: file is too big")
		return
	}
	out := map[string]any{"file_id": f.FileID, "file_unique_id": f.UniqueID}
	if size >= 0 {
		out["file_size"] = size
	}
	if f.Path != "" {
		out["file_path"] = f.Path
	}
	tgOK(w, out)
}

// serveFile serves GET /file/bot<token>/<file_path>; it reports false for any other path.
func (g *Telegram) serveFile(w http.ResponseWriter, r *http.Request) bool {
	rest, ok := strings.CutPrefix(r.URL.Path, "/file/bot")
	if !ok {
		return false
	}
	tok, path, ok := strings.Cut(rest, "/")
	grant, known := g.tokens.Lookup(ServiceTelegram, tok)
	switch {
	case !ok || tok == "" || path == "":
		tgFail(w, http.StatusNotFound, "Not Found")
		return true
	case !known:
		tgFail(w, http.StatusUnauthorized, "Unauthorized")
		return true
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		tgFail(w, http.StatusMethodNotAllowed, "Method Not Allowed")
		return true
	}
	s := g.fileStore()
	s.mu.Lock()
	var f *TGFile
	for _, c := range s.files {
		if c.Path == path && strconv.FormatInt(c.bot(), 10) == grant.Account {
			f = c
		}
	}
	s.mu.Unlock()
	if f == nil {
		tgFail(w, http.StatusNotFound, "Not Found")
		return true
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(f.Data)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(f.Data)
	}
	return true
}
