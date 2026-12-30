package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/iotest"
	"time"
)

// folder is a session's folder with both sides, and what was recorded about it.
type folder struct {
	*Folder
	dir    string
	mu     sync.Mutex
	starts []bool // whether it is an upload
	ends   []Moved
}

const most = 100 << 10

func newFolder(t *testing.T) *folder {
	t.Helper()
	f := &folder{dir: t.TempDir()}
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	f.serve(t, Handler(root))
	return f
}

// serve puts h in the place of the server in the container.
func (f *folder) serve(t *testing.T, h http.Handler) {
	s := httptest.NewServer(h)
	t.Cleanup(func() { s.CloseClientConnections(); s.Close() })
	f.Folder = &Folder{Max: most, Start: func(upload bool) (func(Moved) error, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.starts = append(f.starts, upload)
		return func(m Moved) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.ends = append(f.ends, m)
			return nil
		}, nil
	},
		Dial: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
		}}
}

func (f *folder) names(t *testing.T) (names []string) {
	t.Helper()
	entries, err := os.ReadDir(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// record is the two records of a transfer.
type record struct {
	upload bool
	Moved
}

func (f *folder) recorded(t *testing.T, want ...record) {
	t.Helper()
	var starts []bool
	var ends []Moved
	for _, w := range want {
		starts, ends = append(starts, w.upload), append(ends, w.Moved)
	}
	if !slices.Equal(f.starts, starts) || !slices.Equal(f.ends, ends) {
		t.Errorf("recorded %v, %+v\nwant %v, %+v", f.starts, f.ends, starts, ends)
	}
}

func moved(upload bool, content []byte, outcome Outcome) record {
	return record{upload, Moved{Size: int64(len(content)), SHA256: sha256.Sum256(content), Outcome: outcome}}
}

// What one side sends is what the other one gets, up to the limit and with any name, and the record says so.
func TestBothWays(t *testing.T) {
	for name, content := range map[string][]byte{
		"empty.txt": {}, "report (1).pdf": []byte("report"), "größe 100%?#&.bin": bytes.Repeat([]byte("x"), most),
	} {
		f := newFolder(t)
		if err := f.Upload(t.Context(), name, bytes.NewReader(content)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got, err := os.ReadFile(filepath.Join(f.dir, name)); err != nil || !bytes.Equal(got, content) || len(f.names(t)) != 1 {
			t.Errorf("%s: %d bytes in the folder, %v, %v", name, len(got), err, f.names(t))
		}
		var got bytes.Buffer
		if err := f.Download(t.Context(), name, &got); err != nil || !bytes.Equal(got.Bytes(), content) {
			t.Errorf("%s: %d bytes back, %v", name, got.Len(), err)
		}
		f.recorded(t, moved(true, content, Complete), moved(false, content, Complete))
		if err := f.Delete(t.Context(), name); err != nil || len(f.names(t)) != 0 {
			t.Errorf("%s: %v, left %v", name, err, f.names(t))
		}
	}
}

// An upload over the limit, or one that breaks off, leaves nothing: a page must not get half a file as a whole one.
func TestUploadThatEndsEarly(t *testing.T) {
	broken := errors.New("broken")
	part := bytes.Repeat([]byte("x"), 1000)
	for name, c := range map[string]struct {
		from io.Reader
		want error
		part []byte
	}{
		"one byte over the limit": {iotest.OneByteReader(bytes.NewReader(bytes.Repeat([]byte("x"), most+1))), ErrTooLarge, bytes.Repeat([]byte("x"), most)},
		"breaks off":              {io.MultiReader(bytes.NewReader(part), iotest.ErrReader(broken)), broken, part},
	} {
		f := newFolder(t)
		if err := f.Upload(t.Context(), "a", c.from); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		f.recorded(t, moved(true, c.part, BrokenOff))
		for end := time.Now().Add(5 * time.Second); len(f.names(t)) > 0; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: left %v", name, f.names(t))
			}
		}
	}
}

// What can't be recorded doesn't begin: the container hears nothing of an upload, not even its name, and whoever downloads
// gets nothing.
func TestNoRecordNoFile(t *testing.T) {
	f, full := newFolder(t), errors.New("no room")
	dial, dialled := f.Dial, 0
	f.Dial = func(ctx context.Context) (net.Conn, error) { dialled++; return dial(ctx) }
	f.Start = func(bool) (func(Moved) error, error) { return nil, full }
	if err := f.Upload(t.Context(), "a", strings.NewReader("content")); !errors.Is(err, full) || dialled != 0 {
		t.Errorf("upload: %v, %d connections", err, dialled)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "b"), []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := f.Download(t.Context(), "b", &got); !errors.Is(err, full) || got.Len() > 0 {
		t.Errorf("download: %v, %q", err, got.String())
	}
}

// Without its second record a transfer stays one of unknown outcome in the journal, so nobody hears that it went well.
func TestNoSecondRecord(t *testing.T) {
	f, full := newFolder(t), errors.New("no room")
	f.Start = func(bool) (func(Moved) error, error) { return func(Moved) error { return full }, nil }
	if err := f.Upload(t.Context(), "a", strings.NewReader("content")); !errors.Is(err, full) {
		t.Errorf("upload: %v", err)
	}
	if err := f.Download(t.Context(), "a", io.Discard); !errors.Is(err, full) {
		t.Errorf("download: %v", err)
	}
}

// How an upload ended is known only from the answer to the whole file. Until then it isn't complete, also when every byte
// has been sent, and without an answer nobody knows.
func TestAnswerAfterTheWholeFile(t *testing.T) {
	content := []byte("content")
	for name, c := range map[string]struct {
		answer  func(w http.ResponseWriter, cancel func())
		want    error
		outcome Outcome
	}{
		"the name is taken by now": {func(w http.ResponseWriter, _ func()) { w.WriteHeader(http.StatusConflict) }, ErrExists, Refused},
		"no room":                  {func(w http.ResponseWriter, _ func()) { w.WriteHeader(http.StatusInsufficientStorage) }, ErrFull, Refused},
		"none":                     {func(http.ResponseWriter, func()) { panic(http.ErrAbortHandler) }, nil, Unknown},
		"none of those there are":  {func(w http.ResponseWriter, _ func()) { w.WriteHeader(http.StatusBadGateway) }, nil, Unknown},
		"cancelled before it":      {func(_ http.ResponseWriter, cancel func()) { cancel() }, context.Canceled, Unknown},
	} {
		f := &folder{}
		ctx, cancel := context.WithCancel(t.Context())
		f.serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if b, err := io.ReadAll(r.Body); err != nil || !bytes.Equal(b, content) {
				t.Errorf("%s: the folder got %q, %v", name, b, err)
			}
			f.mu.Lock()
			if len(f.starts) != 1 || len(f.ends) != 0 {
				t.Errorf("%s: before the answer %v, %+v", name, f.starts, f.ends)
			}
			f.mu.Unlock()
			c.answer(w, cancel)
			if ctx.Err() != nil {
				<-r.Context().Done()
			}
		}))
		if err := f.Upload(ctx, "a", bytes.NewReader(content)); err == nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		cancel()
		f.recorded(t, moved(true, content, c.outcome))
	}
}

type endless struct{}

func (endless) Read(b []byte) (int, error) { return len(b), nil }

// An answer in the middle of the file: a refusal is one, but nobody can have a whole file of which a part was sent. The
// caller learns of the refusal, not of a connection that broke.
func TestAnswerBeforeTheWholeFile(t *testing.T) {
	for status, want := range map[int]struct {
		err     error
		outcome Outcome
	}{http.StatusInsufficientStorage: {ErrFull, Refused}, http.StatusOK: {errAnswered, BrokenOff}} {
		f := &folder{}
		f.serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadFull(r.Body, make([]byte, 5))
			c := http.NewResponseController(w)
			_ = c.EnableFullDuplex()
			w.WriteHeader(status)
			_ = c.Flush()
			_, _ = io.Copy(io.Discard, r.Body)
		}))
		f.Max = 1 << 40
		for range 20 { // the client may stop sending before or after it has the answer
			f.ends = nil
			err := f.Upload(t.Context(), "a", endless{})
			if !errors.Is(err, want.err) || len(f.ends) != 1 || f.ends[0].Outcome != want.outcome || f.ends[0].Size < 5 {
				t.Errorf("%d: %v, %+v", status, err, f.ends)
			}
		}
	}
}

// Names lead to a file of the folder and nowhere else, and one that is there isn't replaced: a page may be reading it.
func TestNames(t *testing.T) {
	f := newFolder(t)
	outside := filepath.Join(t.TempDir(), "secret")
	if err := errors.Join(os.WriteFile(outside, []byte("secret"), 0o600), os.WriteFile(filepath.Join(f.dir, "there"), []byte("old"), 0o600),
		os.Symlink(outside, filepath.Join(f.dir, "link")), os.Mkdir(filepath.Join(f.dir, "folder"), 0o700),
		syscall.Mkfifo(filepath.Join(f.dir, "pipe"), 0o600)); err != nil {
		t.Fatal(err)
	}
	before := f.names(t)
	for _, name := range []string{"", ".", "..", "../secret", "a/b", "/etc/passwd", ".hidden", "a\x00", "a\nb", "a\xff", strings.Repeat("a", 256), "x.crdownload"} {
		if Allow(Dir + "/" + name) {
			t.Errorf("the browser may read %q", name)
		}
		if err := errors.Join(f.Upload(t.Context(), name, strings.NewReader("new"))); !errors.Is(err, ErrName) {
			t.Errorf("upload %q: %v", name, err)
		}
		if err := f.Download(t.Context(), name, io.Discard); !errors.Is(err, ErrName) {
			t.Errorf("download %q: %v", name, err)
		}
		if err := f.Delete(t.Context(), name); !errors.Is(err, ErrName) {
			t.Errorf("delete %q: %v", name, err)
		}
	}
	for _, path := range []string{"a", "transfer/a", "/etc/passwd", "/transfer", "/transfer/../etc/passwd", "/transfer//a", "/transferred/a", "/transfer/./a"} {
		if Allow(path) {
			t.Errorf("the browser may read %q", path)
		}
	}
	if !Allow(Dir + "/report (1).pdf") {
		t.Error("the browser may not read a file of the folder")
	}
	if err := f.Upload(t.Context(), "there", strings.NewReader("new")); !errors.Is(err, ErrExists) {
		t.Errorf("a file that is there: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, name := range []string{"missing", "link", "folder", "pipe"} {
		var got bytes.Buffer
		if err := f.Download(ctx, name, &got); !errors.Is(err, ErrNotFound) || got.Len() > 0 {
			t.Errorf("download %s: %v, %q", name, err, got.String())
		}
	}
	if b, err := os.ReadFile(filepath.Join(f.dir, "there")); string(b) != "old" || err != nil || !slices.Equal(f.names(t), before) {
		t.Errorf("%q, %v, %v", b, err, f.names(t))
	}
	if err := f.Upload(t.Context(), "there", strings.NewReader("")); !errors.Is(err, ErrExists) {
		t.Errorf("an empty file over one that is there: %v", err)
	}
	refused := moved(true, nil, Refused)
	f.recorded(t, refused, refused) // the two uploads under a name that is taken. Nothing of the others was moved
}

// The server runs next to the browser, so whoever broke into it answers. The host counts for itself.
func TestServerThatLies(t *testing.T) {
	big := bytes.Repeat([]byte("x"), most+1)
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		want error
		size int
	}{
		"says it is too large": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000000")
			_, _ = w.Write(big)
		}, ErrTooLarge, 0},
		"doesn't say it": {func(w http.ResponseWriter, _ *http.Request) {
			for b := range slices.Chunk(big, 1024) {
				_, _ = w.Write(b)
				w.(http.Flusher).Flush()
			}
		}, ErrTooLarge, -1},
		"sends less": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "10")
			_, _ = w.Write(big[:5])
		}, io.ErrUnexpectedEOF, 5},
		"redirects": {func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/b" {
				http.Redirect(w, r, "/b", http.StatusFound)
				return
			}
			_, _ = w.Write([]byte("another file"))
		}, nil, 0},
	} {
		f := &folder{}
		f.serve(t, c.h)
		var got bytes.Buffer
		err := f.Download(t.Context(), "a", &got)
		if err == nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if got.Len() > most || c.size >= 0 && got.Len() != c.size {
			t.Errorf("%s: %d bytes came through", name, got.Len())
		}
		if got.Len() == 0 {
			f.recorded(t)
		} else {
			f.recorded(t, moved(false, got.Bytes(), BrokenOff))
		}
	}
}

// A person who takes over doesn't wait for a transfer: once its context has ended, nothing more goes through.
func TestTransferIsCut(t *testing.T) {
	f := newFolder(t)
	ctx, cancel := context.WithCancel(t.Context())
	from, more := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- f.Upload(ctx, "a", from) }()
	if _, err := more.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) { // until it has arrived
		if names := f.names(t); len(names) == 1 {
			if i, err := os.Stat(filepath.Join(f.dir, names[0])); err == nil && i.Size() == 5 {
				break
			}
		}
		if time.Now().After(end) {
			t.Fatal("nothing arrives")
		}
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a cut upload succeeds")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the upload goes on")
	}
	f.recorded(t, moved(true, []byte("first"), BrokenOff))
	for end := time.Now().Add(5 * time.Second); len(f.names(t)) > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("left %v", f.names(t))
		}
	}
}
