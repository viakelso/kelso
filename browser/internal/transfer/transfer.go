// Package transfer moves files between an agent and the folder that its browser saves to and uploads from (38 Files).
//
// The folder is in the browser's container. Handler is served there, as the browser's user, and Folder is kelso-browserd's
// side. So the host never opens a path that somebody in the container can change, and believes nothing the server says:
// it counts, limits and hashes what passes through itself.
package transfer

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// Dir is where the browser has the folder.
	Dir = "/transfer"
	// Address and Port are where Handler is served in the container.
	Address = "127.0.0.1:" + Port
	Port    = "9223"
)

var (
	// ErrName is a name that no file of the folder can have.
	ErrName = errors.New("transfer: not the name of a file")
	// ErrTooLarge is a file over the limit.
	ErrTooLarge = errors.New("transfer: the file is too large")
	// ErrExists is an upload under a name that is taken.
	ErrExists = errors.New("transfer: there is a file with this name")
	// ErrNotFound is a file that isn't there, or isn't a plain file.
	ErrNotFound = errors.New("transfer: no such file")
	// ErrFull says that the folder has no room for the file.
	ErrFull = errors.New("transfer: the folder is full")
)

// partial is how Chromium names a file that it is still saving.
const partial = ".crdownload"

// valid reports whether name can be a file of the folder: one step, and nothing hidden, because uploads that aren't
// complete are.
func valid(name string) bool {
	return name != "" && len(name) <= 255 && utf8.ValidString(name) && name[0] != '.' && !strings.HasSuffix(name, partial) &&
		!strings.ContainsFunc(name, func(r rune) bool { return r == '/' || unicode.IsControl(r) })
}

// Allow is cdp.Filter's File: only a file directly in the folder, by its full path. It judges the path alone. A link in the
// folder could lead elsewhere, but only somebody who already reads all of the container can make one.
func Allow(path string) bool {
	name, ok := strings.CutPrefix(path, Dir+"/")
	return ok && valid(name)
}

// Moved is what is recorded about a transfer. Not the name, which can be content.
type Moved struct {
	Upload bool
	// Size and SHA256 are of what was moved, also when the transfer broke off.
	Size      int64
	SHA256    [sha256.Size]byte
	BrokenOff bool
}

// Folder is the folder of one session.
type Folder struct {
	// Dial connects to the server in the container.
	Dial func(ctx context.Context) (net.Conn, error)
	// Max is the largest file, in bytes.
	Max int64
	// Record is called once for every transfer that moved something or succeeds. If it fails, so does the transfer.
	Record func(Moved) error
}

// Upload puts a file into the folder. The page can't see it before it is complete and recorded.
//
// When ctx ends, nothing more is moved and Upload returns. It may leave a read of from behind, which the caller ends.
func (f *Folder) Upload(ctx context.Context, name string, from io.Reader) error {
	if !valid(name) {
		return ErrName
	}
	body, to := io.Pipe()
	wanted := &wanted{PipeReader: body, asked: make(chan struct{})}
	answered := make(chan error, 1)
	go func() {
		err := f.ask(ctx, http.MethodPut, name, wanted, nil)
		_ = body.CloseWithError(errAnswered) // it may have answered without reading all
		answered <- err
	}()
	select {
	case err := <-answered: // it doesn't take the file, so nothing of it was moved
		if err == nil {
			err = errAnswered
		}
		return err
	case <-wanted.asked:
	}
	err := f.move(ctx, true, to, from)
	_ = to.CloseWithError(err) // nil is the end of the file. Any other end makes the server forget it
	if said := <-answered; err == nil || errors.Is(err, errAnswered) {
		return errors.Join(said, err)
	}
	return err
}

var errAnswered = errors.New("transfer: the folder answered before it had the file")

// wanted is the content of a request, and tells when somebody begins to read it.
type wanted struct {
	*io.PipeReader
	once  sync.Once
	asked chan struct{}
}

func (w *wanted) Read(b []byte) (int, error) {
	w.once.Do(func() { close(w.asked) })
	return w.PipeReader.Read(b)
}

// Download copies a file of the folder to to. After an error, what to has got isn't the whole file.
//
// When ctx ends, nothing more is read. A write to to that hangs then has to be ended by the caller.
func (f *Folder) Download(ctx context.Context, name string, to io.Writer) error {
	if !valid(name) {
		return ErrName
	}
	return f.ask(ctx, http.MethodGet, name, nil, func(r *http.Response) error {
		if r.ContentLength > f.Max {
			return ErrTooLarge
		}
		return f.move(ctx, false, to, r.Body)
	})
}

// Delete removes a file, to make room: the folder has a fixed size.
func (f *Folder) Delete(ctx context.Context, name string) error {
	if !valid(name) {
		return ErrName
	}
	return f.ask(ctx, http.MethodDelete, name, nil, nil)
}

func (f *Folder) ask(ctx context.Context, method, name string, body io.Reader, got func(*http.Response) error) error {
	r, err := http.NewRequestWithContext(ctx, method, "http://files/"+url.PathEscape(name), body)
	if err != nil {
		return err
	}
	if body != nil {
		r.Header.Set("Expect", "100-continue") // a refused file isn't sent
	}
	c := http.Client{
		Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8 << 10,
			ExpectContinueTimeout: 10 * time.Second,
			DialContext:           func(ctx context.Context, _, _ string) (net.Conn, error) { return f.Dial(ctx) }},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := c.Do(r)
	if err != nil {
		// The error of the client has the address in it, and so the name.
		if u := (*url.Error)(nil); errors.As(err, &u) {
			err = u.Err
		}
		return fmt.Errorf("transfer: %w", err)
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
		if got != nil {
			return got(res)
		}
		return nil
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusConflict:
		return ErrExists
	case http.StatusInsufficientStorage:
		return ErrFull
	}
	return fmt.Errorf("transfer: the folder answered %d", res.StatusCode)
}

// copying is a transfer under way.
type copying struct {
	mu    sync.Mutex
	size  int64
	hash  hash.Hash
	ended bool
}

// move copies from from to to, up to the limit, and records it.
func (f *Folder) move(ctx context.Context, upload bool, to io.Writer, from io.Reader) error {
	c := &copying{hash: sha256.New()}
	done := make(chan error, 1)
	go func() { done <- c.run(to, from, f.Max) }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		if w, ok := to.(*io.PipeWriter); ok {
			_ = w.CloseWithError(ctx.Err()) // ends a write that holds the lock
		}
	}
	c.mu.Lock()
	c.ended = true
	c.mu.Unlock()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil && c.size == 0 {
		return err
	}
	m := Moved{Upload: upload, Size: c.size, BrokenOff: err != nil}
	c.hash.Sum(m.SHA256[:0])
	return errors.Join(err, f.Record(m))
}

func (c *copying) run(to io.Writer, from io.Reader, limit int64) error {
	buf := make([]byte, 32<<10)
	for {
		n, err := from.Read(buf)
		if n > 0 {
			if err := c.pass(to, buf[:n], limit); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (c *copying) pass(to io.Writer, b []byte, limit int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return context.Canceled
	}
	if c.size+int64(len(b)) > limit {
		return ErrTooLarge
	}
	n, err := to.Write(b)
	c.size += int64(n)
	c.hash.Write(b[:n])
	return err
}
