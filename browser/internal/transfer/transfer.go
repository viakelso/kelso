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

// Outcome is how a transfer ended.
type Outcome string

const (
	// Complete is a download that was passed on whole, or an upload that the folder says it has whole.
	Complete Outcome = "complete"
	// Refused is an upload that the folder didn't take.
	Refused Outcome = "refused"
	// BrokenOff is a transfer of which only a part was moved, or nothing.
	BrokenOff Outcome = "broken_off"
	// Unknown is an upload that was sent whole and got no answer. The page may have the file.
	Unknown Outcome = "unknown"
)

// Moved is what is recorded at the end of a transfer. Not the name, which can be content.
type Moved struct {
	// Size and SHA256 are of what was moved, whatever the outcome.
	Size    int64
	SHA256  [sha256.Size]byte
	Outcome Outcome
}

// Folder is the folder of one session.
type Folder struct {
	// Dial connects to the server in the container.
	Dial func(ctx context.Context) (net.Conn, error)
	// Max is the largest file, in bytes.
	Max int64
	// Start records that a transfer begins, before the container hears of an upload and before anybody gets a byte of a
	// download. If it fails, nothing is moved. Otherwise end is called once, when the outcome is known. A transfer whose
	// end isn't recorded has an unknown outcome.
	Start func(upload bool) (end func(Moved) error, err error)
}

// Upload puts a file into the folder. A page can't see it before it is complete, unless the container was taken over:
// whoever did that reads what arrives as it arrives.
//
// When ctx ends, nothing more is moved and Upload returns. It may leave a read of from behind, which the caller ends.
func (f *Folder) Upload(ctx context.Context, name string, from io.Reader) error {
	if !valid(name) {
		return ErrName
	}
	end, err := f.Start(true)
	if err != nil {
		return err
	}
	c := &copying{hash: sha256.New()}
	outcome, err := f.upload(ctx, c, name, from)
	return errors.Join(err, end(c.moved(outcome)))
}

func (f *Folder) upload(ctx context.Context, c *copying, name string, from io.Reader) (Outcome, error) {
	body, to := io.Pipe()
	wanted := &wanted{PipeReader: body, asked: make(chan struct{})}
	answered := make(chan error, 1)
	go func() {
		err := f.ask(ctx, http.MethodPut, name, wanted, nil)
		_ = body.CloseWithError(errAnswered) // it may have answered without reading all
		answered <- err
	}()
	var said error
	err := errAnswered
	select {
	case said = <-answered: // before any of the file was sent
	case <-wanted.asked:
		err = c.move(ctx, to, from, f.Max)
		_ = to.CloseWithError(err) // nil is the end of the file. Any other end makes the server forget it
		said = <-answered
	}
	switch whole, early := err == nil, errors.Is(err, errAnswered); {
	case whole && said == nil:
		return Complete, nil
	case (whole || early) && refusal(said):
		return Refused, said
	case whole:
		return Unknown, said
	case early && said != nil:
		return BrokenOff, said
	}
	return BrokenOff, err
}

// refusal reports whether err is an answer after which the folder doesn't have the file.
func refusal(err error) bool {
	return errors.Is(err, ErrExists) || errors.Is(err, ErrFull) || errors.Is(err, ErrNotFound) || errors.Is(err, errBroken)
}

var errAnswered = errors.New("transfer: the folder answered before it had the file")

// wanted is the content of a request, and tells when somebody begins to read it.
type wanted struct {
	*io.PipeReader
	once  sync.Once
	asked chan struct{}
}

// Close is the client's, when it has an answer or no connection any more. That it does so must not look like another error.
func (w *wanted) Close() error { return w.CloseWithError(errAnswered) }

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
		end, err := f.Start(false)
		if err != nil {
			return err
		}
		c, outcome := &copying{hash: sha256.New()}, Complete
		if err = c.move(ctx, to, r.Body, f.Max); err != nil {
			outcome = BrokenOff
		}
		return errors.Join(err, end(c.moved(outcome)))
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
	case http.StatusBadRequest:
		return errBroken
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

// move copies from from to to, up to the limit. Once it returns, nothing more goes through.
func (c *copying) move(ctx context.Context, to io.Writer, from io.Reader, limit int64) error {
	done := make(chan error, 1)
	go func() { done <- c.run(to, from, limit) }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		if w, ok := to.(*io.PipeWriter); ok {
			_ = w.CloseWithError(ctx.Err()) // ends a write that holds the lock
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended = true
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// moved is what went through, after move or without one.
func (c *copying) moved(o Outcome) Moved {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := Moved{Size: c.size, Outcome: o}
	c.hash.Sum(m.SHA256[:0])
	return m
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
