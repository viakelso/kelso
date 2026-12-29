package fakes

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/clock"
)

// FileHost is a fake storage host for file downloads (docs/design/25-files.md). It serves stored
// objects at signed URLs on HostFiles and HostFilesStorage, and can make the first hop misbehave the ways the
// broker's redirect and transfer checks must catch:
//
//   - RedirectCrossHost: 302 to the object's signed URL on the other storage host (allowed when fenced);
//   - RedirectToAPI: 302 back to the API host (HostGitHubAPI), where a credential would be injected;
//   - RedirectDowngrade: 302 to the same object over http;
//   - RedirectCredential: 302 whose Location carries a credential (userinfo and an access_token query canary);
//   - RedirectLoop: 302 to itself, for the hop limit.
//
// Stall sends half the bytes and then holds the connection until the request ends; Truncate closes after that
// many bytes with the full Content-Length. Every request is recorded with its headers in Env.Requests (Headers
// filters them per host), for the canary tests: no Authorization, cookie or credential may reach a cred: none
// host. LookupHost answers the fakes' loopback address for a host and RebindTo's address from its second lookup on,
// to test that the broker pins the address it checked.
//
// Signed URLs carry signedCanary, the marker the conformance kit's FindSignedURL greps for: a signed URL must never
// reach op output, an error, a preview or a record.
type FileHost struct {
	clock *clock.Fake
	addr  string
	key   []byte

	mu      sync.Mutex
	objects map[string]*FileObject
	lookups map[string]int
	rebind  map[string]string
}

// Fake storage hosts. HostFiles is a service's own file host (a cred: inject host shares its registrable domain
// with a fence in tests that say so); HostFilesStorage is a separate storage host (cred: none).
const (
	HostFiles        = "files.fakes.test"
	HostFilesStorage = "storage.fakes.test"
)

func init() { Hosts = append(Hosts, HostFiles, HostFilesStorage) }

// SignedCanary marks every signed URL the fake hands out. connectors/conformance keeps its own copy for
// FindSignedURL (its signedURLCanary); a test there asserts the two are equal.
const SignedCanary = "kelso-signed-canary-7f3a"

const signedCanary = SignedCanary

// FileCredentialCanary is the credential RedirectCredential puts into a Location.
var FileCredentialCanary = canary.New("file-location")

// Redirect modes of an object's first hop.
type Redirect int

const (
	RedirectNone Redirect = iota
	RedirectCrossHost
	RedirectToAPI
	RedirectDowngrade
	RedirectCredential
	RedirectLoop
)

// FileObject is one stored file.
type FileObject struct {
	ID       string
	Name     string
	Type     string
	Data     []byte
	Host     string   // the host its signed URL is on; default HostFiles
	Redirect Redirect // how the first hop answers
	Stall    bool
	Truncate int // > 0: close after this many bytes
}

func newFileHost(clk *clock.Fake, addr string) *FileHost {
	return &FileHost{clock: clk, addr: addr, key: []byte(canary.New("file-sign")), objects: map[string]*FileObject{},
		lookups: map[string]int{}, rebind: map[string]string{}}
}

// Put stores an object and returns it; ID, Host and Type get defaults when empty.
func (f *FileHost) Put(o FileObject) *FileObject {
	f.mu.Lock()
	defer f.mu.Unlock()
	if o.ID == "" {
		o.ID = "obj" + strconv.Itoa(len(f.objects)+1)
	}
	if o.Host == "" {
		o.Host = HostFiles
	}
	if o.Type == "" {
		o.Type = "application/octet-stream"
	}
	p := &o
	f.objects[o.ID] = p
	return p
}

// SignedURL returns a URL for an object on its host, valid for ttl from the fake clock.
func (f *FileHost) SignedURL(id string, ttl time.Duration) string {
	f.mu.Lock()
	o, ok := f.objects[id]
	f.mu.Unlock()
	host := HostFiles
	if ok {
		host = o.Host
	}
	return f.signedOn("https", host, id, ttl)
}

func (f *FileHost) signedOn(scheme, host, id string, ttl time.Duration) string {
	exp := strconv.FormatInt(f.clock.Now().Add(ttl).Unix(), 10)
	q := url.Values{"exp": {exp}, "sig": {f.sign(host, id, exp)}}
	return scheme + "://" + host + "/obj/" + url.PathEscape(id) + "?" + q.Encode()
}

func (f *FileHost) sign(host, id, exp string) string {
	m := hmac.New(sha256.New, f.key)
	m.Write([]byte(host + "\x00" + id + "\x00" + exp))
	return signedCanary + "-" + hex.EncodeToString(m.Sum(nil))
}

// FileHeaders returns the headers of every request a host received, in order.
func (e *Env) FileHeaders(host string) []http.Header {
	var out []http.Header
	for _, r := range e.Requests(host) {
		out = append(out, r.Header)
	}
	return out
}

// RebindTo makes LookupHost answer addr for host from its second lookup on.
func (f *FileHost) RebindTo(host, addr string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rebind[strings.ToLower(host)] = addr
}

// LookupHost resolves a fake host: the fakes' loopback IP, or the RebindTo address from the second lookup on.
func (f *FileHost) LookupHost(_ context.Context, host string) ([]string, error) {
	host = strings.ToLower(host)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups[host]++
	if a, ok := f.rebind[host]; ok && f.lookups[host] > 1 {
		return []string{a}, nil
	}
	ip, _, err := net.SplitHostPort(f.addr)
	if err != nil {
		return nil, err
	}
	return []string{ip}, nil
}

// Lookups is how many times LookupHost resolved host.
func (f *FileHost) Lookups(host string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lookups[strings.ToLower(host)]
}

var errBadSignature = errors.New("fakes: bad signature")

func (f *FileHost) object(r *http.Request, host string) (*FileObject, error) {
	id, ok := strings.CutPrefix(r.URL.Path, "/obj/")
	if !ok || id == "" {
		return nil, errBadSignature
	}
	q := r.URL.Query()
	exp, sig := q.Get("exp"), q.Get("sig")
	want := f.sign(host, id, exp)
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return nil, errBadSignature
	}
	if e, err := strconv.ParseInt(exp, 10, 64); err != nil || f.clock.Now().Unix() > e {
		return nil, errBadSignature
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.objects[id]
	if !ok || o.Host != host && o.Redirect != RedirectCrossHost && o.Redirect != RedirectCredential {
		return nil, errBadSignature
	}
	return o, nil
}

func (f *FileHost) handler(host string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		o, err := f.object(r, host)
		if err != nil {
			http.Error(w, "SignatureDoesNotMatch", http.StatusForbidden)
			return
		}
		// The first hop of a misbehaving object is its own host; a cross-host object's second hop is on the other.
		if host == o.Host {
			if loc, ok := f.redirect(o); ok {
				w.Header().Set("Location", loc)
				w.WriteHeader(http.StatusFound)
				return
			}
		}
		f.serve(w, r, o)
	})
}

func (f *FileHost) redirect(o *FileObject) (string, bool) {
	switch o.Redirect {
	case RedirectCrossHost:
		other := HostFilesStorage
		if o.Host == HostFilesStorage {
			other = HostFiles
		}
		return f.signedOn("https", other, o.ID, time.Minute), true
	case RedirectToAPI:
		return "https://" + HostGitHubAPI + "/user", true
	case RedirectDowngrade:
		return f.signedOn("http", o.Host, o.ID, time.Minute), true
	case RedirectCredential:
		u, _ := url.Parse(f.signedOn("https", HostFilesStorage, o.ID, time.Minute))
		u.User = url.UserPassword("x", FileCredentialCanary)
		q := u.Query()
		q.Set("access_token", FileCredentialCanary)
		u.RawQuery = q.Encode()
		return u.String(), true
	case RedirectLoop:
		return f.signedOn("https", o.Host, o.ID, time.Minute), true
	}
	return "", false
}

func (f *FileHost) serve(w http.ResponseWriter, r *http.Request, o *FileObject) {
	h := w.Header()
	h.Set("Content-Type", o.Type)
	h.Set("Content-Length", strconv.Itoa(len(o.Data)))
	if o.Name != "" {
		h.Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(o.Name))
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	data := o.Data
	switch {
	case o.Stall:
		_, _ = w.Write(data[:len(data)/2])
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		<-r.Context().Done()
		return
	case o.Truncate > 0 && o.Truncate < len(data):
		_, _ = w.Write(data[:o.Truncate])
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		panic(http.ErrAbortHandler) //nolint:forbidigo // net/http aborts the stream on this sentinel; fakes only
	}
	_, _ = w.Write(data)
}
