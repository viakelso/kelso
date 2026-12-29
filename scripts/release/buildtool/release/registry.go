package release

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// BaseRef is a base image reference pinned by digest: registry/repository[:tag]@sha256:<hex>.
type BaseRef struct {
	Registry   string // host[:port]
	Repository string
	Tag        string // informative only; the digest decides
	Digest     string
}

var (
	reRegistry = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]{1,5})?$`)
	reRepoPath = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$`)
	reTag      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
)

// ParseBaseRef parses a base reference. It must name a registry host and be pinned by digest.
func ParseBaseRef(s string) (BaseRef, error) {
	name, dig, ok := strings.Cut(s, "@")
	if !ok || !validDigest(dig) {
		return BaseRef{}, fmt.Errorf("base image %q is not pinned by digest", s)
	}
	host, repo, ok := strings.Cut(name, "/")
	if !ok || !reRegistry.MatchString(host) || !strings.ContainsAny(host, ".:") && host != "localhost" {
		return BaseRef{}, fmt.Errorf("base image %q names no registry", s)
	}
	tag := ""
	if i := strings.LastIndex(repo, ":"); i >= 0 {
		repo, tag = repo[:i], repo[i+1:]
		if !reTag.MatchString(tag) {
			return BaseRef{}, fmt.Errorf("base image %q has an invalid tag", s)
		}
	}
	if len(repo) > 255 || !reRepoPath.MatchString(repo) {
		return BaseRef{}, fmt.Errorf("base image %q has an invalid repository", s)
	}
	return BaseRef{Registry: host, Repository: repo, Tag: tag, Digest: dig}, nil
}

// String is the reference as given.
func (r BaseRef) String() string {
	s := r.Registry + "/" + r.Repository
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	return s + "@" + r.Digest
}

// Cache is a directory of blobs by digest (blobs/sha256/<hex>), as in an OCI image layout. Reads check every blob
// against its digest, so a changed cache is an error, never a different image.
type Cache struct{ Dir string }

func (c Cache) path(digest string) string {
	return filepath.Join(c.Dir, "blobs", "sha256", strings.TrimPrefix(digest, "sha256:"))
}

// Get returns the blob with digest d, checked, or an error wrapping os.ErrNotExist when it isn't cached.
func (c Cache) Get(d string, limit int64) ([]byte, error) {
	if !validDigest(d) {
		return nil, fmt.Errorf("cache: invalid digest %q", d)
	}
	f, err := os.Open(c.path(d))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("cache: blob %s is too large", d)
	}
	if DigestOf(data) != d {
		return nil, fmt.Errorf("cache: blob %s does not match its digest (remove %s to fetch it again)", d, c.path(d))
	}
	return data, nil
}

// Put stores data under its digest d (checked), atomically.
func (c Cache) Put(d string, data []byte) error {
	if DigestOf(data) != d {
		return fmt.Errorf("cache: blob does not match digest %s", d)
	}
	p := c.path(d)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// Fetcher fetches a base image by digest from a registry (the OCI distribution API, anonymous pulls with the
// bearer-token flow) into a Cache. Blobs already cached are not fetched again, so a warm cache builds offline.
type Fetcher struct {
	Client *http.Client
	Cache  Cache
	// PlainHTTP allows http:// for a loopback registry (tests); any other registry is fetched over https.
	PlainHTTP bool
}

var manifestAccept = strings.Join([]string{MediaOCIIndex, MediaDockerList, MediaOCIManifest, MediaDockerManifest}, ", ")

// Fetch fetches ref's index and, for each wanted platform (os/arch), its manifest, config and layers, into the
// cache, and returns the base image read back from the cache.
func (f *Fetcher) Fetch(ctx context.Context, ref BaseRef, platforms []string) (*BaseImage, error) {
	s := &session{f: f, ref: ref}
	idxBytes, err := s.blob(ctx, ref.Digest, true, maxJSONBlob)
	if err != nil {
		return nil, err
	}
	idx, err := parseIndex(idxBytes)
	if err != nil {
		return nil, err
	}
	for _, p := range platforms {
		d, err := pickPlatform(idx, p)
		if err != nil {
			return nil, err
		}
		mb, err := s.blob(ctx, d.Digest, true, maxJSONBlob)
		if err != nil {
			return nil, err
		}
		var m ImageManifest
		if err := strictJSON(mb, &m); err != nil {
			return nil, fmt.Errorf("base %s manifest: %w", p, err)
		}
		if len(m.Layers) > maxLayers {
			return nil, fmt.Errorf("base %s: too many layers", p)
		}
		if _, err := s.blob(ctx, m.Config.Digest, false, maxJSONBlob); err != nil {
			return nil, err
		}
		for _, l := range m.Layers {
			if _, err := s.blob(ctx, l.Digest, false, maxLayerBlob); err != nil {
				return nil, err
			}
		}
	}
	return LoadBase(f.Cache, ref, platforms)
}

// LoadBase reads base image ref from the cache only, for the given platforms, checking every blob.
func LoadBase(c Cache, ref BaseRef, platforms []string) (*BaseImage, error) {
	b := &BaseImage{Ref: ref.String(), Digest: ref.Digest, Platforms: map[string]Descriptor{}, Blobs: Blobs{}}
	idxBytes, err := c.Get(ref.Digest, maxJSONBlob)
	if err != nil {
		return nil, fmt.Errorf("base image %s is not cached: %w", ref, err)
	}
	b.Blobs[ref.Digest] = idxBytes
	idx, err := parseIndex(idxBytes)
	if err != nil {
		return nil, err
	}
	for _, p := range platforms {
		d, err := pickPlatform(idx, p)
		if err != nil {
			return nil, err
		}
		mb, err := c.Get(d.Digest, maxJSONBlob)
		if err != nil {
			return nil, fmt.Errorf("base %s manifest: %w", p, err)
		}
		var m ImageManifest
		if err := strictJSON(mb, &m); err != nil {
			return nil, fmt.Errorf("base %s manifest: %w", p, err)
		}
		switch m.MediaType {
		case MediaOCIManifest, MediaDockerManifest, "":
		default:
			return nil, fmt.Errorf("base %s: unexpected manifest media type %q", p, m.MediaType)
		}
		if int64(len(mb)) != d.Size {
			return nil, fmt.Errorf("base %s: manifest size differs from the index", p)
		}
		b.Blobs[d.Digest] = mb
		get := func(x Descriptor, limit int64) error {
			data, err := c.Get(x.Digest, limit)
			if err != nil {
				return fmt.Errorf("base %s: %w", p, err)
			}
			if int64(len(data)) != x.Size {
				return fmt.Errorf("base %s: blob %s size differs from its descriptor", p, x.Digest)
			}
			b.Blobs[x.Digest] = data
			return nil
		}
		if err := get(m.Config, maxJSONBlob); err != nil {
			return nil, err
		}
		for _, l := range m.Layers {
			if err := get(l, maxLayerBlob); err != nil {
				return nil, err
			}
		}
		b.Platforms[p] = d
	}
	return b, nil
}

func parseIndex(data []byte) (*Index, error) {
	var idx Index
	if err := strictJSON(data, &idx); err != nil {
		return nil, fmt.Errorf("base index: %w", err)
	}
	switch idx.MediaType {
	case MediaOCIIndex, MediaDockerList, "":
	default:
		return nil, fmt.Errorf("base reference is not an image index (media type %q)", idx.MediaType)
	}
	if len(idx.Manifests) == 0 || len(idx.Manifests) > maxPlatforms {
		return nil, errors.New("base index has no or too many manifests")
	}
	return &idx, nil
}

// pickPlatform finds os/arch in the index; for arm64 a "v8" variant counts as none. Two matches are an error.
func pickPlatform(idx *Index, want string) (Descriptor, error) {
	goos, arch, ok := strings.Cut(want, "/")
	if !ok {
		return Descriptor{}, fmt.Errorf("invalid platform %q", want)
	}
	var found []Descriptor
	for _, d := range idx.Manifests {
		p := d.Platform
		if p == nil || p.OS != goos || p.Architecture != arch {
			continue
		}
		if p.Variant != "" && (arch != "arm64" || p.Variant != "v8") {
			continue
		}
		if !validDigest(d.Digest) {
			return Descriptor{}, fmt.Errorf("base index: invalid digest for %s", want)
		}
		found = append(found, d)
	}
	switch len(found) {
	case 0:
		return Descriptor{}, fmt.Errorf("the base image has no %s", want)
	case 1:
		return found[0], nil
	}
	return Descriptor{}, fmt.Errorf("the base image has %d manifests for %s", len(found), want)
}

type session struct {
	f     *Fetcher
	ref   BaseRef
	token string
}

// blob returns the content with digest d from the cache, or fetches it (a manifest when isManifest) and caches it.
func (s *session) blob(ctx context.Context, d string, isManifest bool, limit int64) ([]byte, error) {
	if data, err := s.f.Cache.Get(d, limit); err == nil {
		return data, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	kind := "blobs"
	if isManifest {
		kind = "manifests"
	}
	data, err := s.get(ctx, kind, d, limit)
	if err != nil {
		return nil, err
	}
	if DigestOf(data) != d {
		return nil, fmt.Errorf("registry: %s %s does not match its digest", kind, d)
	}
	if err := s.f.Cache.Put(d, data); err != nil {
		return nil, err
	}
	return data, nil
}

func (s *session) baseURL() (string, error) {
	scheme := "https"
	if s.f.PlainHTTP {
		host, _, err := net.SplitHostPort(s.ref.Registry)
		if err != nil {
			host = s.ref.Registry
		}
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", fmt.Errorf("registry: plain http only for a loopback registry, not %s", s.ref.Registry)
		}
		scheme = "http"
	}
	return scheme + "://" + s.ref.Registry + "/v2/" + s.ref.Repository + "/", nil
}

func (s *session) get(ctx context.Context, kind, d string, limit int64) ([]byte, error) {
	base, err := s.baseURL()
	if err != nil {
		return nil, err
	}
	u := base + kind + "/" + d
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		if kind == "manifests" {
			req.Header.Set("Accept", manifestAccept)
		}
		if s.token != "" {
			req.Header.Set("Authorization", "Bearer "+s.token)
		}
		resp, err := s.f.client().Do(req)
		if err != nil {
			return nil, fmt.Errorf("registry: %s %s: %w", kind, d, err)
		}
		if resp.StatusCode == http.StatusUnauthorized && s.token == "" && attempt == 0 {
			challenge := resp.Header.Get("Www-Authenticate")
			drain(resp.Body)
			if err := s.authenticate(ctx, challenge); err != nil {
				return nil, err
			}
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("registry: %s %s: HTTP %d", kind, d, resp.StatusCode)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return nil, fmt.Errorf("registry: %s %s: %w", kind, d, err)
		}
		if int64(len(data)) > limit {
			return nil, fmt.Errorf("registry: %s %s is too large", kind, d)
		}
		return data, nil
	}
	return nil, fmt.Errorf("registry: %s %s: not authorised", kind, d)
}

func drain(r io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(r, 64<<10))
	_ = r.Close()
}

// authenticate follows a Bearer challenge for an anonymous pull token. The token is kept in memory only and never
// printed.
func (s *session) authenticate(ctx context.Context, challenge string) error {
	params, ok := parseBearer(challenge)
	if !ok || params["realm"] == "" {
		return errors.New("registry: unauthorised and no bearer challenge to follow")
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Host == "" || (realm.Scheme != "https" && (!s.f.PlainHTTP || realm.Scheme != "http")) {
		return errors.New("registry: the token realm is not an https URL")
	}
	q := realm.Query()
	if params["service"] != "" {
		q.Set("service", params["service"])
	}
	q.Set("scope", "repository:"+s.ref.Repository+":pull")
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return err
	}
	resp, err := s.f.client().Do(req)
	if err != nil {
		return fmt.Errorf("registry: token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("registry: token: HTTP %d", resp.StatusCode)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return errors.New("registry: token: malformed response")
	}
	s.token = tok.Token
	if s.token == "" {
		s.token = tok.AccessToken
	}
	if s.token == "" || strings.ContainsAny(s.token, "\r\n") {
		return errors.New("registry: token: none given")
	}
	return nil
}

// parseBearer parses `Bearer k="v",k2="v2"`. Values may not contain quotes.
func parseBearer(h string) (map[string]string, bool) {
	rest, ok := strings.CutPrefix(h, "Bearer ")
	if !ok {
		return nil, false
	}
	out := map[string]string{}
	for rest = strings.TrimSpace(rest); rest != ""; {
		k, after, ok := strings.Cut(rest, "=")
		if !ok {
			return nil, false
		}
		k = strings.TrimSpace(k)
		if !strings.HasPrefix(after, `"`) {
			return nil, false
		}
		v, tail, ok := strings.Cut(after[1:], `"`)
		if !ok {
			return nil, false
		}
		out[strings.ToLower(k)] = v
		rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(tail), ","))
	}
	return out, true
}

func (f *Fetcher) client() *http.Client {
	if f.Client != nil {
		return f.Client
	}
	return http.DefaultClient
}
