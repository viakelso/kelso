// Package catalogcache keeps the catalog a profile sees, by its ETag, and lists the profile's visible connections
// for account references (it implements resolve.ConnectionSource; 24 Discovery and How an account is named).
//
// The cache files (catalog-cache*.json, mode 0600, in the profile directory, one per view) hold what GET /v1/catalog
// returned for one view: op ids, schemas and outcome previews, never service content. A request sends the cached ETag as
// If-None-Match; a 304 reuses the cached catalog. A gateway that sends no ETag gets a fresh catalog on every run (the
// file is then only written, never trusted). Connections are fetched live and never cached.
package catalogcache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"viakelso.com/kelso/cli/internal/resolve"
	"viakelso.com/kelso/sdk/go/api"
)

// FileName is the cache file in the profile directory for the catalog without a view; each view has its own file
// (fileName), so a folder with a narrower view never reads a wider view's catalog, and folders don't evict each
// other's.
const FileName = "catalog-cache.json"

// fileName is the cache file of a view: FileName without one, catalog-cache-<digest of the view>.json with one.
func fileName(view string) string {
	if view == "" {
		return FileName
	}
	sum := sha256.Sum256([]byte(view))
	return "catalog-cache-" + hex.EncodeToString(sum[:12]) + ".json"
}

// maxFile bounds the cache file.
const maxFile = 16 << 20

// Fetched is one catalog response.
type Fetched struct {
	Catalog     *api.Catalog // nil when NotModified
	ETag        string
	NotModified bool // 304 for the ETag sent
}

// Cache is the catalog of one profile and view for one run.
type Cache struct {
	// Dir is the profile directory; "" keeps nothing on disk.
	Dir string
	// View is the Kelso-View header value the catalog is fetched with ("" without a view): a cached catalog of
	// another view is not reused.
	View string
	// FetchCatalog asks the gateway for the catalog, with If-None-Match: etag when etag is set.
	FetchCatalog func(ctx context.Context, etag string) (Fetched, error)
	// FetchConnections lists the connections the token can see (GET /v1/connections), for labels and identities.
	// Optional: when nil or failing, the catalog's connections alone are listed.
	FetchConnections func(ctx context.Context) ([]api.Connection, error)

	mu    sync.Mutex
	cat   *api.Catalog
	conns []resolve.Connection
}

type file struct {
	View    string       `json:"view"`
	ETag    string       `json:"etag"`
	Catalog *api.Catalog `json:"catalog"`
}

// Catalog returns the catalog, from the gateway or, on a 304, from the cache file.
func (c *Cache) Catalog(ctx context.Context) (*api.Catalog, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cat != nil {
		return c.cat, nil
	}
	cached := c.load()
	etag := ""
	if cached != nil {
		etag = cached.ETag
	}
	f, err := c.FetchCatalog(ctx, etag)
	if err != nil {
		return nil, err
	}
	switch {
	case f.NotModified && cached != nil:
		c.cat = cached.Catalog
	case f.Catalog == nil:
		return nil, errors.New("catalogcache: the gateway answered without a catalog")
	default:
		c.cat = f.Catalog
		c.save(file{View: c.View, ETag: f.ETag, Catalog: f.Catalog})
	}
	return c.cat, nil
}

// Connections lists the connections the token can see: every connection of the catalog's ops (the op id's first
// segment is its service), with labels, identities, scope and status from GET /v1/connections, and the listed
// connections no op of the catalog names. Sorted by service, then id.
func (c *Cache) Connections(ctx context.Context) ([]resolve.Connection, error) {
	cat, err := c.Catalog(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conns != nil {
		return c.conns, nil
	}
	byID := map[string]*resolve.Connection{}
	for _, op := range cat.Ops {
		service, _, _ := strings.Cut(op.Id, ".")
		for _, oc := range op.Connections {
			if byID[oc.Connection] != nil {
				continue
			}
			rc := &resolve.Connection{ID: oc.Connection, Service: service}
			if oc.Label != nil {
				rc.Label = *oc.Label
			}
			byID[oc.Connection] = rc
		}
	}
	if c.FetchConnections != nil {
		if list, err := c.FetchConnections(ctx); err == nil {
			for _, lc := range list {
				rc := byID[lc.Id]
				if rc == nil {
					rc = &resolve.Connection{ID: lc.Id, Service: lc.Connector}
					byID[lc.Id] = rc
				}
				if lc.Label != "" {
					rc.Label = lc.Label
				}
				if lc.AccountLabel != nil {
					rc.Identity = *lc.AccountLabel
					if lc.AccountContext != nil && *lc.AccountContext != "" {
						rc.Identity += ", " + *lc.AccountContext // as the gateway shows it: "alex, Acme"
					}
				}
				if lc.AccountKind != nil {
					rc.Kind = string(*lc.AccountKind)
				}
				rc.Scope, rc.Status = string(lc.Scope), string(lc.Status)
			}
		}
	}
	out := make([]resolve.Connection, 0, len(byID))
	for _, rc := range byID {
		out = append(out, *rc)
	}
	slices.SortFunc(out, func(a, b resolve.Connection) int {
		if a.Service != b.Service {
			return strings.Compare(a.Service, b.Service)
		}
		return strings.Compare(a.ID, b.ID)
	})
	c.conns = out
	return out, nil
}

// load reads the cache file for this view; nil when there is none, it is for another view, or it can't be read.
func (c *Cache) load() *file {
	if c.Dir == "" {
		return nil
	}
	fh, err := os.Open(filepath.Join(c.Dir, fileName(c.View)))
	if err != nil {
		return nil
	}
	defer fh.Close()
	if st, err := fh.Stat(); err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(fh, maxFile+1))
	if err != nil || len(b) > maxFile {
		return nil
	}
	var f file
	if json.Unmarshal(b, &f) != nil || f.Catalog == nil || f.ETag == "" || f.View != c.View {
		return nil
	}
	return &f
}

// save writes the cache file (0600, by a rename). Failures are ignored: the cache only saves a transfer.
func (c *Cache) save(f file) {
	if c.Dir == "" || f.ETag == "" {
		return
	}
	if st, err := os.Stat(c.Dir); err != nil || !st.IsDir() {
		return
	}
	b, err := json.Marshal(f)
	if err != nil || len(b) > maxFile {
		return
	}
	tmp, err := os.CreateTemp(c.Dir, ".catalog-*.tmp")
	if err != nil {
		return
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }() // gone after the rename
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return
	}
	if tmp.Close() != nil {
		return
	}
	_ = os.Rename(name, filepath.Join(c.Dir, fileName(c.View)))
}

// Static returns a cache over a fixed catalog and connection list (tests, and the agent catalog golden).
func Static(cat *api.Catalog, conns []api.Connection) *Cache {
	return &Cache{
		FetchCatalog: func(context.Context, string) (Fetched, error) { return Fetched{Catalog: cat}, nil },
		FetchConnections: func(context.Context) ([]api.Connection, error) {
			return conns, nil
		},
	}
}

var _ resolve.ConnectionSource = (*Cache)(nil)
