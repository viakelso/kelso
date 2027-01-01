package config

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Bounds on the reads a profile remembers: the oldest go first.
const (
	maxReads   = 50
	maxReadAge = 30 * 24 * time.Hour
)

// ErrReadBusy says that another command goes on with the read now.
var ErrReadBusy = errors.New("config: the read is in use")

// Read is where a read of all pages of an op stands (kelso … --all), for kelso continue. It holds the caller's own
// arguments, a sealed cursor and what the pages said beside their items, no items.
type Read struct {
	ID string `json:"-"`
	// Op is "id@version": a cursor is bound to both.
	Op         string         `json:"op"`
	Connection string         `json:"connection,omitempty"`
	Input      map[string]any `json:"input"` // without the cursor
	Cursor     string         `json:"cursor,omitempty"`
	Fields     []string       `json:"fields,omitempty"`
	Approval   string         `json:"approval,omitempty"` // the approval the next page waits for
	// Said is what the pages so far said, for the report at the end: a page left something out for good, also when
	// another command reads the last one.
	Said Said `json:"said"`
}

// Said adds up what the pages of a read say beside their items.
type Said struct {
	Items      int      `json:"items"`
	Pages      int      `json:"pages"`
	Omitted    int      `json:"omitted,omitempty"`
	Incomplete []string `json:"incomplete,omitempty"`
	// Lists has the entries of the pages' other lists, each once, as JSON.
	Lists map[string][]string `json:"lists,omitempty"`
}

var readID = regexp.MustCompile(`^[a-z2-7]{8}$`)

// readFiles matches a read's file, its lock, and what Store.write calls the file while it writes it.
var readFiles = regexp.MustCompile(`^\.?read-([a-z2-7]{8})\.(?:json|lock)(?:\..+)?$`)

func readFile(id string) string { return "read-" + id + ".json" }
func readLock(id string) string { return "read-" + id + ".lock" }

// NewReadID returns an unused-looking short id.
func NewReadID() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return strings.ToLower(base32.StdEncoding.EncodeToString(b))
}

// LockRead keeps other commands from going on with the read until the returned function runs. Two of them would each
// give out a part of the items.
func (s Store) LockRead(ctx context.Context, id string) (func(), error) {
	if !readID.MatchString(id) {
		return nil, os.ErrNotExist
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	wait, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	unlock, err := lock(wait, s.path(readLock(id)))
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		return nil, ErrReadBusy
	}
	return unlock, err
}

// LoadRead reads a remembered read; os.ErrNotExist when there is none.
func (s Store) LoadRead(id string) (*Read, error) {
	if !readID.MatchString(id) {
		return nil, os.ErrNotExist
	}
	b, err := s.read(readFile(id))
	if err != nil {
		return nil, err
	}
	r := Read{ID: id}
	if err := json.Unmarshal(b, &r); err != nil || r.Op == "" {
		return nil, fmt.Errorf("config: %s is not a read", readFile(id))
	}
	return &r, nil
}

// SaveRead remembers r in place of what was there.
func (s Store) SaveRead(r *Read) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.write(readFile(r.ID), append(b, '\n'))
}

// RemoveRead forgets a read.
func (s Store) RemoveRead(id string) error {
	return errors.Join(s.Remove(readFile(id)), s.Remove(readLock(id)))
}

// SweepReads forgets the reads past the bounds, and what commands that were killed left behind: a file being written, which
// has the caller's arguments too, and a lock without a read.
func (s Store) SweepReads(now time.Time) {
	entries, _ := os.ReadDir(s.Dir)
	type old struct {
		id string
		at time.Time
	}
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name()] = true
	}
	var all []old
	for _, e := range entries {
		m := readFiles.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		fi, err := e.Info()
		switch id := m[1]; {
		case err != nil:
		case e.Name() == readFile(id):
			all = append(all, old{id, fi.ModTime()})
		case now.Sub(fi.ModTime()) <= maxReadAge:
		case strings.HasPrefix(e.Name(), ".") || e.Name() == readLock(id) && !names[readFile(id)]:
			_ = s.Remove(e.Name())
		}
	}
	slices.SortFunc(all, func(a, b old) int { return b.at.Compare(a.at) })
	for i, r := range all {
		if i >= maxReads || now.Sub(r.at) > maxReadAge {
			_ = s.RemoveRead(r.id)
		}
	}
}
