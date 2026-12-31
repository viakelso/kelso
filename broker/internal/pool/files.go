package pool

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/poolwire"
)

// This file is a store's folder, stores/<workspace>: its identity, its enrolment, the gateway's binding, its certificate and
// state.db. The keys are the pool's.

const (
	storesDir     = "stores"
	identityFile  = "identity.json"
	enrolmentFile = "enrolment.json"
	bindingFile   = "binding.json"
	certFile      = "certificate.der"
	storeFile     = "state.db"
)

var (
	// errFiles is returned for a folder whose files are missing, damaged or another store's.
	errFiles = errors.New("pool: the store's files don't fit")
	// errDropped is returned for an enrolment that was being dropped when the pool ended. Now it is, and its place is free.
	errDropped = errors.New("pool: the enrolment was dropped")
	// errUsed is returned for a store that the register doesn't know as bound, and that may hold something all the same: the
	// register is from an older backup. The host decides.
	errUsed = fmt.Errorf("%w: the register is older than the store, which was used since (pool store adopt)", errFiles)
	// errBinding is returned for a binding that isn't this store's. Nothing was changed.
	errBinding = errors.New("pool: not a binding of this store")
)

// enrolmentNote is the enrolment beside the store, which tells whose folder it is when the register was lost.
type enrolmentNote struct {
	V         int    `json:"v"`
	Pool      string `json:"pool"`
	Workspace string `json:"workspace"`
	ID        string `json:"id"`
	App       string `json:"app,omitempty"`
	Broker    string `json:"broker"`
	KeySpace  string `json:"key_space"`
}

func (n enrolmentNote) entry() Entry {
	return Entry{V: 1, Workspace: n.Workspace, ID: n.ID, App: n.App, Ordinary: n.App == "", Broker: n.Broker, KeySpace: n.KeySpace}
}

// bindingNote is what the gateway fixed with its first binding.
type bindingNote struct {
	V           int    `json:"v"`
	Group       string `json:"group"`
	TrustBundle []byte `json:"trust_bundle"`
}

func (p *Pool) folder(workspace string) string {
	return filepath.Join(p.c.Dir, storesDir, workspace)
}

// prepare returns the files of an enrolled store. While the enrolment is new it makes what is missing: a crash may have come
// between any two of them.
func (p *Pool) prepare(t *member) (*files, error) {
	if t.files != nil {
		return t.files, nil
	}
	e, dir := p.read(t), p.folder(t.workspace)
	if e.State == Reserved {
		if err := makeFolder(dir); err != nil {
			return nil, err
		}
	}
	id, err := tunnel.LoadIdentity(filepath.Join(dir, identityFile))
	if errors.Is(err, fs.ErrNotExist) && e.State == Reserved && e.Broker == "" {
		id, err = newIdentity(filepath.Join(dir, identityFile))
	}
	if errors.Is(err, fs.ErrNotExist) && e.State == Reserved && e.Broker != "" {
		// The identity is on the disk before the register names it, so it went with drop, unless there is a store.
		if _, noStore := os.Lstat(filepath.Join(dir, storeFile)); errors.Is(noStore, fs.ErrNotExist) {
			if err := p.drop(t); err != nil {
				return nil, err
			}
			return nil, errDropped
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%w: identity: %w", errFiles, err)
	}
	if e.Broker == "" {
		if err := p.c.Register.SetBroker(t.workspace, id.BrokerID()); err != nil {
			return nil, err
		}
		p.set(t, func() { t.entry.Broker = id.BrokerID() })
		e = p.read(t)
	}
	if id.BrokerID() != e.Broker {
		return nil, fmt.Errorf("%w: another store's identity", errFiles)
	}
	want := enrolmentNote{V: 1, Pool: p.c.Identity.BrokerID(), Workspace: e.Workspace, ID: e.ID, App: e.App, Broker: e.Broker, KeySpace: e.KeySpace}
	var have enrolmentNote
	err = readJSON(filepath.Join(dir, enrolmentFile), &have)
	if errors.Is(err, fs.ErrNotExist) && e.State == Reserved {
		have = want
		err = writeJSON(filepath.Join(dir, enrolmentFile), want)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: enrolment: %w", errFiles, err)
	}
	if have != want {
		return nil, fmt.Errorf("%w: the folder is of another enrolment", errFiles)
	}
	f := &files{id: id}
	var b bindingNote
	switch err := readJSON(filepath.Join(dir, bindingFile), &b); {
	case errors.Is(err, fs.ErrNotExist) && e.State == Reserved:
	case err != nil:
		return nil, fmt.Errorf("%w: binding: %w", errFiles, err)
	default:
		der, err := os.ReadFile(filepath.Join(dir, certFile)) //nolint:gosec // G304: the pool's own folder
		if errors.Is(err, fs.ErrNotExist) && e.State == Reserved {
			break // the gateway binds it again
		}
		if err != nil {
			return nil, fmt.Errorf("%w: certificate: %w", errFiles, err)
		}
		if err := p.fill(f, dir, b, der); err != nil {
			return nil, fmt.Errorf("%w: %w", errFiles, err)
		}
	}
	t.files = f
	return f, nil
}

// unused returns nil if the store never held anything. The register alone can't tell: it may be older than the store. The keys are
// made when a store first catches up, so they tell it also when the store's file is lost. The store must not be open.
func (p *Pool) unused(workspace, space string) error {
	if p.hasKeys(keywrap.WorkspaceID(space)) {
		return errUsed
	}
	never, err := store.Unused(filepath.Join(p.folder(workspace), storeFile))
	if err != nil {
		return fmt.Errorf("%w: %w", errUsed, err)
	}
	if !never {
		return errUsed
	}
	return nil
}

// drop forgets an enrolment that holds nothing yet, and returns errUsed for one that may. The store's file goes first: while there
// is one, prepare takes a missing identity for a loss.
func (p *Pool) drop(t *member) error {
	p.halt(t)
	if err := p.unused(t.workspace, p.read(t).KeySpace); err != nil {
		return err
	}
	dir := p.folder(t.workspace)
	err := os.Remove(filepath.Join(dir, storeFile))
	if err == nil {
		err = syncDir(dir)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := removeFolder(dir); err != nil {
		return err
	}
	if err := p.c.Register.Drop(t.workspace); err != nil {
		return err
	}
	p.set(t, func() { t.entry = Entry{} })
	return nil
}

// fill checks a binding against the workspace and the store's identity.
func (p *Pool) fill(f *files, dir string, b bindingNote, der []byte) error {
	tb, err := tunnel.ReadTrustBundle(b.TrustBundle)
	if err != nil {
		return err
	}
	if tb.Wsp != filepath.Base(dir) {
		return errors.New("the trust bundle is another workspace's")
	}
	if b.Group == "" {
		return errors.New("no broker group")
	}
	certs, err := tunnel.NewCertificates(f.id, der, tb.BrokerCA, func(der []byte) error { return writeDurable(filepath.Join(dir, certFile), der) }, p.c.Now)
	if err != nil {
		return err
	}
	f.group, f.bundle, f.certs = b.Group, b.TrustBundle, certs
	return nil
}

// takeBinding checks and stores a binding, and makes the store with the first one. What the first one fixed stays.
func (p *Pool) takeBinding(t *member, m *brokerv1.StoreBinding) error {
	if !poolwire.ValidBinding(m.GetCertificate(), m.GetTrustBundle(), m.GetGroupConfig()) {
		return errBinding
	}
	f, err := p.prepare(t)
	if err != nil {
		return err
	}
	if p.read(t).State == Reserved && t.st == nil {
		if err := p.unused(t.workspace, p.read(t).KeySpace); err != nil {
			return err
		}
	}
	dir := p.folder(t.workspace)
	if _, err := f.id.TLSCertificate(m.GetCertificate()); err != nil {
		return fmt.Errorf("%w: %w", errBinding, err)
	}
	if f.certs != nil {
		if err := f.certs.Accept(m.GetCertificate()); err != nil && p.read(t).State == Bound {
			return fmt.Errorf("%w: %w", errBinding, err)
		}
	} else {
		b := bindingNote{V: 1, Group: tunnel.ReadGroup(m.GetGroupConfig()), TrustBundle: m.GetTrustBundle()}
		if err := errors.Join(p.fill(f, dir, b, m.GetCertificate()), p.namesGateway(b)); err != nil {
			t.files = nil
			return fmt.Errorf("%w: %w", errBinding, err)
		}
		if err := errors.Join(writeDurable(filepath.Join(dir, certFile), m.GetCertificate()), writeJSON(filepath.Join(dir, bindingFile), b)); err != nil {
			t.files = nil
			return err
		}
	}
	if p.read(t).State != Reserved {
		return nil
	}
	if err := p.open(p.lifetime(), t, true); err != nil {
		return err
	}
	if err := p.c.Register.Bind(t.workspace); err != nil {
		return err
	}
	p.set(t, func() { t.entry.State = Bound })
	return nil
}

// namesGateway checks that a new binding is of the gateway it came from. A stored one may name an identity that the gateway has
// left since.
func (p *Pool) namesGateway(b bindingNote) error {
	tb, err := tunnel.ReadTrustBundle(b.TrustBundle)
	if err != nil || !gatewayid.EqualGID(tb.GatewayIdentity, p.c.Gateway.Pinned()) && !gatewayid.EqualGID(tb.GatewayIdentity, p.c.Gateway.GID) {
		return errors.New("the trust bundle names another gateway")
	}
	return nil
}

func newIdentity(path string) (*tunnel.Identity, error) {
	id, err := tunnel.NewIdentity()
	if err != nil {
		return nil, err
	}
	tmp := path + ".new"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err := id.Save(tmp); err != nil {
		return nil, err
	}
	return id, errors.Join(os.Rename(tmp, path), syncDir(filepath.Dir(path)))
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the pool's own folder
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeDurable(path, append(b, '\n'))
}

// writeDurable replaces a file as a whole, and returns when it would survive a power cut.
func writeDurable(path string, b []byte) error {
	tmp := path + ".new"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // G304: the pool's own folder
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func makeFolder(dir string) error {
	parent := filepath.Dir(dir)
	for _, d := range []string{parent, dir} {
		if err := os.Mkdir(d, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return errors.Join(syncDir(parent), syncDir(filepath.Dir(parent)))
}

func removeFolder(dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	err := syncDir(filepath.Dir(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil // no store was ever made
	}
	return err
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: the pool's own folder
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
