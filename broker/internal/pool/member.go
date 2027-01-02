package pool

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	bolterrors "go.etcd.io/bbolt/errors"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/poolwire"
)

// member is one workspace's store, from the wish for one to the note that it is removed.
type member struct {
	workspace string

	// Under Pool.mu.
	entry   Entry // zero until it has a place
	queue   []job
	running bool
	words   uint64 // the words that began in this connection
	caught  uint64 // the one that the store carried out
	permit  []byte
	ready   chan struct{} // closed while there is a permit
	note    string        // what keeps it from being used, for the host
	accept  bool          // the host decided to go on without the keys that are missing
	repin   bool          // the host has the store trust the grant keys that the next binding brings

	// The lane's alone.
	files       *files
	st          *store.Store
	runner      Runner
	end         context.CancelFunc // of runner's Run
	ended       chan struct{}
	endingTimer *time.Timer
	anew        bool // the host gave up what the store held, so its next binding makes it although there are keys (Reset)
}

func (t *member) ref() *brokerv1.StoreRef {
	return &brokerv1.StoreRef{EnrolmentId: t.entry.ID, Workspace: t.workspace, BrokerId: t.entry.Broker}
}

// forbid takes the permit away. Called with Pool.mu held.
func (t *member) forbid() {
	if t.permit != nil {
		t.permit, t.ready = nil, make(chan struct{})
	}
}

// read returns the enrolment, which the lane alone changes.
func (p *Pool) read(t *member) Entry {
	p.mu.Lock()
	defer p.mu.Unlock()
	return t.entry
}

func (p *Pool) set(t *member, fn func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fn()
}

// trouble writes down for the host what is wrong with a store, nil when nothing is any more.
func (p *Pool) trouble(t *member, err error) {
	note := ""
	if err != nil {
		note = err.Error()
	}
	p.mu.Lock()
	isNew := t.note != note
	t.note = note
	p.mu.Unlock()
	if isNew && err != nil {
		p.c.Log.Warn("pool: the store can't be used", "workspace", t.workspace, "err", err)
	}
}

// waitPermit is Opened.Permit.
func (p *Pool) waitPermit(ctx context.Context, t *member) ([]byte, error) {
	for {
		p.mu.Lock()
		permit, ready := t.permit, t.ready
		p.mu.Unlock()
		if permit != nil {
			return permit, nil
		}
		select {
		case <-ctx.Done():
			return nil, errPermitGone
		case <-ready:
		}
	}
}

// What follows runs in the store's lane.

// refusal is how the gateway hears of an error.
func refusal(err error) brokerv1.StoreRefusal_Code {
	switch {
	case errors.Is(err, ErrNotAllowed):
		return brokerv1.StoreRefusal_CODE_NOT_ALLOWED
	case errors.Is(err, ErrFull):
		return brokerv1.StoreRefusal_CODE_POOL_FULL
	case errors.Is(err, ErrConflict):
		return brokerv1.StoreRefusal_CODE_CONFLICT
	case errors.Is(err, ErrRemoved):
		return brokerv1.StoreRefusal_CODE_REMOVED
	case errors.Is(err, store.ErrKeyUnknown):
		return brokerv1.StoreRefusal_CODE_KEY_UNKNOWN
	case errors.Is(err, store.ErrCorrupt), errors.Is(err, store.ErrNoStore), errors.Is(err, store.ErrInsecureFile), errors.Is(err, errFiles):
		return brokerv1.StoreRefusal_CODE_DAMAGED
	}
	return brokerv1.StoreRefusal_CODE_UNAVAILABLE
}

// answerRefusal refuses a frame about a store. About a removed one there is only one thing to say.
func (p *Pool) answerRefusal(l *link, t *member, code brokerv1.StoreRefusal_Code) {
	e := p.read(t)
	if e.State >= Removing {
		p.answerRemoved(l, t)
		return
	}
	ref := &brokerv1.StoreRef{Workspace: t.workspace}
	if e.Broker != "" {
		ref = t.ref()
	}
	l.refuse(ref, code)
}

func (p *Pool) enrol(l *link, t *member, app, after string) {
	e := p.read(t)
	fail := func(err error) {
		p.trouble(t, err)
		l.refuse(&brokerv1.StoreRef{Workspace: t.workspace}, refusal(err))
	}
	switch {
	case e.State == Removing, e.State == Removed && e.ID != after:
		p.answerRemoved(l, t)
		return
	case e.State != 0 && (e.App != app || e.State != Removed && e.ID == after): // the gateway names a store as gone that is here
		l.refuse(&brokerv1.StoreRef{Workspace: t.workspace}, brokerv1.StoreRefusal_CODE_CONFLICT)
		return
	case e.State == Removed:
		if err := p.finishRemoval(t); err != nil { // a backup may have brought something of it back
			l.refuse(&brokerv1.StoreRef{Workspace: t.workspace}, brokerv1.StoreRefusal_CODE_UNAVAILABLE)
			return
		}
		fallthrough
	case e.State == 0:
		if _, err := os.Lstat(p.folder(t.workspace)); err == nil {
			fail(fmt.Errorf("%w: there is a folder for the workspace, but no enrolment (pool store adopt)", ErrConflict))
			return
		}
		if !poolwire.ValidAfter(after) { // it would be kept, at any size
			return
		}
		p.noteWish(l, t.workspace, wish{app, after})
		e, err := p.c.Register.Reserve(t.workspace, app, after)
		if !errors.Is(err, ErrNotAllowed) {
			p.forgetWish(t.workspace)
		}
		if err != nil {
			fail(err)
			return
		}
		p.set(t, func() { t.entry = e })
	}
	if err := p.offer(l, t); errors.Is(err, errDropped) {
		p.enrol(l, t, app, after) // anew, and a new enrolment is never found dropped
	} else if err != nil {
		fail(err)
	}
}

// offer proves the store's keys for this connection.
func (p *Pool) offer(l *link, t *member) error {
	f, err := p.prepare(t)
	if err != nil {
		return err
	}
	csr, err := f.id.CSR()
	if err != nil {
		return err
	}
	e := p.read(t)
	o := poolwire.Offer{Pool: p.c.Identity.BrokerID(), Epoch: l.epoch, Nonce: l.nonce, Enrolment: e.ID, Workspace: e.Workspace, Broker: e.Broker,
		App: e.App, Identity: f.id.Public(), Sealing: f.id.SealingPublic(), SealingSig: f.id.SealingSignature(), CSR: csr}
	l.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Offer{Offer: &brokerv1.StoreOffer{Store: t.ref(), App: e.App, IdentityPub: o.Identity,
		SealingPub: o.Sealing, SealingPubSig: o.SealingSig, Csr: csr, Signature: ed25519.Sign(f.id.Signing, poolwire.OfferMessage(o))}}})
	return nil
}

// bind takes the gateway's yes to an offer. The first one makes the store. A later one brings a new certificate.
func (p *Pool) bind(l *link, t *member, m *brokerv1.StoreBinding) {
	if e := p.read(t); e.State >= Removing {
		p.answerRemoved(l, t)
		return
	}
	again := p.read(t).State == Reserved
	p.set(t, func() { again = again || t.repin })
	if err := p.takeBinding(t, m); errors.Is(err, errBinding) {
		p.c.Log.Warn("pool: a binding that isn't this store's is ignored", "workspace", t.workspace, "err", err)
		return
	} else if err != nil {
		p.trouble(t, err)
		p.answerRefusal(l, t, refusal(err))
		return
	}
	if again {
		p.present(l, t)
	}
}

// open opens the store held, if it isn't open.
func (p *Pool) open(ctx context.Context, t *member, create bool) error {
	if t.st != nil {
		return nil
	}
	f, err := p.prepare(t)
	if err != nil {
		return err
	}
	if f.group == "" {
		return fmt.Errorf("%w: the store has no binding", errFiles)
	}
	path := filepath.Join(p.folder(t.workspace), storeFile)
	if !create { // the binding looked itself
		if _, err := store.Look(path); err != nil {
			return fmt.Errorf("%w: %w", errFiles, err)
		}
	}
	enrolment := p.c.Register.Enrolment(p.read(t))
	st, err := store.Open(ctx, store.Options{Path: path, KeyWrapper: p.keys, Workspace: t.workspace,
		BrokerGroup: f.group, Managed: true, Enrolment: &enrolment, Create: create})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrInvalid), // a store of something else, or no database
			errors.Is(err, bolterrors.ErrInvalid), errors.Is(err, bolterrors.ErrChecksum), errors.Is(err, bolterrors.ErrVersionMismatch):
			err = fmt.Errorf("%w: %w", errFiles, err)
		}
		return err
	}
	t.st = st
	return nil
}

// present says what there is for a workspace: that its store is removed, an offer that has no binding yet, or where it stands.
func (p *Pool) present(l *link, t *member) {
	if err := p.dropFormerKeys(t); err != nil {
		p.trouble(t, err)
	}
	switch e := p.read(t); e.State {
	case Removing, Removed:
		p.answerRemoved(l, t)
	case Reserved:
		if err := p.offer(l, t); err != nil && !errors.Is(err, errDropped) { // the gateway asks again if it wants a store
			p.trouble(t, err)
			p.answerRefusal(l, t, refusal(err))
		}
	case Bound:
		if err := p.standing(l, t); err != nil {
			p.broken(l, t, err)
		}
	}
}

func (p *Pool) standing(l *link, t *member) error {
	if err := p.open(l.ctx, t, false); err != nil {
		return err
	}
	var repin bool
	p.set(t, func() { repin = t.repin })
	if repin || t.files.certs.Expired() { // the pool's own connection is up already, and a repeated offer brings a new one
		if err := p.offer(l, t); err != nil {
			return err
		}
	}
	turn, ok := p.takeTurn(l.ctx)
	if !ok {
		return nil // the next connection asks again
	}
	defer turn.end()
	s, err := t.st.Standing()
	if err != nil {
		return err
	}
	turn.keep()
	list := toList(s)
	parts := list.Parts()
	frames := make([]*brokerv1.PoolFrame, len(parts))
	for i, rs := range parts {
		frames[i] = &brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Standing{Standing: &brokerv1.StoreStanding{Store: t.ref(), Highest: list.Highest,
			Retired: toWire(rs), Part: uint32(i), Parts: uint32(len(parts))}}} //nolint:gosec // G115: few parts
	}
	l.send(frames...)
	return nil
}

// broken refuses what an error kept from being done. A store that was in use and is held now stops.
func (p *Pool) broken(l *link, t *member, err error) {
	if t.st != nil && !t.st.Available() && t.runner != nil {
		p.halt(t)
	}
	p.trouble(t, err)
	p.answerRefusal(l, t, refusal(err))
}

func toList(s store.Standing) poolwire.List {
	l := poolwire.List{Highest: s.Highest, Retired: make([]poolwire.Retirement, 0, len(s.Retired))}
	for _, o := range s.Retired {
		l.Retired = append(l.Retired, poolwire.Retirement{Connection: o.Connection, Slot: o.Slot, UpTo: o.UpTo})
	}
	return l
}

// union is what the store would keep after the word.
func union(a, b poolwire.List) poolwire.List {
	out := poolwire.List{Highest: max(a.Highest, b.Highest), Retired: slices.Clone(a.Retired)}
	at := map[[2]string]int{}
	for i, r := range out.Retired {
		at[[2]string{r.Connection, r.Slot}] = i
	}
	for _, r := range b.Retired {
		if i, ok := at[[2]string{r.Connection, r.Slot}]; ok {
			out.Retired[i].UpTo = max(out.Retired[i].UpTo, r.UpTo)
		} else {
			out.Retired = append(out.Retired, r)
		}
	}
	return out
}

// word lets the store catch up with what the gateway knows.
func (p *Pool) word(l *link, t *member, n uint64, list poolwire.List, digest []byte) {
	switch e := p.read(t); {
	case e.State >= Removing:
		p.answerRemoved(l, t)
		return
	case e.State != Bound:
		return
	case e.Ordinary && len(list.Retired) > 0:
		p.answerRefusal(l, t, brokerv1.StoreRefusal_CODE_ORDINARY)
		return
	}
	if err := p.open(l.ctx, t, false); err != nil {
		p.broken(l, t, err)
		return
	}
	turn, ok := p.takeTurn(l.ctx)
	if !ok {
		return
	}
	defer turn.end()
	have, err := t.st.Standing()
	if err != nil {
		p.broken(l, t, err)
		return
	}
	if union(toList(have), list).Size() > poolwire.MaxList { // the list alone was checked before
		p.answerRefusal(l, t, brokerv1.StoreRefusal_CODE_TOO_MUCH)
		return
	}
	orders := make([]store.Order, 0, len(list.Retired))
	for _, r := range list.Retired {
		orders = append(orders, store.Order{Connection: r.Connection, Slot: r.Slot, UpTo: r.UpTo})
	}
	var accept bool
	p.set(t, func() { accept = t.accept })
	err = t.st.CatchUp(p.lifetime(), store.Standing{Highest: list.Highest, Retired: orders}, accept)
	if errors.Is(err, store.ErrInvalid) {
		p.answerRefusal(l, t, brokerv1.StoreRefusal_CODE_INVALID)
		return
	}
	if err == nil && t.runner == nil {
		err = p.wire(t)
	}
	if err == nil {
		err = t.runner.CaughtUp()
	}
	if err != nil {
		p.broken(l, t, err)
		return
	}
	p.set(t, func() {
		t.accept = false
		if p.link == l { // or n is the number of another connection's word
			t.caught = n
		}
	})
	p.trouble(t, nil)
	l.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_CaughtUp{CaughtUp: &brokerv1.StoreCaughtUp{Store: t.ref(), Digest: digest}}})
}

// wire makes the broker of a store that has caught up. It doesn't connect yet.
func (p *Pool) wire(t *member) error {
	f := t.files
	r, err := p.c.Open(p.lifetime(), &Opened{Workspace: t.workspace, Dir: p.folder(t.workspace), Group: f.group, TrustBundle: f.bundle, Identity: f.id,
		Certificates: f.certs, Store: t.st, Repin: f.repin, Permit: func(ctx context.Context) ([]byte, error) { return p.waitPermit(ctx, t) }})
	if err != nil {
		return err
	}
	if f.repin {
		if err := writeJSON(filepath.Join(p.folder(t.workspace), bindingFile), bindingNote{V: 1, Group: f.group, TrustBundle: f.bundle}); err != nil {
			r.Close()
			return err
		}
		f.repin = false
	}
	t.runner = r
	return nil
}

// permit lets the store's tunnel connect, if the permit is for the newest word and the store carried that out.
func (p *Pool) permit(l *link, t *member, word uint64, permit []byte) {
	if p.read(t).State >= Removing {
		p.answerRemoved(l, t)
		return
	}
	p.mu.Lock()
	ok := p.link == l && word > 0 && t.words == word && t.caught == word && t.runner != nil
	if ok {
		if t.permit == nil {
			close(t.ready)
		}
		t.permit = permit
	}
	life := p.life
	p.mu.Unlock()
	if !ok || t.end != nil {
		return
	}
	ctx, end := context.WithCancel(life)
	ended, r := make(chan struct{}), t.runner
	t.end, t.ended = end, ended
	go func() {
		defer close(ended)
		cleanupCtx, stopCleanup := context.WithCancel(ctx)
		cleaned := make(chan struct{})
		st := t.st
		go func() { defer close(cleaned); p.expireStages(cleanupCtx, st) }()
		defer func() { stopCleanup(); <-cleaned }()
		err := r.Run(ctx)
		if ctx.Err() != nil {
			return
		}
		p.trouble(t, fmt.Errorf("the store's broker ended: %w", err))
		p.mu.Lock()
		defer p.mu.Unlock()
		p.postLocked(t, job{do: func() { p.halt(t) }}) // the next connection opens it again
	}()
}

// halt ends the store's tunnel and closes the store. Nothing uses it when halt returns.
func (p *Pool) halt(t *member) {
	p.mu.Lock()
	t.forbid()
	closing := p.closing || p.life.Err() != nil
	p.mu.Unlock()
	if closing && t.endingTimer != nil {
		t.endingTimer.Stop()
		t.endingTimer = nil
	}
	if t.end != nil {
		t.end()
		<-t.ended
		t.end, t.ended = nil, nil
	}
	if t.runner != nil {
		t.runner.Close()
		t.runner = nil
	}
	if t.st != nil {
		if err := t.st.Close(); err != nil {
			p.c.Log.Warn("pool: close a store", "workspace", t.workspace, "err", err)
		}
		t.st = nil
	}
	t.files = nil
}

// remove carries out an order for ref, which may be another store than the workspace's present one.
func (p *Pool) remove(l *link, t *member, ref *brokerv1.StoreRef, purpose brokerv1.RemoveStore_Purpose) {
	if e := p.read(t); e.ID != ref.GetEnrolmentId() || e.Broker != ref.GetBrokerId() {
		p.removeFormer(l, t, ref)
		return
	} else if e.Ordinary {
		p.answerRefusal(l, t, brokerv1.StoreRefusal_CODE_ORDINARY)
		return
	} else if e.State < Removing {
		if err := p.c.Register.Removing(t.workspace); err != nil {
			p.answerRefusal(l, t, brokerv1.StoreRefusal_CODE_UNAVAILABLE)
			return
		}
		p.set(t, func() { t.entry.State = Removing })
		p.halt(t)
		// If a crash loses the purpose before its mark, startup removes only; it never invents an ending order.
		if err := p.open(p.life, t, false); err == nil {
			budget := 7 * 24 * time.Hour
			if p.c.EndingFor != nil {
				budget = *p.c.EndingFor
			}
			if _, err = t.st.BeginEnding(purpose == brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION, p.c.Now(), budget); err != nil {
				p.trouble(t, err)
			}
		}
	}
	p.answerRemoved(l, t)
}

// removeFormer answers an order for a store that isn't the workspace's present one. That a store is gone is said only of one that
// this pool removed: another one may be in a newer copy of its files.
func (p *Pool) removeFormer(l *link, t *member, ref *brokerv1.StoreRef) {
	former, err := p.c.Register.Former(t.workspace)
	i := slices.IndexFunc(former, func(e Entry) bool { return e.ID == ref.GetEnrolmentId() && e.Broker == ref.GetBrokerId() })
	if err == nil && i >= 0 {
		err = p.destroyKeys(former[i]) // a backup may have brought them back
	}
	if err != nil {
		p.trouble(t, err)
		l.refuse(ref, brokerv1.StoreRefusal_CODE_UNAVAILABLE)
		return
	}
	if i >= 0 {
		l.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Removed{Removed: &brokerv1.StoreRemoved{Store: ref, Accesses: endingFrames(former[i])}}})
		return
	}
	code := brokerv1.StoreRefusal_CODE_NOT_HERE
	if _, err := os.Lstat(p.folder(t.workspace)); p.read(t).State == 0 && !errors.Is(err, fs.ErrNotExist) {
		code = brokerv1.StoreRefusal_CODE_CONFLICT // the folder may be this store's: its host takes it in first (pool store adopt)
	}
	p.c.Log.Warn("pool: the gateway orders a store removed that isn't here", "workspace", t.workspace, "enrolment", ref.GetEnrolmentId(), "code", code)
	l.refuse(ref, code)
}

// answerRemoved says that the store is removed, after making sure of it.
func (p *Pool) answerRemoved(l *link, t *member) {
	if err := p.finishRemoval(t); err != nil {
		l.refuse(t.ref(), brokerv1.StoreRefusal_CODE_UNAVAILABLE)
		return
	}
	l.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Removed{Removed: &brokerv1.StoreRemoved{Store: t.ref(), Accesses: endingFrames(p.read(t))}}})
}

// finishRemoval destroys the store's keys, then its files, and notes it. It can be repeated, and also takes away what a backup
// brought back.
func (p *Pool) finishRemoval(t *member) error {
	e := p.read(t)
	if e.State == Removing {
		if err := p.open(p.life, t, false); err == nil {
			pending, err := p.endingRound(t)
			if err != nil {
				return err
			}
			if pending {
				return store.ErrEnding
			}
		}
	}
	if t.endingTimer != nil {
		t.endingTimer.Stop()
		t.endingTimer = nil
	}
	err := func() error {
		p.halt(t)
		if err := p.destroyKeys(e); err != nil {
			return err
		}
		if err := removeFolder(p.folder(t.workspace)); err != nil {
			return err
		}
		if e.State == Removed {
			return nil
		}
		return p.c.Register.Removed(t.workspace)
	}()
	p.trouble(t, err)
	if err == nil {
		p.set(t, func() { t.entry.State = Removed })
	}
	return err
}

// destroyKeys destroys the keys of a store that goes for good. Its key space can't have others afterwards.
func (p *Pool) destroyKeys(e Entry) error {
	space := keywrap.WorkspaceID(e.KeySpace)
	if !p.hasKeys(space) {
		return nil
	}
	if err := p.keys.ScheduleDestroy(p.lifetime(), space, 0); err != nil {
		return fmt.Errorf("pool: destroy the keys of a removed store: %w", err)
	}
	if p.hasKeys(space) {
		return errors.New("pool: the key backend still has keys of a removed store")
	}
	return nil
}

// dropFormerKeys destroys what a backup of the key backend brought back of the stores that the workspace had before.
func (p *Pool) dropFormerKeys(t *member) error {
	former, err := p.c.Register.Former(t.workspace)
	for _, e := range former {
		err = errors.Join(err, p.destroyKeys(e))
	}
	return err
}

func (p *Pool) hasKeys(space keywrap.WorkspaceID) bool {
	return len(p.keys.Versions(space, keywrap.PurposeCredential)) > 0 || len(p.keys.Versions(space, keywrap.PurposeMAC)) > 0
}

// refused hears the gateway's refusal. An enrolment that holds nothing yet, and that the gateway doesn't want, goes and frees its
// place. Everything else stays, for the host to look at, also a store that only an older register calls new.
func (p *Pool) refused(t *member, code brokerv1.StoreRefusal_Code) {
	e := p.read(t)
	if e.State >= Removing {
		return
	}
	if e.State == Reserved && (code == brokerv1.StoreRefusal_CODE_UNKNOWN || code == brokerv1.StoreRefusal_CODE_REMOVED) {
		p.trouble(t, p.drop(t))
		return
	}
	p.trouble(t, fmt.Errorf("the gateway refuses the store: %s", code))
}

// Files of a store's folder.
type files struct {
	id     *tunnel.Identity
	group  string // "" without a binding
	bundle []byte
	certs  *tunnel.Certificates
	repin  bool // the store takes the bundle over when it opens
}

// Expiration does not depend on the gateway keeping its tunnel connected.
func (p *Pool) expireStages(ctx context.Context, st *store.Store) {
	if !st.TakesOrders() {
		return
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	failed := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			failed = p.noteStageExpiry(st.Workspace(), st.ExpireStaged(ctx), failed)
		}
	}
}

func (p *Pool) noteStageExpiry(workspace string, err error, failed bool) bool {
	if err != nil && !failed {
		code := "store_unavailable"
		switch {
		case errors.Is(err, store.ErrCorrupt):
			code = "corrupt_store"
		case errors.Is(err, store.ErrHeld):
			code = "held"
		case errors.Is(err, store.ErrClosed):
			code = "closed"
		}
		p.c.Log.Warn("pool: staged credential cleanup failed", "workspace", workspace, "code", code)
	}
	return err != nil
}
