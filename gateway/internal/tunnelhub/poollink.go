package tunnelhub

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/poolwire"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// poolStepTime bounds what one frame of a pool makes the store do.
const poolStepTime = 10 * time.Second

// poolStepSize is what a step that waits counts beside its list, so that many small ones have a limit too.
const poolStepSize = 1 << 10

// poolLink is one connection of a pool. Its frames are handled in turn, so that the answers about a store come in the order of
// what the pool said about it. What fails for one store is tried again later. Meanwhile the others go on, but a step that waits, for a
// lock say, holds them up for as long as it may take (poolStepTime).
type poolLink struct {
	h       *Hub
	p       peer
	epoch   int64
	version string
	nonce   []byte
	ctx     context.Context //nolint:containedctx // the connection's own
	end     context.CancelCauseFunc
	kick    chan struct{} // look at the store now

	mu    sync.Mutex
	queue []*brokerv1.PoolGatewayFrame
	size  int           // of the frames that aren't sent yet, at most poolwire.MaxQueue
	ready chan struct{} // there is a frame to send
	space chan struct{} // one was sent

	// Of the handling goroutine alone.
	heard  poolwire.Collector
	words  map[string][]byte   // by workspace: the digest of the word that the store was sent in this connection
	asked  map[string]string   // by workspace: the state in which the pool was asked for the store or its removal
	again  map[string]poolStep // by workspace
	held   int                 // the size of all in again
	logged map[string]bool
}

// poolStep is something about one store to do at a later time.
type poolStep struct {
	at   time.Time
	size int
	do   func(ctx context.Context) error
}

var (
	errOlderLink = connect.NewError(connect.CodeAborted, errors.New("the pool has a newer connection"))
	errPoolBusy  = connect.NewError(connect.CodeUnavailable, errors.New("the gateway can't store what the pool says"))
)

func newPoolLink(ctx context.Context, h *Hub, p peer, epoch int64, version string) *poolLink {
	l := &poolLink{h: h, p: p, epoch: epoch, version: version, nonce: make([]byte, poolwire.NonceSize), kick: make(chan struct{}, 1),
		ready: make(chan struct{}, 1), space: make(chan struct{}, 1), words: map[string][]byte{}, asked: map[string]string{},
		again: map[string]poolStep{}, logged: map[string]bool{}}
	_, _ = rand.Read(l.nonce) // crypto/rand.Read never fails (Go 1.24+)
	l.ctx, l.end = context.WithCancelCause(ctx)
	return l
}

// link makes l its pool's connection in this process and ends the older one. It returns false if l is the older one.
func (h *Hub) link(l *poolLink) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if old := h.links[l.p.brk]; old != nil {
		if old.epoch > l.epoch {
			return false
		}
		old.end(errOlderLink)
	}
	h.links[l.p.brk] = l
	return true
}

func (h *Hub) unlink(l *poolLink) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.links[l.p.brk] == l {
		delete(h.links, l.p.brk)
	}
}

// lookAgain tells the pool's connection that something about it changed. One in another process finds out at its next look.
func (h *Hub) lookAgain(pool core.BrokerID) {
	h.mu.Lock()
	l := h.links[pool]
	h.mu.Unlock()
	if l != nil {
		wake(l.kick)
	}
}

func wake(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// serve moves the connection's frames until it ends, and returns why.
func (l *poolLink) serve(stream *poolStream) error {
	l.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Welcome{Welcome: &brokerv1.PoolWelcome{
		Protocol: poolwire.Protocol, Nonce: l.nonce}}})
	in := make(chan *brokerv1.PoolFrame)
	go func() {
		for {
			f, err := stream.Receive()
			if err != nil {
				l.end(err)
				return
			}
			select {
			case in <- f:
			case <-l.ctx.Done():
				return
			}
		}
	}()
	handled := make(chan struct{})
	go func() {
		defer close(handled)
		// A panic while handling a pool's frame ends this connection, never the gateway.
		defer func() {
			if v := recover(); v != nil {
				l.h.cfg.Log.Error("broker pool: handling a frame panicked", "pool", string(l.p.brk), "type", fmt.Sprintf("%T", v))
				l.end(connect.NewError(connect.CodeInternal, errors.New("internal error")))
			}
		}()
		l.handle(in, l.look, l.receive)
	}()
	l.end(l.write(stream))
	<-handled
	if err := context.Cause(l.ctx); !errors.Is(err, io.EOF) {
		return err
	}
	return nil // the pool ended it
}

// write sends the frames that wait, until the connection ends.
func (l *poolLink) write(stream *poolStream) error {
	for {
		if l.ctx.Err() != nil {
			return context.Cause(l.ctx)
		}
		l.mu.Lock()
		var f *brokerv1.PoolGatewayFrame
		if len(l.queue) > 0 {
			f = l.queue[0]
		}
		l.mu.Unlock()
		if f == nil {
			select {
			case <-l.ready:
			case <-l.ctx.Done():
			}
			continue
		}
		if err := l.h.within(l.ctx, func() error { return stream.Send(f) }); err != nil {
			return err
		}
		l.mu.Lock()
		l.queue[0] = nil
		l.queue = l.queue[1:]
		l.size -= proto.Size(f)
		l.mu.Unlock()
		wake(l.space)
	}
}

// send adds a frame to those that wait. While they are too many it waits as well: a frame that is left out could be an order.
func (l *poolLink) send(f *brokerv1.PoolGatewayFrame) {
	f.Epoch = uint64(l.epoch) //nolint:gosec // G115: counts up from 1
	size := proto.Size(f)
	for l.ctx.Err() == nil {
		l.mu.Lock()
		ok := len(l.queue) == 0 || l.size+size <= poolwire.MaxQueue
		if ok {
			l.queue = append(l.queue, f)
			l.size += size
		}
		l.mu.Unlock()
		if ok {
			wake(l.ready)
			return
		}
		select {
		case <-l.space:
		case <-l.ctx.Done():
		}
	}
}

func (l *poolLink) refuse(ref *brokerv1.StoreRef, code brokerv1.StoreRefusal_Code) {
	l.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Refusal{Refusal: &brokerv1.StoreRefusal{Store: ref, Code: code}}})
}

// handle does what the frames say, what changed at the gateway, and what has to be tried again.
func (l *poolLink) handle(in <-chan *brokerv1.PoolFrame, look func() error, receive func(*brokerv1.PoolFrame)) {
	confirmed := time.Now()
	next := confirmed
	for l.ctx.Err() == nil {
		if now := time.Now(); !now.Before(next) {
			switch err := look(); {
			case err == nil:
				confirmed, next = now, now.Add(l.h.cfg.Recheck)
			case !errors.Is(err, errStore) || now.Sub(confirmed) >= l.h.cfg.RecheckLimit:
				l.end(err)
				return
			default:
				next = now.Add(min(l.h.cfg.Recheck, l.h.cfg.RecheckLimit/4))
			}
		}
		l.retry()
		if !time.Now().Before(next) { // that step took long, and what waits comes after the look
			continue
		}
		wait := time.NewTimer(time.Until(l.soonest(next)))
		select {
		case f := <-in:
			receive(f)
		case <-l.kick:
			next = time.Now()
		case <-wait.C:
		case <-l.ctx.Done():
		}
		wait.Stop()
	}
}

// soonest is when the first step is due, or next if that comes before.
func (l *poolLink) soonest(next time.Time) time.Time {
	for _, s := range l.again {
		if s.at.Before(next) {
			next = s.at
		}
	}
	return next
}

// look reads whether the connection may go on, and what the pool is still to be asked for.
func (l *poolLink) look() error {
	ctx, cancel := context.WithTimeout(l.ctx, lookupTime)
	defer cancel()
	id := caID(l.p.ca.SubjectKeyId)
	ca, err := l.h.trust.known.get(ctx, id, id)
	switch {
	case errors.Is(err, errNoCA) || err == nil && (ca.wsp != l.p.wsp || !ca.cert.Equal(l.p.ca)):
		return errPeer
	case err != nil:
		return errStore
	}
	pool, open, err := l.h.cfg.Pools.Look(ctx, l.p.brk)
	if err != nil {
		return errStore
	}
	switch {
	case pool == nil || pool.Status != brokerpools.Active:
		return errPoolGone
	case pool.Epoch != l.epoch:
		return errOlderLink
	case pool.CertNotAfter == nil || !pool.CertNotAfter.After(l.h.cfg.Clock.Now()):
		// The pool renews its certificate during a long connection.
		return connect.NewError(connect.CodeUnauthenticated, errors.New("client certificate expired"))
	}
	for _, st := range open {
		if err := l.ask(ctx, st); err != nil {
			return err
		}
	}
	former, err := l.h.cfg.Pools.FormerInPool(ctx, l.p.brk)
	if err != nil {
		return err
	}
	for _, f := range former {
		purpose, err := l.removalPurpose(ctx, core.WorkspaceID(f.WorkspaceID))
		if err != nil {
			return err
		}
		l.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Remove{Remove: &brokerv1.RemoveStore{Purpose: purpose, Store: &brokerv1.StoreRef{
			Workspace: f.WorkspaceID, EnrolmentId: f.EnrolmentID, BrokerId: f.BrokerID}}}})
	}
	return nil
}

// ask asks the pool once in a connection for a store that is wanted, or for the end of one.
func (l *poolLink) ask(ctx context.Context, st brokerpools.Store) error {
	if l.asked[st.WorkspaceID] == st.State {
		return nil
	}
	purpose := brokerv1.RemoveStore_PURPOSE_REMOVE_ONLY
	if st.State == brokerpools.StoreRemoving {
		var err error
		purpose, err = l.removalPurpose(ctx, core.WorkspaceID(st.WorkspaceID))
		if err != nil {
			return err
		}
	}
	l.asked[st.WorkspaceID] = st.State
	switch st.State {
	case brokerpools.StoreWanted:
		e := &brokerv1.EnrolStore{Workspace: st.WorkspaceID, App: st.AppID}
		if st.Follows != nil {
			e.After = *st.Follows
		}
		l.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Enrol{Enrol: e}})
	case brokerpools.StoreRemoving:
		delete(l.words, st.WorkspaceID) // what the store still answers to it doesn't count
		l.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Remove{Remove: &brokerv1.RemoveStore{Store: refOf(st), Purpose: purpose}}})
	}
	return nil
}

func refOf(st brokerpools.Store) *brokerv1.StoreRef {
	ref := &brokerv1.StoreRef{Workspace: st.WorkspaceID}
	if st.EnrolmentID != nil && st.BrokerID != nil {
		ref.EnrolmentId, ref.BrokerId = *st.EnrolmentID, *st.BrokerID
	}
	return ref
}

// later keeps a step for a store. A newer frame about the store takes its place.
func (l *poolLink) later(wsp string, size int, do func(context.Context) error) {
	l.forget(wsp)
	if l.held+size+poolStepSize > poolwire.MaxQueue {
		l.end(errPoolBusy) // the pool says everything again when it connects
		return
	}
	l.held += size + poolStepSize
	l.again[wsp] = poolStep{at: time.Now().Add(l.h.cfg.AskAgain), size: size, do: do}
}

func (l *poolLink) forget(wsp string) {
	if s, ok := l.again[wsp]; ok {
		l.held -= s.size + poolStepSize
		delete(l.again, wsp)
	}
}

// retry does the step that has been due for longest, and no second one: before that handle sees whether it is time to look.
func (l *poolLink) retry() {
	var wsp string
	at := time.Now()
	for w, s := range l.again {
		if s.at.Before(at) {
			wsp, at = w, s.at
		}
	}
	if s, ok := l.again[wsp]; ok {
		_ = l.try(wsp, s.size, s.do)
	}
}

// step does something about one store that the pool asked for. If it fails, the pool hears that it wasn't done, and it is tried
// again: the pool says it once in a connection.
func (l *poolLink) step(ref *brokerv1.StoreRef, size int, do func(context.Context) error) {
	if l.try(ref.GetWorkspace(), size, do) != nil {
		l.refuse(ref, brokerv1.StoreRefusal_CODE_UNAVAILABLE)
	}
}

func (l *poolLink) try(wsp string, size int, do func(context.Context) error) error {
	l.forget(wsp)
	ctx, cancel := context.WithTimeout(l.ctx, poolStepTime)
	defer cancel()
	err := do(ctx)
	if err == nil || l.ctx.Err() != nil {
		return nil
	}
	l.note("a step failed", wsp, "err", err)
	if !store.IsDeleting(err) { // that stays so
		l.later(wsp, size, do)
	}
	return err
}

// note logs something about a store once in a connection.
func (l *poolLink) note(what, wsp string, args ...any) {
	key := what + fmt.Sprint(args...) + wsp
	if l.logged[key] || len(l.logged) >= 10_000 {
		return
	}
	l.logged[key] = true
	l.h.cfg.Log.WarnContext(l.ctx, "broker pool: "+what, append([]any{"pool", string(l.p.brk), "workspace", wsp}, args...)...)
}

// receive takes one frame. What doesn't have the form of a store's name is ignored, and so is a frame of a later version.
func (l *poolLink) receive(f *brokerv1.PoolFrame) {
	if f.GetEpoch() != uint64(l.epoch) { //nolint:gosec // G115: counts up from 1
		return
	}
	valid := func(ref *brokerv1.StoreRef) bool {
		return poolwire.ValidRef(ref.GetEnrolmentId(), ref.GetWorkspace(), ref.GetBrokerId())
	}
	switch m := f.GetFrame().(type) {
	case *brokerv1.PoolFrame_Offer:
		if ref := m.Offer.GetStore(); valid(ref) {
			l.step(ref, proto.Size(m.Offer), func(ctx context.Context) error { return l.offered(ctx, m.Offer) })
		}
	case *brokerv1.PoolFrame_Standing:
		if ref := m.Standing.GetStore(); valid(ref) {
			l.standing(ref, m.Standing)
		}
	case *brokerv1.PoolFrame_CaughtUp:
		if ref := m.CaughtUp.GetStore(); valid(ref) {
			l.step(ref, 0, func(ctx context.Context) error { return l.caughtUp(ctx, ref, m.CaughtUp.GetDigest()) })
		}
	case *brokerv1.PoolFrame_Removed:
		if ref := m.Removed.GetStore(); valid(ref) {
			l.step(ref, 0, func(ctx context.Context) error { return l.removed(ctx, m.Removed) })
		}
	case *brokerv1.PoolFrame_Refusal:
		// The pool's answer to a wish names no enrolment.
		if ref := m.Refusal.GetStore(); valid(ref) || poolwire.ValidWanted(ref.GetWorkspace(), "") && ref.GetEnrolmentId() == "" && ref.GetBrokerId() == "" {
			if _, waits := l.again[ref.GetWorkspace()]; !waits { // what waits says more than the answer to an older frame
				_ = l.try(ref.GetWorkspace(), 0, func(ctx context.Context) error { return l.refused(ctx, ref, m.Refusal.GetCode()) })
			}
		}
	}
}

func (l *poolLink) standing(ref *brokerv1.StoreRef, m *brokerv1.StoreStanding) {
	retired := make([]poolwire.Retirement, 0, len(m.GetRetired()))
	for _, r := range m.GetRetired() {
		retired = append(retired, poolwire.Retirement{Connection: r.GetConnectionId(), Slot: r.GetSlot(), UpTo: r.GetUpTo()})
	}
	list, err := l.heard.Add(ref.GetEnrolmentId(), m.GetHighest(), retired, m.GetPart(), m.GetParts())
	if err != nil {
		l.refuse(ref, listRefusal(err))
		return
	}
	if list != nil {
		l.step(ref, list.Size(), func(ctx context.Context) error { return l.stands(ctx, ref, *list) })
	}
}

func listRefusal(err error) brokerv1.StoreRefusal_Code {
	if errors.Is(err, poolwire.ErrTooMuch) {
		return brokerv1.StoreRefusal_CODE_TOO_MUCH
	}
	return brokerv1.StoreRefusal_CODE_INVALID
}

// sendWord tells the store everything the gateway knows.
func (l *poolLink) sendWord(ref *brokerv1.StoreRef, word poolwire.List) {
	digest, parts := word.Digest(), word.Parts()
	l.words[ref.GetWorkspace()] = digest
	for i, p := range parts {
		orders := make([]*brokerv1.Retirement, 0, len(p))
		for _, r := range p {
			orders = append(orders, &brokerv1.Retirement{ConnectionId: r.Connection, Slot: r.Slot, UpTo: r.UpTo})
		}
		l.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Word{Word: &brokerv1.StoreWord{Store: ref, Highest: word.Highest,
			Orders: orders, Part: uint32(i), Parts: uint32(len(parts)), Digest: digest}}}) //nolint:gosec // G115: few parts
	}
}

// saidWord reports whether digest is that of the word the store was sent in this connection.
func (l *poolLink) saidWord(wsp string, digest []byte) bool {
	word := l.words[wsp]
	return word != nil && bytes.Equal(word, digest)
}

func (l *poolLink) removalPurpose(ctx context.Context, wsp core.WorkspaceID) (brokerv1.RemoveStore_Purpose, error) {
	final, err := l.h.cfg.Pools.WorkspaceDeletion(ctx, wsp)
	if final && err == nil {
		return brokerv1.RemoveStore_PURPOSE_WORKSPACE_DELETION, nil
	}
	return brokerv1.RemoveStore_PURPOSE_REMOVE_ONLY, err
}
