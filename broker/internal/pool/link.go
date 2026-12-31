package pool

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/pkg/poolwire"
)

// welcomeTimeout bounds the wait for PoolWelcome.
const welcomeTimeout = 30 * time.Second

var errNoWelcome = errors.New("pool: the gateway didn't answer with a welcome of this protocol")

// link is one connection of the pool to the gateway.
type link struct {
	epoch  uint64
	nonce  []byte
	stream *connect.BidiStreamForClient[brokerv1.PoolFrame, brokerv1.PoolGatewayFrame]
	ctx    context.Context //nolint:containedctx // it is the connection's life
	end    context.CancelCauseFunc
	heard  poolwire.Collector // only the reader's

	mu    sync.Mutex
	moved *sync.Cond // the queue became shorter or longer, or the connection ended
	queue []*brokerv1.PoolFrame
	size  int
}

func (l *link) over() bool { return l.ctx.Err() != nil }

// send queues frames, with none of another store's between them, and waits while too much is queued: a gateway that doesn't read
// holds up who has something to say to it. A frame is lost only with the whole connection, and the next one begins with
// everything again.
func (l *link) send(frames ...*brokerv1.PoolFrame) {
	var n int
	for _, fr := range frames {
		fr.Epoch = l.epoch
		n += proto.Size(fr)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for l.size > 0 && l.size+n > poolwire.MaxQueue && !l.over() {
		l.moved.Wait()
	}
	l.queue, l.size = append(l.queue, frames...), l.size+n
	l.moved.Broadcast()
}

func (l *link) write() {
	for {
		l.mu.Lock()
		for len(l.queue) == 0 && !l.over() {
			l.moved.Wait()
		}
		if l.over() {
			l.mu.Unlock()
			return
		}
		fr := l.queue[0]
		l.queue[0] = nil
		l.queue = l.queue[1:]
		l.mu.Unlock()
		if err := l.stream.Send(fr); err != nil {
			l.end(fmt.Errorf("pool: send: %w", err))
			return
		}
		l.mu.Lock()
		l.size -= proto.Size(fr)
		l.moved.Broadcast()
		l.mu.Unlock()
	}
}

// connect runs one connection until it ends. It reports whether the gateway welcomed the pool.
func (p *Pool) connect(ctx context.Context) (welcomed bool, err error) {
	if err := p.c.Certificates.Renew(ctx, p.c.Gateway); err != nil {
		if p.c.Certificates.Expired() {
			return false, fmt.Errorf("%w: %w", tunnel.ErrCertificateExpired, err)
		}
		p.c.Log.Warn("pool: certificate renewal failed", "err", err)
	}
	ctx, end := context.WithCancelCause(ctx)
	defer end(nil)
	conn, err := p.c.Gateway.Dial(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()
	// The end of ctx alone doesn't end a stream that is open: neither side would notice.
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	client := brokerv1connect.NewPoolClient(conn.Client(), conn.Origin(), connect.WithGRPC(), connect.WithReadMaxBytes(poolwire.MaxFrame))
	l := &link{stream: client.Connect(ctx), ctx: ctx, end: end}
	l.moved = sync.NewCond(&l.mu)
	defer context.AfterFunc(ctx, func() { // under the lock, so that nobody begins to wait after it
		l.mu.Lock()
		defer l.mu.Unlock()
		l.moved.Broadcast()
	})()
	err = l.stream.Send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Hello{Hello: &brokerv1.PoolHello{
		PoolId: p.c.Identity.BrokerID(), Version: p.c.Version, Protocol: poolwire.Protocol, Run: p.run}}})
	// The gateway may refuse the stream before the Hello is written. Then Send has only io.EOF and Receive has the reason.
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("pool: connect: %w", err)
	}
	late := time.AfterFunc(welcomeTimeout, func() { end(errNoWelcome) })
	first, err := l.stream.Receive()
	late.Stop()
	if err != nil {
		return false, fmt.Errorf("pool: connect: %w", err)
	}
	w := first.GetWelcome()
	if w.GetProtocol() != poolwire.Protocol || len(w.GetNonce()) != poolwire.NonceSize || first.GetEpoch() == 0 {
		return false, errNoWelcome
	}
	l.epoch, l.nonce = first.GetEpoch(), w.GetNonce()
	go l.write()
	p.begin(l)
	defer p.finish(l)
	p.c.Log.Info("pool: connected", "gateway", conn.Origin(), "epoch", l.epoch)
	renew := time.NewTicker(renewCheck)
	defer renew.Stop()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-renew.C:
				if err := p.c.Certificates.Renew(ctx, p.c.Gateway); err != nil {
					p.c.Log.Warn("pool: certificate renewal failed", "err", err)
				}
			}
		}
	}()
	for {
		fr, err := l.stream.Receive()
		if err != nil {
			if c := context.Cause(ctx); c != nil {
				err = c
			}
			return true, err
		}
		if fr.GetEpoch() == l.epoch {
			p.receive(l, fr)
		}
	}
}
