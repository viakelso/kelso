package store

import (
	"context"
	"crypto/rand"
	"time"

	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

const (
	// LeaseTime is how long a gateway process counts as running after it last renewed its lease.
	LeaseTime = 30 * time.Second
	// leaseEvery is how often it renews, leaseRetry how soon again after a failure, leaseTry how long one renewal may take:
	// a lease survives a failed renewal.
	leaseEvery = 10 * time.Second
	leaseRetry = 2 * time.Second
	leaseTry   = 5 * time.Second
)

// Lease shows the other gateways on the database that this process runs, so that what it is doing isn't taken for left
// over (16 Background work). It is safe for concurrent use.
type Lease struct {
	idn      *Identity
	instance string
}

// NewLease returns a lease with an instance id of its own. It isn't held before Hold or Keep. The id is random: a host
// name and a process id come again after a container restarts.
func (i *Identity) NewLease() *Lease { return &Lease{idn: i, instance: rand.Text()} }

// ID returns the instance id, without renewing the lease.
func (l *Lease) ID() string { return l.instance }

// Hold renews the lease, by the database's clock, and returns the instance id. Whoever records the id as the owner of
// something calls it first, and checks in the recording statement that the lease still lives (kelso_lease_live): the
// process may stop or wait in between for longer than the lease lasts.
func (l *Lease) Hold(ctx context.Context) (string, error) {
	return l.instance, l.idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
		return q.HoldGatewayLease(ctx, l.instance, LeaseTime.Seconds())
	})
}

// Live returns the instances that hold a lease now. This one is always among them: it runs, whatever its lease says. To
// tell which owners are gone, read the owners first and then Live, or one that has just started counts as gone.
func (l *Lease) Live(ctx context.Context) (live map[string]bool, err error) {
	err = l.idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
		rows, err := q.LiveGatewayLeases(ctx)
		live = map[string]bool{l.instance: true}
		for _, r := range rows {
			live[r] = true
		}
		return err
	})
	return live, err
}

// Keep holds the lease until ctx ends and then gives it up, so that nobody waits for it to run out. Failures go to report.
func (l *Lease) Keep(ctx context.Context, report func(error)) {
	try := func(ctx context.Context, fn func(ctx context.Context) error) error {
		ctx, cancel := context.WithTimeout(ctx, leaseTry)
		defer cancel()
		return fn(ctx)
	}
	hold := func(ctx context.Context) error { _, err := l.Hold(ctx); return err }
	if err := try(ctx, func(ctx context.Context) error {
		return l.idn.WithIdentity(ctx, func(q *identitydb.Queries) error { return q.DropDeadGatewayLeases(ctx) })
	}); err != nil && ctx.Err() == nil {
		report(err)
	}
	for ctx.Err() == nil {
		wait := leaseEvery
		if err := try(ctx, hold); err != nil && ctx.Err() == nil {
			report(err)
			wait = leaseRetry
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
	if err := try(context.WithoutCancel(ctx), func(ctx context.Context) error {
		return l.idn.WithIdentity(ctx, func(q *identitydb.Queries) error { return q.EndGatewayLease(ctx, l.instance) })
	}); err != nil {
		report(err)
	}
}
