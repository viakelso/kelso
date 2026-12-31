package receipts

// Receipt v3 (api/cddl/receipt.cddl, docs/design/25-files.md#receipt-v3): the receipt of a file step. It is the
// v2 receipt with hosts, the host of every hop of the step in order, so a reader of the receipt log sees where a
// download went without the log holding a path, a query or a signed URL.

import (
	"context"
	"errors"

	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/netguard"
)

// ErrNoHosts: a v3 receipt needs at least one host.
var ErrNoHosts = errors.New("receipts: a file step receipt needs its hosts")

// AppendFile signs the receipt of a file step and appends it to the log (AppendOpened): version 3, or 4 with its opening. Op,
// con and hosts must be set (grant.ValidateReceipt). At most grant.MaxReceiptHosts hosts are kept: a step never has
// more (its first hop and at most grant.MaxFileHops redirects).
func (l *Log) AppendFile(ctx context.Context, r grant.Receipt) ([]byte, *grant.ReceiptOpening, error) {
	if len(r.Hosts) == 0 {
		return nil, nil, ErrNoHosts
	}
	r.V = grant.ReceiptV3
	if len(r.Hosts) > grant.MaxReceiptHosts {
		r.Hosts = r.Hosts[:grant.MaxReceiptHosts]
	}
	return l.AppendOpened(ctx, r)
}

// Host is a hop's entry in a receipt's hosts (netguard.Target.ReceiptHost): the lower-case host, with the port
// when it isn't 443, never a path, a query or userinfo.
func Host(t netguard.Target) string { return t.ReceiptHost() }
