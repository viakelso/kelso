// Package authn is an identity caller: it may use the identity queries handed to it, not construct them.
package authn

import "viakelso.com/kelso/gateway/internal/store/identitydb"

func Uses(q *identitydb.Queries) error { return q.GetAccount() }

func Bad() {
	q := identitydb.New(nil) // want `identitydb.New outside gateway/internal/store: obtain Queries only through store.Identity.WithIdentity`
	_ = q.WithTx(nil)        // want `\(\*identitydb.Queries\).WithTx outside`
}
