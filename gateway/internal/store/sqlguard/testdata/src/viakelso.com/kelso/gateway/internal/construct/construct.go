package construct

import "viakelso.com/kelso/gateway/internal/store"

func Bad() {
	q := store.New(nil) // want `store.New outside gateway/internal/store`
	_ = q.WithTx(nil)   // want `\(\*store.Queries\).WithTx outside`
	f := store.New      // want `store.New outside`
	_ = f
}
