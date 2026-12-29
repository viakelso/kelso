package identityuse

import "viakelso.com/kelso/gateway/internal/store/identitydb" // want `import of viakelso.com/kelso/gateway/internal/store/identitydb outside the identity code path`

func Uses(q *identitydb.Queries) error { return q.GetAccount() }
