package store

import "context"

// ConnectionByRef is the connection of workspace wsp that ref names, by its id (con_…) or its label: the one
// resolver of an API's {connection} path value, which takes either (ConnectionGet). ok is false when no connection
// has that id or label, or it was removed.
func ConnectionByRef(ctx context.Context, q *Queries, wsp, ref string) (c Connection, ok bool, err error) {
	rows, err := q.ConnectionGet(ctx, wsp, ref)
	if err != nil || len(rows) != 1 || rows[0].Status == "removed" {
		return Connection{}, false, err
	}
	return rows[0], true, nil
}
