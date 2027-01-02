package app

import (
	"context"
	"strings"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
)

// named is how idByName finds the items to choose from: what they are ("agent"), the prefix of their ids ("agt_"),
// the command that lists them, and one page of the list from a cursor (nil for the first), with the next cursor and
// whether the list is complete.
type named[T any] struct {
	what, prefix, list string
	page               func(ctx context.Context, cursor *string) (items []T, next *string, complete bool, err error)
	ref                func(T) (id, name string)
}

// idByName is the shared name resolver of commands that take an item by id or name (`kelso agent remove`, policy
// --app): an id, by its prefix, as given; a name, the id of the one item listed with it. No item with the name, or
// several, is a usage error naming the command that lists their ids, before anything is changed.
func idByName[T any](ctx context.Context, v string, n named[T]) (string, error) {
	if strings.HasPrefix(v, n.prefix) {
		return v, nil
	}
	if strings.TrimSpace(v) == "" { // an unset variable would pick whoever has no name
		return "", clierr.Usage("the name of the " + n.what + " is empty")
	}
	var ids []string
	var cursor *string
	for seen := 0; seen < maxListed; {
		items, next, complete, err := n.page(ctx, cursor)
		if err != nil {
			return "", err
		}
		for _, it := range items {
			if id, name := n.ref(it); name == v {
				ids = append(ids, id)
			}
		}
		seen += len(items)
		if complete || next == nil {
			break
		}
		cursor = next
	}
	switch len(ids) {
	case 1:
		return ids[0], nil
	case 0:
		return "", clierr.Usage("no " + n.what + " is named " + output.Clean(v) + "; `" + n.list + "` shows their names and ids")
	default:
		return "", clierr.Usage("several " + n.what + "s are named " + output.Clean(v) + "; pass the id (`" + n.list + "`)")
	}
}
