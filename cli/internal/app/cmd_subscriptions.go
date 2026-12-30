package app

import (
	"context"
	"net/http"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Subscriptions (docs/design/23-events-and-watches.md, Subscriptions and delivery): durable queues of events, each
// owned by the chain that created it. Only that chain may read, ack, change or delete one; for anyone else it is
// not_found.

func init() {
	subArg := []argv.Arg{{Name: "subscription", Required: true}}
	register(&command{
		name:     "subscriptions list",
		summary:  "List your subscriptions with their backlog, dead letters and stream state",
		examples: []string{"kelso subscriptions list", "kelso subscriptions list --json"},
		run:      runSubscriptionsList,
	})
	register(&command{
		name:    "subscriptions create",
		summary: "Create a subscription: a queue of events that watches feed and you read with `kelso events`",
		examples: []string{
			"kelso subscriptions create --name board",
			"kelso subscriptions create --name approvals --system-types approval.requested,approval.executed --ttl 24h",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "name", Kind: argv.String, Help: "a name for people"},
			{Name: "system-types", Kind: argv.List, Help: "kelso's own event types to add (approval.requested, …)"},
			{Name: "ttl", Kind: argv.String, Help: "how long an unacknowledged event is kept, e.g. 72h (default 3 days, at most 7)"},
			{Name: "content", Kind: argv.String, Values: []string{"full", "none"}, Help: "none: thin events (ids, types, subjects); admins only"},
			{Name: "idempotency-key", Kind: argv.String, Help: "idempotency key (default: random)"},
		}},
		run: runSubscriptionCreate,
	})
	register(&command{
		name:     "subscriptions show",
		summary:  "Show one subscription's metadata",
		examples: []string{"kelso subscriptions show sub_…", "kelso subscriptions show sub_… --json"},
		spec:     argv.Spec{Args: subArg},
		run:      runSubscriptionShow,
	})
	register(&command{
		name:     "subscriptions update",
		summary:  "Change a subscription's name, system event types or TTL",
		examples: []string{"kelso subscriptions update sub_… --system-types approval.requested", "kelso subscriptions update sub_… --ttl 24h"},
		spec: argv.Spec{Args: subArg, Flags: []argv.Flag{
			{Name: "name", Kind: argv.String, Help: "a name for people"},
			{Name: "system-types", Kind: argv.List, Help: "kelso's own event types; the list replaces the current one"},
			{Name: "clear-system-types", Kind: argv.Bool, Help: "remove every system event type"},
			{Name: "ttl", Kind: argv.String, Help: "how long an unacknowledged event is kept, e.g. 72h"},
		}},
		run: runSubscriptionUpdate,
	})
	register(&command{
		name:     "subscriptions delete",
		summary:  "Delete a subscription and the watches feeding it; its queued events are destroyed with its key at once",
		examples: []string{"kelso subscriptions delete sub_…", "kelso subscriptions delete sub_… --json"},
		spec:     argv.Spec{Args: subArg},
		run:      runSubscriptionDelete,
	})
}

var subscriptionColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "NAME", Path: "name"}, {Header: "CONTENT", Path: "content"},
	{Header: "WATCHES", Path: "watches"}, {Header: "UNACKED", Path: "unacked"}, {Header: "DEAD", Path: "dead_letters"},
	{Header: "STREAMING", Path: "streaming"}, {Header: "SYSTEM TYPES", Path: "system_types"}, {Header: "TTL", Path: "ttl_s"},
}

func (inv *invocation) subscriptionArg() (string, error) {
	id := inv.str("subscription")
	return id, checkID(subID, id, "subscription", "sub_")
}

// ttlSeconds reads --ttl as a duration of whole seconds, at most 7 days (23 The queue).
func (inv *invocation) ttlSeconds() (*int, error) {
	v := inv.str("ttl")
	if v == "" {
		return nil, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < time.Second || d > 7*24*time.Hour {
		return nil, clierr.Usage("--ttl takes a duration from 1s to 168h, like 72h")
	}
	if d%time.Second != 0 {
		return nil, clierr.Usage("--ttl takes whole seconds, like 90s or 72h")
	}
	n := int(d / time.Second)
	return &n, nil
}

func runSubscriptionsList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	params := &api.ListSubscriptionsParams{}
	all := []api.Subscription{}
	for {
		r, err := s.api().ListSubscriptionsWithResponse(ctx, params)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		all = append(all, r.JSON200.Items...)
		if r.JSON200.Complete || r.JSON200.Next == nil || len(all) > maxListed {
			break
		}
		params.Cursor = r.JSON200.Next
	}
	return inv.print(all, subscriptionColumns)
}

func runSubscriptionCreate(ctx context.Context, inv *invocation) error {
	ttl, err := inv.ttlSeconds()
	if err != nil {
		return err
	}
	body := api.SubscriptionCreate{TtlS: ttl}
	if n := inv.str("name"); n != "" {
		body.Name = &n
	}
	if types, _ := inv.res.Values["system_types"].([]string); len(types) > 0 {
		body.SystemTypes = &types
	}
	if c := inv.str("content"); c != "" {
		content := api.SubscriptionCreateContent(c)
		body.Content = &content
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	key := inv.str("idempotency_key")
	if key == "" {
		key = newIdempotencyKey()
	}
	r, err := s.api().CreateSubscriptionWithResponse(ctx, &api.CreateSubscriptionParams{IdempotencyKey: &key}, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		return err
	}
	return inv.print(r.JSON201, subscriptionColumns)
}

func runSubscriptionShow(ctx context.Context, inv *invocation) error {
	id, err := inv.subscriptionArg()
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.api().GetSubscriptionWithResponse(ctx, id)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, subscriptionColumns)
}

func runSubscriptionUpdate(ctx context.Context, inv *invocation) error {
	id, err := inv.subscriptionArg()
	if err != nil {
		return err
	}
	ttl, err := inv.ttlSeconds()
	if err != nil {
		return err
	}
	body := api.SubscriptionPatch{TtlS: ttl}
	if inv.res.Set["name"] {
		n := inv.str("name")
		body.Name = &n
	}
	types, _ := inv.res.Values["system_types"].([]string)
	switch {
	case inv.flag("clear_system_types") && len(types) > 0:
		return clierr.Usage("--system-types and --clear-system-types exclude each other")
	case inv.flag("clear_system_types"):
		empty := []string{}
		body.SystemTypes = &empty
	case len(types) > 0:
		body.SystemTypes = &types
	}
	if body.Name == nil && body.SystemTypes == nil && body.TtlS == nil {
		return clierr.Usage("nothing to change: give --name, --system-types, --clear-system-types or --ttl")
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.api().UpdateSubscriptionWithResponse(ctx, id, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, subscriptionColumns)
}

func runSubscriptionDelete(ctx context.Context, inv *invocation) error {
	id, err := inv.subscriptionArg()
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.api().DeleteSubscriptionWithResponse(ctx, id)
	if err := check(r, err, http.StatusNoContent); err != nil {
		return err
	}
	return inv.print(map[string]any{"subscription": id, "deleted": true}, nil)
}
