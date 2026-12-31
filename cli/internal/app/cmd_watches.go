package app

import (
	"context"
	"net/http"
	"regexp"
	"sort"
	"strconv"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Watches (docs/design/23-events-and-watches.md, Watches): standing requests for changes on a connection, each
// feeding one subscription of the caller's chain. Policy decides at creation and keeps deciding; a watch the policy
// no longer allows is paused.

func init() {
	watchArg := []argv.Arg{{Name: "watch", Required: true}}
	register(&command{
		name:     "watches kinds",
		summary:  "List the watch kinds of a connection you may watch, with their event types and latency caps",
		examples: []string{"kelso watches kinds gitlab-main", "kelso watches kinds con_… --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}},
		run:      runWatchKinds,
	})
	register(&command{
		name:     "watches list",
		summary:  "List your watches with their status and source health",
		examples: []string{"kelso watches list", "kelso watches list --subscription sub_… --json"},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "subscription", Kind: argv.String, Help: "only the watches feeding this subscription"},
		}},
		run: runWatchesList,
	})
	register(&command{
		name: "watches create",
		summary: "Watch a connection for changes of a kind (scope events:watch); policy must allow the kind's read op, " +
			"ask and deny refuse",
		examples: []string{
			`kelso watches create gitlab-main gitlab.issue.changed --subscription sub_… --args '{"project":42}'`,
			"kelso watches create gitlab-main gitlab.issue.changed --subscription sub_… --events issue.created,issue.commented",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}, {Name: "kind", Required: true}}, Flags: []argv.Flag{
			{Name: "subscription", Kind: argv.String, Required: true, Help: "the subscription (sub_…) the events go to"},
			{Name: "events", Kind: argv.List, Help: "event types to deliver (default: every type of the kind)"},
			{Name: "args", Kind: argv.JSON, Help: "the kind's arguments as a JSON object (ids, not names)"},
			{Name: "max-latency", Kind: argv.Int, Help: "accept events up to this many seconds late, looser than the " +
				"events' caps (up to 900): the source polls less often, so it fits a poll budget that is used up"},
			{Name: "idempotency-key", Kind: argv.String, Help: "idempotency key (default: random)"},
		}},
		run: runWatchCreate,
	})
	register(&command{
		name:     "watches show",
		summary:  "Show one watch",
		examples: []string{"kelso watches show wat_…", "kelso watches show wat_… --json"},
		spec:     argv.Spec{Args: watchArg},
		run:      runWatchShow,
	})
	register(&command{
		name:    "watches update",
		summary: "Change a watch's event types, subscription or accepted latency; policy evaluates it again as for a creation",
		examples: []string{"kelso watches update wat_… --events issue.commented", "kelso watches update wat_… --subscription sub_…",
			"kelso watches update wat_… --max-latency 300", "kelso watches update wat_… --max-latency 0"},
		spec: argv.Spec{Args: watchArg, Flags: []argv.Flag{
			{Name: "events", Kind: argv.List, Help: "the event types to deliver"},
			{Name: "subscription", Kind: argv.String, Help: "the subscription (sub_…) the events go to"},
			{Name: "max-latency", Kind: argv.Int, Help: "accept events up to this many seconds late, looser than the " +
				"events' caps (up to 900); 0 goes back to the events' caps"},
		}},
		run: runWatchUpdate,
	})
	register(&command{
		name:     "watches delete",
		summary:  "Delete a watch; its source stops when its last watch goes",
		examples: []string{"kelso watches delete wat_…", "kelso watches delete wat_… --json"},
		spec:     argv.Spec{Args: watchArg},
		run:      runWatchDelete,
	})
	register(&command{
		name:     "watches pause",
		summary:  "Pause a watch",
		examples: []string{"kelso watches pause wat_…", "kelso watches pause wat_… --json"},
		spec:     argv.Spec{Args: watchArg},
		run:      func(ctx context.Context, inv *invocation) error { return runWatchPauseResume(ctx, inv, true) },
	})
	register(&command{
		name:     "watches resume",
		summary:  "Resume a paused watch; policy is evaluated again and only allow resumes",
		examples: []string{"kelso watches resume wat_…", "kelso watches resume wat_… --json"},
		spec:     argv.Spec{Args: watchArg},
		run:      func(ctx context.Context, inv *invocation) error { return runWatchPauseResume(ctx, inv, false) },
	})
}

var watchColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "CONNECTION", Path: "connection"}, {Header: "KIND", Path: "kind"},
	{Header: "EVENTS", Path: "events"}, {Header: "SUBSCRIPTION", Path: "subscription"}, {Header: "STATUS", Path: "status"},
	{Header: "PAUSED", Path: "paused_reason"}, {Header: "SOURCE", Path: "source_status"}, {Header: "CAP", Path: "cap_s"},
	{Header: "SHARED BUDGET", Path: "budget_shared_connections"},
}

var watchKindColumns = []output.Column{
	{Header: "KIND", Path: "kind"}, {Header: "OP", Path: "op"}, {Header: "EVENTS", Path: "event_types"},
	{Header: "CADENCE", Path: "cadence"}, {Header: "STREAMED", Path: "streamed"},
}

// The id forms of the OpenAPI document's path parameters.
var (
	watchID = regexp.MustCompile(`^wat_[a-z2-7]{26}$`)
	subID   = regexp.MustCompile(`^sub_[a-z2-7]{26}$`)
	appID   = regexp.MustCompile(`^app_[a-z2-7]{26}$`)
	curID   = regexp.MustCompile(`^cur_[A-Za-z0-9_=-]{1,1000}$`)
)

// checkID refuses an id that can't be one before any request: the message names the form, never the value.
func checkID(re *regexp.Regexp, id, what, prefix string) error {
	if !re.MatchString(id) {
		return clierr.Usage(what + " ids look like " + prefix + " and 26 letters or digits")
	}
	return nil
}

func runWatchKinds(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.api().ListWatchKindsWithResponse(ctx, inv.str("connection"))
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if inv.mode == output.JSON {
		return inv.print(r.JSON200.Items, nil)
	}
	// The table shows each kind's event types with their caps, and its cadence bounds.
	rows := make([]map[string]any, 0, len(r.JSON200.Items))
	for _, k := range r.JSON200.Items {
		types := make([]string, 0, len(k.Events))
		for t, e := range k.Events {
			types = append(types, t+" ("+strconv.Itoa(e.CapS)+"s)")
		}
		sort.Strings(types)
		row := map[string]any{"kind": k.Kind, "op": k.Op, "event_types": types,
			"cadence": strconv.Itoa(k.Cadence.MinS) + "–" + strconv.Itoa(k.Cadence.MaxS) + "s"}
		if k.Streamed != nil {
			row["streamed"] = *k.Streamed
		}
		rows = append(rows, row)
	}
	return inv.print(rows, watchKindColumns)
}

func runWatchesList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	params := &api.ListWatchesParams{}
	if sub := inv.str("subscription"); sub != "" {
		if err := checkID(subID, sub, "subscription", "sub_"); err != nil {
			return err
		}
		params.Subscription = &sub
	}
	all := []api.Watch{}
	for {
		r, err := s.api().ListWatchesWithResponse(ctx, params)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		all = append(all, r.JSON200.Items...)
		if r.JSON200.Complete || r.JSON200.Next == nil || len(all) > maxListed {
			break
		}
		params.Cursor = r.JSON200.Next
	}
	return inv.print(all, watchColumns)
}

// maxListed bounds how many items a list command collects over pages.
const maxListed = 10000

func runWatchCreate(ctx context.Context, inv *invocation) error {
	conn, kind, sub := inv.str("connection"), inv.str("kind"), inv.str("subscription")
	if err := checkID(subID, sub, "subscription", "sub_"); err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	if inv.proposing() { // kept until somebody confirms it: a name could lead elsewhere by then
		if conn, err = inv.connectionID(ctx, s, conn); err != nil {
			return err
		}
	}
	body := api.WatchCreate{Connection: conn, Kind: kind, Subscription: sub}
	if inv.res.Set["args"] {
		a, ok := inv.res.Values["args"].(map[string]any)
		if !ok {
			return clierr.Usage("--args takes a JSON object")
		}
		obj := api.JSONObject(a)
		body.Args = &obj
	}
	events, _ := inv.res.Values["events"].([]string)
	if len(events) == 0 {
		// Every event type of the kind, as the connection's manifest declares them.
		r, err := s.api().ListWatchKindsWithResponse(ctx, conn)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		for _, k := range r.JSON200.Items {
			if k.Kind == kind {
				for t := range k.Events {
					events = append(events, t)
				}
			}
		}
		if len(events) == 0 {
			return clierr.New("watch_kind_unknown", clierr.ExitNotFound, "the connection has no such watch kind",
				"`kelso watches kinds "+output.Clean(conn)+"` lists the kinds you may watch")
		}
		sort.Strings(events)
	}
	body.Events = events
	if n, ok := inv.res.Values["max_latency"].(int64); ok && inv.res.Set["max_latency"] {
		if n < 1 || n > 900 {
			return clierr.Usage("--max-latency takes 1 to 900 seconds")
		}
		v := int(n)
		body.MaxLatencyS = &v
	}
	key := inv.str("idempotency_key")
	if key == "" {
		key = newIdempotencyKey()
	}
	r, err := s.api().CreateWatchWithResponse(ctx, &api.CreateWatchParams{IdempotencyKey: &key}, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		return err
	}
	return inv.print(r.JSON201, watchColumns)
}

func (inv *invocation) watchArg() (string, error) {
	id := inv.str("watch")
	return id, checkID(watchID, id, "watch", "wat_")
}

func runWatchShow(ctx context.Context, inv *invocation) error {
	id, err := inv.watchArg()
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.api().GetWatchWithResponse(ctx, id)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, watchColumns)
}

func runWatchUpdate(ctx context.Context, inv *invocation) error {
	id, err := inv.watchArg()
	if err != nil {
		return err
	}
	var body api.WatchPatch
	if inv.res.Set["events"] {
		ev, _ := inv.res.Values["events"].([]string)
		if len(ev) == 0 {
			return clierr.Usage("--events needs at least one event type")
		}
		body.Events = &ev
	}
	if sub := inv.str("subscription"); sub != "" {
		if err := checkID(subID, sub, "subscription", "sub_"); err != nil {
			return err
		}
		body.Subscription = &sub
	}
	if n, ok := inv.res.Values["max_latency"].(int64); ok && inv.res.Set["max_latency"] {
		if n < 0 || n > 900 {
			return clierr.Usage("--max-latency takes 0 to 900 seconds")
		}
		v := int(n)
		body.MaxLatencyS = &v
	}
	if body.Events == nil && body.Subscription == nil && body.MaxLatencyS == nil {
		return clierr.Usage("nothing to change: give --events, --subscription or --max-latency")
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.api().UpdateWatchWithResponse(ctx, id, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, watchColumns)
}

func runWatchDelete(ctx context.Context, inv *invocation) error {
	id, err := inv.watchArg()
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.api().DeleteWatchWithResponse(ctx, id)
	if err := check(r, err, http.StatusNoContent); err != nil {
		return err
	}
	return inv.print(map[string]any{"watch": id, "deleted": true}, nil)
}

func runWatchPauseResume(ctx context.Context, inv *invocation, pause bool) error {
	id, err := inv.watchArg()
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	var w *api.Watch
	if pause {
		r, err := s.api().PauseWatchWithResponse(ctx, id)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		w = r.JSON200
	} else {
		r, err := s.api().ResumeWatchWithResponse(ctx, id)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		w = r.JSON200
	}
	return inv.print(w, watchColumns)
}
