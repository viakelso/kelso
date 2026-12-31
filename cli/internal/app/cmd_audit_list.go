package app

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

var auditColumns = []output.Column{
	{Header: "SEQ", Path: "seq"}, {Header: "TIME", Path: "time"}, {Header: "KIND", Path: "kind"},
	{Header: "EVENT", Path: "entry.event"}, {Header: "OP", Path: "entry.op"}, {Header: "SUMMARY", Path: "content.summary", Else: "entry.summary"}, // an entry from before the split has no content
	{Header: "STATE", Path: "state"},
}

var auditKinds = []string{"call", "refusal", "approval", "content", "admin", "auth", "config", "staff", "system"}

// Audit list limits: the default number of entries shown, the most one command reads, and the API's page size.
const (
	auditListDefault = 100
	auditListMax     = 10000
	auditPageMax     = 200
)

func init() {
	register(&command{
		name:    "audit list",
		summary: "List audit entries in sequence order, filtered as the gateway filters them (not verified: see audit verify)",
		examples: []string{
			"kelso audit list",
			"kelso audit list --kind approval --since-seq 18000 --json",
			"kelso audit list --connection github-org --principal agt_… --limit 500",
			"kelso audit list --kind refusal --since 2026-12-01 --until 2026-12-07",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "since-seq", Kind: argv.String, Help: "entries after this sequence number (default: from the first)"},
			{Name: "since", Kind: argv.String, Help: "written at or after: a duration back from now (24h, 7d), a day (2026-12-01) or an RFC 3339 time"},
			{Name: "until", Kind: argv.String, Help: "written before: a duration back from now, a day (that day included) or an RFC 3339 time"},
			{Name: "kind", Kind: argv.String, Values: auditKinds, Help: "only entries of this kind"},
			{Name: "connection", Kind: argv.String, Help: "only entries about this connection (its id or label)"},
			{Name: "principal", Kind: argv.String, Help: "only entries of this user, agent, device or app (an agent sees only its own)"},
			{Name: "limit", Kind: argv.String, Help: fmt.Sprintf("at most this many entries (default %d, at most %d)", auditListDefault, auditListMax)},
		}},
		run: runAuditList,
	})
}

func runAuditList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	params := &api.ListAuditEntriesParams{}
	since := 0
	if v := inv.str("since_seq"); v != "" {
		if since, err = strconv.Atoi(v); err != nil || since < 0 {
			return clierr.Usage("--since-seq takes a sequence number (0 or more)")
		}
	}
	sinceT, untilT, err := timeRange(inv.str("since"), inv.str("until"), time.Now())
	if err != nil {
		return err
	}
	if !sinceT.IsZero() {
		params.Since = &sinceT
	}
	if !untilT.IsZero() {
		params.Until = &untilT
	}
	want := auditListDefault
	if v := inv.str("limit"); v != "" {
		if want, err = strconv.Atoi(v); err != nil || want < 1 || want > auditListMax {
			return clierr.Usage(fmt.Sprintf("--limit takes a number from 1 to %d", auditListMax))
		}
	}
	if v := inv.str("kind"); v != "" {
		k := api.AuditKind(v)
		params.Kind = &k
	}
	if v := inv.str("connection"); v != "" {
		id, err := inv.connectionID(ctx, s, v)
		if err != nil {
			return err
		}
		params.Connection = &id
	}
	if v := strings.TrimSpace(inv.str("principal")); v != "" {
		if len(v) > maxFilterLen || strings.ContainsAny(v, " \t\r\n") {
			return clierr.Usage(fmt.Sprintf("--principal takes one id of at most %d characters", maxFilterLen))
		}
		params.Principal = &v
	}
	all := []api.AuditEntry{}
	pending := 0
	for len(all) < want {
		params.SinceSeq = &since
		page := min(want-len(all), auditPageMax)
		params.Limit = &page
		r, err := s.api().ListAuditEntriesWithResponse(ctx, params)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		all = append(all, r.JSON200.Items...)
		pending = r.JSON200.Pending
		if r.JSON200.Complete || len(r.JSON200.Items) == 0 {
			break
		}
		// The next page starts after next (the last sequence number of this one).
		next := r.JSON200.Items[len(r.JSON200.Items)-1].Seq
		if r.JSON200.Next != nil {
			if n, err := strconv.Atoi(*r.JSON200.Next); err == nil {
				next = n
			}
		}
		if next <= since {
			return clierr.New("bad_response", clierr.ExitOther, "the gateway's next page doesn't move forward", "")
		}
		since = next
	}
	if len(all) > want {
		all = all[:want]
	}
	if pending > 0 {
		inv.note("%d entries are committed but not sequenced yet", pending)
	}
	return inv.print(all, auditColumns)
}
