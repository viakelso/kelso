package app

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// kelso connections status: the connections' health view (22 Screens: Connections, Health), the same reports the
// web admin's Health page shows. Without a connection, one line per connection and its most urgent fix; with one,
// every part of its report and every issue with its fix.

func init() {
	register(&command{
		name:    "connections status",
		summary: "Show whether your connections work and what to do about each problem",
		examples: []string{
			"kelso connections status",
			"kelso connections status github-org",
			"kelso connections status --json",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "connection"}}},
		run:  runConnectionsStatus,
	})
}

// statusColumns are the list's table: the state, the most urgent issue and its fix.
var statusColumns = []output.Column{
	{Header: "LABEL", Path: "label"}, {Header: "CONNECTOR", Path: "connector"}, {Header: "STATE", Path: "state"},
	{Header: "CREDENTIAL", Path: "credential"}, {Header: "BROKER", Path: "broker"}, {Header: "LAST OK", Path: "last_ok"},
	{Header: "ISSUE", Path: "issue"}, {Header: "FIX", Path: "fix"},
}

func runConnectionsStatus(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	if ref := inv.str("connection"); ref != "" {
		r, err := s.admin().GetConnectionHealthWithResponse(ctx, ref, nil)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		if inv.mode == output.JSON {
			return inv.print(r.JSON200, nil)
		}
		var b strings.Builder
		writeHealth(&b, *r.JSON200)
		_, err = io.WriteString(inv.env.Stdout, clierr.Mask(b.String(), inv.secrets...))
		return err
	}
	r, err := s.admin().ListConnectionHealthWithResponse(ctx, nil)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if inv.mode == output.JSON {
		return inv.print(r.JSON200, nil)
	}
	rows := make([]map[string]string, 0, len(r.JSON200.Items))
	for _, h := range r.JSON200.Items {
		row := map[string]string{"label": h.Label, "connector": h.Connector, "state": string(h.State),
			"credential": string(h.Credential.State), "broker": online(h.Broker.Online), "last_ok": stamp(h.Calls.LastOkAt),
			"issue": "-", "fix": "-"}
		if len(h.Issues) > 0 {
			row["issue"] = string(h.Issues[0].Code)
			row["fix"] = h.Issues[0].Fix.Label
			if c := h.Issues[0].Fix.Command; c != nil {
				row["fix"] = *c
			}
		}
		rows = append(rows, row)
	}
	return inv.print(rows, statusColumns)
}

// writeHealth writes one report for a person. Every value the gateway sent is cleaned of escapes and control
// characters (output.Clean): labels and account names come from people.
func writeHealth(w io.Writer, h api.ConnectionHealthReport) {
	c := output.Clean
	line := func(k, v string) { _, _ = fmt.Fprintf(w, "  %-12s %s\n", k, v) }
	_, _ = fmt.Fprintf(w, "%s (%s, %s): %s\n", c(h.Label), c(h.Connector), c(h.Connection), h.State)

	probe := string(h.Probe.Health)
	if h.Probe.Code != nil {
		probe += " (" + c(*h.Probe.Code) + ")"
	}
	line("probe", probe+", checked "+stamp(h.Probe.CheckedAt))

	cred := string(h.Credential.State) + ", set by " + string(h.Credential.Source)
	if h.Credential.AccountLabel != nil {
		cred += ", account " + c(*h.Credential.AccountLabel)
	}
	if h.Credential.ExpiresAt != nil {
		cred += ", expires " + stamp(h.Credential.ExpiresAt)
	}
	line("credential", cred)

	brk := online(h.Broker.Online)
	if h.Broker.Name != nil && *h.Broker.Name != "" {
		brk = c(*h.Broker.Name) + " " + brk
	} else if h.Broker.Id != nil {
		brk = c(*h.Broker.Id) + " " + brk
	}
	if h.Broker.Refused != nil {
		brk += ", refused: " + c(*h.Broker.Refused)
	}
	if h.Broker.LastSeen != nil {
		brk += ", last seen " + stamp(h.Broker.LastSeen)
	}
	line("broker", brk)

	line("last ok", stamp(h.Calls.LastOkAt))
	if e := h.Calls.LastError; e != nil {
		v := stamp(&e.At) + " " + string(e.Code)
		for _, x := range []*string{e.Detail, e.Refusal, e.Op, e.Call} {
			if x != nil && *x != "" {
				v += " · " + c(*x)
			}
		}
		line("last error", v)
	}
	if h.Calls.RateLimitedUntil != nil {
		line("rate limit", "until "+stamp(h.Calls.RateLimitedUntil))
	}
	if h.Usage != nil {
		for _, u := range *h.Usage {
			v := "kelso has counted no calls today"
			if u.Used != nil {
				v = fmt.Sprintf("about %d calls today", *u.Used)
			}
			v += " by this connection"
			if u.UsedByAll != nil {
				v += fmt.Sprintf(", about %d by all to this service", *u.UsedByAll)
			}
			v += fmt.Sprintf("; the limit is %d until %s", u.Limit, stamp(&u.ResetsAt))
			if u.Server != "" {
				v = c(u.Server) + ": " + v
			}
			for _, x := range u.Callers {
				who := x.Consumer
				if who == "" {
					who = "unknown"
				}
				v += fmt.Sprintf(" · %s %d", c(who), x.Used)
			}
			line("daily limit", v)
		}
	}
	wt := h.Watches
	if wt.Active+wt.Paused+wt.SourcesActive+wt.SourcesDegraded+wt.SourcesFailing > 0 {
		v := strconv.Itoa(wt.Active) + " active, " + strconv.Itoa(wt.Paused) + " paused; sources " +
			strconv.Itoa(wt.SourcesActive) + " ok, " + strconv.Itoa(wt.SourcesDegraded) + " slow, " +
			strconv.Itoa(wt.SourcesFailing) + " failing; last event " + stamp(wt.LastEventAt)
		if wt.Reason != nil {
			v += " (" + c(*wt.Reason) + ")"
		}
		line("watches", v)
	}
	if len(h.Issues) == 0 {
		_, _ = fmt.Fprintln(w, "No issues.")
		return
	}
	_, _ = fmt.Fprintln(w, "Issues:")
	for _, i := range h.Issues {
		_, _ = fmt.Fprintf(w, "  [%s] %s: %s\n", i.Severity, i.Code, c(i.Summary))
		if i.Help != nil {
			_, _ = fmt.Fprintf(w, "      why: %s\n", c(*i.Help))
		}
		_, _ = fmt.Fprintf(w, "      fix: %s\n", c(i.Fix.Label))
		if i.Fix.Command != nil {
			_, _ = fmt.Fprintf(w, "      run: %s\n", c(*i.Fix.Command))
		}
	}
}

func online(b bool) string {
	if b {
		return "online"
	}
	return "offline"
}

func stamp(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}
