package app

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/pkg/brokerlocal"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// Connector updates (09): a connection keeps the fence and credential slots of the connector version it was created
// under; refreshing gives it the current version's defaults in place, with its id, label, account and policy.
func init() {
	register(&command{
		name: "connections refresh",
		summary: "Update a connection to its connector's current default fence and credential slots (passkey step-up, " +
			"or an owner confirmation on a confirmed broker); its id, label, account and policy stay",
		examples: []string{
			"kelso connections refresh work-jira --dry-run",
			"kelso connections refresh work-gmail",
			"kelso connections refresh con_… --no-browser",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}, Flags: []argv.Flag{
			{Name: "dry-run", Kind: argv.Bool, Help: "show what would change; change nothing"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runRefresh,
	})
}

var refreshPlanColumns = []output.Column{
	{Header: "CONNECTION", Path: "connection"}, {Header: "LABEL", Path: "label"}, {Header: "FROM", Path: "from_version"},
	{Header: "TO", Path: "to_version"}, {Header: "UP TO DATE", Path: "up_to_date"}, {Header: "SIGN IN AGAIN", Path: "sign_in_again"},
}

func runRefresh(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	conn, err := inv.connectionID(ctx, s, inv.str("connection"))
	if err != nil {
		return err
	}
	pr, err := s.admin().GetConnectionRefreshWithResponse(ctx, conn)
	if err := check(pr, err, http.StatusOK); err != nil {
		return err
	}
	pl := *pr.JSON200
	if pl.Connection != conn {
		return confirmationRefused("the gateway answered for another connection")
	}
	for _, l := range refreshLines(pl) {
		inv.note("%s", l)
	}
	if inv.flag("dry_run") {
		return inv.print(pl, refreshPlanColumns)
	}
	var out *api.Connection
	if pl.Confirmation {
		out, err = inv.refreshConfirmed(ctx, s, pl)
	} else {
		out, err = inv.refreshStepUp(ctx, s, pl)
	}
	if err != nil {
		return err
	}
	if err := inv.print(out, connectionColumns); err != nil {
		return err
	}
	if pl.SignInAgain {
		inv.note("If %s signs in with OAuth, sign in again to grant the scopes %s asks for now: kelso connections oauth %s",
			pl.Label, pl.Connector, pl.Label)
	}
	return nil
}

// refreshLines is the plan for the terminal.
func refreshLines(pl api.ConnectionRefreshPlan) []string {
	if pl.UpToDate {
		return []string{fmt.Sprintf("Connection %s (%s) is up to date with %s %s: its fence and credential slots are "+
			"the connector's current defaults", pl.Label, pl.Connection, pl.Connector, pl.ToVersion)}
	}
	from := "a version kelso didn't record"
	if pl.FromVersion != nil {
		from = *pl.FromVersion
	}
	out := []string{fmt.Sprintf("Connection %s (%s): %s %s → %s", pl.Label, pl.Connection, pl.Connector, from, pl.ToVersion)}
	for _, u := range pl.Added {
		out = append(out, "  + sends the credential to "+u)
	}
	for _, u := range pl.Removed {
		out = append(out, "  - no longer sends the credential to "+u)
	}
	for _, sl := range pl.SlotsAdded {
		out = append(out, "  + credential slot "+sl)
	}
	for _, sl := range pl.SlotsRemoved {
		out = append(out, "  - credential slot "+sl)
	}
	if len(pl.Added) == 0 && len(pl.Removed) == 0 && len(pl.SlotsAdded) == 0 && len(pl.SlotsRemoved) == 0 {
		// The fence and slots are already the connector's (a connection made under a version that had them): the
		// refresh only records the version, which says whether its OAuth token may lack the connector's scopes.
		out = append(out, "  records the version only: the fence and credential slots are already "+pl.Connector+" "+
			pl.ToVersion+"'s")
	}
	if pl.SignInAgain && pl.Scopes != nil {
		// The manifest's scopes, each as the service writes it (Linear's "read,write" is one scope string).
		q := make([]string, len(*pl.Scopes))
		for i, sc := range *pl.Scopes {
			q[i] = strconv.Quote(sc)
		}
		out = append(out, "  if the connection signs in with OAuth (not an API key or token), sign in again afterwards: "+
			"the connector now asks for scopes from "+strings.Join(q, ", "))
	}
	return out
}

func (inv *invocation) refreshStepUp(ctx context.Context, s *session, pl api.ConnectionRefreshPlan) (*api.Connection, error) {
	summary := fmt.Sprintf("Refresh connection %q (%s) to %s %s", pl.Label, pl.Connection, pl.Connector, pl.ToVersion)
	if len(pl.Added) > 0 {
		summary += ", adding " + strings.Join(pl.Added, ", ")
	}
	if len(pl.SlotsAdded) > 0 {
		summary += ", with the new credential slots " + strings.Join(pl.SlotsAdded, ", ")
	}
	// The body names the plan shown above: the gateway lists that plan's changes on the passkey page and applies
	// that plan or none.
	body := api.ConnectionRefresh{Plan: &pl.Plan}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/connections/{connection}/refresh",
		map[string]string{"connection": pl.Connection}, body, summary)
	if err != nil {
		return nil, err
	}
	r, err := s.admin().RefreshConnectionWithResponse(ctx, pl.Connection, &api.RefreshConnectionParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusOK); err != nil {
		// The broker turned to confirmed mode since the plan: it asks for an owner confirmation.
		var p *kelso.Problem
		if errors.As(err, &p) && p.Refusal == brokerlocal.CodeConfirmationRequired {
			return inv.refreshConfirmed(ctx, s, pl)
		}
		return nil, approversProblem(err)
	}
	return r.JSON200, nil
}

// refreshConfirmed refreshes with an owner's passkey confirmation of the exact record, through the browser hand-off.
func (inv *invocation) refreshConfirmed(ctx context.Context, s *session, pl api.ConnectionRefreshPlan) (*api.Connection, error) {
	cr, err := s.admin().PrepareConnectionRefreshConfirmationWithResponse(ctx, pl.Connection)
	if err := check(cr, err, http.StatusOK); err != nil {
		return nil, confirmationProblem(err)
	}
	c := cr.JSON200
	st, err := base64.RawURLEncoding.DecodeString(c.Statement)
	if err != nil {
		return nil, confirmationRefused("the gateway sent a statement that isn't base64url")
	}
	stmt, rec, err := inv.checkRefreshStatement(pl, c, st)
	if err != nil {
		return nil, err
	}
	cred, err := inv.confirmInBrowser(ctx, s, c.Statement, stmt, rec)
	if err != nil {
		return nil, err
	}
	r, err := s.admin().RefreshConnectionWithResponse(ctx, pl.Connection, &api.RefreshConnectionParams{},
		api.ConnectionRefresh{Plan: &pl.Plan, Confirmation: &api.ConnectionConfirmationProof{Statement: c.Statement, Credential: cred}})
	if err := check(r, err, http.StatusOK); err != nil {
		return nil, confirmationProblem(err)
	}
	return r.JSON200, nil
}

// checkRefreshStatement refuses a statement that isn't the refresh planned: another label, connection, connector or
// broker, a fence other than the plan's, options over another challenge, or a window that is over or too long.
func (inv *invocation) checkRefreshStatement(pl api.ConnectionRefreshPlan, c *api.ConnectionConfirmation, st []byte) (brokerlocal.ConnectionStatement, brokerlocal.ConnectionRecord, error) {
	stmt, err := brokerlocal.DecodeStatement(st)
	if err != nil {
		return stmt, brokerlocal.ConnectionRecord{}, confirmationRefused("the gateway sent a statement that doesn't decode")
	}
	rec, err := brokerlocal.DecodeRecord(stmt.Rec)
	if err != nil {
		return stmt, rec, confirmationRefused("the gateway sent a statement whose connection doesn't decode")
	}
	var fence []string
	for _, es := range rec.Fence {
		for _, e := range es {
			fence = append(fence, fenceURL(e))
		}
	}
	slices.Sort(fence)
	fence = slices.Compact(fence)
	want := slices.Clone(pl.Fence)
	slices.Sort(want)
	now := inv.env.Now()
	var why string
	switch {
	case stmt.Label != pl.Label:
		why = "its label is " + strconv.Quote(stmt.Label)
	case rec.ID != pl.Connection || rec.ID != c.ConnectionId:
		why = "it names another connection"
	case rec.Connector != pl.Connector:
		why = "its connector is " + rec.Connector
	case stmt.Brk != c.Broker:
		why = "it names another broker than the gateway said"
	case !slices.Equal(fence, slices.Compact(want)):
		why = "its fence isn't the one planned"
	case optionsChallenge(c.PublicKey) != base64.RawURLEncoding.EncodeToString(brokerlocal.ConfirmationChallenge(st)):
		why = "the passkey options are over another challenge"
	case uint64(max(now.Unix(), 0)) >= stmt.Exp:
		why = "it expired"
	case stmt.Exp <= stmt.Iat || stmt.Exp-stmt.Iat > uint64(brokerlocal.MaxConfirmationLifetime/time.Second):
		why = "its window is too long"
	}
	if why != "" {
		return stmt, rec, confirmationRefused("the statement to confirm isn't the refresh planned: " + why)
	}
	return stmt, rec, nil
}
