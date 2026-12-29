package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/pkg/brokerlocal"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// Owner confirmations from the CLI (28): the CLI asks the gateway for the statement over the exact connection,
// decodes it itself, refuses one that isn't the connection asked for, prints what the passkey will sign with a check
// code, and hands the passkey step to the owner's browser. It checks the assertion it gets back is over the challenge
// it recomputed, and creates with it as the web admin does (26). The gateway checks the assertion, and the broker
// checks it again against the owner passkeys it pinned.

// confirmPoll is how often the CLI asks whether the browser deposited the assertion.
const confirmPoll = 2 * time.Second

// createConfirmed creates body with an owner's passkey confirmation through the browser hand-off.
func (inv *invocation) createConfirmed(ctx context.Context, s *session, body api.ConnectionCreate) error {
	pr, err := s.admin().PrepareConnectionConfirmationWithResponse(ctx, body)
	if err := check(pr, err, http.StatusOK); err != nil {
		return confirmationProblem(err)
	}
	c := pr.JSON200
	st, err := base64.RawURLEncoding.DecodeString(c.Statement)
	if err != nil {
		return confirmationRefused("the gateway sent a statement that isn't base64url")
	}
	stmt, rec, err := inv.checkStatement(body, c, st)
	if err != nil {
		return err
	}
	cred, err := inv.confirmInBrowser(ctx, s, c.Statement, stmt, rec)
	if err != nil {
		return err
	}
	body.Confirmation = &api.ConnectionConfirmationProof{Statement: c.Statement, Credential: cred}
	key := newIdempotencyKey()
	r, err := s.admin().CreateConnectionWithResponse(ctx, &api.CreateConnectionParams{IdempotencyKey: &key}, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		return confirmationProblem(err)
	}
	return inv.print(r.JSON201, connectionColumns)
}

// confirmInBrowser shows the statement, hands it to the owner's browser and waits for the passkey's assertion over
// its challenge, checked against the gateway the CLI talks to.
func (inv *invocation) confirmInBrowser(ctx context.Context, s *session, statement string, stmt brokerlocal.ConnectionStatement, rec brokerlocal.ConnectionRecord) (map[string]any, error) {
	st, err := base64.RawURLEncoding.DecodeString(statement)
	if err != nil {
		return nil, confirmationRefused("the gateway sent a statement that isn't base64url")
	}
	challenge := brokerlocal.ConfirmationChallenge(st)
	code := brokerlocal.ConfirmationCheckCode(challenge)
	for _, l := range renderStatement(stmt, rec) {
		inv.note("%s", l)
	}
	inv.note("Check code: %s (type it on the confirmation page)", code)

	ho, err := s.admin().OpenConnectionConfirmationHandOffWithResponse(ctx, api.OpenConnectionConfirmationHandOffJSONRequestBody{Statement: statement})
	if err := check(ho, err, http.StatusCreated); err != nil {
		var p *kelso.Problem
		if errors.As(err, &p) && p.Code == "not_found" {
			return nil, clierr.New("not_found", clierr.ExitDenied, "this gateway can't hand an owner confirmation to the browser", selfHostedHint)
		}
		return nil, confirmationProblem(err)
	}
	cid := ho.JSON201.ChallengeId
	link := s.client.BaseURL() + "/confirm-connection/" + url.PathEscape(cid)
	inv.note("Confirm with your passkey, in a browser signed in as you: %s", link)
	if inv.env.StdoutTTY || inv.env.StdinTTY {
		inv.qr(link)
	}
	if !inv.flag("no_browser") && inv.env.OpenURL != nil && inv.env.StdoutTTY {
		_ = inv.env.OpenURL(link)
	}
	cred, err := inv.waitConfirmation(ctx, s, cid, time.Unix(int64(min(stmt.Exp, 1<<62)), 0))
	if err != nil {
		return nil, err
	}
	if err := checkClientData(cred, challenge, s.client.BaseURL()); err != nil {
		return nil, err
	}
	return cred, nil
}

// checkStatement decodes the statement and refuses one that isn't the connection asked for: another label,
// connector, major, config, scope or owner, a record id or broker other than the gateway named, options over
// another challenge, or a window that is over or too long.
func (inv *invocation) checkStatement(body api.ConnectionCreate, c *api.ConnectionConfirmation, st []byte) (brokerlocal.ConnectionStatement, brokerlocal.ConnectionRecord, error) {
	stmt, err := brokerlocal.DecodeStatement(st)
	if err != nil {
		return stmt, brokerlocal.ConnectionRecord{}, confirmationRefused("the gateway sent a statement that doesn't decode")
	}
	rec, err := brokerlocal.DecodeRecord(stmt.Rec)
	if err != nil {
		return stmt, rec, confirmationRefused("the gateway sent a statement whose connection doesn't decode")
	}
	scope := string(api.ConnectionCreateScopeShared)
	if body.Scope != nil {
		scope = string(*body.Scope)
	}
	config := map[string]string{}
	if body.Config != nil {
		config = *body.Config
	}
	now := inv.env.Now()
	var why string
	switch {
	case stmt.Label != body.Label:
		why = "its label is " + strconv.Quote(stmt.Label)
	case rec.Connector != body.Connector:
		why = "its connector is " + rec.Connector
	case body.Major != nil && rec.Major != uint(max(*body.Major, 0)):
		why = "its major version is " + strconv.FormatUint(uint64(rec.Major), 10)
	case !maps.Equal(rec.Config, config):
		why = "its config differs"
	case rec.Scope != scope:
		why = "its scope is " + rec.Scope
	case body.Owner != nil && rec.Owner != *body.Owner:
		why = "its owner is " + rec.Owner
	case rec.ID != c.ConnectionId || stmt.Brk != c.Broker:
		why = "it names another connection or broker than the gateway said"
	case optionsChallenge(c.PublicKey) != base64.RawURLEncoding.EncodeToString(brokerlocal.ConfirmationChallenge(st)):
		why = "the passkey options are over another challenge"
	case uint64(max(now.Unix(), 0)) >= stmt.Exp:
		why = "it expired"
	case stmt.Exp <= stmt.Iat || stmt.Exp-stmt.Iat > uint64(brokerlocal.MaxConfirmationLifetime/time.Second):
		why = "its window is too long"
	}
	if why != "" {
		return stmt, rec, confirmationRefused("the statement to confirm isn't the connection asked for: " + why)
	}
	return stmt, rec, nil
}

// optionsChallenge is the challenge of WebAuthn request options.
func optionsChallenge(pk map[string]any) string {
	s, _ := pk["challenge"].(string)
	return s
}

// renderStatement is what the passkey will sign, for the terminal, one line each: every field of the statement and
// its record. The note cleans each line of control characters, so no value can redraw the terminal.
func renderStatement(stmt brokerlocal.ConnectionStatement, rec brokerlocal.ConnectionRecord) []string {
	out := []string{"Your passkey will confirm this connection:"}
	line := func(k, v string) { out = append(out, fmt.Sprintf("  %-18s %s", k, v)) }
	line("label", stmt.Label)
	line("connector", fmt.Sprintf("%s v%d", rec.Connector, rec.Major))
	line("id", rec.ID)
	line("scope", rec.Scope)
	if rec.Owner != "" {
		line("owner", rec.Owner)
	}
	for _, k := range slices.Sorted(maps.Keys(rec.Config)) {
		line(k, rec.Config[k])
	}
	for _, slot := range slices.Sorted(maps.Keys(rec.Fence)) {
		for _, f := range rec.Fence[slot] {
			line("sends "+slot+" to", fenceURL(f))
		}
	}
	cl := rec.Ceiling
	line("access", cl.Access)
	line("operations", strings.Join(cl.Ops, ", "))
	line("raw HTTP", cl.Raw)
	line("MCP", cl.MCP)
	line("rate", fmt.Sprintf("%d/s, burst %d, %d at once", cl.Rate.RPS, cl.Rate.Burst, cl.Rate.Concurrency))
	if len(cl.RootPrincipals) > 0 {
		line("only for", strings.Join(cl.RootPrincipals, ", "))
	}
	if cl.Files != "" {
		line("files", cl.Files)
	}
	if cl.MaxFileBytes != nil {
		line("max file size", strconv.FormatUint(*cl.MaxFileBytes, 10)+" bytes")
	}
	for _, f := range cl.FileHosts {
		line("file host", fenceURL(f))
	}
	line("broker", stmt.Brk)
	line("valid until", time.Unix(int64(min(stmt.Exp, 1<<62)), 0).UTC().Format(time.RFC3339))
	return out
}

// fenceURL is a fence entry as a URL.
func fenceURL(f brokerlocal.FenceEntry) string {
	host := f.Host
	if f.Port != nil {
		host += ":" + strconv.Itoa(int(*f.Port))
	}
	return f.Scheme + "://" + host + f.PathPrefix
}

// waitConfirmation polls the hand-off until the browser deposits the assertion or the statement expires.
func (inv *invocation) waitConfirmation(ctx context.Context, s *session, cid string, exp time.Time) (map[string]any, error) {
	for {
		if err := inv.env.Sleep(ctx, confirmPoll); err != nil {
			return nil, err
		}
		r, err := s.admin().GetConnectionConfirmationHandOffWithResponse(ctx, cid)
		if err := check(r, err, http.StatusOK); err != nil {
			var p *kelso.Problem
			if errors.As(err, &p) && p.Code == "not_found" && !s.client.HasTopLevel(ctx, kelso.ResourceAPI) {
				return nil, clierr.New("step_up_required", clierr.ExitDenied, "the top-level sign-in expired before the confirmation finished",
					"run kelso login --admin again, then retry")
			}
			return nil, err
		}
		switch r.JSON200.Status {
		case api.ConfirmationHandOffStatusStatusCompleted:
			if r.JSON200.Credential == nil {
				return nil, confirmationRefused("the gateway answered completed without an assertion")
			}
			return *r.JSON200.Credential, nil
		case api.ConfirmationHandOffStatusStatusExpired:
			return nil, clierr.New("confirmation_invalid", clierr.ExitDenied, "the confirmation expired before the passkey step", "run the command again")
		}
		if !inv.env.Now().Before(exp) {
			return nil, clierr.New("confirmation_invalid", clierr.ExitDenied, "the confirmation expired before the passkey step", "run the command again")
		}
	}
}

// checkClientData refuses an assertion that isn't a WebAuthn get over challenge for the gateway's origin. The CLI
// can't check the signature (it doesn't know the passkey's key); the gateway and the broker do.
func checkClientData(cred map[string]any, challenge []byte, base string) error {
	resp, _ := cred["response"].(map[string]any)
	enc, _ := resp["clientDataJSON"].(string)
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return confirmationRefused("the assertion has no client data")
	}
	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&cd); err != nil {
		return confirmationRefused("the assertion's client data doesn't decode")
	}
	want, err := webOrigin(base)
	if err != nil {
		return err
	}
	switch {
	case cd.Type != "webauthn.get":
		return confirmationRefused("the assertion isn't a passkey sign-in")
	case cd.Challenge != base64.RawURLEncoding.EncodeToString(challenge):
		return confirmationRefused("the passkey signed another statement than the one shown here")
	case cd.Origin != want:
		return confirmationRefused("the passkey signed for another origin than this gateway")
	}
	return nil
}

// webOrigin is the origin a browser puts in clientDataJSON for the gateway at base (RFC 6454 serialization): the
// scheme and host in lower case, the port only when it isn't the scheme's default. The CLI's configured address may
// be written otherwise (https://Gateway.Example:443/).
func webOrigin(base string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	if u.Scheme == "" || u.Hostname() == "" {
		return "", fmt.Errorf("gateway address %q has no scheme or host", base)
	}
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host, nil
}

// confirmationRefused is a statement or assertion the CLI won't use.
func confirmationRefused(msg string) error {
	return clierr.New("confirmation_invalid", clierr.ExitDenied, msg, "nothing was created; run the command again")
}

// confirmationProblem adds the next step to a refusal of a confirmation: only an owner confirms, and the broker host
// pins the approvers.
func confirmationProblem(err error) error {
	var p *kelso.Problem
	if errors.As(err, &p) && p.Code == "level_required" {
		ce := clierr.FromProblem(p)
		ce.Hint = "only an owner confirms a connection with a passkey: an owner runs this, or the broker host creates it: kelso-broker connection add"
		return ce
	}
	return approversProblem(err)
}

// approversProblem adds the broker host's steps to approvers_unpinned: the broker has no owner passkeys to check a
// confirmation against until its host pins them (26).
func approversProblem(err error) error {
	var p *kelso.Problem
	if !errors.As(err, &p) || p.Refusal != brokerlocal.CodeApproversUnpinned {
		return err
	}
	ce := clierr.FromProblem(p)
	ce.Hint = "on the broker host, run kelso-broker approvers show, then kelso-broker approvers pin --expect <its digest>; or create it there: kelso-broker connection add"
	return ce
}
