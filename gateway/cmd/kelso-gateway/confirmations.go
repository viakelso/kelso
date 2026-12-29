package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"viakelso.com/kelso/gateway/internal/confirm"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/termout"
)

// The workspace's confirmation settings from the host (ADR-0027 §4, §6, §7):
//
//	kelso-gateway admin confirmations set passkey|upstream|per_person  change how step-ups and approvals are confirmed
//	kelso-gateway admin confirmations show                             print the settings
//
// Host access is the root of trust, as for enrol codes: set needs no confirmation and no second person, works in a
// workspace with one owner, and can always switch (the API refuses a switch to passkey by an owner without one).
// Every change ends the open challenges and unsigned statements and is audited (settings.confirmations_changed, via
// host).

const confirmationsUsage = `usage: kelso-gateway admin confirmations set|show [flags]

  set passkey|upstream|per_person  change how step-ups and approvals are confirmed: everyone with a passkey,
        everyone at the provider, or per person (per_person, the default): a passkey from anyone who has one, and at
        the provider from anyone without one, each confirmation there proving acr_any/amr_any itself
        [--floor-passkey on|off] (upstream, per_person: floor actions confirmed at the provider need a passkey as
        well; asked for when confirmations start to use the provider)
        [--allow-password-only on|off] (on needs --accept-password-only)
  show  print the settings (--json)`

// upstreamNotice is what the host is told before confirmations move to the provider (ADR-0027 §6).
var upstreamNotice = []string{
	"Anyone who can complete a fresh sign-in at the provider as a user can approve and widen as that user: the person, the provider's administrators, and anyone who takes over the provider or the user's credentials there.",
	"A confirmation is only as phishing-resistant as the provider's sign-in, and the provider's page doesn't show what is approved (kelso's page does).",
	"Two people confirming is no defence against the provider unless floor actions also need a passkey (--floor-passkey on), recommended wherever the approvers of floor ops have passkeys.",
	"A provider that signs users in without interaction despite prompt=login confirms without the person: require interactive methods (amr_any) and re-authentication at the provider.",
	"A provider outage stops every approval and step-up; recovery is this command.",
}

func cmdConfirmations(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || (args[0] != "set" && args[0] != "show") {
		_, _ = fmt.Fprintln(stderr, confirmationsUsage)
		return errors.New("admin confirmations: set or show")
	}
	verb := args[0]
	fs := flag.NewFlagSet("admin confirmations "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	asJSON := fs.Bool("json", false, "print JSON")
	floor := fs.String("floor-passkey", "", "on or off: floor actions confirmed at the provider need a passkey as well (upstream, per_person)")
	pwd := fs.String("allow-password-only", "", "on or off: accept a provider sign-in that is a password alone")
	accept := fs.Bool("accept-password-only", false, "acknowledge that a password alone at the provider would confirm")
	rest := args[1:]
	method := ""
	if verb == "set" {
		if len(rest) == 0 || (rest[0] != string(core.ConfirmPasskey) && rest[0] != string(core.ConfirmUpstream) &&
			rest[0] != string(core.ConfirmPerPerson)) {
			_, _ = fmt.Fprintln(stderr, confirmationsUsage)
			return errors.New("admin confirmations set: passkey, upstream or per_person")
		}
		method, rest = rest[0], rest[1:]
	}
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("admin confirmations %s: unexpected argument %q", verb, fs.Arg(0))
	}
	given := flagsGiven(fs)
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	up, err := hostUpstream(h)
	if err != nil {
		return err
	}
	conf, err := confirm.New(confirm.Config{Workspace: h.cfg.Workspace, Store: h.db, Upstream: up, Audit: h.alog})
	if err != nil {
		return err
	}
	cur, err := conf.Settings(ctx)
	if err != nil {
		return err
	}
	if verb == "show" {
		return printConfirmations(stdout, cur, false, *asJSON)
	}
	next := cur
	next.Method = core.ConfirmMethod(method)
	if next.FloorPasskey, err = onOffFlag("floor-passkey", *floor, given["floor-passkey"], cur.FloorPasskey); err != nil {
		return err
	}
	if next.AllowPasswordOnly, err = onOffFlag("allow-password-only", *pwd, given["allow-password-only"], cur.AllowPasswordOnly); err != nil {
		return err
	}
	// Confirmations that start to use the provider: the host chooses the floor passkey, and is told what it means.
	toProvider := next.Method != core.ConfirmPasskey && cur.Method != next.Method
	if toProvider && !given["floor-passkey"] {
		return fmt.Errorf("switching to %s: choose whether floor actions confirmed at the provider also need a passkey (--floor-passkey on|off; on is recommended wherever the approvers of floor ops have passkeys)", next.Method)
	}
	if toProvider && !*asJSON {
		p := termout.New(stderr)
		p.Section("Confirmations at the provider")
		for _, n := range upstreamNotice {
			p.Note("%s", n)
		}
		if err := p.Err(); err != nil {
			return err
		}
	}
	st, err := conf.SetHost(ctx, next, confirm.ChangeOptions{Host: true, Acknowledged: *accept}, "")
	if err != nil {
		return err
	}
	return printConfirmations(stdout, st, st.Method == core.ConfirmPasskey && cur.Method != core.ConfirmPasskey, *asJSON)
}

// onOffFlag reads an on|off flag, cur when it wasn't given.
func onOffFlag(name, v string, given, cur bool) (bool, error) {
	switch {
	case !given:
		return cur, nil
	case v == "on":
		return true, nil
	case v == "off":
		return false, nil
	}
	return false, fmt.Errorf("--%s: on or off", name)
}

func printConfirmations(w io.Writer, st confirm.Settings, toPasskey, asJSON bool) error {
	if asJSON {
		return printJSON(w, map[string]any{"method": st.Method, "floor_passkey": st.FloorPasskey,
			"allow_password_only": st.AllowPasswordOnly})
	}
	p := termout.New(w)
	p.Section("Confirmations")
	p.Fields("method", string(st.Method), "floor passkey", onOffText(st.FloorPasskey),
		"password-only sign-ins", onOffText(st.AllowPasswordOnly))
	if st.AllowPasswordOnly {
		p.Note("A password alone at the provider confirms step-ups and approvals (acknowledged: %s).", st.PasswordOnlyAck)
	}
	if toPasskey {
		p.Note("Users without a passkey enrol one with an enrol code: kelso-gateway admin enrol-code --account HANDLE.")
	}
	return p.Err()
}

func onOffText(b bool) string {
	if b {
		return "on"
	}
	return "off"
}
