package app

import (
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/gwtrust"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/sdk/go/api"
	"viakelso.com/kelso/sdk/go/seal"
)

func init() {
	register(&command{
		name:    "brokers join-token",
		summary: "Create a single-use join token for a broker group (passkey step-up); the secret is shown once",
		examples: []string{
			"kelso brokers join-token default",
			"kelso brokers join-token cloud-pool --ttl 15m --json",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "group", Required: true}}, Flags: []argv.Flag{
			{Name: "ttl", Kind: argv.String, Help: "validity, a Go duration of at most 1h (default: the gateway's)"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runJoinToken,
	})
	register(&command{
		name:     "brokers list",
		summary:  "List brokers: group, status, assurance, and the short authentication string of pending ones",
		examples: []string{"kelso brokers list", "kelso brokers list --status pending"},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "status", Kind: argv.String, Values: []string{"pending", "active", "revoked"}, Help: "only brokers with this status"},
		}},
		run: runBrokersList,
	})
	register(&command{
		name:     "brokers groups",
		summary:  "List broker groups: each is a set of interchangeable brokers that serve the same connections",
		examples: []string{"kelso brokers groups", "kelso brokers groups --json"},
		run:      runBrokerGroups,
	})
	register(&command{
		name:    "brokers rename",
		summary: "Give a broker a name for people (passkey step-up); an empty name clears it",
		examples: []string{
			"kelso brokers rename brk_01h… office-nas",
			`kelso brokers rename brk_01h… ""`,
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "broker", Required: true}, {Name: "name", Required: true}}, Flags: []argv.Flag{
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runBrokerRename,
	})
	register(&command{
		name: "brokers move",
		summary: "Move a broker to another group (passkey step-up); the connections it holds move with it and from " +
			"their next call policy sees the new group and its labels",
		examples: []string{"kelso brokers move brk_01h… corp-vpn", "kelso brokers move brk_01h… bgr_01h… --json"},
		spec: argv.Spec{Args: []argv.Arg{{Name: "broker", Required: true}, {Name: "group", Required: true}}, Flags: []argv.Flag{
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runBrokerMove,
	})
	register(&command{
		name: "brokers approve",
		summary: "Approve a pending broker (passkey step-up) after checking the short authentication string its host " +
			"printed against the broker's keys",
		examples: []string{
			"kelso brokers approve brk_01h…",
			"kelso brokers approve brk_01h… --sas E01G6-7JDGP-NMGWF-B3K2C --no-browser",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "broker", Required: true}}, Flags: []argv.Flag{
			{Name: "sas", Kind: argv.String, Help: "the short authentication string `kelso-broker join` printed on the broker host (asked on a terminal when not given)"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runBrokerApprove,
	})
	register(&command{
		name:    "brokers revoke",
		summary: "Revoke a broker (passkey step-up): its tunnel is closed, and it stays revoked",
		examples: []string{
			"kelso brokers revoke brk_01h…",
			"kelso brokers revoke brk_01h… --json",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "broker", Required: true}}, Flags: []argv.Flag{
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runBrokerRevoke,
	})
	register(&command{
		name:    "brokers group-set",
		summary: "Change a broker group's name, labels or required assurance (passkey step-up)",
		examples: []string{
			"kelso brokers group-set corp-vpn --label network=corp --label region=eu",
			"kelso brokers group-set corp-vpn --name corp --assurance self-reported",
			"kelso brokers group-set corp-vpn --clear-labels",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "group", Required: true}}, Flags: []argv.Flag{
			{Name: "name", Kind: argv.String, Help: "the new name: lower-case letters, digits and dashes"},
			{Name: "label", Kind: argv.Each, Help: "key=value; repeat for each label. The labels given replace the group's labels"},
			{Name: "clear-labels", Kind: argv.Bool, Help: "remove every label"},
			{Name: "assurance", Kind: argv.String, Values: []string{"none", "self-reported", "platform-attested"},
				Help: "the assurance a broker of the group must have"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runBrokerGroupSet,
	})
}

// brokerColumns and groupColumns are the table views of brokers and groups.
var (
	brokerColumns = []output.Column{
		{Header: "ID", Path: "id"}, {Header: "NAME", Path: "name"}, {Header: "GROUP", Path: "group"}, {Header: "STATUS", Path: "status"},
		{Header: "ASSURANCE", Path: "assurance"}, {Header: "VERSION", Path: "version"}, {Header: "CONNECTED", Path: "connected"},
	}
	groupColumns = []output.Column{
		{Header: "ID", Path: "id"}, {Header: "NAME", Path: "name"}, {Header: "ASSURANCE", Path: "required_assurance"}, {Header: "LABELS", Path: "labels"},
	}
	movedColumns = []output.Column{
		{Header: "BROKER", Path: "broker.id"}, {Header: "FROM", Path: "from"}, {Header: "TO", Path: "broker.group"}, {Header: "CONNECTIONS", Path: "connections"},
	}
)

func runBrokersList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	params := &api.ListBrokersParams{}
	if st := inv.str("status"); st != "" {
		bs := api.BrokerStatus(st)
		params.Status = &bs
	}
	r, err := s.admin().ListBrokersWithResponse(ctx, params)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200.Items, brokerColumns)
}

func runBrokerGroups(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().ListBrokerGroupsWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200.Items, groupColumns)
}

func runBrokerRename(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	brk := inv.str("broker")
	body := api.BrokerRename{Name: inv.str("name")}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/brokers/{broker}/rename",
		map[string]string{"broker": brk}, body, fmt.Sprintf("Rename broker %s to %q", brk, body.Name))
	if err != nil {
		return err
	}
	r, err := s.admin().RenameBrokerWithResponse(ctx, brk, &api.RenameBrokerParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, brokerColumns)
}

// runBrokerApprove approves a pending broker like a pairing (22 Screens: Brokers): the operator gives the string the
// broker's host printed, the CLI recomputes it from the broker's keys and the gateway identity it verified itself
// (never the gateway's own sas field), and only then asks for the step-up, which binds the same string. The verified
// broker is pinned, so a credential sealed to it later needs no string.
func runBrokerApprove(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	brk := inv.str("broker")
	gr, err := s.admin().GetBrokerWithResponse(ctx, brk)
	if err := check(gr, err, http.StatusOK); err != nil {
		return err
	}
	b := *gr.JSON200
	if b.Id != brk {
		return clierr.New("broker_mismatch", clierr.ExitDenied, "the gateway answered for another broker", "")
	}
	if b.Status != api.BrokerStatusPending {
		return clierr.New("conflict", clierr.ExitOther, "broker "+brk+" is "+string(b.Status)+", not pending", "")
	}
	last := s.trust.Last()
	if last == nil {
		return clierr.New(gwtrust.CodeBindingMissing, clierr.ExitDenied, "the gateway connection was not verified", "")
	}
	gw := seal.Gateway{Pinned: last.Checked.GID, IdentityPub: last.Checked.IdentityPub, Chain: last.Discovery.IdentityChain}
	typed := inv.str("sas")
	if typed == "" {
		if !inv.env.StdinTTY {
			return clierr.Usage("pass --sas with the string `kelso-broker join` printed on the broker host")
		}
		inv.note("Type the short authentication string `kelso-broker join` printed on the broker host:")
		line, err := readLineContext(ctx, inv.env.Stdin)
		if err != nil {
			return err
		}
		if typed = strings.TrimSpace(line); typed == "" {
			return clierr.Usage("no short authentication string entered")
		}
	}
	verified, err := seal.Default.VerifyBroker(b, gw, typed)
	if err != nil {
		return clierr.New("broker_mismatch", clierr.ExitDenied, err.Error(),
			"don't approve this broker; check its host's `kelso-broker join` output with its operator")
	}
	inv.note("Broker %s: %s", brk, describeBroker(b))
	// The string as recomputed here: the one typed, in its canonical form.
	body := api.ApproveBrokerJSONRequestBody{Sas: verified.SAS}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/brokers/{broker}/approve",
		map[string]string{"broker": brk}, body, fmt.Sprintf("Approve broker %s (%s)", brk, describeBroker(b)))
	if err != nil {
		return err
	}
	r, err := s.admin().ApproveBrokerWithResponse(ctx, brk, &api.ApproveBrokerParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if s.cfg.Pins == nil {
		s.cfg.Pins = map[string]seal.Pin{}
	}
	s.cfg.Pins[verified.Broker] = verified.Pin()
	if err := s.store.Save(s.cfg); err != nil {
		inv.note("warning: could not save the broker pin: %v", err)
	}
	return inv.print(r.JSON200, brokerColumns)
}

// describeBroker is what a person checks before approving: the group, the host it claims and where it registered
// from (the gateway's view; a NAT shows its own address).
func describeBroker(b api.Broker) string {
	parts := []string{"group " + b.Group}
	if b.HostClaims != nil {
		keys := slices.Sorted(maps.Keys(*b.HostClaims))
		for _, k := range keys {
			parts = append(parts, k+" "+(*b.HostClaims)[k])
		}
	}
	if b.RegisteredFrom != nil && *b.RegisteredFrom != "" {
		parts = append(parts, "registered from "+*b.RegisteredFrom)
	}
	return strings.Join(parts, ", ")
}

func runBrokerRevoke(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	brk := inv.str("broker")
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/brokers/{broker}/revoke",
		map[string]string{"broker": brk}, nil, fmt.Sprintf("Revoke broker %s", brk))
	if err != nil {
		return err
	}
	r, err := s.admin().RevokeBrokerWithResponse(ctx, brk, &api.RevokeBrokerParams{KelsoStepUp: &hdr})
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	delete(s.cfg.Pins, brk)
	if err := s.store.Save(s.cfg); err != nil {
		inv.note("warning: could not drop the broker pin: %v", err)
	}
	inv.note("Revoked; its tunnel is closed. It stays revoked. To use its host again, set the broker's folder there aside, join " +
		"a new broker with a new join token and connect its accounts again.")
	return inv.print(r.JSON200, brokerColumns)
}

// brokerGroupID is the id of the broker group that ref, an id or a name, refers to: a change names it by the id only.
func brokerGroupID(ctx context.Context, s *session, ref string) (string, error) {
	return idByName(ctx, ref, named[api.BrokerGroup]{what: "broker group", prefix: "bgr_", list: "kelso brokers groups",
		page: func(ctx context.Context, _ *string) ([]api.BrokerGroup, *string, bool, error) {
			r, err := s.admin().ListBrokerGroupsWithResponse(ctx)
			if err := check(r, err, http.StatusOK); err != nil {
				return nil, nil, false, err
			}
			return r.JSON200.Items, nil, true, nil
		},
		ref: func(g api.BrokerGroup) (string, string) { return g.Id, g.Name },
	})
}

func runBrokerMove(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	brk := inv.str("broker")
	group, err := brokerGroupID(ctx, s, inv.str("group"))
	if err != nil {
		return err
	}
	body := api.BrokerMove{Group: group}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/brokers/{broker}/move",
		map[string]string{"broker": brk}, body, fmt.Sprintf("Move broker %s to group %s", brk, inv.str("group")))
	if err != nil {
		return err
	}
	r, err := s.admin().MoveBrokerWithResponse(ctx, brk, &api.MoveBrokerParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if n := len(r.JSON200.Connections); n > 0 {
		inv.note("%d connection(s) moved with the broker; policy matches them with the new group and its labels from their next call.", n)
	}
	inv.note("The broker reconnects into the new group.")
	return inv.print(r.JSON200, movedColumns)
}

func runBrokerGroupSet(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	body := api.BrokerGroupUpdate{}
	if n := inv.str("name"); n != "" {
		body.Name = &n
	}
	pairs, _ := inv.res.Values["label"].([]string)
	if len(pairs) > 0 && inv.flag("clear_labels") {
		return clierr.Usage("--label and --clear-labels don't go together")
	}
	if len(pairs) > 0 || inv.flag("clear_labels") {
		lbl := map[string]string{}
		for _, p := range pairs {
			k, v, ok := strings.Cut(p, "=")
			if !ok || k == "" {
				return clierr.Usage("--label takes key=value, e.g. --label network=corp")
			}
			lbl[k] = v
		}
		body.Labels = &lbl
	}
	if a := inv.str("assurance"); a != "" {
		ra := api.BrokerGroupUpdateRequiredAssurance(a)
		body.RequiredAssurance = &ra
	}
	if body.Name == nil && body.Labels == nil && body.RequiredAssurance == nil {
		return clierr.Usage("nothing to change: give --name, --label, --clear-labels or --assurance")
	}
	group, err := brokerGroupID(ctx, s, inv.str("group"))
	if err != nil {
		return err
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/broker-groups/{group}/settings",
		map[string]string{"group": group}, body, fmt.Sprintf("Change broker group %s", inv.str("group")))
	if err != nil {
		return err
	}
	r, err := s.admin().UpdateBrokerGroupWithResponse(ctx, group, &api.UpdateBrokerGroupParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, groupColumns)
}

// runJoinToken creates a join token and checks that the gateway identity it carries (the gid the broker will pin)
// is the identity this CLI verified on its own connection, so a token for another gateway is never handed out.
func runJoinToken(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	body := api.CreateJoinTokenJSONRequestBody{}
	if ttl := inv.str("ttl"); ttl != "" {
		d, err := time.ParseDuration(ttl)
		if err != nil || d <= 0 || d > time.Hour {
			return clierr.Usage("--ttl must be a duration of at most 1h, e.g. 15m")
		}
		body.Ttl = &ttl
	}
	group, err := brokerGroupID(ctx, s, inv.str("group"))
	if err != nil {
		return err
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/broker-groups/{group}/join-tokens",
		map[string]string{"group": group}, body, fmt.Sprintf("Create a join token for broker group %s", inv.str("group")))
	if err != nil {
		return err
	}
	r, err := s.admin().CreateJoinTokenWithResponse(ctx, group, &api.CreateJoinTokenParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		return err
	}
	tok := r.JSON201
	if s.trust != nil {
		last := s.trust.Last()
		gid, derr := base64.RawURLEncoding.DecodeString(tok.GatewayIdentity)
		if last == nil || derr != nil || !gatewayid.EqualGID(gid, last.Checked.GID) {
			return clierr.New(gwtrust.CodeIdentityChanged, clierr.ExitDenied,
				"the join token names another gateway identity than the one this CLI verified",
				"do not use this token (it stays valid until "+output.Clean(tok.ExpiresAt.Format(time.RFC3339))+
					"; there is no revoke route, so let it expire) and check the gateway with its operator")
		}
		inv.note("The broker will pin gateway identity %s.", gatewayid.Fingerprint(gid))
	}
	inv.note("Hand the command over to the broker host's operator out of band; the token is single-use and expires at %s.",
		output.Clean(tok.ExpiresAt.Format(time.RFC3339)))
	return inv.print(tok, nil)
}
