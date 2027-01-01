package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Who may use a shared connection (14 Shared and personal connections), and the owner's own policy entry for a
// personal connection (DP; the workspace-wide policy can only narrow it). Both routes ask for a step-up only when the
// change widens, so the CLI sends without one first and gets one when the gateway asks. Each takes the connection's
// id or label, which connectionID resolves like the other connection commands.

var membersColumns = []output.Column{{Header: "EVERYONE", Path: "everyone"}, {Header: "USERS", Path: "users"}, {Header: "AGENTS", Path: "agents"}}

func init() {
	register(&command{
		name: "connections members",
		summary: "Show who may use a shared connection, or set it with --users, --agents or --everyone (a step-up when it " +
			"widens); a personal connection's only member is its owner",
		examples: []string{
			"kelso connections members github-org",
			"kelso connections members github-org --users usr_…,usr_…",
			"kelso connections members github-org --users usr_… --agents agt_…",
			"kelso connections members github-org --everyone",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}, Flags: []argv.Flag{
			{Name: "users", Kind: argv.List, Help: "the only users who may use it (usr_… ids, comma-separated)"},
			{Name: "agents", Kind: argv.List, Help: "the only agents of the workspace who may use it (agt_… ids, comma-separated); without it those listed stay"},
			{Name: "everyone", Kind: argv.Bool, Help: "every member of the workspace may use it"},
			noBrowser,
		}},
		run: runConnectionMembers,
	})
	register(&command{
		name:     "connections policy get",
		summary:  "Show your own policy entry for your personal connection: its shortcut and rules, and its version (etag)",
		examples: []string{"kelso connections policy get my-gmail", "kelso connections policy get my-gmail --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}},
		run:      runConnectionPolicyGet,
	})
	register(&command{
		name: "connections policy set",
		summary: "Replace your own policy entry for your personal connection from a JSON file ({shortcut, marked, unknown, tool_definitions, sensitive, rules}); " +
			"a widening one needs your step-up. Admins can only narrow it through the workspace policy",
		examples: []string{
			"kelso connections policy set my-gmail --file entry.json",
			`echo '{"shortcut":"read-only"}' | kelso connections policy set my-gmail --file -`,
			`echo '{"shortcut":"full-access","marked":"follow","unknown":"allow","tool_definitions":"any","sensitive":"mark"}' | kelso connections policy set my-gmail --file -`,
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}, Flags: []argv.Flag{
			{Name: "file", Kind: argv.String, Required: true, Help: "the entry as JSON; - reads standard input. The shortcut sets the four permissions; marked, unknown, tool_definitions and sensitive beside it say how far they reach"},
			noBrowser,
		}},
		run: runConnectionPolicySet,
	})
	register(&command{
		name: "connections policy follow",
		summary: "Let your personal connection follow the workspace again, after it kept its settings because somebody " +
			"else loosened the workspace, and remove the notice (needs your step-up when it loosens something)",
		examples: []string{"kelso connections policy follow my-gmail", "kelso connections policy follow my-gmail --no-browser"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}, Flags: []argv.Flag{noBrowser}},
		run:      runConnectionPolicyFollow,
	})
}

// keepsNote names the personal connections of other members that keep their settings when the workspace is loosened,
// and says what happens to them; nothing without any.
func keepsNote(inv *invocation, labels *[]string) {
	if labels == nil || len(*labels) == 0 {
		return
	}
	inv.note("Not for these personal connections of other members, which keep the settings they have until their owner "+
		"follows the workspace again: %s", output.Clean(strings.Join(*labels, ", ")))
}

func runConnectionMembers(ctx context.Context, inv *invocation) error {
	conn := inv.str("connection")
	users, _ := inv.res.Values["users"].([]string)
	agents, _ := inv.res.Values["agents"].([]string)
	setUsers, setAgents, everyone := inv.res.Set["users"], inv.res.Set["agents"], inv.flag("everyone")
	if (setUsers || setAgents) && everyone {
		return clierr.Usage("give either --users and --agents or --everyone")
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	id, err := inv.connectionID(ctx, s, conn)
	if err != nil {
		return err
	}
	if !setUsers && !setAgents && !everyone {
		r, err := s.admin().GetConnectionMembersWithResponse(ctx, id)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		return inv.print(r.JSON200, membersColumns)
	}
	body := api.ConnectionMembers{Everyone: everyone, Users: []string{}}
	summary := "Let every member use " + conn
	if setUsers {
		body.Users = users
		summary = "Let only " + strings.Join(users, ", ") + " use " + conn
	}
	if setAgents {
		body.Agents = &agents
		if !setUsers { // the people stay as they are: the gateway takes the whole list
			r, err := s.admin().GetConnectionMembersWithResponse(ctx, id)
			if err := check(r, err, http.StatusOK); err != nil {
				return err
			}
			if r.JSON200.Everyone {
				return clierr.Usage("everyone may use it, and so may every agent that was given it; name --users too to limit it")
			}
			body.Users = r.JSON200.Users
		}
		summary = "Let only " + strings.Join(append(slices.Clone(body.Users), agents...), ", ") + " use " + conn
	}
	var out *api.ConnectionMembers
	err = inv.stepUpIfAsked(ctx, s, http.MethodPut, "/v1/admin/connections/{connection}/members",
		map[string]string{"connection": id}, body, "", summary, func(hdr *string) error {
			r, err := s.admin().PutConnectionMembersWithResponse(ctx, id, &api.PutConnectionMembersParams{KelsoStepUp: hdr}, body)
			if err := check(r, err, http.StatusOK); err != nil {
				return err
			}
			out = r.JSON200
			return nil
		})
	if err != nil {
		return err
	}
	return inv.print(out, membersColumns)
}

func runConnectionPolicyGet(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	id, err := inv.connectionID(ctx, s, inv.str("connection"))
	if err != nil {
		return err
	}
	r, err := s.admin().GetPersonalPolicyWithResponse(ctx, id)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if k := r.JSON200.Kept; k != nil {
		loosenedNote(inv, k)
		if len(k.Kept) > 0 {
			inv.note("The connection keeps the settings it had: %s. To loosen it too: kelso connections policy follow %s",
				output.Clean(strings.Join(k.Kept, "; ")), id)
		}
	}
	return inv.print(r.JSON200, nil)
}

// loosenedNote names what somebody else loosened for the connection as for every other.
func loosenedNote(inv *invocation, k *api.KeptSettings) {
	if len(k.Loosened) > 0 {
		inv.note("Somebody else loosened this for every connection, also for this one; you can set rules of your own (kelso connections policy set): %s",
			output.Clean(strings.Join(k.Loosened, "; ")))
	}
}

func runConnectionPolicyFollow(ctx context.Context, inv *invocation) error {
	conn := inv.str("connection")
	s, err := inv.open()
	if err != nil {
		return err
	}
	id, err := inv.connectionID(ctx, s, conn)
	if err != nil {
		return err
	}
	cur, err := s.admin().GetPersonalPolicyWithResponse(ctx, id)
	if err := check(cur, err, http.StatusOK); err != nil {
		return err
	}
	if cur.JSON200.Kept == nil {
		inv.note("%s follows the workspace already; nothing changed.", output.Clean(conn))
		return inv.print(cur.JSON200, nil)
	}
	loosenedNote(inv, cur.JSON200.Kept)
	if len(cur.JSON200.Kept.Kept) > 0 {
		inv.note("This loosens what agents may do with it. Until now: %s", output.Clean(strings.Join(cur.JSON200.Kept.Kept, "; ")))
	}
	var out *api.PersonalPolicy
	err = inv.stepUpIfAsked(ctx, s, http.MethodPost, "/v1/connections/{connection}/policy/follow", map[string]string{"connection": id},
		nil, "", "Let "+conn+" follow the workspace again", func(hdr *string) error {
			r, err := s.admin().FollowWorkspacePolicyWithResponse(ctx, id, &api.FollowWorkspacePolicyParams{KelsoStepUp: hdr})
			if err := check(r, err, http.StatusOK); err != nil {
				return err
			}
			out = r.JSON200
			return nil
		})
	if err != nil {
		return err
	}
	inv.note("%s follows the workspace again.", output.Clean(conn))
	return inv.print(out, nil)
}

func runConnectionPolicySet(ctx context.Context, inv *invocation) error {
	conn, file := inv.str("connection"), inv.str("file")
	var raw []byte
	var err error
	if file == "-" {
		raw, err = inv.stdin.Read("--file -")
	} else {
		raw, err = inv.readFile(file)
	}
	if err != nil {
		return err
	}
	var body api.PersonalPolicy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return clierr.Usage("--file must hold the entry as a JSON object: {\"shortcut\": …, \"rules\": […]}")
	}
	body.Etag, body.Kept = nil, nil // read-only: the version goes in If-Match
	s, err := inv.open()
	if err != nil {
		return err
	}
	id, err := inv.connectionID(ctx, s, conn)
	if err != nil {
		return err
	}
	// The version the change replaces is the one read now; a change made meanwhile is a conflict, not overwritten.
	cur, err := s.admin().GetPersonalPolicyWithResponse(ctx, id)
	if err := check(cur, err, http.StatusOK); err != nil {
		return err
	}
	etag := ""
	if cur.JSON200.Etag != nil {
		etag = *cur.JSON200.Etag
	}
	var out *api.PersonalPolicy
	err = inv.stepUpIfAsked(ctx, s, http.MethodPut, "/v1/connections/{connection}/policy", map[string]string{"connection": id},
		body, etag, "Change your permissions for "+conn, func(hdr *string) error {
			params := &api.PutPersonalPolicyParams{KelsoStepUp: hdr}
			if etag != "" {
				params.IfMatch = &etag
			}
			r, err := s.admin().PutPersonalPolicyWithResponse(ctx, id, params, body)
			if err := check(r, err, http.StatusOK); err != nil {
				return err
			}
			out = r.JSON200
			return nil
		})
	if err != nil {
		return err
	}
	return inv.print(out, nil)
}
