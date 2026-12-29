package linear

import (
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// --- linear.team.get ---

// TeamGetIn reads one team.
type TeamGetIn struct {
	TeamIn
	kit.View
}

// TeamGet reads one team by its key. linear.issue.create reads the team's id with it, which the mutation takes, and
// its name for the approval statement.
var TeamGet = kit.Op[TeamGetIn, Team]{
	ID: "linear.team.get", Version: 1, Title: "Get a team", Summary: "Read Linear team {team}",
	Targets: teamTargets,
	Run: func(ctx kit.Ctx, in TeamGetIn) (Team, error) {
		var raw struct {
			Teams connection[lnTeam] `json:"teams"`
		}
		if err := gql(ctx, docTeam, map[string]any{"team": in.Team}, &raw); err != nil {
			return Team{}, err
		}
		for _, t := range raw.Teams.Nodes {
			if t.Key == in.Team {
				return Team(t), nil
			}
		}
		return Team{}, &kit.Error{Class: kit.ErrNotFound, Message: "entity not found"}
	},
}

// --- linear.issue.create ---
//
// Opening an issue (09 Issue creation): one issueCreate mutation whose inline input names every field the op can
// set, each from its own scalar variable, so the pinned document fixes what a grant can set (state, parent, project
// and the rest are not in it: Linear puts the issue in the team's initial state). The mutation takes the team's id;
// the input names the team by its key, the policy target, and the id is read with linear.team.get, a declared read,
// so a key Linear no longer uses is not_found. The statement names the team, the labels and the assignee, as the
// field update's does.

// IssueCreateIn is a new issue.
type IssueCreateIn struct {
	TeamIn
	Title       string   `json:"title" kelso:"summary_trim=60,free_text" doc:"Issue title." jsonschema:"minLength=1,maxLength=255,pattern=\\S"`
	Description string   `json:"description,omitempty" kelso:"free_text" doc:"Issue text (Markdown; @mentions notify people)."`
	Labels      []string `json:"labels,omitempty" doc:"Label ids to set (linear.label.list: the team's or the workspace's), at most the connection's max_items." jsonschema:"maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	Assignee    string   `json:"assignee,omitempty" kelso:"target" doc:"User id to assign (linear.user.list); Linear notifies them." jsonschema:"maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
}

// createRefs are what an issue's creation reads: the team, and its labels and assignee rendered with their names.
type createRefs struct {
	team             Team
	labels, assignee string
}

// resolve checks the input beyond the schema and reads the team, the labels and the assignee, refusing an id that is
// on none of their lists. The preview and Run both do, so the approved write is the one its preview showed.
func (in IssueCreateIn) resolve(ctx kit.Ctx) (createRefs, error) {
	var r createRefs
	if err := checkItems(ctx, "labels", len(in.Labels)); err != nil {
		return r, err
	}
	if err := kit.ReadOp(ctx, TeamGet.ID, TeamGetIn{TeamIn: in.TeamIn, View: kit.View{Fields: kit.FieldsMinimal}}, &r.team); err != nil {
		return r, err
	}
	if !uuidRE.MatchString(r.team.ID) || r.team.Key != in.Team {
		return r, &kit.Error{Class: kit.ErrNotFound, Message: "entity not found"}
	}
	var rule string
	var err error
	if len(in.Labels) > 0 {
		if r.labels, rule, err = nameRefs(ctx, in.Team, "labelIds", in.Labels); err != nil {
			return r, err
		}
		if rule != "" {
			return r, invalidInput("input.labels: " + rule)
		}
	}
	if in.Assignee != "" {
		if r.assignee, rule, err = nameRefs(ctx, in.Team, "assigneeId", []string{in.Assignee}); err != nil {
			return r, err
		}
		if rule != "" {
			return r, invalidInput("input.assignee: " + rule)
		}
	}
	return r, nil
}

// IssueCreate opens an issue. It is at most once.
var IssueCreate = kit.Op[IssueCreateIn, Issue]{
	ID: "linear.issue.create", Version: 1, Title: "Open an issue",
	Summary: `Open an issue in Linear team {team}: "{title|trim:60}"`,
	Targets: kit.Targets{"team": CanonicalTeam, "assignee": CanonicalID},
	Preview: func(ctx kit.Ctx, in IssueCreateIn) (kit.Preview, error) {
		r, err := in.resolve(ctx)
		if err != nil {
			return kit.Preview{}, err
		}
		p := kit.Change("", strings.TrimSpace(in.Title+"\n\n"+in.Description))
		p.Text = "New issue in Linear team " + in.Team + " " + quoteText(r.team.Name)
		if r.labels != "" {
			p.Text += "\nLabels: " + r.labels
		}
		if r.assignee != "" {
			p.Text += "\nAssignee: " + r.assignee
		}
		p.RiskNotes = []string{"Everyone who can see the team's issues can read it; Linear notifies the assignee and the people it mentions."}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in IssueCreateIn) (Issue, error) {
		r, err := in.resolve(ctx)
		if err != nil {
			return Issue{}, err
		}
		vars := map[string]any{"team": r.team.ID, "title": in.Title}
		if in.Description != "" {
			vars["description"] = in.Description
		}
		if len(in.Labels) > 0 {
			vars["labels"] = in.Labels
		}
		if in.Assignee != "" {
			vars["assignee"] = in.Assignee
		}
		var raw struct {
			Result struct {
				Success bool     `json:"success"`
				Issue   *lnIssue `json:"issue"`
			} `json:"issueCreate"`
		}
		if err := gql(ctx, docIssueCreate, vars, &raw); err != nil {
			return Issue{}, err
		}
		if !raw.Result.Success || raw.Result.Issue == nil || raw.Result.Issue.ID == "" {
			return Issue{}, kit.ErrUpstreamBody
		}
		return projectIssue(*raw.Result.Issue), nil
	},
}
