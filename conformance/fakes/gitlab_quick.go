package fakes

import (
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// GitLab runs quick actions written in a note's text ("/close", "/label ~bug", "/merge", "/move group/other"): it
// removes the command lines, carries the commands out as the note's author, and stores what is left as the note. A
// note that was nothing but commands creates no note: the API answers 202 Accepted with what the commands changed.
// The fake models GitLab's extractor (Gitlab::QuickActions::Extractor) so a test sees what a note body would do:
//
//   - carriage returns are deleted first;
//   - a command is "/" at the very start of a line, a known command name (any case), then end of line or a space
//     and its argument up to the end of the line;
//   - code blocks (``` … ```), inline code spanning lines (` … `), HTML blocks (<tag> … </tag>) and quote blocks
//     (>>> … >>>) are skipped, in GitLab's leftmost-first order.
//
// The fake carries out close, reopen, label, unlabel and relabel; the rest (merge, approve, move, assign, …) are
// recorded and reported in the 202 summary but change nothing here.

// gitLabCommandNames are the quick-action names the model recognises (issues and merge requests, current GitLab).
var gitLabCommandNames = []string{
	"approve", "assign", "assign_reviewer", "award", "blocked_by", "blocks", "board_move", "cc", "clear_weight",
	"clone", "close", "confidential", "copy_metadata", "create_merge_request", "done", "draft", "due", "duplicate",
	"epic", "estimate", "estimate_time", "iteration", "label", "labels", "link", "lock", "merge", "milestone", "move",
	"promote", "promote_to", "promote_to_incident", "react", "ready", "rebase", "reassign", "reassign_reviewer",
	"relabel", "relate", "remove_due_date", "remove_epic", "remove_estimate", "remove_milestone", "remove_parent",
	"remove_time_spent", "reopen", "request_review", "reviewer", "set_parent", "severity", "shrug", "spend",
	"spend_time", "status", "submit_review", "subscribe", "tableflip", "target_branch", "timeline", "title", "todo",
	"unapprove", "unassign", "unassign_reviewer", "unlabel", "unlink", "unlock", "unsubscribe", "weight", "wip",
	"remove_reviewer", "remove_labels", "add_labels", "health_status", "checkin_reminder", "q",
}

var gitLabQuickActionRe = func() *regexp.Regexp {
	names := slices.Clone(gitLabCommandNames)
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	return regexp.MustCompile("(?ims)" +
		"(?P<code>^```.+?\\n```$)" +
		"|(?P<inline>^.*`\\n*.+?\\n*`$)" +
		`|(?P<html>^<[^>]+?>\n.+?\n</[^>]+?>$)` +
		`|(?P<quote>^>>>.+?\n>>>$)` +
		`|(?:^/(?P<cmd>` + strings.Join(names, "|") + `)(?: (?P<arg>[^\n]*))?(?:\s*\n|$))`)
}()

// GLCommand is one quick action GitLab would run.
type GLCommand struct {
	Name string // lower case
	Arg  string
}

// GitLabQuickActions returns the quick actions GitLab would run for a note body, in order, and the text that would be
// stored as the note (trimmed; "" when the body was nothing but commands).
func GitLabQuickActions(body string) ([]GLCommand, string) {
	content := strings.ReplaceAll(body, "\r", "")
	var cmds []GLCommand
	cmdIdx, argIdx := gitLabQuickActionRe.SubexpIndex("cmd"), gitLabQuickActionRe.SubexpIndex("arg")
	var rest strings.Builder
	last := 0
	for _, m := range gitLabQuickActionRe.FindAllStringSubmatchIndex(content, -1) {
		if m[2*cmdIdx] < 0 {
			continue // a skipped block: kept as text
		}
		c := GLCommand{Name: strings.ToLower(content[m[2*cmdIdx]:m[2*cmdIdx+1]])}
		if m[2*argIdx] >= 0 {
			c.Arg = strings.TrimSpace(content[m[2*argIdx]:m[2*argIdx+1]])
		}
		cmds = append(cmds, c)
		rest.WriteString(content[last:m[0]])
		last = m[1]
	}
	rest.WriteString(content[last:])
	return cmds, strings.TrimSpace(rest.String())
}

// glLabelArgs parses a label command's argument: ~name, ~"two words", or bare names, separated by spaces.
func glLabelArgs(arg string) []string {
	var out []string
	for arg = strings.TrimSpace(arg); arg != ""; arg = strings.TrimSpace(arg) {
		arg = strings.TrimPrefix(arg, "~")
		var name string
		if strings.HasPrefix(arg, `"`) {
			end := strings.Index(arg[1:], `"`)
			if end < 0 {
				name, arg = arg[1:], ""
			} else {
				name, arg = arg[1:1+end], arg[2+end:]
			}
		} else if sp := strings.IndexByte(arg, ' '); sp >= 0 {
			name, arg = arg[:sp], arg[sp:]
		} else {
			name, arg = arg, ""
		}
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

// runCommands carries out the commands the fake models on an item, as user, at time at, and returns the 202
// summary's changes and lines. The caller holds g.mu.
func (g *GitLab) runCommands(it *GLIssue, cmds []GLCommand, user GLUser, at string) (map[string]any, []string) {
	changes, summary := map[string]any{}, []string{}
	labels := slices.Clone(it.Labels)
	for _, c := range cmds {
		switch c.Name {
		case "close":
			if it.State == "opened" {
				g.setState(it, "closed", at, user)
				changes["state_event"] = "close"
				summary = append(summary, "Closed this "+glNoun(it)+".")
			}
		case "reopen":
			if it.State == "closed" {
				glSetState(it, "opened", at, user)
				changes["state_event"] = "reopen"
				summary = append(summary, "Reopened this "+glNoun(it)+".")
			}
		case "label", "labels", "add_labels":
			for _, l := range glLabelArgs(c.Arg) {
				if !slices.Contains(labels, l) {
					labels = append(labels, l)
				}
			}
			summary = append(summary, "Added labels.")
		case "unlabel", "remove_labels":
			if c.Arg == "" {
				labels = []string{}
			}
			for _, l := range glLabelArgs(c.Arg) {
				labels = slices.DeleteFunc(labels, func(x string) bool { return x == l })
			}
			summary = append(summary, "Removed labels.")
		case "relabel":
			labels = glLabelArgs(c.Arg)
			summary = append(summary, "Replaced labels.")
		default:
			summary = append(summary, "Ran /"+c.Name+".")
		}
	}
	slices.Sort(labels)
	if labels == nil {
		labels = []string{}
	}
	if !slices.Equal(labels, it.Labels) {
		it.Labels = labels
		changes["label_ids"] = len(labels)
	}
	if len(changes) > 0 {
		it.UpdatedAt = at
	}
	g.commands = append(g.commands, cmds...)
	return changes, summary
}

func glNoun(it *GLIssue) string {
	if it.Kind == "merge_request" {
		return "merge request"
	}
	return "issue"
}

// Commands returns every quick action the fake ran, in order.
func (g *GitLab) Commands() []GLCommand {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.commands)
}

// Backdate sets the created_at of a project's newest note event, and of its note, to at: GitLab stamps created_at
// when the row is inserted and the row becomes visible at commit, so a note can appear after a poll that already
// saw newer notes. The event list keeps its id order, as GitLab's does.
func (g *GitLab) Backdate(project int64, at time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	ps := g.projects[project]
	if ps == nil || len(ps.events) == 0 {
		return
	}
	ts := at.UTC().Format("2006-01-02T15:04:05.000Z")
	e := &ps.events[len(ps.events)-1]
	e.CreatedAt = ts
	if e.Note != nil {
		n := *e.Note
		n.CreatedAt, n.UpdatedAt = ts, ts
		e.Note = &n
		for id, notes := range ps.notes {
			for i := range notes {
				if notes[i].ID == n.ID {
					ps.notes[id][i].CreatedAt, ps.notes[id][i].UpdatedAt = ts, ts
				}
			}
		}
	}
}
