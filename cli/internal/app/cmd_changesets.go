package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

// Agent-driven setup (30 Agent-driven setup). An agent holding admin:propose runs admin
// commands with the global --propose flag: each change they would make is recorded in a draft in its profile's
// directory instead of being sent, while the reads and previews they make on the way go out as usual. `kelso admin
// propose` sends the draft as one change set; the person reviews it in the web admin, or with `kelso admin
// change-sets`, and confirms it with one passkey touch. Setup mode is opened and extended in the web admin only (never
// from a CLI an agent on the machine could drive); the CLI shows it and ends it.

// draftName is the file in a profile's directory that holds the change set being drafted.
const draftName = "proposal.json"

var changeSetID = regexp.MustCompile(`^chs_[a-z2-7]{26}$`)

var changeSetStatuses = []string{"proposed", "confirmed", "applied", "failed", "denied", "expired", "superseded", "open", "ended", "undone"}

var changeSetColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "STATUS", Path: "status"}, {Header: "TITLE", Path: "title"},
	{Header: "BY", Path: "by"}, {Header: "SUMMARY", Path: "summary"}, {Header: "CREATED", Path: "created_at"},
}

// People count a set's items from 1, here as on the page. The API's index, also in --json, starts at 0.
var changeSetItemColumns = []output.Column{
	{Header: "#", Path: "number"}, {Header: "STATUS", Path: "status"}, {Header: "REQUEST", Path: "request"},
	{Header: "CHANGE", Path: "change"}, {Header: "UNDO", Path: "undo"},
}

func init() {
	setArg := []argv.Arg{{Name: "change-set", Required: true}}
	register(&command{
		name: "admin propose",
		summary: "Send the changes recorded with --propose (`kelso --propose permissions set --write allow`) as one " +
			"change set for the person to confirm (admin:propose); --dry-run shows the draft, --discard drops it",
		examples: []string{
			`kelso admin propose --title "Let agents label issues" --notes "Triage needs labels on new issues"`,
			"kelso admin propose --dry-run",
			"kelso admin propose --discard",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "title", Kind: argv.String, Help: "one line the person sees first, in your words (the gateway shows its own diff beside it)"},
			{Name: "notes", Kind: argv.String, Help: "why, in your words"},
			{Name: "dry-run", Kind: argv.Bool, Help: "show the recorded changes; send nothing"},
			{Name: "discard", Kind: argv.Bool, Help: "drop the recorded changes"},
		}},
		run: runAdminPropose,
	})
	register(&command{
		name:     "admin change-sets list",
		summary:  "List change sets: an admin sees every set, a proposer its own",
		examples: []string{"kelso admin change-sets list", "kelso admin change-sets list --status proposed --json"},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "status", Kind: argv.String, Values: changeSetStatuses, Help: "only sets in this status"},
		}},
		run: runChangeSetsList,
	})
	register(&command{
		name:     "admin change-sets show",
		summary:  "Show a change set: the gateway's diff of each item, and the proposer's words apart",
		examples: []string{"kelso admin change-sets show chs_…", "kelso admin change-sets show chs_… --json"},
		spec:     argv.Spec{Args: setArg},
		run:      runChangeSetShow,
	})
	register(&command{
		name: "admin change-sets confirm",
		summary: "Confirm a proposed change set with one passkey touch in the browser: every item applies as you, " +
			"in order",
		examples: []string{"kelso admin change-sets confirm chs_…", "kelso admin change-sets confirm chs_… --no-browser"},
		spec: argv.Spec{Args: setArg, Flags: []argv.Flag{
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runChangeSetConfirm,
	})
	register(&command{
		name:     "admin change-sets deny",
		summary:  "Deny a proposed change set: nothing applies",
		examples: []string{"kelso admin change-sets deny chs_…", "kelso admin change-sets deny chs_… --json"},
		spec:     argv.Spec{Args: setArg},
		run:      runChangeSetDeny,
	})
	register(&command{
		name: "admin change-sets undo",
		summary: "Undo an applied change set, or an ended setup mode's changes (passkey touch): the policy rolls back, " +
			"renamed connections get their names back, new connections are disabled, join tokens revoked; the rest is listed to undo by hand",
		examples: []string{"kelso admin change-sets undo chs_…", "kelso admin change-sets undo chs_… --item 1 --item 3"},
		spec: argv.Spec{Args: setArg, Flags: []argv.Flag{
			{Name: "item", Kind: argv.List, Help: "undo only these items, by their numbers in `change-sets show`, from 1; default all"},
			{Name: "with-others", Kind: argv.Bool, Help: "undo the policy changes made outside the setup mode while it was open too"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runChangeSetUndo,
	})
	register(&command{
		name:     "admin setup-mode show",
		summary:  "Show the open setup mode: the agent it is for and when it ends",
		examples: []string{"kelso admin setup-mode show", "kelso admin setup-mode show --json"},
		run:      runSetupModeShow,
	})
	register(&command{
		name:     "admin setup-mode end",
		summary:  "End the open setup mode now (the person, or the mode's own agent)",
		examples: []string{"kelso admin setup-mode end", "kelso admin setup-mode end --json"},
		run:      runSetupModeEnd,
	})
}

// draft is the change set being recorded: the requests --propose kept from being sent.
type draft struct {
	Items []api.ChangeSetItemInput `json:"items"`
}

func loadDraft(path string) (draft, error) {
	var d draft
	b, err := os.ReadFile(path) // #nosec G304 -- the profile's own directory
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return d, err
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return d, fmt.Errorf("the proposal draft %s is not readable: %w; drop it with `kelso admin propose --discard`", path, err)
	}
	return d, nil
}

func saveDraft(path string, d draft) error {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// errRecorded ends a command run with --propose at its first change: the change is in the draft, not sent.
type errRecorded struct {
	n      int
	method string
	path   string
}

func (e *errRecorded) Error() string {
	return fmt.Sprintf("recorded as item %d of the proposal: %s %s", e.n+1, e.method, e.path)
}

// policyItem names a request that replaces the policy, or its permission settings, as a whole: "permissions" (the
// settings), "policy" (a version, an activation), "connection" for one that writes the policy as a side effect (a
// connection's creation, adoption or rename), or "" for any other.
func policyItem(method, path string) string {
	switch {
	case method == http.MethodPut && path == "/v1/admin/permissions":
		return "permissions"
	case method == http.MethodPost && (path == "/v1/admin/policies" ||
		strings.HasPrefix(path, "/v1/admin/policies/") && strings.HasSuffix(path, "/activate")):
		return "policy"
	case method == http.MethodPost && (path == "/v1/admin/connections" ||
		strings.HasPrefix(path, "/v1/admin/connections/") && (strings.HasSuffix(path, "/adopt") || strings.HasSuffix(path, "/rename"))):
		return "connection"
	}
	return ""
}

// afterPolicyItem refuses to record a request that replaces the policy or its settings after an earlier item that
// does, as the gateway refuses such a set: each command builds its request from the policy as it is now, not from the
// draft, so the later one would undo the earlier change without showing it. The permission settings after a policy
// version replace only the settings, and are recorded. After a connection's creation, adoption or rename, which
// writes the policy itself, none is recorded: it would be shown against the policy before that write and could never
// be applied; it goes before the connection's change.
func afterPolicyItem(d draft, method, path string) error {
	kind := policyItem(method, path)
	if kind == "" || kind == "connection" {
		return nil
	}
	for i, prev := range d.Items {
		pk := policyItem(string(prev.Method), prev.Path)
		if pk == "connection" {
			return clierr.New("change_set_not_allowed", clierr.ExitDenied,
				fmt.Sprintf("not recorded: item %d changes a connection, which writes the policy itself, and %s %s is built from the policy before that change", i+1, method, path),
				"record the policy or permissions change before the connection's: `kelso admin propose --discard`, then record again in that order")
		}
		if pk == "" || (kind == "permissions" && pk == "policy") {
			continue
		}
		return clierr.New("change_set_not_allowed", clierr.ExitDenied,
			fmt.Sprintf("not recorded: %s %s would replace what item %d sets, from the policy as it is now, and undo that change", method, path, i+1),
			"give both changes in one command (one permissions set, or one policy version with the settings in it): "+
				"`kelso admin propose --discard`, then record again")
	}
	return nil
}

// proposeOnly reports a request --propose sends anyway: one that changes nothing (a read, a preview, a check).
func proposeOnly(method, path string) bool {
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return true
	}
	for _, s := range []string{"/preview", "/check", "/coverage", "/draft-rule", "/test", "/explain", "/step-up/options"} {
		if strings.HasSuffix(path, s) {
			return true
		}
	}
	return false
}

// recorder is the HTTP transport under --propose: an API request that would change something is appended to the
// draft and answered with errRecorded if its route is on the change-set allowlist (proposeRoutes), and refused if
// not; everything else (reads, previews, token refreshes) goes out.
type recorder struct {
	base  http.RoundTripper
	draft string // the draft's path
	root  string // the gateway URL's path, stripped from request paths
}

func (t *recorder) RoundTrip(r *http.Request) (*http.Response, error) {
	path := strings.TrimPrefix(r.URL.Path, t.root)
	if !strings.HasPrefix(path, "/v1/") || proposeOnly(r.Method, path) {
		return t.base.RoundTrip(r)
	}
	route, ok := proposable(r.Method, path)
	if !ok {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, clierr.New("change_set_not_allowed", clierr.ExitDenied,
			"--propose can't record "+r.Method+" "+path+": a change set carries only the changes on its allowlist",
			"make this change without --propose (or in the web admin)")
	}
	if r.URL.RawQuery != "" {
		return nil, clierr.New("change_set_not_allowed", clierr.ExitDenied,
			"--propose records changes without query parameters; "+r.Method+" "+path+" has some", "")
	}
	it := api.ChangeSetItemInput{Method: api.ChangeSetItemInputMethod(r.Method), Path: path}
	if r.Body != nil {
		b, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(b)) > 0 {
			var body map[string]any
			if err := json.Unmarshal(b, &body); err != nil {
				return nil, clierr.New("change_set_not_allowed", clierr.ExitDenied,
					"--propose records JSON object bodies only; "+r.Method+" "+path+" sends another body", "")
			}
			paths, err := writeOnlyPaths()
			if err != nil {
				return nil, err
			}
			if f := writeOnlyAt(body, paths[route]); f != "" {
				return nil, clierr.New("change_set_not_allowed", clierr.ExitDenied,
					"--propose can't record "+r.Method+" "+path+": its "+f+" is write-only (a value the gateway never shows again, such as a secret), and the draft and the change set would keep it",
					"make this change without --propose")
			}
			it.Body = &body
		}
	}
	d, err := loadDraft(t.draft)
	if err != nil {
		return nil, err
	}
	if err := afterPolicyItem(d, r.Method, path); err != nil {
		return nil, err
	}
	d.Items = append(d.Items, it)
	if err := saveDraft(t.draft, d); err != nil {
		return nil, err
	}
	return nil, &errRecorded{n: len(d.Items) - 1, method: r.Method, path: path}
}

// proposeClient wraps hc for --propose; dir is the profile's directory, gw the gateway's URL.
func proposeClient(hc *http.Client, dir, gw string) *http.Client {
	base := hc.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	root := ""
	if u, err := url.Parse(gw); err == nil {
		root = strings.TrimRight(u.Path, "/")
	}
	c := *hc
	c.Transport = &recorder{base: base, draft: filepath.Join(dir, draftName), root: root}
	return &c
}

// recordedResult turns a run ended by --propose into its result: the change recorded, exit 0.
func (inv *invocation) recordedResult(err error) (bool, error) {
	var rec *errRecorded
	if !errors.As(err, &rec) {
		return false, err
	}
	if inv.mode == output.JSON {
		return true, inv.print(map[string]any{"recorded": true, "index": rec.n, "method": rec.method, "path": rec.path}, nil)
	}
	inv.note("Recorded as item %d of the proposal: %s %s (nothing was changed).", rec.n+1, rec.method, rec.path)
	inv.note("Record more with --propose, then send them for confirmation: `kelso admin propose --title \"…\"`")
	return true, nil
}

func (inv *invocation) draftPath() (string, error) {
	r, err := inv.resolveLocal()
	if err != nil {
		return "", err
	}
	return filepath.Join(r.Client.Dir, draftName), nil
}

func runAdminPropose(ctx context.Context, inv *invocation) error {
	path, err := inv.draftPath()
	if err != nil {
		return err
	}
	if inv.flag("discard") {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		inv.note("The proposal draft is dropped.")
		return nil
	}
	d, err := loadDraft(path)
	if err != nil {
		return err
	}
	if len(d.Items) == 0 {
		return clierr.New("invalid_input", clierr.ExitUsage, "nothing is recorded to propose",
			"run admin commands with --propose first, for example `kelso --propose permissions set --write allow`")
	}
	if inv.flag("dry_run") {
		rows := make([]map[string]any, len(d.Items))
		for i, it := range d.Items {
			b := ""
			if it.Body != nil {
				raw, _ := json.Marshal(it.Body)
				b = string(raw)
			}
			rows[i] = map[string]any{"index": i, "number": i + 1, "request": string(it.Method) + " " + it.Path, "body": b}
		}
		return inv.print(rows, []output.Column{{Header: "#", Path: "number"}, {Header: "REQUEST", Path: "request"}, {Header: "BODY", Path: "body"}})
	}
	title := strings.TrimSpace(inv.str("title"))
	if title == "" {
		return clierr.Usage("--title: one line the person sees first")
	}
	body := api.ChangeSetProposal{Title: title, Items: d.Items}
	if n := inv.str("notes"); n != "" {
		body.Notes = &n
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().ProposeChangeSetWithResponse(ctx, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	v := r.JSON201
	if err := inv.printChangeSet(v); err != nil {
		return err
	}
	inv.note("Proposed. The person confirms or denies it in the web admin: %s", s.client.BaseURL()+"/change-sets/"+url.PathEscape(v.Id))
	return nil
}

func (inv *invocation) setArg() (string, error) {
	id := inv.str("change-set")
	return id, checkID(changeSetID, id, "change set", "chs_")
}

func setRow(v api.ChangeSet) map[string]any {
	by := v.ProposedBy.Principal
	if v.ProposedBy.Name != nil && *v.ProposedBy.Name != "" {
		by = *v.ProposedBy.Name + " (" + by + ")"
	}
	return map[string]any{"id": v.Id, "status": string(v.Status), "title": v.Title, "by": by, "summary": v.Summary,
		"created_at": v.CreatedAt}
}

// printChangeSet prints a set: as JSON in full; as text, the gateway's words first, each item's diff, the
// proposer's words marked as theirs.
func (inv *invocation) printChangeSet(v *api.ChangeSet) error {
	if inv.mode == output.JSON {
		return inv.print(v, nil)
	}
	w := inv.env.Stdout
	who := v.ProposedBy.Principal
	if v.ProposedBy.Name != nil && *v.ProposedBy.Name != "" {
		who = *v.ProposedBy.Name
	}
	lines := []string{
		fmt.Sprintf("%s  %s", v.Id, v.Status),
		"Gateway's summary: " + v.Summary,
		fmt.Sprintf("%s's words: %q", who, v.Title),
	}
	if v.Notes != nil && *v.Notes != "" {
		lines = append(lines, fmt.Sprintf("%s's notes: %q", who, *v.Notes))
	}
	for _, it := range v.Items {
		mark := ""
		if it.Diff.Loosens != nil && *it.Diff.Loosens {
			mark = "  [loosens]"
		}
		lines = append(lines, fmt.Sprintf("\n%d. %s%s  (%s)", it.Index+1, it.Diff.Summary, mark, it.Status))
		lines = append(lines, "   "+it.Method+" "+it.Path)
		if it.Diff.Reasons != nil {
			for _, r := range *it.Diff.Reasons {
				lines = append(lines, "   loosens: "+r)
			}
		}
		if it.Diff.Lines != nil {
			for _, l := range *it.Diff.Lines {
				lines = append(lines, "   "+string(l.Op)+" "+l.Text)
			}
		}
		if it.Diff.Fields != nil {
			for _, f := range *it.Diff.Fields {
				lines = append(lines, "   "+f.Name+": "+f.Value)
			}
		}
		if it.Problem != nil {
			lines = append(lines, "   failed: "+string(*it.Problem)+" "+deref(it.ProblemDetail))
		}
	}
	for _, f := range v.FollowUps {
		lines = append(lines, "\nTo finish: "+f.Summary)
	}
	for _, l := range lines {
		if _, err := fmt.Fprintln(w, clierr.Mask(output.Clean(l), inv.secrets...)); err != nil {
			return err
		}
	}
	return nil
}

func runChangeSetsList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	var params api.ListChangeSetsParams
	if st := inv.str("status"); st != "" {
		v := api.ChangeSetStatus(st)
		params.Status = &v
	}
	// The list is paged; every page is read (the gateway caps a page, not the list).
	all := api.ChangeSetList{ChangeSets: []api.ChangeSet{}, Complete: true}
	for {
		r, err := s.admin().ListChangeSetsWithResponse(ctx, &params)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		all.ChangeSets = append(all.ChangeSets, r.JSON200.ChangeSets...)
		if r.JSON200.Complete || r.JSON200.Next == nil {
			break
		}
		if params.Cursor != nil && *params.Cursor == *r.JSON200.Next {
			return clierr.New("bad_response", clierr.ExitOther, "the gateway's next page doesn't move forward", "")
		}
		params.Cursor = r.JSON200.Next
	}
	if inv.mode == output.JSON {
		return inv.print(all, nil)
	}
	rows := make([]map[string]any, len(all.ChangeSets))
	for i, v := range all.ChangeSets {
		rows[i] = setRow(v)
	}
	return inv.print(rows, changeSetColumns)
}

func runChangeSetShow(ctx context.Context, inv *invocation) error {
	id, err := inv.setArg()
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().GetChangeSetWithResponse(ctx, id)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.printChangeSet(r.JSON200)
}

func runChangeSetConfirm(ctx context.Context, inv *invocation) error {
	id, err := inv.setArg()
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	g, err := s.admin().GetChangeSetWithResponse(ctx, id)
	if err := check(g, err, http.StatusOK); err != nil {
		return err
	}
	v := g.JSON200
	if v.Status != "proposed" {
		return clierr.New("conflict", clierr.ExitOther, "the change set is "+string(v.Status)+": nothing to confirm", "")
	}
	if inv.mode != output.JSON {
		if err := inv.printChangeSet(v); err != nil {
			return err
		}
	}
	body := api.ChangeSetConfirm{Digest: v.Digest}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/change-sets/{id}/confirm", map[string]string{"id": id}, body,
		fmt.Sprintf("Apply change set %s: %s", id, v.Summary))
	if err != nil {
		return err
	}
	r, err := s.admin().ConfirmChangeSetWithResponse(ctx, id, &api.ConfirmChangeSetParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	out := r.JSON200
	if inv.mode == output.JSON {
		if err := inv.print(out, nil); err != nil {
			return err
		}
		return setFailure(&out.ChangeSet)
	}
	if err := inv.printChangeSet(&out.ChangeSet); err != nil {
		return err
	}
	if out.JoinTokens != nil {
		for _, j := range *out.JoinTokens {
			if _, err := fmt.Fprintf(inv.env.Stdout, "Join token (item %d, shown once): %s\n", j.Index+1, j.Token); err != nil {
				return err
			}
		}
	}
	return setFailure(&out.ChangeSet)
}

// setFailure is the error of a confirmed set that failed to apply, or nil: change_set_failed (exit 1), naming the
// item it stopped at (the one that failed, or the first one skipped when the set stopped before any failed, at its
// apply timeout), its request and why. The set itself is printed first, on stdout.
func setFailure(v *api.ChangeSet) error {
	if v.Status != api.ChangeSetStatusFailed {
		return nil
	}
	e := clierr.New("change_set_failed", clierr.ExitOther, "change set "+v.Id+" failed to apply",
		"`kelso admin change-sets show "+v.Id+"` lists each item's status; fix the cause, then propose the set again")
	i := slices.IndexFunc(v.Items, func(it api.ChangeSetItem) bool { return it.Status == api.ChangeSetItemStatusFailed })
	if i < 0 {
		i = slices.IndexFunc(v.Items, func(it api.ChangeSetItem) bool { return it.Status == api.ChangeSetItemStatusSkipped })
	}
	if i < 0 {
		return e
	}
	it := v.Items[i]
	// The item's problem code is the error's detail (printed after the message, a field of its own in JSON).
	if it.Problem != nil {
		e.Detail = string(*it.Problem)
	}
	why := deref(it.ProblemDetail)
	if why == "" {
		why = "the gateway gave no reason"
		if e.Detail != "" {
			why = e.Detail
		}
	}
	e.Message = fmt.Sprintf("change set %s failed at item %d (%s %s): %s; the items after it were not applied",
		v.Id, it.Index+1, it.Method, it.Path, output.Clean(why))
	return e
}

func runChangeSetDeny(ctx context.Context, inv *invocation) error {
	id, err := inv.setArg()
	if err != nil {
		return err
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().DenyChangeSetWithResponse(ctx, id)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if inv.mode == output.JSON {
		return inv.print(r.JSON200, nil)
	}
	inv.note("Denied %s: nothing was applied.", id)
	return nil
}

// undoesPolicy reports whether undoing the items (nil: all) rolls the policy back.
func undoesPolicy(items []api.ChangeSetItem, only *[]int) bool {
	return slices.ContainsFunc(items, func(it api.ChangeSetItem) bool {
		return (it.Undo == "policy" || it.Undo == "rename_back") && (only == nil || slices.Contains(*only, it.Index))
	})
}

func runChangeSetUndo(ctx context.Context, inv *invocation) error {
	id, err := inv.setArg()
	if err != nil {
		return err
	}
	var body api.ChangeSetUndo
	if items := inv.list("item"); items != nil {
		idx := make([]int, 0, len(items))
		for _, s := range items {
			n, err := strconv.Atoi(s)
			if err != nil || n < 1 {
				return clierr.Usage("--item: an item's number as `kelso admin change-sets show` lists it; the first is 1")
			}
			idx = append(idx, n-1)
		}
		body.Items = &idx
	}
	if inv.flag("with_others") {
		body.UndoOthers = new(true)
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	// Whose changes go is said before the passkey, with the flag too. Without it the gateway refuses, but only after the touch.
	got, err := s.admin().GetChangeSetWithResponse(ctx, id)
	if err := check(got, err, http.StatusOK); err != nil {
		return err
	}
	if by := got.JSON200.PolicyChangesByOthers; by != nil && undoesPolicy(got.JSON200.Items, body.Items) {
		me, err := s.admin().GetMeWithResponse(ctx)
		if err := check(me, err, http.StatusOK); err != nil {
			return err
		}
		inv.note("The policy was also changed outside setup mode, and the undo undoes that too:")
		for _, c := range *by {
			who := c.By
			if c.By == me.JSON200.Principal || me.JSON200.Chain != nil && slices.Contains(*me.JSON200.Chain, c.By) {
				who = "you"
			} else if c.Name != nil {
				who = fmt.Sprintf("%s (%s)", output.Clean(*c.Name), c.By)
			}
			inv.note("%s activated policy version %d at %s", who, c.Version, c.At.Local().Format(time.DateTime))
		}
		if body.UndoOthers == nil {
			return clierr.New("change_set_stale", clierr.ExitOther, "the policy was also changed outside setup mode, and the undo would undo that too: nothing was undone",
				"add --with-others to undo it too")
		}
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/change-sets/{id}/undo", map[string]string{"id": id}, body,
		"Undo change set "+id)
	if err != nil {
		return err
	}
	r, err := s.admin().UndoChangeSetWithResponse(ctx, id, &api.UndoChangeSetParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if inv.mode == output.JSON {
		return inv.print(r.JSON200, nil)
	}
	rows := make([]map[string]any, 0, len(r.JSON200.Items))
	for _, it := range r.JSON200.Items {
		rows = append(rows, map[string]any{"number": it.Index + 1, "status": string(it.Status), "request": it.Method + " " + it.Path,
			"change": it.Diff.Summary, "undo": string(it.Undo)})
	}
	for _, it := range r.JSON200.Items {
		if it.Status == "applied" && it.Undo == "manual" {
			inv.note("Item %d is undone by hand: %s", it.Index+1, it.Diff.Summary)
		}
	}
	return inv.print(rows, changeSetItemColumns)
}

var setupModeColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "AGENT", Path: "agent"}, {Header: "OPENED", Path: "opened_at"},
	{Header: "ENDS", Path: "expires_at"}, {Header: "CHANGE SET", Path: "change_set"},
}

func runSetupModeShow(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().GetSetupModeWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if inv.mode == output.JSON {
		return inv.print(r.JSON200, nil)
	}
	m := r.JSON200.Mode
	if m == nil {
		inv.note("No setup mode is open. It is opened in the web admin, with a passkey touch in the browser: %s",
			s.client.BaseURL()+"/setup-mode")
		return nil
	}
	agent := m.Agent.Principal
	if m.Agent.Name != nil && *m.Agent.Name != "" {
		agent = *m.Agent.Name + " (" + agent + ")"
	}
	return inv.print([]map[string]any{{"id": m.Id, "agent": agent, "opened_at": m.OpenedAt, "expires_at": m.ExpiresAt,
		"change_set": m.ChangeSet}}, setupModeColumns)
}

func runSetupModeEnd(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	r, err := s.admin().EndSetupModeWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if inv.mode == output.JSON {
		return inv.print(r.JSON200, nil)
	}
	inv.note("Setup mode ended. Its changes are in change set %s: `kelso admin change-sets show %s`; undo them with `kelso admin change-sets undo %s`.",
		r.JSON200.ChangeSet, r.JSON200.ChangeSet, r.JSON200.ChangeSet)
	return nil
}

// proposing reports the global --propose flag.
func (inv *invocation) proposing() bool {
	return inv.res != nil && inv.flag("_propose")
}

// inSetupMode reports whether an open setup mode covers this CLI (covers_you), noting it once: its changes are then
// sent without a step-up, as the person who opened the mode. A failed look is no mode: the command then needs the
// top level as without one.
func (inv *invocation) inSetupMode(ctx context.Context, s *session) bool {
	if inv.setupMode != nil {
		return true
	}
	r, err := s.admin().GetSetupModeWithResponse(ctx)
	if check(r, err, http.StatusOK) != nil || r.JSON200.Mode == nil || r.JSON200.CoversYou == nil || !*r.JSON200.CoversYou {
		return false
	}
	m := r.JSON200.Mode
	inv.setupMode = m
	inv.note("Setup mode is open for this agent until %s: sending without a passkey step. A change the mode covers is made as the person who opened it and logged in change set %s.",
		m.ExpiresAt.Local().Format("15:04"), m.ChangeSet)
	return true
}

// outsideSetupMode explains a change the gateway refused although it was sent in setup mode: the mode doesn't cover
// it (30 Never in setup), so it needs the person.
func (inv *invocation) outsideSetupMode(err error) error {
	if err == nil || inv.setupMode == nil {
		return err
	}
	e := clierr.From(err)
	if e.Code != "insufficient_scope" && e.Code != "step_up_required" {
		return err
	}
	e.Message = "setup mode doesn't cover this change"
	e.Hint = "it needs the person: they run it themselves (kelso login --admin, or the web admin), or you propose it " +
		"with kelso --propose for them to confirm with one touch. Setup mode never covers tokens, logins, devices, " +
		"passkeys, members, approval decisions, change sets or setup mode itself"
	return e
}

// writeOnlyPaths are the write-only paths of each route's request body (openapi.WriteOnlyPaths): secrets a request
// sends that a change set, shown to its reviewers and kept, must never hold. Only these positions are write-only; a
// free-form object (a watch's args, a policy) keeps a url or a token key, for the reviewer to see.
var writeOnlyPaths = sync.OnceValues(func() (map[string][][]string, error) { return openapi.WriteOnlyPaths(openapi.Spec) })

// writeOnlyAt returns the first of paths (keys from the body down, openapi.Item for every array item) that holds a
// value in v, dotted, or "".
func writeOnlyAt(v any, paths [][]string) string {
	for _, p := range paths {
		if present(v, p) {
			return strings.Join(p, ".")
		}
	}
	return ""
}

// present reports whether v holds a value at path p.
func present(v any, p []string) bool {
	if len(p) == 0 {
		return true
	}
	switch t := v.(type) {
	case map[string]any:
		x, ok := t[p[0]]
		return ok && p[0] != openapi.Item && present(x, p[1:])
	case []any:
		return p[0] == openapi.Item && slices.ContainsFunc(t, func(x any) bool { return present(x, p[1:]) })
	}
	return false
}
