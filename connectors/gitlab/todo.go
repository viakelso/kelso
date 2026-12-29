package gitlab

import (
	"strconv"

	"viakelso.com/kelso/connectors/kit"
)

// The account's to-do list: gitlab.todo.list and gitlab.todo.done, and the watch kind
// gitlab.todo.changed (watch.go). GitLab keeps one to-do list per user; the token's user is the connection's
// account, so these ops only ever see and change that account's own list.

type glTodo struct {
	ID      int64 `json:"id"`
	Project *struct {
		ID int64 `json:"id"`
	} `json:"project"`
	Author     glUser `json:"author"`
	ActionName string `json:"action_name"`
	TargetType string `json:"target_type"`
	Target     struct {
		ID     int64  `json:"id"`
		IID    int64  `json:"iid"`
		Title  string `json:"title"`
		State  string `json:"state"`
		WebURL string `json:"web_url"`
	} `json:"target"`
	TargetURL string `json:"target_url"`
	Body      string `json:"body"`
	State     string `json:"state"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// TodoTarget is what a to-do is about.
type TodoTarget struct {
	ID    int64  `json:"id,omitempty"`
	IID   int64  `json:"iid,omitempty"`
	Title string `json:"title,omitempty"`
	State string `json:"state,omitempty"`
}

// Todo is one item of the account's to-do list.
type Todo struct {
	ID int64 `json:"id"`
	// ProjectID is the project of the target; 0 for a group-level target (an epic).
	ProjectID int64 `json:"project_id,omitempty"`
	// Action is why the to-do exists: assigned, mentioned, build_failed, marked, approval_required, unmergeable,
	// directly_addressed, merge_train_removed, review_requested, member_access_requested, review_submitted, …
	Action string `json:"action"`
	// TargetType is Issue, MergeRequest, Commit, Epic, AlertManagement::Alert, DesignManagement::Design, …
	TargetType string     `json:"target_type"`
	Target     TodoTarget `json:"target"`
	Author     string     `json:"author"`
	State      string     `json:"state"` // pending or done
	CreatedAt  string     `json:"created_at"`
	// Body is the text that raised the to-do (a mentioning note), written by Author.
	Body      string `json:"body,omitempty" kelso:"view=standard"`
	UpdatedAt string `json:"updated_at,omitempty" kelso:"view=standard"`
	URL       string `json:"url,omitempty" kelso:"view=full"`
}

func projectTodo(t glTodo) Todo {
	out := Todo{ID: t.ID, Action: t.ActionName, TargetType: t.TargetType, Author: t.Author.Username, State: t.State,
		CreatedAt: t.CreatedAt, Body: t.Body, UpdatedAt: t.UpdatedAt, URL: t.TargetURL,
		Target: TodoTarget{ID: t.Target.ID, IID: t.Target.IID, Title: t.Target.Title, State: t.Target.State}}
	if t.Project != nil {
		out.ProjectID = t.Project.ID
	}
	return out
}

// --- gitlab.todo.list ---

// TodoListIn lists the account's to-dos.
type TodoListIn struct {
	kit.PageInput
	ListScope
	kit.View
	State  string `json:"state,omitempty" kelso:"summary" doc:"pending (default) or done." jsonschema:"enum=pending|done"`
	Action string `json:"action,omitempty" kelso:"summary" doc:"Only to-dos raised by this action." jsonschema:"enum=assigned|mentioned|build_failed|marked|approval_required|unmergeable|directly_addressed|merge_train_removed|review_requested|member_access_requested|review_submitted"`
	Type   string `json:"type,omitempty" kelso:"summary" doc:"Only to-dos about this kind of item." jsonschema:"enum=Issue|MergeRequest|Commit|Epic|DesignManagement::Design|AlertManagement::Alert"`
}

// TodoList lists the account's to-dos, newest first: pending by default, optionally of one project (GitLab's
// project_id filter, and the project target), action or item type.
var TodoList = kit.Op[TodoListIn, kit.Page[Todo]]{
	ID: "gitlab.todo.list", Version: 1, Title: "List the account's to-dos",
	Summary: "List the GitLab account's to-dos (state {state}, project {project}, action {action})",
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in TodoListIn) (kit.Page[Todo], error) {
		opts := append(pageQuery(in.PageInput, 20), kit.QueryIf("state", in.State), kit.QueryIf("action", in.Action),
			kit.QueryIf("type", in.Type))
		if in.Project != 0 {
			opts = append(opts, kit.Query("project_id", strconv.FormatInt(in.Project, 10)))
		}
		raw, next, err := list[glTodo](ctx, ctx.Request("GET", "/todos", opts...))
		if err != nil {
			return kit.Page[Todo]{}, err
		}
		page := kit.Page[Todo]{Items: make([]Todo, 0, len(raw)), Next: next, Complete: true}
		for _, t := range raw {
			if in.Project != 0 && (t.Project == nil || t.Project.ID != in.Project) {
				page.Withhold() // defence in depth: the query names the project; withheld if it ever does not
				continue
			}
			page.Items = append(page.Items, projectTodo(t))
		}
		return page, nil
	},
}

// --- gitlab.todo.done ---

// TodoDoneIn marks one of the account's to-dos as done.
type TodoDoneIn struct {
	Todo int64 `json:"todo" kelso:"summary,target" doc:"The to-do's id, as gitlab.todo.list returns it." jsonschema:"minimum=1,maximum=9007199254740991"`
}

// CanonicalTodo canonicalises a to-do id: a positive decimal without leading zeros.
func CanonicalTodo(_ kit.Ctx, v string) (string, error) {
	n, ok := parseID(v)
	if !ok {
		return "", errBadTarget
	}
	return strconv.FormatInt(n, 10), nil
}

// TodoDone marks a to-do of the account's as done (POST /todos/:id/mark_as_done). It changes only the account's
// own list, nobody is notified, and marking a done to-do again leaves it done; another user's to-do is not_found.
var TodoDone = kit.Op[TodoDoneIn, Todo]{
	ID: "gitlab.todo.done", Version: 1, Title: "Mark a to-do as done", Summary: "Mark the GitLab account's to-do {todo} as done",
	Targets: kit.Targets{"todo": CanonicalTodo},
	Preview: func(_ kit.Ctx, in TodoDoneIn) (kit.Preview, error) {
		return kit.Preview{Text: "Mark the account's to-do " + strconv.FormatInt(in.Todo, 10) + " as done",
			RiskNotes: []string{"Changes only the account's own to-do list; nobody is notified."}}, nil
	},
	Run: func(ctx kit.Ctx, in TodoDoneIn) (Todo, error) {
		var t glTodo
		if err := do(ctx, ctx.Request("POST", "/todos/{todo}/mark_as_done", kit.Path(in.Todo)), &t); err != nil {
			return Todo{}, err
		}
		return projectTodo(t), nil
	},
}
