package gitlab

import (
	"strconv"

	"viakelso.com/kelso/connectors/kit"
)

// Work item hierarchy (1.7.0; 09 GitLab: pipelines, jobs and the work item hierarchy): an issue's child items and its parent. GitLab's REST API v4 has no
// parent or child field (issue links are relations, not a hierarchy); the hierarchy is the GraphQL work item widget
// WorkItemWidgetHierarchy (parent, children), read through the pinned documents below (gql.go).
//
// An issue is found by its project and iid as in REST: projects(ids: [<project gid>]) then workItems(iid:), so the
// project is the numeric id of every other op (GraphQL's project(fullPath:) would take a path, which changes on
// rename). The answer's project id is checked against the one named.

// maxChildPage is GitLab's largest GraphQL page: "Maximum page size: 100 records (nodes) per page" (GraphQL API
// limits, docs.gitlab.com/api/graphql/#limits); GitLab answers no more than that whatever first asks.
const maxChildPage = 100

// docChildren reads a page of an issue's child work items.
var docChildren = gqlDoc{name: "KelsoWorkItemChildren", text: `query KelsoWorkItemChildren($project: ID!, $iid: String!, $first: Int!, $after: String) {
  projects(ids: [$project], first: 1) {
    nodes {
      id
      workItems(iid: $iid, first: 1) {
        nodes {
          id
          iid
          widgets {
            ... on WorkItemWidgetHierarchy {
              children(first: $first, after: $after) {
                nodes { id iid title state webUrl updatedAt workItemType { name } project { id } }
                pageInfo { hasNextPage endCursor }
              }
            }
          }
        }
      }
    }
  }
}`}

// docParent reads an issue's parent work item, by ids only.
var docParent = gqlDoc{name: "KelsoWorkItemParent", text: `query KelsoWorkItemParent($project: ID!, $iid: String!) {
  projects(ids: [$project], first: 1) {
    nodes {
      id
      workItems(iid: $iid, first: 1) {
        nodes {
          id
          iid
          widgets {
            ... on WorkItemWidgetHierarchy {
              hasParent
              parent { id iid workItemType { name } project { id } namespace { id } }
            }
          }
        }
      }
    }
  }
}`}

// Documents returns the GraphQL documents op code sends (TestDocuments, TestManifestDocuments).
func Documents() map[string][]string {
	return map[string][]string{
		IssueChildren.ID:  {docChildren.text},
		IssueParentGet.ID: {docParent.text},
	}
}

// --- service shapes ---

type gqlRef struct {
	ID string `json:"id"`
}

type gqlWorkItem struct {
	ID           string `json:"id"`
	IID          string `json:"iid"`
	Title        string `json:"title"`
	State        string `json:"state"` // OPEN or CLOSED
	WebURL       string `json:"webUrl"`
	UpdatedAt    string `json:"updatedAt"`
	WorkItemType struct {
		Name string `json:"name"`
	} `json:"workItemType"`
	Project   *gqlRef `json:"project"`
	Namespace *gqlRef `json:"namespace"`
}

// gqlHierarchy is the hierarchy widget; every other widget decodes to an empty one.
type gqlHierarchy struct {
	HasParent *bool        `json:"hasParent"`
	Parent    *gqlWorkItem `json:"parent"`
	Children  *struct {
		Nodes    []gqlWorkItem `json:"nodes"`
		PageInfo gqlPageInfo   `json:"pageInfo"`
	} `json:"children"`
}

// gqlItemAnswer is the answer of both documents: the project and the work item of the iid.
type gqlItemAnswer struct {
	Projects struct {
		Nodes []struct {
			ID        string `json:"id"`
			WorkItems struct {
				Nodes []struct {
					ID      string         `json:"id"`
					IID     string         `json:"iid"`
					Widgets []gqlHierarchy `json:"widgets"`
				} `json:"nodes"`
			} `json:"workItems"`
		} `json:"nodes"`
	} `json:"projects"`
}

// errNoItem is the answer for a project the account can't see, or an iid that names no issue of it.
var errNoItem = &kit.Error{Class: kit.ErrNotFound, Message: "the issue does not exist or the account can't read it"}

// item queries a document for the issue in and returns its hierarchy widget (nil when GitLab answers none).
func item(ctx kit.Ctx, d gqlDoc, in ItemRef, vars map[string]any) (*gqlHierarchy, error) {
	vars["project"] = gid("Project", in.Project)
	vars["iid"] = strconv.FormatInt(in.IID, 10)
	var raw gqlItemAnswer
	if err := gql(ctx, d, vars, &raw); err != nil {
		return nil, err
	}
	ps := raw.Projects.Nodes
	if len(ps) != 1 || gidID("Project", ps[0].ID) != in.Project {
		return nil, errNoItem
	}
	wis := ps[0].WorkItems.Nodes
	if len(wis) != 1 || wis[0].IID != vars["iid"] {
		return nil, errNoItem
	}
	for _, w := range wis[0].Widgets {
		if w.Children != nil || w.HasParent != nil || w.Parent != nil {
			return &w, nil
		}
	}
	return nil, nil
}

// --- projections ---

// ChildItem is one child work item of an issue: a task, or an issue under an epic-like parent. Type is the work item
// type's name (Task, Issue, …); State is opened or closed, as REST spells an issue's.
type ChildItem struct {
	ID        int64  `json:"id"`
	IID       int64  `json:"iid"`
	ProjectID int64  `json:"project_id"`
	Title     string `json:"title"`
	State     string `json:"state"`
	Type      string `json:"type"`
	UpdatedAt string `json:"updated_at,omitempty" kelso:"view=standard"`
	URL       string `json:"url,omitempty" kelso:"view=full"`
}

// workItemState spells a GraphQL work item state as REST spells an issue's.
func workItemState(s string) string {
	switch s {
	case "OPEN":
		return "opened"
	case "CLOSED":
		return "closed"
	}
	return ""
}

// Progress counts an issue's child items: all of them, the closed ones, and the share closed in percent, rounded
// down.
type Progress struct {
	Total            int `json:"total"`
	Completed        int `json:"completed"`
	PercentCompleted int `json:"percent_completed"`
}

// ChildPage is a page of one issue's child items. Project and IID name the parent issue (Project scopes the page for
// data rules); a child of another project is withheld (omitted counts it). Progress is set when the page holds every
// child: the first page, with no next and nothing withheld.
type ChildPage struct {
	Project int64       `json:"project"`
	IID     int64       `json:"iid"`
	Items   []ChildItem `json:"items"`
	Next    string      `json:"next,omitempty"`
	kit.PageState
	Progress *Progress `json:"progress,omitempty" doc:"Counts of the child items when this page holds them all: total, completed (closed) and percent_completed."`
}

// --- gitlab.issue.children.list ---

// IssueChildrenIn lists an issue's child items.
type IssueChildrenIn struct {
	kit.PageInput
	ItemRef
	kit.View
}

// IssueChildren lists an issue's direct child work items (the hierarchy widget's children), in GitLab's order,
// without description, labels or people (gitlab.issue.get reads one whole).
var IssueChildren = kit.Op[IssueChildrenIn, ChildPage]{
	ID: "gitlab.issue.children.list", Version: 1, Title: "List an issue's child items",
	Summary: "List child items of " + issueKind.summary(),
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in IssueChildrenIn) (ChildPage, error) {
		vars := map[string]any{"first": kit.Limit(in.Limit, 20, maxChildPage)}
		if in.Cursor != "" {
			vars["after"] = in.Cursor
		}
		h, err := item(ctx, docChildren, in.ItemRef, vars)
		if err != nil {
			return ChildPage{}, err
		}
		page := ChildPage{Project: in.Project, IID: in.IID, Items: []ChildItem{}, Complete: true}
		if h == nil || h.Children == nil {
			return page, nil // GitLab answers no hierarchy widget for a type without one: no children
		}
		for _, c := range h.Children.Nodes {
			child, ok := projectChild(c)
			if !ok || child.ProjectID != in.Project {
				page.Withhold()
				continue // a child of another project (or of none) is never passed on
			}
			page.Items = append(page.Items, child)
		}
		// more children behind a cursor kelso can't carry: service_cap beside any withheld, and no progress either
		page.Next = h.Children.PageInfo.rest(&page.PageState)
		if page.Complete && in.Cursor == "" {
			p := Progress{Total: len(page.Items)}
			for _, c := range page.Items {
				if c.State == "closed" {
					p.Completed++
				}
			}
			if p.Total > 0 {
				p.PercentCompleted = p.Completed * 100 / p.Total
			}
			page.Progress = &p
		}
		return page, nil
	},
}

func projectChild(w gqlWorkItem) (ChildItem, bool) {
	id := gidID("WorkItem", w.ID)
	iid, ok := parseID(w.IID)
	if id == 0 || !ok || w.Project == nil {
		return ChildItem{}, false
	}
	return ChildItem{ID: id, IID: iid, ProjectID: gidID("Project", w.Project.ID), Title: w.Title,
		State: workItemState(w.State), Type: w.WorkItemType.Name, UpdatedAt: w.UpdatedAt, URL: w.WebURL}, true
}

// --- gitlab.issue.parent.get ---

// ParentRef names an issue's parent by ids only, never by its text: it may be in another project, or a group's work
// item (an epic), which the caller reads with that item's own op and its own rules. ProjectID is set for a parent in
// a project, GroupID for one in a group.
type ParentRef struct {
	ID        int64  `json:"id"`
	IID       int64  `json:"iid"`
	Type      string `json:"type"`
	ProjectID int64  `json:"project_id,omitempty"`
	GroupID   int64  `json:"group_id,omitempty"`
}

// IssueParent is an issue and its parent.
type IssueParent struct {
	Project int64     `json:"project"`
	IID     int64     `json:"iid"`
	Parent  ParentRef `json:"parent"`
}

// errNoParent is the answer for an issue without a parent, or one the account can't read.
var errNoParent = &kit.Error{Class: kit.ErrNotFound, Message: "the issue has no parent the account can read"}

// IssueParentGet names an issue's parent work item (the hierarchy widget's parent); an issue without one, or whose
// parent the account can't read (GitLab answers no parent), is not_found.
var IssueParentGet = kit.Op[ItemIn, IssueParent]{
	ID: "gitlab.issue.parent.get", Version: 1, Title: "Get an issue's parent",
	Summary: "Read the parent of " + issueKind.summary(),
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in ItemIn) (IssueParent, error) {
		h, err := item(ctx, docParent, in.ItemRef, map[string]any{})
		if err != nil {
			return IssueParent{}, err
		}
		if h == nil || h.Parent == nil {
			return IssueParent{}, errNoParent
		}
		p := h.Parent
		id := gidID("WorkItem", p.ID)
		iid, ok := parseID(p.IID)
		if id == 0 || !ok {
			return IssueParent{}, kit.ErrUpstreamBody
		}
		ref := ParentRef{ID: id, IID: iid, Type: p.WorkItemType.Name}
		if p.Project != nil {
			ref.ProjectID = gidID("Project", p.Project.ID)
		}
		if ref.ProjectID == 0 && p.Namespace != nil {
			ref.GroupID = gidID("Group", p.Namespace.ID)
		}
		return IssueParent{Project: in.Project, IID: in.IID, Parent: ref}, nil
	},
}
