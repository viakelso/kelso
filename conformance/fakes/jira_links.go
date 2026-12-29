package fakes

import (
	"net/http"
	"strconv"
)

// The Jira fake's remote links (connector 1.12.0): GET /issue/{issue}/remotelink answers every remote link of the
// issue in one array, without pages, in Jira's shape (self, globalId, application, relationship, object).

// JiraRemoteLink is a remote link as Jira answers it.
type JiraRemoteLink struct {
	ID           int64            `json:"id"`
	Self         string           `json:"self"`
	GlobalID     string           `json:"globalId,omitempty"`
	Application  *JiraRemoteApp   `json:"application,omitempty"`
	Relationship string           `json:"relationship,omitempty"`
	Object       JiraRemoteObject `json:"object"`
}

// JiraRemoteApp is the application that added a remote link.
type JiraRemoteApp struct {
	Type string `json:"type,omitempty"`
	Name string `json:"name,omitempty"`
}

// JiraRemoteObject is the item a remote link points at.
type JiraRemoteObject struct {
	URL     string            `json:"url"`
	Title   string            `json:"title"`
	Summary string            `json:"summary,omitempty"`
	Icon    map[string]string `json:"icon"`
	Status  *JiraRemoteStatus `json:"status,omitempty"`
}

// JiraRemoteStatus is a linked item's status.
type JiraRemoteStatus struct {
	Resolved *bool             `json:"resolved,omitempty"`
	Icon     map[string]string `json:"icon,omitempty"`
}

func (j *Jira) listRemoteLinks(c *jiraCall) {
	host := HostJiraServer
	if jiraCloud(c.r) {
		host = HostAtlassianCloud
	}
	out := make([]JiraRemoteLink, 0, len(c.issue.RemoteLinks))
	for _, l := range c.issue.RemoteLinks {
		l.Self = "https://" + host + "/rest/api/2/issue/" + c.issue.ID + "/remotelink/" + strconv.FormatInt(l.ID, 10)
		l.Object.Icon = map[string]string{}
		out = append(out, l)
	}
	writeJSON(c.w, http.StatusOK, out)
}
