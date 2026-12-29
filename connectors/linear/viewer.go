package linear

import (
	"viakelso.com/kelso/connectors/kit"
)

// --- linear.viewer.get ---

// lnViewer is the viewer as the Viewer document selects it.
type lnViewer struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	DisplayName  string `json:"displayName"`
	Email        string `json:"email"`
	Active       bool   `json:"active"`
	Admin        bool   `json:"admin"`
	Organization *struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		URLKey string `json:"urlKey"`
	} `json:"organization"`
}

// Organization is the workspace a credential belongs to. Name is free text; URLKey is the workspace's slug in
// linear.app URLs.
type Organization struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	URLKey string `json:"url_key,omitempty" kelso:"view=standard"`
}

// Viewer is the account the connection acts as: the user ("me") and its workspace. ID is the user id that issues
// (assignee, creator), comments (user) and notifications (actor) name, so an app tells the account's own items and
// changes from others'. Name, display name and email are pii.
type Viewer struct {
	ID           string       `json:"id"`
	Name         string       `json:"name"`
	DisplayName  string       `json:"display_name,omitempty"`
	Organization Organization `json:"organization"`
	Email        string       `json:"email,omitempty" kelso:"view=standard"`
	Active       bool         `json:"active,omitempty" kelso:"view=full"`
	Admin        bool         `json:"admin,omitempty" kelso:"view=full"`
}

// ViewerGetIn reads the viewer.
type ViewerGetIn struct {
	kit.View
}

// ViewerGet reads the account the connection acts as: the same ids as the identity probe (the user and the
// organization), with the user's names. It takes no targets: it reads only the credential's own user. On a shared
// connection that is the connecting account's own name and email address, shown to every principal the policy
// allows the op.
var ViewerGet = kit.Op[ViewerGetIn, Viewer]{
	ID: "linear.viewer.get", Version: 1, Title: "Get the connection's user", Summary: "Read the Linear user of {connection}",
	Run: func(ctx kit.Ctx, _ ViewerGetIn) (Viewer, error) {
		var raw struct {
			Viewer *lnViewer `json:"viewer"`
		}
		if err := gql(ctx, docViewer, nil, &raw); err != nil {
			return Viewer{}, err
		}
		v := raw.Viewer
		if v == nil || !uuidRE.MatchString(v.ID) || v.Organization == nil || !uuidRE.MatchString(v.Organization.ID) {
			return Viewer{}, kit.ErrUpstreamBody
		}
		return Viewer{ID: v.ID, Name: v.Name, DisplayName: v.DisplayName, Email: v.Email, Active: v.Active, Admin: v.Admin,
			Organization: Organization{ID: v.Organization.ID, Name: v.Organization.Name, URLKey: v.Organization.URLKey}}, nil
	},
}
