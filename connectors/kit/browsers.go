package kit

import "time"

// The inputs and outputs of a browser provider's ops (pkg/manifest browsers.go). Only the gateway calls them. A provider sends
// the address along with other answers too, so an op returns these fields and nothing else of its answer.

// BrowserIn is the input of all of them, each with the fields it needs.
type BrowserIn struct {
	Profile   string `json:"profile,omitempty" doc:"The provider's id of the profile, to ask for its account or to start a browser"`
	Namespace string `json:"namespace,omitempty" doc:"A mark that the provider keeps with a browser from its start, and by which browsers are listed"`
	Run       string `json:"run,omitempty" doc:"A second mark, of this one start"`
	LimitS    int64  `json:"limit_s,omitempty" doc:"After how many seconds the provider ends the browser by itself; 0 for never"`
	Browser   string `json:"browser,omitempty" doc:"The provider's id of the browser, for its status, its end or its address"`
	EndedAt   string `json:"ended_at,omitempty" doc:"When the browser was seen to have ended (RFC 3339), for a provider that doesn't say when a profile is saved"`
}

// BrowserAccount is the project or account that the connection's key opens.
type BrowserAccount struct {
	Account string `json:"account"`
}

// Browser is one running browser.
type Browser struct {
	Browser   string    `json:"browser"`
	Namespace string    `json:"namespace,omitempty"`
	Run       string    `json:"run,omitempty"`
	Profile   string    `json:"profile,omitempty"`
	StartedAt time.Time `json:"started_at,omitzero"`
}

// BrowserList is what runs. All says that nothing is missing; without it the list proves nothing.
type BrowserList struct {
	Browsers []Browser `json:"browsers"`
	All      bool      `json:"all"`
}

// The statuses of a browser. Any other means that the provider gave no clear answer.
const (
	BrowserRuns  = "runs"
	BrowserEnded = "ended"
	BrowserSaved = "saved" // it has ended, and its profile can be used again
)

// BrowserStatus is what has become of a browser.
type BrowserStatus struct {
	Status string `json:"status"`
}

// BrowserAddress is where the agent's tool connects to. It is a secret.
type BrowserAddress struct {
	Address string `json:"address"`
}

// BrowserEnding is the empty answer of an end. That it was asked for doesn't mean that the browser has ended.
type BrowserEnding struct{}
