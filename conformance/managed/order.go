// Package managed checks both sides of managed workspaces (docs/design/37-managed-workspaces.md): a gateway that serves
// them (Gateway) and a product that uses them (Product). The fake in ./fake plays the gateway for both; README.md says
// how a product in any language runs against it.
package managed

import (
	"slices"
	"time"
)

// Order is what a suite asks of the world around the interface under test: the operator, the broker, the service, the
// clock. The fake takes it as JSON on its control address. Do names the order; it uses the members its line names.
type Order struct {
	Do        string `json:"do"`
	App       string `json:"app,omitempty"` // client id; the first app when empty
	Workspace string `json:"workspace,omitempty"`
	User      string `json:"user,omitempty"` // external_id
	Approval  string `json:"approval,omitempty"`
	Account   string `json:"account,omitempty"` // the service's id, as in SignIn
	Seconds   int    `json:"seconds,omitempty"`
	// read_only, changes_allowed or not_known
	NewAccounts string `json:"new_accounts,omitempty"`

	Ceiling *Ceiling `json:"ceiling,omitempty"`
	SignIn  *SignIn  `json:"sign_in,omitempty"`
	Answer  *Answer  `json:"answer,omitempty"`
	Event   any      `json:"event,omitempty"`
}

// The orders.
const (
	Stop        = "stop"         // the operator stops App
	Start       = "start"        // and starts it again
	Suspend     = "suspend"      // the operator suspends Workspace
	Resume      = "resume"       // and lifts its own suspension
	Delete      = "delete"       // the operator deletes Workspace
	Restore     = "restore"      // and takes that back
	Disable     = "disable"      // User of Workspace is disabled
	Enable      = "enable"       // and enabled again
	SetCeiling  = "ceiling"      // App's ceiling becomes Ceiling, whole
	Limit       = "limit"        // the operator refuses sign-ins to Account, in every workspace
	Unlimit     = "unlimit"      // and allows them again
	Blind       = "blind"        // the live check can't read what it needs
	See         = "see"          // and can again
	Hold        = "hold"         // new workspaces stay creating
	Release     = "release"      // and become active
	BrokerOff   = "broker_off"   // the broker is offline: nothing is activated or destroyed
	BrokerOn    = "broker_on"    // and is back
	NewAccounts = "new_accounts" // the pool's host lets accounts that are connected from now on do NewAccounts, in every workspace
	PasteToken  = "paste_token"  // the pool's host pastes a token into every connection to Account: where a person can't paste one, they have no way to sign in any more
	Advance     = "advance"      // time passes: Seconds. Signatures are still checked against the real clock
	Backup      = "backup"       // the operator takes a backup, of everything
	Rollback    = "rollback"     // and restores it: a new history, all tokens ended, every app stopped
	NextSignIn  = "sign_in"      // SignIn is what the service answers whoever comes next, without asking the person
	NextAnswer  = "answer"       // Answer replaces the next answers of an operation; without it, nothing is replaced any more
	Decide      = "approve"      // a person approves Approval
	Refuse      = "deny"         // or denies it
	Deliver     = "event"        // Event arrives in every subscription of User in Workspace
	ReadLog     = "log"          // Reply has what was received since the last ReadLog
)

// Ceiling is what the operator allows an app. Permissions are the loosest ones.
type Ceiling struct {
	Scopes       []string          `json:"scopes"`
	Connectors   []string          `json:"connectors"`
	Permissions  map[string]string `json:"permissions"` // read, write, outward, high_risk
	Users        int               `json:"users"`       // an hour; 0: none
	Destructions int               `json:"destructions"`
	WithoutGrace bool              `json:"without_grace"`
}

// SignIn is one sign-in at the service. Result is ok, declined, service_refused, service_unavailable, refresh_required, setup_error, or
// kelso_error when kelso itself fails. Where a token is pasted it can also be token_rejected, after which the person goes on. Where the app's bot signs in, the account is always the bot's.
type SignIn struct {
	Result  string `json:"result"`
	Account string `json:"account"` // the service's id
	Label   string `json:"label"`
	Wider   bool   `json:"wider,omitempty"` // the service gives more than a way that only reads asked for
}

// Answer replaces answers of Operation, an operationId; or UserToken, an exchanged assertion; or UserRequest, any request
// with a user's token. It is one of three: a refusal, Lost or Raw. A refusal and Lost come only after the gateway's own
// checks: a caller, proof or assertion that isn't good, or is used again, gets its ordinary refusal and leaves the answer.
type Answer struct {
	Operation string `json:"operation"`
	Times     int    `json:"times,omitempty"` // 1 when absent

	// Only requests with this user's token or assertion get it; everybody else's leave it. Not with Raw, which comes before
	// the gateway knows whose request it is.
	Workspace string `json:"workspace,omitempty"`
	User      string `json:"user,omitempty"` // external_id

	// A refusal, in the form of the operation. The request has no effect.
	Code    string `json:"code,omitempty"`
	Detail  string `json:"detail,omitempty"`
	CanPass *bool  `json:"can_pass,omitempty"` // what the code says when absent
	History string `json:"history,omitempty"`  // current, previous, unseen or none; as the code asks when absent

	// The request has its effect and the connection ends without an answer.
	Lost bool `json:"lost,omitempty"`

	Raw *Raw `json:"raw,omitempty"`
}

// Raw is an answer that isn't the gateway's and doesn't follow the contract, as of a proxy in front of it. The request
// doesn't reach the gateway: nothing is checked, no signature is spent.
type Raw struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

// Operations of Answer that aren't in the OpenAPI document.
const (
	UserToken   = "user_token"
	UserRequest = "user_request"
)

// Reply is the answer to an order.
type Reply struct {
	Log    []Entry `json:"log,omitempty"`
	Counts []Count `json:"counts,omitempty"` // of Log, in the order of each one's first request
}

// Count is how often an operation was asked for a user of a workspace. The user is the subject the product names, which
// is unique in its workspace only. A request that was refused before kelso knew them has neither.
type Count struct {
	Workspace string `json:"workspace,omitempty"`
	User      string `json:"user,omitempty"`
	Operation string `json:"operation"`
	Count     int    `json:"count"`
}

// CountLog counts the entries of a log.
func CountLog(log []Entry) []Count {
	var all []Count
	for _, e := range log {
		c := Count{Workspace: e.Workspace, User: e.User, Operation: e.Operation}
		i := slices.IndexFunc(all, func(o Count) bool { o.Count = 0; return o == c })
		if i < 0 {
			i, all = len(all), append(all, c)
		}
		all[i].Count++
	}
	return all
}

// Entry is one request the gateway got: never a token, a code or a body.
type Entry struct {
	At        time.Time `json:"at"`
	Operation string    `json:"operation"` // as in Answer, UserToken for an exchange
	Status    int       `json:"status"`    // 0: the answer was lost
	Code      string    `json:"code,omitempty"`
	Workspace string    `json:"workspace,omitempty"`
	User      string    `json:"user,omitempty"`    // external_id
	Session   string    `json:"session,omitempty"` // of a request for one connect session
	Ran       string    `json:"ran,omitempty"`     // the op, when the service was called
}
