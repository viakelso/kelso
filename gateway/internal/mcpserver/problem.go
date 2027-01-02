package mcpserver

import (
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// ProblemType is the type URI prefix of every problem (the REST API's).
const ProblemType = "https://viakelso.com/errors/"

// Problem is an RFC 9457 problem as the REST API renders it (13 Errors).
type Problem struct {
	Type    string  `json:"type"`
	Title   string  `json:"title"`
	Status  int     `json:"status"`
	Code    string  `json:"code"`
	Detail  *string `json:"detail,omitempty"`
	Refusal *string `json:"refusal,omitempty"`
	Reason  *string `json:"reason,omitempty"` // use_not_permitted: why
	// DecidedBy is DecidedBy of the REST API.
	DecidedBy  *DecidedBy `json:"decided_by,omitempty"`
	Call       *string    `json:"call,omitempty"`
	Approval   *string    `json:"approval,omitempty"`
	RetryAfter *int       `json:"retry_after,omitempty"`
	// ReachedService is "no" or "unknown": whether a request of the call may have reached the service.
	ReachedService *string `json:"reached_service,omitempty"`
	// Unanswered says that the service asked a question during the call and no response to it was sent; the detail says why.
	Unanswered bool    `json:"unanswered,omitempty"`
	CanPass    *bool   `json:"can_pass,omitempty"` // whether the same request may succeed later as it is
	History    *string `json:"history,omitempty"`  // of the database the refusal was read from (37)
	// Choices are the accounts that could run the op (account_ambiguous, account_unknown, outside_focus).
	Choices []Choice `json:"choices,omitempty"`
}

// DecidedBy is the place whose limit refused the call.
type DecidedBy struct {
	Layer     string `json:"layer"`
	Rule      string `json:"rule,omitempty"`
	ChangedBy string `json:"changed_by"`
	Caller    bool   `json:"caller,omitempty"` // with connection_owner: the caller is that owner
}

// Choice is one account a refusal offers: Choice of the REST API.
type Choice struct {
	Ref      string `json:"ref"`
	ID       string `json:"id,omitempty"`
	Label    string `json:"label,omitempty"`
	Identity string `json:"identity,omitempty"`
}

// problemOf renders err. Only the code, its registered title and the safe fields of a *kelso.Error are rendered; an
// internal error carries no detail, and an error that isn't a *kelso.Error is internal.
func problemOf(err error) Problem {
	ke := core.AnswerOf(err)
	code := ke.Code
	inf, ok := problem.Lookup(code)
	if !ok {
		code = problem.Internal
		inf, _ = problem.Lookup(code)
	}
	p := Problem{Type: ProblemType + string(code), Title: inf.Title, Status: inf.Status, Code: string(code)}
	if code != problem.Internal {
		p.Detail, p.Refusal, p.Reason = nonEmpty(ke.Detail), nonEmpty(ke.Refusal), nonEmpty(ke.Reason)
	}
	if d := ke.DecidedBy(); d != nil {
		p.DecidedBy = &DecidedBy{Layer: string(d.Layer), Rule: d.Rule, ChangedBy: d.ChangedBy, Caller: d.Caller}
	}
	p.CanPass, p.History = ke.CanPass(), nonEmpty(ke.History)
	p.Call, p.Approval = nonEmpty(ke.Call), nonEmpty(ke.Approval)
	p.ReachedService, p.Unanswered = nonEmpty(string(ke.ReachedService())), ke.Unanswered
	for _, c := range ke.Choices {
		p.Choices = append(p.Choices, Choice{Ref: c.Ref, ID: c.ID, Label: c.Label, Identity: cleanIdentity(c.Identity)})
	}
	if ke.RetryAfter > 0 {
		n := int((ke.RetryAfter + 999_999_999) / 1_000_000_000)
		p.RetryAfter = &n
	}
	return p
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// choices names a refusal's accounts: "github@oss (octo), github@work (octo-work)".
func choices(cs []Choice) string {
	parts := make([]string, 0, len(cs))
	for _, c := range cs {
		s := cleanText(c.Ref, maxTitle)
		if id := cleanIdentity(c.Identity); id != "" {
			s += " (" + id + ")"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ", ")
}

// checkFirst warns of a refused call that may have reached the service: the refusal may be about a later request of a
// write that is done in part.
const checkFirst = "The service may have received the request: if it was a write, check its effect before calling again."

// heldBack says whose limit refused a call and who can change it, for the agent to pass on. An agent reads it, also where the
// caller is the owner of the connection, so it never says "you".
func heldBack(d *DecidedBy) string {
	if d != nil {
		switch kelso.Layer(d.Layer) {
		case kelso.LayerKelso:
			return "Don't retry; this is a fixed rule of kelso, which no setting changes. Tell the user."
		case kelso.LayerBroker:
			return "Don't retry; the connection's ceiling at the broker doesn't allow it, and only the broker's operator can widen it. Tell the user."
		case kelso.LayerOperator:
			return "Don't retry; the gateway's operator set this. Tell the user."
		case kelso.LayerAuthorization:
			return "Don't retry; the access this agent was given doesn't include it. Ask the user whether it should."
		case kelso.LayerProtection:
			s := "Don't retry; one of kelso's protections refused it, not the service. Ask the user whether this should be allowed"
			if strings.HasPrefix(d.Rule, "taint.") {
				s += ", or to start the task in a new work session"
			}
			return s + "."
		case kelso.LayerConnection:
			return "Don't retry; the connection's owner set this for it and can change it there. Ask the user."
		case kelso.LayerWorkspace:
			return "Don't retry; the workspace's permissions refuse it, and an admin can change them. Ask the user whether this should be allowed."
		}
	}
	return "Don't retry; ask the user whether this should be allowed."
}

// line is the one-line actionable text of a refused tool call (13 Errors: "a one-line actionable text"). It names
// the code and the safe detail only.
func line(p Problem) string {
	d := cleanText(deref(p.Detail), maxText)
	if p.Unanswered && d != "" { // the detail is the whole account: why, that nothing was sent, and what became of the call
		if c := deref(p.Call); c != "" {
			d += " Call " + c + "."
		}
		return d
	}
	with := func(s string) string {
		if d == "" {
			return s
		}
		return s + " (" + d + ")"
	}
	retry := "Retry later."
	if p.RetryAfter != nil {
		retry = "Retry in " + strconv.Itoa(*p.RetryAfter) + " s."
	}
	unknown := deref(p.ReachedService) == string(kelso.ReachedUnknown) && problem.Code(p.Code) != problem.UnknownOutcome
	if unknown {
		retry = checkFirst + " If it was a read: " + strings.ToLower(retry[:1]) + retry[1:]
	}
	var s string
	switch problem.Code(p.Code) {
	case problem.InvalidInput, problem.TargetUnresolved:
		s = with("Invalid input") + ". Fix the arguments and call again."
		if unknown {
			s = with("Invalid input") + ". " + checkFirst + " Then fix the arguments and call again."
		}
	case problem.NotFound:
		s = "Not found: the connection or operation doesn't exist or isn't visible to this agent."
		if d != "" && d != "op" && d != "connection" {
			s = with("Not found") + "."
		}
	case problem.InsufficientScope:
		s = with("This agent's token lacks a scope") + ". Ask the user to grant it; don't retry."
	case problem.LevelRequired:
		s = with("This call needs a higher access level") + ". Ask the user; don't retry."
	case problem.PolicyDenied, problem.FloorDenied, problem.TaintDenied, problem.CeilingDenied, problem.NoEligibleApprover:
		s = with(p.Title) + ". " + heldBack(p.DecidedBy)
		if strings.HasPrefix(d, "hard.http_path") {
			s = with(p.Title) + ". Write the path without empty, . or .. segments, backslashes or encoded separators, and call again."
		}
	case problem.SourceForbidden:
		if d == "connection disabled" { // kelso's own word, not the service's
			s = "The connection is disabled in kelso. Don't retry; tell the user."
			break
		}
		s = "The service refused the request: the connected account lacks permission there"
		if d != "" { // the service's code, as the connector knows it: missing_scope (needed: reactions:read)
			s += " (" + d + ")"
		}
		s += "."
	case problem.UseNotPermitted, problem.ProviderRule: // the detail says who can change it, or whose rule it is
		s = with(p.Title) + ". Don't retry; tell the user."
	case problem.UnknownOutcome:
		s = "The write may or may not have happened. Check its effect before retrying."
	case problem.BrokerRefused:
		s = "The broker refused the request"
		r := cleanText(deref(p.Refusal), maxText)
		switch {
		case d != "" && d != r: // a detail past the code: a download's ceiling_denied names the fields and the command
			s += " (" + d + ")"
		case r != "":
			s += " (" + r + ")"
		}
		if p.DecidedBy != nil {
			s += ". " + heldBack(p.DecidedBy)
		} else {
			s += ". Don't retry; tell the user."
		}
	case problem.RateLimited, problem.BrokerUnavailable, problem.BrokerStoreUnavailable, problem.Transient:
		s = with(p.Title) + ". " + retry
	case problem.TooManyPending:
		s = "Too many approvals are pending. Wait for decisions (kelso_approval_wait) before asking again."
	case problem.CursorInvalid:
		s = "The cursor is no longer valid. Restart the listing without a cursor."
	case problem.ApprovalExpired, problem.ApprovalClosed:
		s = with(p.Title) + ". Don't retry the same approval; call the tool again to ask anew if still needed."
	case problem.AccountAmbiguous, problem.AccountUnknown, problem.OutsideFocus:
		s = with(p.Title) + "."
		if c := choices(p.Choices); c != "" {
			s += " Accounts that can run it: " + c + ". Call again with the account argument set to one of them."
		} else if problem.Code(p.Code) == problem.OutsideFocus {
			s += " This profile's focus doesn't include it; don't retry, tell the user."
		}
	case problem.Internal:
		s = "Internal error in the gateway. " + retry
	default:
		s = with(p.Title) + "."
	}
	if unknown && !strings.Contains(s, checkFirst) {
		s += " " + checkFirst
	}
	if c := deref(p.Call); c != "" {
		s += " Call " + c + "."
	}
	return s
}
