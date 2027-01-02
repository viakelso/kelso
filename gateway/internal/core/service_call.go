package core

import (
	"context"
	"errors"
	"strings"
	"sync"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mcpwire"
)

const ServiceCallJournalMaxBytes = 8 << 20

// ServiceQuestion holds only the broker's checked display and origin. It is private call state, never an agent's
// output. The gateway seals it together with the operation journal before publishing an approval id.
type ServiceQuestion struct {
	Broker  BrokerID
	Run     int64
	Slot    string
	Pending mcpwire.Pending
}

// ServiceCall is present only while executing an operation that can be held for a person's response. Reply and
// Approval are set by the decision executor after its fresh checks; ordinary callers cannot set them through input.
type ServiceCall struct {
	Journal  *CallJournal
	Reply    []byte
	Approval ApprovalID
	mu       sync.Mutex
	question func() *ServiceQuestion
}

func (s *ServiceCall) Hold(q ServiceQuestion) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.question == nil {
		s.question = func() *ServiceQuestion { return &q }
	}
}
func (s *ServiceCall) Question() *ServiceQuestion {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.question == nil {
		return nil
	}
	return s.question()
}

type serviceCallKey struct{}

func WithServiceCall(ctx context.Context, call *ServiceCall) context.Context {
	return WithCallJournal(context.WithValue(ctx, serviceCallKey{}, call), call.Journal)
}
func ServiceCallFrom(ctx context.Context) *ServiceCall {
	call, _ := ctx.Value(serviceCallKey{}).(*ServiceCall)
	return call
}

// CanHoldQuestion reports whether a service's question during this request would reach a person.
func CanHoldQuestion(ctx context.Context) bool {
	call := ServiceCallFrom(ctx)
	return call != nil && call.Journal.CanWait()
}

// ErrOutcomeExplained marks an unknown outcome whose Detail already tells the person why and not to repeat the call.
var ErrOutcomeExplained = errors.New("explained")

// ErrNothingAllowed is the cause of refusing an access that hasn't ended but reaches nothing for now. It works again once it
// is given something.
var ErrNothingAllowed = errors.New("nothing allowed")

// Unanswered is err for a question whose response was refused before it was sent, in sentences a person can read. earlier
// says that the call sent other requests before the service asked.
func Unanswered(err error, earlier bool) error {
	if err == nil || kelso.CodeOf(err) == problem.UnknownOutcome {
		return err
	}
	known := &kelso.Error{Code: problem.Internal}
	_ = errors.As(err, &known)
	if known.Unanswered {
		return err
	}
	ke := *known
	ke.Detail = sentence(WhyRefused(known)) + "No response to the service's question was sent, so the call stopped there."
	if earlier {
		ke.Detail += " Anything it did before the question stays done."
	}
	ke.Unanswered, ke.Err = true, err
	return &ke
}

// UnansweredLive is Unanswered for a live question. The service began the original call before it asked, so that call has
// no known result and must not be repeated.
func UnansweredLive(err error) error {
	if err == nil || kelso.CodeOf(err) == problem.UnknownOutcome {
		return err
	}
	ke := &kelso.Error{Code: problem.Internal}
	_ = errors.As(err, &ke)
	return &kelso.Error{Code: problem.UnknownOutcome, Refusal: ke.Refusal, Unanswered: true,
		Detail: sentence(WhyRefused(ke)) + "No response to the service's question was sent. The call's outcome is unknown; do not repeat it.",
		Err:    errors.Join(ErrOutcomeExplained, err)}
}

func sentence(s string) string {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:] + ". "
}

// brokerRefusals are the broker's codes for a response it didn't send, in words.
var brokerRefusals = map[string]string{
	grant.RefusalConnectionUnknown:      "the broker doesn't know this connection any more",
	grant.RefusalCredentialMissing:      "the connection's credential was removed or replaced after the service asked",
	grant.RefusalEndpointUnreachable:    "the service could not be reached",
	grant.RefusalOAuthClientRejected:    "the service no longer accepts the app that the connection signs in with",
	grant.RefusalOAuthRefreshRejected:   "the service no longer accepts the connection's sign-in, so an admin has to sign in to it again",
	grant.RefusalServiceQuestionClosed:  "the broker no longer holds this question",
	grant.RefusalServiceQuestionExpired: "the time to answer had run out",
	grant.RefusalUpstreamError:          "the connection to the service failed",
}

// WhyRefused says in words why kelso or the broker refused to go on with a call that a person had answered. An error's detail may be
// a bare rule, right or code, which tells that person nothing.
func WhyRefused(ke *kelso.Error) string {
	detail := strings.TrimSpace(ke.Detail)
	words := strings.Contains(detail, " ")
	switch ke.Code {
	case problem.Unauthenticated, problem.AuthorizationInactive, problem.AuthorizationExpired:
		if detail == "expired" || ke.Code == problem.AuthorizationExpired {
			return "the access of the one who made the call has expired"
		}
		return "the access of the one who made the call was removed or has ended"
	case problem.UserDisabled:
		return "the user the call was made for is disabled"
	case problem.UserUnknown:
		return "the user the call was made for was removed"
	case problem.InsufficientScope:
		if detail != "" && !words {
			return "the one who made the call no longer has the permission " + detail
		}
	case problem.PolicyDenied, problem.FloorDenied, problem.TaintDenied:
		if !words || ke.Rule != "" && strings.HasPrefix(detail, ke.Rule) {
			return "kelso's rules no longer allow this call"
		}
	case problem.CeilingDenied:
		return strings.TrimSuffix("the limit set for this connection or app no longer allows this call: "+detail, ": ")
	case problem.NotFound:
		if !words {
			return "the connection or the operation is no longer available to the one who made the call"
		}
	case problem.DefinitionChanged:
		if !words {
			return "the service changed the tool after it asked"
		}
	case problem.BrokerRefused:
		if !words {
			if why, ok := brokerRefusals[ke.Refusal]; ok {
				return why
			}
			return strings.TrimSuffix("the broker refused to send the response ("+ke.Refusal+")", " ()")
		}
	case problem.BrokerUnavailable, problem.BrokerStoreUnavailable:
		if !words {
			return "the connection's broker could not be reached or was not ready"
		}
	case problem.Internal:
		if !words {
			return "kelso had an internal error"
		}
	}
	if words {
		return detail
	}
	info, _ := problem.Lookup(ke.Code)
	return strings.TrimSuffix("kelso stopped the call: "+info.Title, ": ")
}

// ServiceHold belongs to a trusted runtime result, not a requester-supplied input. Version is zero for a new
// interrupted call and the last sealed version for a further round. Payload includes its bounded operation journal.
type ServiceHold struct {
	Question         ServiceQuestion
	OriginalApproval ApprovalID
	Version          int64
	Payload          []byte
}

type ServiceQuestionChoice struct {
	Index       int    `json:"index"` // original zero-based choice position
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
	Lifetime    string `json:"lifetime"`
	Memory      string `json:"memory,omitempty"`
	Available   bool   `json:"available"`
	Reason      string `json:"reason,omitempty"`
}
type ServiceQuestionForm struct {
	Message          string                  `json:"message"`
	Title            string                  `json:"title,omitempty"`
	Description      string                  `json:"description,omitempty"`
	FieldTitle       string                  `json:"field_title,omitempty"`
	FieldDescription string                  `json:"field_description,omitempty"`
	Choices          []ServiceQuestionChoice `json:"choices"`
	AcceptAvailable  bool                    `json:"accept_available"`
	AcceptReason     string                  `json:"accept_reason,omitempty"`
}

// ServiceQuestionView is available only to an eligible human or their authorized approval app. All service text
// is display escaped and must be rendered as plain text; the original ordinals distinguish identical labels.
type ServiceQuestionView struct {
	Continuation     string                `json:"continuation"`
	QuestionDigest   string                `json:"question_digest"`
	DisplayDigest    string                `json:"display_digest"`
	Questions        []ServiceQuestionForm `json:"questions"`
	Deadline         int64                 `json:"deadline"`
	LocalTimeout     bool                  `json:"local_timeout"`
	OriginalApproval ApprovalID            `json:"original_approval,omitempty"`
	Escapes          []string              `json:"escapes,omitempty"`
}

// ServiceClaim is trusted execution state, never an API response. Payload and Reply are opened only for the call
// executor, which checks current access, policy and the content's origin before using either.
type ServiceClaim struct {
	Live    bool  // the service asked on a live session: its original call already began
	Recover bool  // resume a dead executor through result-only lookup of any uncertain step
	Settled bool  // the ordinary approval already ended; the interrupted call still needs its own outcome
	Refusal error // current authorization refused; the trusted executor records that end without dispatch
	Broker  BrokerID
	Origin  Origin
	// Run and Continuation name a live question at its broker.
	Run          int64
	Continuation string
	Claimed
	Payload          []byte
	Reply            []byte
	Version          int64
	Executor         string
	OriginalApproval ApprovalID
	Declined         bool
}

type ServiceStoredResult struct {
	Payload []byte
	Origin  Origin
	Status  string
}

// ServiceQuestionEndedCode is the result code of an approval whose live question ended before its answer.
const ServiceQuestionEndedCode = "service_question_ended"
