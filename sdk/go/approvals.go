package kelso

import (
	"context"
	"errors"
	"net/http"
	"time"

	"viakelso.com/kelso/sdk/go/api"
)

// TerminalApprovalStatus reports whether an approval can no longer change: denied, expired, cancelled, executed,
// failed or unknown (08 Lifecycle). approved and executing are on the way to executed.
func TerminalApprovalStatus(s api.ApprovalStatus) bool {
	switch s {
	case api.ApprovalStatusDenied, api.ApprovalStatusExpired, api.ApprovalStatusCancelled,
		api.ApprovalStatusExecuted, api.ApprovalStatusFailed, api.ApprovalStatusUnknown:
		return true
	}
	return false
}

// WaitApproval long-polls GET /v1/approvals/{id}/wait until the approval is terminal or ctx ends. Each poll waits
// at most poll seconds at the gateway (0 means the gateway default, at most 60).
func (c *Client) WaitApproval(ctx context.Context, id string, poll int) (*api.ApprovalWait, error) {
	if poll < 0 || poll > 60 {
		return nil, errors.New("kelso: poll must be between 0 and 60 seconds")
	}
	cl := c.API()
	params := &api.WaitApprovalParams{}
	if poll > 0 {
		params.Timeout = &poll
	}
	backoff := time.Second
	for {
		start := time.Now()
		resp, err := cl.WaitApprovalWithResponse(ctx, id, params)
		if err != nil {
			return nil, err
		}
		switch {
		case resp.JSON200 != nil:
			if TerminalApprovalStatus(resp.JSON200.Approval.Status) {
				return resp.JSON200, nil
			}
			backoff = time.Second
			// A gateway that answers at once instead of holding the poll is asked at most once a second.
			if d := time.Second - time.Since(start); d > 0 {
				if err := SleepContext(ctx, d); err != nil {
					return nil, err
				}
			}
		case resp.StatusCode() == http.StatusServiceUnavailable || resp.StatusCode() == http.StatusTooManyRequests:
			if err := SleepContext(ctx, backoff); err != nil {
				return nil, err
			}
			backoff = min(2*backoff, 30*time.Second)
		default:
			return nil, problemFromBody(resp.StatusCode(), resp.HTTPResponse.Header, resp.Body)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
}

// ProblemFrom builds the *Problem for a non-success response of the generated client.
func ProblemFrom(resp *http.Response, body []byte) *Problem {
	return problemFromBody(resp.StatusCode, resp.Header, body)
}
