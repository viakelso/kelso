package approvals

import (
	"context"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// EndFoundQuestion is the second half of ending a question: id was found open a moment ago.
func (s *Service) EndFoundQuestion(ctx context.Context, wsp core.WorkspaceID, broker core.BrokerID, run int64, continuation string, id core.ApprovalID) error {
	return s.endServiceQuestion(ctx, wsp, store.ServiceQuestionEndedWorkParams{WorkspaceID: string(wsp), BrokerID: string(broker), Run: run, Continuation: continuation, ApprovalID: string(id), PageSize: 1}, false)
}
