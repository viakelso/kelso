package pipeline

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

const serviceResultMaxBytes = 2 << 20

// readService reserves the maximum opened record before the loader allocates it. The caller follows exactly the
// ordinary kept-result checks in Look; being sealed or having once been approved grants no right to its content.
func (s *Results) readService(ctx context.Context, wsp core.WorkspaceID, p core.Principal, a core.Approval) (resultEntry, bool) {
	if s.service == nil || !a.MadeBy(p) || p.Workspace != wsp || a.Workspace != wsp {
		return resultEntry{}, false
	}
	n := int64(serviceResultMaxBytes+1024) * core.AnswerCopies(ctx)
	s.mu.Lock()
	fits := s.reading.Take(wsp, n, s.size)
	s.mu.Unlock()
	if !fits {
		return resultEntry{err: errReading(), refused: true}, true
	}
	core.UntilAnswered(ctx, func() { s.mu.Lock(); defer s.mu.Unlock(); s.reading.Give(wsp, n) })
	saved, found, err := s.service(ctx, p, a)
	defer clear(saved.Payload)
	if err != nil {
		return resultEntry{err: keptBack(err), refused: true}, true
	}
	if !found {
		return resultEntry{}, false
	}
	if saved.Status == "unknown" && saved.Code == core.ServiceQuestionEndedCode {
		return resultEntry{err: kelso.New(problem.UnknownOutcome, saved.Detail), origin: saved.Origin}, true
	}
	var result serviceResult
	if len(saved.Payload) > serviceResultMaxBytes || json.Unmarshal(saved.Payload, &result) != nil || result.V != 1 {
		return resultEntry{err: keptBack(kelso.New(problem.NotFound, "service_question_result_unavailable: the call's kept result is unavailable")), refused: true}, true
	}
	var resultErr error
	if result.Error != nil {
		resultErr = result.Error
	}
	return resultEntry{resp: result.Response, err: resultErr, read: result.Read, desc: result.Descriptor, origin: saved.Origin,
		way: result.Way, shown: result.Shown, failed: result.Failed}, true
}
