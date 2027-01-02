package approvals

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/mcpwire"
)

const (
	MaxServiceCallBytes           = core.ServiceCallJournalMaxBytes + 2<<20
	MaxServiceResultBytes         = 2 << 20
	MaxServiceQuestionRecordBytes = MaxInputBytes + mcpwire.MaxQuestionBytes + 64<<10
	DefaultServiceRetention       = 24 * time.Hour
)

type sealedServiceCall struct {
	Origin  core.Origin     `json:"origin"`
	Payload json.RawMessage `json:"payload"`
}

func serviceOriginFollows(old, next core.Origin) bool {
	if old.Connection != next.Connection || old.Consumer != next.Consumer || old.NoService || next.NoService {
		return false
	}
	before, after := old.Slots, next.Slots
	if len(before) == 0 {
		before = []string{"default"}
	}
	if len(after) == 0 {
		after = []string{"default"}
	}
	for _, slot := range before {
		if !slices.Contains(after, slot) {
			return false
		}
	}
	return true
}

type sealedServiceQuestion struct {
	Pending mcpwire.Pending `json:"pending"`
	Call    sealedInput     `json:"call"`
	Slot    string          `json:"slot"`
}

func serviceCallAAD(row store.ServiceQuestionCall) []byte {
	return aead.Frame(string(keywrap.PurposeData), row.WorkspaceID, "service_question_calls", row.CallID, "payload_enc", "1",
		row.ConnectionID, row.RequesterLeaf, row.RequesterApp, deref(row.OriginalApproval), row.ActiveApproval, row.Status, strconv.FormatInt(row.Version, 10), deref(row.Executor))
}
func serviceQuestionAAD(row store.ServiceQuestion) []byte {
	return aead.Frame(string(keywrap.PurposeData), row.WorkspaceID, "service_questions", row.ApprovalID, "question_enc", "1",
		row.CallID, row.BrokerID, row.ConnectionID, row.Continuation, hex.EncodeToString(row.QuestionDigest), strconv.FormatInt(row.Deadline.UnixMilli(), 10))
}
func serviceAnswerAAD(row store.ServiceQuestionAnswer) []byte {
	return aead.Frame(string(keywrap.PurposeData), row.WorkspaceID, "service_question_answers", row.ApprovalID, "answer_enc", "1",
		hex.EncodeToString(row.Nonce), hex.EncodeToString(row.AnswerDigest))
}
func (s *Service) sealService(ctx context.Context, wsp core.WorkspaceID, aad, raw []byte, limit int) ([]byte, keys.Wrapped, error) {
	if len(raw) == 0 || len(raw) > limit || !json.Valid(raw) {
		return nil, keys.Wrapped{}, invalid("service_question_max_bytes: private record exceeds its limit or is malformed")
	}
	dek, wrapped, err := s.cfg.Keys.NewDEK(ctx, wsp, aad)
	if err != nil {
		return nil, keys.Wrapped{}, err
	}
	defer clear(dek)
	sealed, err := aead.SealWithKey(dek, raw, aad)
	return sealed, wrapped, err
}
func (s *Service) openService(ctx context.Context, wsp core.WorkspaceID, aad, sealed []byte, wrapped keys.Wrapped, limit int) ([]byte, error) {
	if len(sealed) == 0 || len(sealed) > limit+1024 {
		return nil, errSealedInput
	}
	dek, err := s.cfg.Keys.OpenDEK(ctx, wsp, wrapped, aad)
	if err != nil {
		return nil, errors.Join(errSealedInput, err)
	}
	defer clear(dek)
	raw, err := aead.OpenWithKey(dek, sealed, aad)
	if err != nil || len(raw) > limit || !json.Valid(raw) {
		clear(raw)
		return nil, errSealedInput
	}
	return raw, nil
}
func (s *Service) serviceRetention() time.Duration {
	if s.cfg.ServiceRetention > 0 {
		return s.cfg.ServiceRetention
	}
	return DefaultServiceRetention
}

// holdService runs in the approval insertion's transaction: no approval id is published without its private call
// and question. A further round replaces only the exact executing version, never another person's pending round.
func (s *Service) holdService(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.ApprovalID, h core.HoldRequest, deadline time.Time) error {
	ctx = store.Join(ctx, q)
	service := h.Service
	if !h.Origin.Stated() || h.Origin.Connection != h.Descriptor.Connection.ID {
		return invalid("service question origin")
	}
	if service.Question.Pending.Live {
		// Held until the commit: a new run counted in between would look for its old questions and miss this one.
		brokers, err := q.BrokerLockShare(ctx, string(wsp), string(service.Question.Broker))
		if err != nil {
			return internal("service question broker run", err)
		}
		if service.Question.Run <= 0 || len(brokers) != 1 || brokers[0].Runs != service.Question.Run {
			return kelso.New(problem.UnknownOutcome, "the service question's broker run ended; no response was sent")
		}
	} else if service.Question.Run != 0 {
		return invalid("stateless service question run")
	}
	_, err := service.Question.Pending.Encode()
	if err != nil {
		return invalid("service question")
	}
	questionRaw, err := json.Marshal(sealedServiceQuestion{Pending: service.Question.Pending, Call: newSealedInput(h.Input, h.Descriptor), Slot: service.Question.Slot})
	if err != nil {
		return invalid("service question")
	}
	defer clear(questionRaw)
	digest, err := hex.DecodeString(service.Question.Pending.QuestionDigest)
	if err != nil {
		return invalid("service question digest")
	}
	question := store.ServiceQuestion{WorkspaceID: string(wsp), ApprovalID: string(id), CallID: string(h.Call), BrokerID: string(service.Question.Broker), ConnectionID: string(h.Descriptor.Connection.ID), Continuation: service.Question.Pending.Continuation, QuestionDigest: digest, Deadline: deadline, DropAt: deadline.Add(s.serviceRetention())}
	if question.BrokerID == "" || service.Question.Slot == "" {
		return invalid("service question origin")
	}
	ct, wrapped, err := s.sealService(ctx, wsp, serviceQuestionAAD(question), questionRaw, MaxServiceQuestionRecordBytes)
	if err != nil {
		return internal("seal service question", err)
	}
	defer clear(ct)
	now := s.now()
	rows, err := q.ServiceQuestionCallLock(ctx, string(wsp), string(h.Call))
	if err != nil {
		return internal("lock service call", err)
	}
	call := store.ServiceQuestionCall{WorkspaceID: string(wsp), CallID: string(h.Call), ConnectionID: question.ConnectionID, RequesterLeaf: string(h.Descriptor.Principal.ID), RequesterApp: h.Descriptor.Principal.App, ActiveApproval: string(id), Status: "pending", Version: service.Version + 1, CreatedAt: now, DropAt: question.DropAt}
	if service.OriginalApproval != "" {
		v := string(service.OriginalApproval)
		call.OriginalApproval = &v
	}
	if len(rows) > 0 {
		prior := rows[0]
		if prior.Version != service.Version || prior.Status != "executing" || prior.ConnectionID != call.ConnectionID || prior.RequesterLeaf != call.RequesterLeaf || prior.RequesterApp != call.RequesterApp || deref(prior.OriginalApproval) != deref(call.OriginalApproval) {
			return kelso.New(problem.ApprovalClosed, "service call already changed")
		}
		call.CreatedAt = prior.CreatedAt
		priorApprovals, err := q.ApprovalGetForUpdate(ctx, string(wsp), prior.ActiveApproval)
		if err != nil || len(priorApprovals) != 1 {
			return internal("prior service response", errBadRecord)
		}
		previous, err := decodeRecord(priorApprovals[0])
		if err != nil {
			return internal("prior service response", err)
		}
		if !previous.ctx.ServiceQuestion {
			return invalid("prior service response")
		}
		if previous.status() == core.ApprovalExecuting {
			if _, err := s.FinishIn(ctx, q, wsp, previous.id(), core.ExecutionResult{Status: core.ApprovalExecuted}); err != nil {
				return err
			}
		}
	} else if service.Version != 0 {
		return kelso.New(problem.ApprovalClosed, "service call is unavailable")
	}
	if len(rows) > 0 {
		prior, err := s.openServiceCall(ctx, rows[0])
		if err != nil {
			return internal("open prior service call", err)
		}
		defer clear(prior.Payload)
		if !serviceOriginFollows(prior.Origin, h.Origin) {
			return invalid("service call origin changed")
		}
	}
	wrappedPayload, err := json.Marshal(sealedServiceCall{Origin: h.Origin, Payload: service.Payload})
	if err != nil {
		return internal("service call payload", err)
	}
	defer clear(wrappedPayload)
	payload, callKey, err := s.sealService(ctx, wsp, serviceCallAAD(call), wrappedPayload, MaxServiceCallBytes)
	if err != nil {
		return internal("seal service call", err)
	}
	defer clear(payload)
	if len(rows) == 0 {
		err = q.ServiceQuestionCallInsert(ctx, store.ServiceQuestionCallInsertParams{WorkspaceID: call.WorkspaceID, CallID: call.CallID, ConnectionID: call.ConnectionID, RequesterLeaf: call.RequesterLeaf, RequesterApp: call.RequesterApp, OriginalApproval: call.OriginalApproval, ActiveApproval: call.ActiveApproval, PayloadEnc: payload, PayloadWdek: callKey.DEK, PayloadKref: callKey.KeyRef, Now: now, DropAt: call.DropAt})
	} else {
		var n int64
		n, err = q.ServiceQuestionCallSwap(ctx, store.ServiceQuestionCallSwapParams{WorkspaceID: call.WorkspaceID, CallID: call.CallID, Version: service.Version, FromStatus: "executing", Status: "pending", ActiveApproval: call.ActiveApproval, PayloadEnc: payload, PayloadWdek: callKey.DEK, PayloadKref: callKey.KeyRef, DropAt: call.DropAt})
		if err == nil && n != 1 {
			return kelso.New(problem.ApprovalClosed, "service call already changed")
		}
	}
	if err != nil {
		return internal("hold service call", err)
	}
	if err := q.ServiceQuestionInsert(ctx, store.ServiceQuestionInsertParams{WorkspaceID: question.WorkspaceID, ApprovalID: question.ApprovalID, CallID: question.CallID, BrokerID: question.BrokerID, ConnectionID: question.ConnectionID, Continuation: question.Continuation, QuestionDigest: question.QuestionDigest, QuestionEnc: ct, QuestionWdek: wrapped.DEK, QuestionKref: wrapped.KeyRef, Deadline: question.Deadline, DropAt: question.DropAt}); err != nil {
		return internal("hold service question", err)
	}
	if service.OriginalApproval != "" {
		parents, err := q.ApprovalGetForUpdate(ctx, string(wsp), string(service.OriginalApproval))
		if err != nil || len(parents) != 1 {
			return internal("link service question", errBadRecord)
		}
		parent, err := decodeRecord(parents[0])
		if err != nil {
			return internal("link service question", err)
		}
		if parent.status() != core.ApprovalExecuting || parent.row.CallID != string(h.Call) || parent.row.RequesterLeaf != call.RequesterLeaf || parent.ctx.App != core.AppID(call.RequesterApp) {
			return invalid("service question parent")
		}
		parent.ctx.ServiceChild = id
		contextJSON, err := json.Marshal(parent.ctx)
		if err != nil {
			return internal("link service question", err)
		}
		if n, err := q.ServiceQuestionLinkParent(ctx, contextJSON, string(wsp), parent.row.ID, parent.row.CallID); err != nil || n != 1 {
			return internal("link service question", errBadRecord)
		}
	}
	return nil
}

func (s *Service) openQuestion(ctx context.Context, q *store.Queries, rec record) (mcpwire.Pending, error) {
	ctx = store.Join(ctx, q)
	sealed, err := s.openServiceQuestion(ctx, q, rec)
	return sealed.Pending, err
}

func (s *Service) openServiceQuestion(ctx context.Context, q *store.Queries, rec record) (sealedServiceQuestion, error) {
	ctx = store.Join(ctx, q)
	rows, err := q.ServiceQuestionGet(ctx, rec.row.WorkspaceID, rec.row.ID)
	if err != nil || len(rows) != 1 {
		return sealedServiceQuestion{}, internal("read service question", err)
	}
	row := rows[0]
	if !row.DropAt.After(s.now()) {
		return sealedServiceQuestion{}, kelso.New(problem.ApprovalClosed, "service question is no longer retained")
	}
	raw, err := s.openService(ctx, rec.workspace(), serviceQuestionAAD(row), row.QuestionEnc, keys.Wrapped{DEK: row.QuestionWdek, KeyRef: row.QuestionKref}, MaxServiceQuestionRecordBytes)
	if err != nil {
		return sealedServiceQuestion{}, internal("open service question", err)
	}
	defer clear(raw)
	var sealed sealedServiceQuestion
	err = json.Unmarshal(raw, &sealed)
	pending := &sealed.Pending
	if err != nil || pending.Validate() != nil || pending.Continuation != row.Continuation || pending.QuestionDigest != hex.EncodeToString(row.QuestionDigest) || pending.Deadline != row.Deadline.UnixMilli() {
		return sealedServiceQuestion{}, internal("service question binding", errSealedInput)
	}
	return sealed, nil
}

// servicePolicyApproval finds kelso's own permission for a call that paused. A service response never counts as
// approval of the action: if current policy asks, only the original, still-valid kelso approval can satisfy it.
func (s *Service) servicePolicyApproval(ctx context.Context, rec record, now time.Time) (record, error) {
	var original core.ApprovalID
	err := s.tx(ctx, rec.workspace(), func(q *store.Queries) error {
		rows, err := q.ServiceQuestionCallGet(ctx, rec.row.WorkspaceID, rec.row.CallID)
		if err != nil {
			return err
		}
		if len(rows) != 1 {
			return kelso.New(problem.PolicyDenied, "the interrupted call is unavailable")
		}
		original = core.ApprovalID(deref(rows[0].OriginalApproval))
		return nil
	})
	if err != nil {
		return record{}, err
	}
	if original == "" {
		return record{}, kelso.New(problem.PolicyDenied, "kelso's policy now requires its own approval; the service's response cannot give it")
	}
	parent, _, err := s.load(ctx, rec.workspace(), original)
	if err != nil {
		return record{}, err
	}
	live, err := s.liveStatement(ctx, rec.workspace(), original)
	if err != nil {
		return record{}, err
	}
	if parent.status() != core.ApprovalExecuting || !parent.row.ExpiresAt.After(now) || live == nil || !live.Exp.After(now) {
		return record{}, kelso.New(problem.ApprovalExpired, "kelso's original permission expired; no service response was sent")
	}
	return parent, nil
}

func (s *Service) openServiceCall(ctx context.Context, row store.ServiceQuestionCall) (sealedServiceCall, error) {
	raw, err := s.openService(ctx, core.WorkspaceID(row.WorkspaceID), serviceCallAAD(row), row.PayloadEnc, keys.Wrapped{DEK: row.PayloadWdek, KeyRef: row.PayloadKref}, MaxServiceCallBytes)
	if err != nil {
		return sealedServiceCall{}, err
	}
	defer clear(raw)
	var call sealedServiceCall
	if json.Unmarshal(raw, &call) != nil || !json.Valid(call.Payload) || !call.Origin.Stated() || call.Origin.NoService || string(call.Origin.Connection) != row.ConnectionID {
		clear(call.Payload)
		return sealedServiceCall{}, errSealedInput
	}
	return call, nil
}
