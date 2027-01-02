package opruntime

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/mcpwire"
)

type journalRead struct {
	Result    core.ExecResult
	Error     *kelso.Error
	Slots     []string
	API, Tool bool
}

// Declared reads share the call's ordered journal. Their original audit entry already accounts for a completed
// request, so replay restores only its checked response and origin, without signing or auditing another execution.
func (rd *reader) journalExec(ctx context.Context, ro manifest.Op, a readAction, journal *core.CallJournal) error {
	identity, err := json.Marshal(struct {
		Op     string
		Action grant.Action
		Hash   []byte
	}{manifest.OpRef(ro), a.act, a.hash})
	if err != nil {
		return journalFailure(core.ErrJournalChanged)
	}
	key, err := grant.JSONHash(identity)
	if err != nil {
		return journalFailure(core.ErrJournalChanged)
	}
	invoked := false
	output, err := journal.Step(ctx, "read", [32]byte(key), func(request core.JournalRequest) (core.JournalOutput, error) {
		invoked = true
		var audits []journalReadAudit
		var held journalRead
		if call := a.ex.GetMcp(); call != nil {
			call.CanAsk = core.CanHoldQuestion(ctx)
		}
		if request.Phase != core.JournalFresh {
			if request.Held == nil || a.ex.GetMcp() == nil {
				return core.JournalOutput{}, core.ErrJournalChanged
			}
			if json.Unmarshal(request.Held.Data, &held) != nil {
				return core.JournalOutput{}, core.ErrJournalChanged
			}
			reply, err := serviceReply(ctx, request.Phase, held.Result.Result.GetMcp().GetResult())
			if err != nil {
				return core.JournalOutput{}, err
			}
			a.ex.GetMcp().Reply = reply
			if len(request.Held.Meta) > 0 {
				var state runtimeJournalState
				if json.Unmarshal(request.Held.Meta, &state) != nil {
					return core.JournalOutput{}, core.ErrJournalChanged
				}
				audits = state.ReadAudits
			}
		}
		if journal.Durable() {
			a.auditID = ids.New(ids.PrefixAuditEntry)
			a.before = func(out readOutcome) error {
				entry := rd.readEntry(ctx, ro, out, kelso.New(problem.UnknownOutcome, "the declared read's answer is not known"))
				entry.ID = a.auditID
				audits = append(audits, journalReadAudit{ID: a.auditID, Entry: entry})
				meta, err := json.Marshal(runtimeJournalState{ReadAudits: audits})
				if err != nil {
					return core.ErrJournalChanged
				}
				defer clear(meta)
				return journal.BeforeDispatch(ctx, meta)
			}
		}
		recorded := journalRead{}
		original := a.answer
		a.answer = func(result core.ExecResult, outcome *readOutcome) error {
			recorded.Result = result
			return original(result, outcome)
		}
		notSent := false
		if refused := a.refused; request.Phase != core.JournalFresh {
			a.unsent = func() { notSent = true }
			a.refused = func(res core.ExecResult) error {
				var err error
				if notSent, err = replyRefused(res.Result); !notSent {
					return err
				}
				return refused(res)
			}
		}
		err := rd.execRead(ctx, ro, a)
		if request.Phase != core.JournalFresh {
			err = replyError(request.Phase, held.Result.Result.GetMcp().GetResult(), notSent || !journal.Dispatched(), false, err)
		}
		if kelso.CodeOf(err) == problem.UnknownOutcome {
			return core.JournalOutput{}, errors.Join(core.ErrJournalUnknown, err)
		}
		if err != nil {
			var ke *kelso.Error
			if !errors.As(ErrorFor(err), &ke) {
				return core.JournalOutput{}, core.ErrJournalChanged
			}
			safe := *ke
			safe.Err = nil
			recorded.Error = &safe
		}
		recorded.API, recorded.Tool = rd.took()
		recorded.Slots = core.SlotsUsed(ctx)
		raw, encodeErr := json.Marshal(recorded)
		if encodeErr != nil {
			return core.JournalOutput{}, core.ErrJournalChanged
		}
		_, pendingErr := mcpwire.ReadPending(recorded.Result.Result.GetMcp().GetResult())
		var meta []byte
		if len(audits) > 0 {
			meta, encodeErr = json.Marshal(runtimeJournalState{ReadAudits: audits})
			if encodeErr != nil {
				return core.JournalOutput{}, core.ErrJournalChanged
			}
		}
		return core.JournalOutput{Data: raw, Meta: meta, Waiting: pendingErr == nil}, nil
	})
	if err != nil {
		return journalFailure(err)
	}
	var saved journalRead
	if json.Unmarshal(output.Data, &saved) != nil {
		return journalFailure(core.ErrJournalChanged)
	}
	if !invoked {
		core.UseSlots(ctx, saved.Slots...)
		rd.mu.Lock()
		rd.api = rd.api || saved.API
		rd.tool = rd.tool || saved.Tool
		rd.mu.Unlock()
		if saved.Error == nil && !output.Waiting {
			if err := a.answer(saved.Result, &readOutcome{}); err != nil {
				return err
			}
		}
	}
	if output.Waiting {
		pending, err := mcpwire.ReadPending(saved.Result.Result.GetMcp().GetResult())
		flow := core.ServiceCallFrom(ctx)
		slot := saved.Result.Result.GetCredentialSlot()
		if err != nil || flow == nil || slot == "" || !slices.Contains(manifest.Slots(*rd.m), slot) {
			return kelso.New(problem.BrokerRefused, "service_question_unsupported: this read cannot be held")
		}
		run := int64(0)
		if pending.Live {
			run = saved.Result.Run
			if run <= 0 {
				return kelso.New(problem.UnknownOutcome, "the live service question has no broker run; no response was sent")
			}
		}
		flow.Hold(core.ServiceQuestion{Broker: rd.broker, Run: run, Slot: slot, Pending: *pending})
		return core.ErrJournalWaiting
	}
	if saved.Error != nil {
		return saved.Error
	}
	return nil
}

func (r *Runtime) useServiceGrant(ctx context.Context, wsp core.WorkspaceID, raw []byte) error {
	reply, err := mcpwire.ReadReply(raw)
	if err != nil {
		return core.ErrJournalChanged
	}
	if reply.Mode == "result" {
		return nil
	}
	flow := core.ServiceCallFrom(ctx)
	if flow == nil || flow.Approval == "" || r.cfg.Approvals == nil {
		return core.ErrJournalChanged
	}
	ctx, cancel := context.WithTimeout(ctx, useWait)
	defer cancel()
	return r.cfg.Approvals.UseGrant(ctx, wsp, flow.Approval)
}
