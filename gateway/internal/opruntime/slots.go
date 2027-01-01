package opruntime

import (
	"context"
	"io"
	"slices"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// slotRouter, slotUploads and slotStreams tell the call (core.UseSlots) by which credential every answer came. They stand
// before the brokers and not in each way to a service, so that no way can forget it: what kelso keeps of the answer is handed
// out by it (40 Where it is decided).
type (
	slotRouter  struct{ core.BrokerRouter }
	slotUploads struct{ UploadRouter }
	slotStreams struct{ of StreamRouter }
)

func (r slotRouter) Execute(ctx context.Context, req core.ExecRequest) (core.ExecResult, error) {
	res, err := r.BrokerRouter.Execute(ctx, req)
	if err == nil {
		core.UseSlots(ctx, answerSlots(req, res.Result)...)
	}
	return res, err
}

func (r slotUploads) ExecuteUpload(ctx context.Context, req core.ExecRequest, body io.Reader) (core.ExecResult, error) {
	res, err := r.UploadRouter.ExecuteUpload(ctx, req, body)
	if err == nil {
		core.UseSlots(ctx, answerSlots(req, res.Result)...)
	}
	return res, err
}

func (r slotStreams) ExecuteStream(ctx context.Context, req core.ExecRequest) (FileStream, error) {
	st, err := r.of.ExecuteStream(ctx, req)
	if err == nil {
		core.UseSlots(ctx, answerSlots(req, st.Result())...)
	}
	return st, err
}

// answerSlots are the credential slots that an answer may have come by, none for a refused request, which brought nothing. An
// MCP session may use a different manifest at the broker: keep its reported slot alongside the predictions, provided
// the connection can have that slot. A missing or unknown name leaves the predictions alone.
func answerSlots(req core.ExecRequest, r *brokerv1.ExecResult) []string {
	if r == nil || r.GetStatus() == brokerv1.ExecResult_REFUSED {
		return nil
	}
	slot := ""
	switch a := req.Exec.GetAction().(type) {
	case *brokerv1.ExecRequest_Http:
		slot = a.Http.GetCredentialSlot()
	case *brokerv1.ExecRequest_Mail:
		slot = a.Mail.GetCredentialSlot()
	case *brokerv1.ExecRequest_Mcp:
		slot = r.GetCredentialSlot()
		if slot == "" || !slices.Contains(req.ConnectionSlots, slot) {
			return req.Slots
		}
		return slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(req.Slots), slot))))
	}
	if slot == "" {
		slot = brokerlocal.SlotDefault
	}
	return []string{slot}
}
