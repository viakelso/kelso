package tokens

import (
	"context"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// withoutAgent reports whether somebody stated that no AI agent or model is behind the lineage (05 The use of a caller): an
// admin for the app it acts with, or its person for the device. It never holds for an agent in the chain, nor for a
// token for /mcp, which is there for agents.
func (s *Service) withoutAgent(l *lineage) bool {
	if mcp, _ := s.audience("/mcp"); deref(l.leaf().Resource) == mcp {
		return false
	}
	for _, id := range l.chain {
		if id.Kind() == ids.KindAgent {
			return false
		}
	}
	for _, f := range l.fams {
		if f.AppID != nil {
			return f.WithoutAgent
		}
	}
	return l.leaf().WithoutAgent
}

// StateWithoutAgent implements core.DeviceAdmin. Only the person may: a program can't state it of itself. The HTTP layer has
// verified the step-up for stating it.
func (s *Service) StateWithoutAgent(ctx context.Context, p core.Principal, id core.PrincipalID, stated bool) error {
	user, err := accountUser(p)
	if err != nil {
		return err
	}
	switch id.Kind() {
	case ids.KindDevice:
	case ids.KindAgent:
		return kelso.New(problem.InvalidInput, "an agent's login can't be stated to be without an agent")
	default:
		return errNotFound("device")
	}
	return asKelso(s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		n, err := q.SetDeviceWithoutAgent(ctx, stated, string(p.Workspace), string(id), user)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if n == 0 {
			return errNotFound("device")
		}
		return s.appendAudit(ctx, q, p.Workspace, "device.use_stated", map[string]any{"by": string(p.ID), "device": string(id),
			"without_agent": stated})
	}))
}
