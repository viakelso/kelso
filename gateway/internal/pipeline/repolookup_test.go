package pipeline_test

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"sync"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
)

// repoLookups is the world's broker for the op runtime: it answers the declared read of github.repo.get that every
// GitHub write's repo_id canonicaliser sends before the policy decision as GitHub answers for a repository under its
// current name, and records it in lookups; everything else goes to the fake, so the fake's Requests and Func stay what
// the tests set and count.
type repoLookups struct {
	*fakes.BrokerRouter
	mu      sync.Mutex
	lookups []core.ExecRequest
	push    bool // the answer says the connection may push (a field update's push check)
}

// repoURLPattern is a repository's own REST URL, the lookup's only route.
var repoURLPattern = regexp.MustCompile(`^https://api\.github\.com/repos/([a-z0-9-]+)/([a-z0-9._-]+)$`)

// repoLookupID is the id the fake GitHub gives every repository.
const repoLookupID = 1296269

func (r *repoLookups) Execute(ctx context.Context, req core.ExecRequest) (core.ExecResult, error) {
	h := req.Exec.GetHttp()
	m := repoURLPattern.FindStringSubmatch(h.GetUrl())
	if m == nil || h.GetMethod() != "GET" || !strings.Contains(req.Exec.GetExecId(), ".r") {
		return r.BrokerRouter.Execute(ctx, req)
	}
	r.mu.Lock()
	r.lookups = append(r.lookups, req)
	r.mu.Unlock()
	repo := map[string]any{"id": repoLookupID, "full_name": m[1] + "/" + m[2]}
	if r.push {
		repo["permissions"] = map[string]bool{"push": true}
	}
	b, _ := json.Marshal(repo)
	return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
		Http: &brokerv1.HttpResponse{Status: 200, BodySize: uint64(len(b)),
			Headers: []*brokerv1.Header{{Name: "Content-Type", Value: "application/json"}}}}, Body: b}, nil
}

// lookupCount is how many repo_id lookups the broker answered.
func (r *repoLookups) lookupCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.lookups)
}
