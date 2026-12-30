package httpapi

import (
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// maxDraftsLeft bounds the drafts one answer names.
const maxDraftsLeft = 100

// DraftsView is what an answer says of the drafts an ending met; nil when there were none.
func DraftsView(r core.KeptEnded) *gen.ConnectionDrafts {
	if r.Ended == 0 && len(r.Left) == 0 {
		return nil
	}
	v := &gen.ConnectionDrafts{Waiting: len(r.Left), Deleted: &r.Ended}
	var left []gen.DraftLeft
	for _, l := range r.Left {
		var at *time.Time
		if !l.ActsAt.IsZero() {
			at = &l.ActsAt
			if v.FirstPostsAt == nil || at.Before(*v.FirstPostsAt) {
				v.FirstPostsAt = at
			}
		}
		if len(left) < maxDraftsLeft {
			left = append(left, gen.DraftLeft{Connection: string(l.Connection), Id: optionalText(l.Item), Channel: optionalText(l.Channel),
				PostsAt: at, Code: l.Code, Retrying: l.Retrying})
		}
	}
	if left != nil {
		v.Left = &left
	}
	return v
}

func optionalText(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
