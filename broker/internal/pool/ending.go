package pool

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
	"viakelso.com/kelso/pkg/poolwire"
	"viakelso.com/kelso/pkg/servicerate"
)

func (p *Pool) endingRound(t *member) (bool, error) {
	e, err := t.st.EndingState()
	if err != nil || e == nil {
		return false, err
	}
	now := p.c.Now()
	for i, slot := range e.Slots {
		if slot.Done {
			continue
		}
		if now.UnixMilli() >= e.Until {
			state := "not_ended"
			if slot.Tried {
				state = "not_known"
			}
			if err := t.st.EndingResult(i, state, true, now); err != nil {
				return false, err
			}
			continue
		}
		if slot.Next > now.UnixMilli() {
			continue
		}
		state, done, after := p.endToken(t, i)
		if slot.Tried && slot.State == "not_known" && state == "not_ended" {
			state = "not_known"
		}
		if after == 0 {
			after = min(time.Duration(1<<min(slot.Attempts+1, 12))*time.Second, time.Hour)
		}
		next := p.c.Now().Add(after)
		if deadline := time.UnixMilli(e.Until); next.After(deadline) {
			next = deadline
		}
		if err := t.st.EndingResult(i, state, done, next); err != nil {
			return false, err
		}
		break // One bounded request per lane turn.
	}
	e, err = t.st.EndingState()
	if err != nil {
		return false, err
	}
	next := time.UnixMilli(e.Until)
	pending := false
	for _, slot := range e.Slots {
		if slot.Done {
			continue
		}
		pending = true
		when := time.UnixMilli(slot.Next)
		if when.Before(now) {
			when = now
		}
		if when.Before(next) {
			next = when
		}
	}
	if pending {
		if t.endingTimer != nil {
			t.endingTimer.Stop()
		}
		t.endingTimer = time.AfterFunc(max(next.Sub(p.c.Now()), time.Millisecond), func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.closing || p.life.Err() != nil {
				return
			}
			p.postLocked(t, job{do: func() {
				if p.finishRemoval(t) != nil {
					return
				}
				p.mu.Lock()
				l := p.link
				p.mu.Unlock()
				if l != nil {
					l.send(&brokerv1.PoolFrame{Frame: &brokerv1.PoolFrame_Removed{Removed: &brokerv1.StoreRemoved{Store: t.ref(), Accesses: endingFrames(p.read(t))}}})
				}
			}})
		})
		return true, nil
	}
	items := []ConnectionEnding{}
	byConnection := map[string]int{}
	for _, slot := range e.Slots {
		at, ok := byConnection[slot.Connection]
		if !ok {
			byConnection[slot.Connection] = len(items)
			items = append(items, ConnectionEnding{Connection: slot.Connection, Service: slot.Service, State: slot.State})
			continue
		}
		// Every slot must have ended before the connection's access is said to have ended.
		if slot.State == "not_ended" || slot.State == "not_known" && items[at].State == "ended" {
			items[at].State = slot.State
		}
	}
	if err := p.c.Register.RecordEndings(t.workspace, items); err != nil {
		return false, err
	}
	p.set(t, func() { t.entry.Endings = &RemovalEndings{Items: items} })
	return false, nil
}

// endToken uses only the release recipe and the original slot fence. Ordinary OAuth renewal is never entered here.
func (p *Pool) endToken(t *member, index int) (string, bool, time.Duration) {
	mark, err := t.st.EndingState()
	if err != nil {
		return "not_known", false, 0
	}
	limit := min(10*time.Second, time.UnixMilli(mark.Until).Sub(p.c.Now()))
	if limit <= 0 {
		return "not_known", false, 0
	}
	ctx, stop := context.WithTimeout(p.life, limit)
	defer stop()
	c, err := t.st.EndingCredential(ctx, index)
	if err != nil {
		return "not_known", false, 0
	}
	defer c.Secret.Clear()
	if c.Kind != store.KindOAuth2 || c.App == nil {
		return "not_ended", true, 0
	}
	rec, err := t.st.EndingRecord(index)
	if err != nil || rec.Connector != "github" {
		return "not_ended", true, 0
	}
	raw, err := manifests.Get("github", 1)
	if err != nil {
		return "not_ended", true, 0
	}
	var m manifest.Manifest
	if json.Unmarshal(raw.JSON, &m) != nil || m.EndAccess == nil || m.EndAccess.SingleToken == nil {
		return "not_ended", true, 0
	}
	recipe := m.EndAccess.SingleToken
	if recipe.Kind != "github_app_token" {
		return "not_ended", true, 0
	}
	endpoint := strings.ReplaceAll(recipe.URL, "{client_id}", url.PathEscape(c.App.Client))
	target, err := netguard.ParseURL(endpoint)
	if err != nil || !brokerlocal.InFence(rec.Fence[c.Slot], target) || p.c.HTTP == nil {
		return "not_ended", true, 0
	}
	rawToken, err := c.SecretFor("https://" + target.Authority())
	if err != nil {
		return "not_ended", true, 0
	}
	tokens, err := oauth.DecodeTokens(rawToken)
	if err != nil {
		return "not_ended", true, 0
	}
	defer tokens.Clear()
	if !tokens.IssuedHere || len(tokens.Refresh) > 0 || tokens.Client != nil {
		return "not_ended", true, 0
	}
	apps := p.c.Register.Apps(p.keys)
	app, err := apps.App("github", c.App.Client)
	if err != nil || !app.MayUse(t.st.ManagingApp()) {
		return "not_ended", true, 0
	}
	secrets, err := apps.Open(ctx, "github", c.App.Client)
	if err != nil {
		return "not_ended", true, 0
	}
	defer func() {
		for _, secret := range secrets {
			secret.Secret.Clear()
		}
	}()
	if len(secrets) == 0 {
		return "not_ended", true, 0
	}
	secret, err := secrets[0].SecretFor("https://" + target.Authority())
	if err != nil {
		return "not_ended", true, 0
	}
	payload, err := json.Marshal(map[string]string{"access_token": string(tokens.Access)})
	if err != nil {
		return "not_known", false, 0
	}
	defer clear(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "not_known", false, 0
	}
	req.SetBasicAuth(c.App.Client, string(secret))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "kelso-broker/"+p.c.Version)
	if err := t.st.EndingAttempt(index, p.c.Now()); err != nil {
		return "not_known", false, 0
	}
	client := *p.c.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(req)
	if err != nil {
		return "not_known", false, 0
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusTooManyRequests {
		limited := response.StatusCode == http.StatusTooManyRequests || servicerate.Limited(response.Header)
		if !limited {
			raw, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
			var message struct {
				Message string `json:"message"`
			}
			if json.Unmarshal(raw, &message) == nil {
				limited = servicerate.SecondaryLimit(message.Message)
			}
			clear(raw)
		}
		if limited {
			return "not_known", false, time.Duration(servicerate.RetryAfter(response.Header, p.c.Now())) * time.Second
		}
	}
	switch {
	case response.StatusCode == http.StatusNoContent:
		return "ended", true, 0
	case response.StatusCode == http.StatusRequestTimeout || response.StatusCode >= 500:
		return "not_known", false, 0
	default:
		return "not_ended", true, 0
	}
}

func endingFrames(e Entry) []*brokerv1.AccessEnding {
	if e.Endings == nil || len(e.Endings.Items) > 10000 {
		return nil
	}
	out := make([]*brokerv1.AccessEnding, 0, len(e.Endings.Items))
	size := 0
	for _, it := range e.Endings.Items {
		result := brokerv1.AccessEnding_RESULT_NOT_KNOWN
		switch it.State {
		case "ended":
			result = brokerv1.AccessEnding_RESULT_ENDED
		case "not_ended":
			result = brokerv1.AccessEnding_RESULT_NOT_ENDED
		}
		access := &brokerv1.AccessEnding{Connection: it.Connection, Service: it.Service, Result: result}
		size += proto.Size(access) + 10
		// Optional outcomes must never prevent the mandatory destruction confirmation from fitting its frame.
		if size > poolwire.MaxFrame/2 {
			return nil
		}
		out = append(out, access)
	}
	return out
}
