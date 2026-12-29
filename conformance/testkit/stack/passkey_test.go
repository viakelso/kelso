package stack

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// counterGateway checks passkey assertions as the gateway's WebAuthn verifier does: the sign counter must grow
// from one accepted assertion to the next (webauthn.ReasonCounter), whatever order they were made in.
type counterGateway struct {
	mu       sync.Mutex
	last     uint32
	refused  atomic.Int32
	accepted atomic.Int32
	seq      atomic.Int64
}

func (g *counterGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/v1/me" {
		_, _ = w.Write([]byte(`{"workspace":"wsp_test"}`))
		return
	}
	if r.URL.Path == "/v1/auth/step-up/options" {
		n := strconv.FormatInt(g.seq.Add(1), 10)
		_ = json.NewEncoder(w).Encode(map[string]any{"challenge_id": "ch" + n,
			"public_key": map[string]any{"challenge": base64.RawURLEncoding.EncodeToString([]byte("challenge" + n))}})
		return
	}
	var ad string
	if h := r.Header.Get("Kelso-Step-Up"); h != "" {
		b, err := base64.RawURLEncoding.DecodeString(h)
		var doc struct {
			AuthenticatorData string `json:"authenticator_data"`
		}
		if err != nil || json.Unmarshal(b, &doc) != nil {
			http.Error(w, `{"code":"bad"}`, http.StatusBadRequest)
			return
		}
		ad = doc.AuthenticatorData
	}
	raw, err := base64.RawURLEncoding.DecodeString(ad)
	if err != nil || len(raw) < 37 {
		http.Error(w, `{"code":"bad"}`, http.StatusBadRequest)
		return
	}
	// Verification takes a moment, longer for some requests: concurrent senders are checked out of their order.
	if g.seq.Add(1)%2 == 0 {
		time.Sleep(2 * time.Millisecond)
	}
	counter := binary.BigEndian.Uint32(raw[33:37])
	g.mu.Lock()
	ok := counter > g.last
	if ok {
		g.last = counter
	}
	g.mu.Unlock()
	if !ok {
		g.refused.Add(1)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":"step_up_required"}`))
		return
	}
	g.accepted.Add(1)
	_, _ = w.Write([]byte(`{}`))
}

// Concurrent owner confirmations on one passkey, from one browser and from two that share it (the owner's second
// tab): each assertion reaches the gateway before the passkey makes the next, so the counter check never refuses
// one.
func TestConcurrentStepUpsReachTheGatewayInCounterOrder(t *testing.T) {
	g := &counterGateway{}
	srv := httptest.NewTLSServer(g)
	defer srv.Close()
	var bs []*Browser
	for range 2 {
		b, err := NewBrowser(srv.URL, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		b.HC = srv.Client()
		if len(bs) > 0 {
			b.PK = bs[0].PK
		}
		bs = append(bs, b)
	}
	const workers, each = 8, 10
	var wg sync.WaitGroup
	for w := range workers {
		b := bs[w%2]
		wg.Go(func() {
			for i := range each {
				res, err := b.Call(Request{Method: "POST", Route: "/v1/admin/things/{n}",
					Params: map[string]string{"n": strconv.Itoa(w*each + i)}, Body: map[string]any{"x": 1}, StepUp: true})
				if err != nil {
					t.Error(err)
					return
				}
				if res.Status != http.StatusOK {
					t.Errorf("step-up %d/%d: %d %s", w, i, res.Status, res.Body)
				}
			}
		})
	}
	wg.Wait()
	if n := g.refused.Load(); n != 0 {
		t.Errorf("%d of %d step-ups refused for a counter that didn't grow", n, workers*each)
	}
	if n := g.accepted.Load(); n != workers*each {
		t.Errorf("%d step-ups accepted, want %d", n, workers*each)
	}
}
