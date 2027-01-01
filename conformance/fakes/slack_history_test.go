package fakes

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
)

func TestHistoryRejectsFractionalZero(t *testing.T) {
	env := Start(t)
	for _, oldest := range []string{"", "0", "0.000000", "0000000000.000000", "0.000001"} {
		q := url.Values{"channel": {SlackGeneral}, "oldest": {oldest}}
		req, err := http.NewRequestWithContext(t.Context(), "GET", "https://slack.com/api/conversations.history?"+q.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+SlackUserToken)
		resp, err := env.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var body struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		err = json.NewDecoder(resp.Body).Decode(&body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		invalid := oldest == "0.000000" || oldest == "0000000000.000000"
		if invalid && (body.OK || body.Error != "invalid_ts_oldest") || !invalid && !body.OK {
			t.Errorf("oldest %q: ok %v error %q", oldest, body.OK, body.Error)
		}
	}
}
