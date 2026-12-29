package tokens

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

// The shared step-up vectors (api/testvectors/stepup.json) pin the hash every implementation computes.
func TestStepUpHashVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../api/testvectors/stepup.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct {
			Name            string
			Workspace       string
			Method          string
			Route           string
			Params          map[string]string
			Body            json.RawMessage
			ExpectedVersion *string `json:"expected_version"`
			RequestHash     string  `json:"request_hash"`
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range f.Vectors {
		h, err := StepUpHash(v.Workspace, v.Method, v.Route, v.Params, v.Body, v.ExpectedVersion)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if got := base64.RawURLEncoding.EncodeToString(h[:]); got != v.RequestHash {
			t.Errorf("%s: %s, want %s", v.Name, got, v.RequestHash)
		}
	}
}

func TestDeviceDecisionHashBindsEveryField(t *testing.T) {
	base, _ := DeviceDecisionHash("wsp_a", "BCDF-GHJK", "approve", "laptop")
	for _, other := range [][3]string{
		{"BCDF-GHJL", "approve", "laptop"}, {"BCDF-GHJK", "deny", "laptop"}, {"BCDF-GHJK", "approve", "phone"},
		{"BCDF-GHJK", "approve", ""},
	} {
		if h, _ := DeviceDecisionHash("wsp_a", other[0], other[1], other[2]); h == base {
			t.Errorf("%v hashes like the base request", other)
		}
	}
}
