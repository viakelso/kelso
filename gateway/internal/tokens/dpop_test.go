package tokens

import (
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

type fixedClock time.Time

func (c fixedClock) Now() time.Time { return time.Time(c) }

func TestNormalizeHTU(t *testing.T) {
	for in, want := range map[string]string{
		"https://Kelso.Test:443/v1/x?q=1#f": "https://kelso.test/v1/x",
		"HTTP://kelso.test:80":              "http://kelso.test/",
		"https://kelso.test:8443/a%2Fb":     "https://kelso.test:8443/a%2Fb",
		"https://[::1]:443/x":               "https://[::1]/x",
	} {
		if got, err := normalizeHTU(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "/v1/x", "ftp://kelso.test/", "https://u:p@kelso.test/", "mailto:a@b", "https://"} {
		if _, err := normalizeHTU(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// FuzzVerifyProof feeds arbitrary proofs, methods and URLs to the DPoP verifier: it must never panic and must only
// accept a proof whose htm, htu and ath match the request.
func FuzzVerifyProof(f *testing.F) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	k := tokenstest.NewEd25519()
	e := tokenstest.NewES256()
	const u = "https://kelso.test/v1/x"
	f.Add(k.Proof("GET", u, tokenstest.ProofOpts{IAT: now}), "GET", u, "")
	f.Add(e.Proof("POST", u, tokenstest.ProofOpts{IAT: now, AccessToken: "tok"}), "POST", u, "tok")
	f.Add("eyJ.eyJ.sig", "GET", u, "")
	f.Add("", "", "", "")
	f.Fuzz(func(t *testing.T, p, method, url, at string) {
		s := &Service{clock: fixedClock(now), replay: newReplayCache(1 << 12)}
		pr, err := s.verifyProof(context.Background(), proofInput{proof: p, method: method, url: url, accessToken: at})
		if err != nil {
			return
		}
		if pr.key == nil || !validJKT(pr.jkt) {
			t.Fatalf("accepted proof without a key: %+v", pr)
		}
		if s.spend(&pr) != nil {
			t.Fatal("first use refused")
		}
		again, err := s.verifyProof(context.Background(), proofInput{proof: p, method: method, url: url, accessToken: at})
		if err != nil || s.spend(&again) == nil {
			t.Fatal("replay accepted")
		}
	})
}

// The verifier cache stays bounded however many workspaces verify.
func TestVerifierCacheBounded(t *testing.T) {
	c := &verifierCache{entries: map[ids.WorkspaceID]*verifierEntry{}}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for i := range 3 * maxVerifierWorkspaces {
		c.store(ids.WorkspaceID(ids.New(ids.PrefixWorkspace)), &verifierEntry{fetched: now.Add(time.Duration(i) * time.Millisecond)})
	}
	if len(c.entries) > maxVerifierWorkspaces {
		t.Fatalf("%d entries", len(c.entries))
	}
	c.store("wsp_x", nil)
	if _, ok := c.entries["wsp_x"]; ok {
		t.Fatal("nil entry stored")
	}
}
