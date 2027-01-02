package brokerlocal

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

func TestSignInAdmissionIsExactAndClosedByDefault(t *testing.T) {
	l := HostList{V: Version, SignInServers: []SignInServers{
		{Service: "mail", Mode: SignInPublic, Servers: []string{"imap://intranet.example:993", "imap://own.example:1993"}},
		{Service: "gitlab", Mode: SignInList, Servers: []string{"https://code.example:443"}},
	}}
	for _, tc := range []struct {
		service, origin  string
		allowed, private bool
	}{
		{"mail", "imap://mail.example:993", true, false},
		{"mail", "imap://intranet.example:993", true, true},
		{"mail", "imap://intranet.example:143", true, false},
		{"mail", "imap://own.example:1993", true, true},
		{"mail", "submission://own.example:1993", false, false},
		{"mail", "submission://mail.example:465", true, false},
		{"mail", "submission://mail.example:587", true, false},
		{"mail", "submission://mail.example:993", false, false},
		{"mail", "submission://mail.example:25", false, false},
		{"mail", "submission://mail.example:2525", false, false},
		{"mail", "imap://mail.example:1993", false, false},
		{"mail", "imap://mail.example:587", false, false},
		{"mail", "imap://mail.example:22", false, false},
		{"gitlab", "https://code.example:443", true, true},
		{"gitlab", "https://code.example:8443", false, false},
		{"mattermost", "https://code.example:443", false, false},
		{"other", "https://code.example:443", false, false},
		{"mail", "https://mail.example:443", false, false},
		{"mail", "imap://mail.example:993#", false, false},
	} {
		a, p := l.AdmitsSignIn(tc.service, tc.origin)
		if a != tc.allowed || p != tc.private {
			t.Errorf("%s %s: %v/%v", tc.service, tc.origin, a, p)
		}
	}
	if a, p := (HostList{}).AdmitsSignIn("mail", "imap://mail.example:993"); a || p {
		t.Fatal("an absent rule opened mail")
	}
}

func TestSignInOriginsRefuseAmbiguousOrUnboundedPolicy(t *testing.T) {
	for _, origin := range []string{
		"imap://user@mail.example:993", "imap://mail.example:993/", "imap://mail.example:993?", "imap://mail.example:993#x",
		"imap://MAIL.example:993", "imap://mail.example.:993", "imap://mail.example:0993", "imap://mail.example:0", "imap://mail.example:65536",
		"imap://mail.example", "imap://*.example:993", "imap://[fe80::1%25eth0]:993", "https://mail.example:443", "imap://mail.example:993\n",
	} {
		if _, _, _, err := SignInOrigin("mail", origin); err == nil {
			t.Errorf("accepted %q", origin)
		}
	}
	for name, rules := range map[string][]SignInServers{
		"mode":              {{Service: "mail", Mode: "anything"}},
		"service":           {{Service: "telegram", Mode: SignInPublic}},
		"empty list":        {{Service: "mail", Mode: SignInList}},
		"duplicate service": {{Service: "mail", Mode: SignInPublic}, {Service: "mail", Mode: SignInPublic}},
		"duplicate origin":  {{Service: "mail", Mode: SignInList, Servers: []string{"imap://mail.example:993", "imap://mail.example:993"}}},
		"too many":          {{Service: "mail", Mode: SignInList, Servers: make([]string, MaxSignInServers+1)}},
	} {
		if err := ValidateHostList(HostList{V: Version, SignInServers: rules}); err == nil {
			t.Errorf("accepted %s", name)
		} else if name == "too many" && !strings.Contains(err.Error(), "1000") {
			t.Errorf("bound not named: %v", err)
		}
	}
}

func TestSignInPolicyRoundTripsBeyondOrdinaryObjectLimit(t *testing.T) {
	origins := make([]string, MaxSignInServers)
	for i := range origins {
		origins[i] = fmt.Sprintf("imap://s%04d.%s.example:993", i, strings.Repeat("a", 60))
	}
	l := HostList{V: Version, SignInServers: []SignInServers{
		{Service: "mail", Mode: SignInPublic, Servers: origins},
		{Service: "gitlab", Mode: SignInList, Servers: []string{"https://[fd00::1]:443"}},
	}}
	b, err := MarshalHostList(l)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) <= MaxObjectBytes {
		t.Fatal("fixture did not exercise the host-list size bound")
	}
	got, err := DecodeHostList(b)
	if err != nil || len(got.SignInServers) != 2 || len(got.SignInServers[1].Servers) != 1000 {
		t.Fatalf("policy did not survive encoding: %v", err)
	}
	slices.Reverse(l.SignInServers)
	slices.Reverse(origins)
	again, err := MarshalHostList(l)
	if err != nil || !bytes.Equal(again, b) {
		t.Fatalf("order changed the policy digest: %v", err)
	}
	if err := decodeStrict(b, &HostList{}); err == nil {
		t.Fatal("ordinary objects inherited the host-list size allowance")
	}
	if _, err := DecodeHostList(make([]byte, MaxHostListBytes+1)); err == nil {
		t.Fatal("oversize host list accepted")
	}
}

func TestHostListRefusesAnEncodingItCannotRead(t *testing.T) {
	l := HostList{V: Version}
	for i := range 80 {
		p := Product{ID: fmt.Sprintf("p%d", i)}
		for j := range MaxProductApps {
			p.Apps = append(p.Apps, fmt.Sprintf("app_%056d", i*MaxProductApps+j))
		}
		l.Products = append(l.Products, p)
	}
	if _, err := MarshalHostList(l); err == nil || !strings.Contains(err.Error(), "1048576") {
		t.Fatalf("encoded size bound was not enforced or named: %v", err)
	}
}

func FuzzSignInOrigin(f *testing.F) {
	for _, origin := range []string{"imap://mail.example:993", "submission://[fd00::1]:465", "imap://user@x:993", "imap://x:993#"} {
		f.Add("mail", origin)
	}
	f.Fuzz(func(t *testing.T, service, origin string) {
		_, _, _, err := SignInOrigin(service, origin)
		if err != nil {
			return
		}
		l := HostList{V: Version, SignInServers: []SignInServers{{Service: service, Mode: SignInList, Servers: []string{origin}}}}
		b, err := MarshalHostList(l)
		if err != nil {
			t.Fatal(err)
		}
		l, err = DecodeHostList(b)
		if err != nil {
			t.Fatal(err)
		}
		if a, p := l.AdmitsSignIn(service, origin); !a || !p {
			t.Fatal("validated origin was not preserved")
		}
	})
}

func TestPropertyRemovingSignInOriginsNeverWidensAdmission(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		service := rapid.SampledFrom([]string{"mail", "gitlab", "mattermost"}).Draw(t, "service")
		protocols := []string{"https"}
		if service == "mail" {
			protocols = []string{"imap", "submission"}
		}
		var origins []string
		for i := range rapid.IntRange(1, 12).Draw(t, "origins") {
			origins = append(origins, fmt.Sprintf("%s://host%d.example:%d", protocols[i%len(protocols)], i, 443+i))
		}
		public := rapid.Bool().Draw(t, "public")
		mode := SignInList
		if public {
			mode = SignInPublic
		}
		before := HostList{SignInServers: []SignInServers{{Service: service, Mode: mode, Servers: origins}}}
		keep := rapid.IntRange(0, len(origins)).Draw(t, "keep")
		after := HostList{}
		if keep > 0 {
			after.SignInServers = []SignInServers{{Service: service, Mode: SignInList, Servers: origins[:keep]}}
		}
		for _, candidate := range append(slices.Clone(origins), protocols[0]+"://other.example:443") {
			b, bp := before.AdmitsSignIn(service, candidate)
			a, ap := after.AdmitsSignIn(service, candidate)
			if a && !b || ap && !bp {
				t.Fatalf("removing origins widened %s", candidate)
			}
		}
	})
}
