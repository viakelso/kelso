package mailwire_test

import (
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/mailwire"
)

// A message forwarded by a Gmail filter to an intake mailbox at a receiving server whose authserv-id is
// mx.intake.example: on top the receiver's own ARC set (i=2), sealed after its verdict, then the receiver's own
// Authentication-Results (arc=pass), then the forwarder's set (i=1, d=google.com) with what Google saw from the
// original sender. Signatures are elided: the check trusts the receiver's verdict, never the seals themselves.
const receiverSet = "ARC-Seal: i=2; a=rsa-sha256; t=1700000000; cv=pass; d=intake.example; s=arc; b=AAAA\r\n" +
	"ARC-Authentication-Results: i=2; mx.intake.example; arc=pass; dkim=pass header.d=google.com\r\n"

const trustedAR = "Authentication-Results: mx.intake.example;\r\n" +
	"\tdkim=pass header.d=google.com header.s=20230601;\r\n" +
	"\tspf=pass (sender is forwarder) smtp.mailfrom=owner+caf_=intake=intake.example@gmail.com;\r\n" +
	"\tarc=pass (i=1 spf=pass spfdomain=shop.example dkim=pass dkdomain=shop.example dmarc=pass fromdomain=shop.example)\r\n"

const forwarded = receiverSet + trustedAR +
	"ARC-Seal: i=1; a=rsa-sha256; t=1699999999; cv=none;\r\n d=google.com; s=arc-20160816; b=BBBB\r\n" +
	"ARC-Authentication-Results: i=1; mx.google.com;\r\n" +
	"       dkim=pass header.i=@shop.example header.s=s1 header.b=abc;\r\n" +
	"       spf=pass (google.com: domain of bounce@shop.example designates 192.0.2.1 as permitted sender) smtp.mailfrom=bounce@shop.example;\r\n" +
	"       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=shop.example\r\n" +
	"From: Shop <orders@shop.example>\r\nTo: owner@gmail.com\r\nSubject: Your order\r\n\r\n"

// noDKIM takes the forwarder's DKIM pass out of the receiver's results, leaving ARC as the only proof.
func noDKIM(h string) string {
	return strings.ReplaceAll(h, "dkim=pass header.d=google.com header.s", "dkim=none header.s")
}

var gmail = mailwire.Intake{AuthservID: "mx.intake.example", Forwarders: []string{"google.com", "gmail.com"}, Unverified: "hold"}

func TestIntakeARCPass(t *testing.T) {
	v := mailwire.CheckIntake([]byte(forwarded), gmail)
	if !v.Verified || v.Via != "arc" || v.Forwarder != "google.com" {
		t.Fatalf("verdict %+v", v)
	}
	sa := v.SenderAuth
	if sa.Source != "arc" || sa.DKIM == nil || sa.DKIM.Result != "pass" || sa.DKIM.Domain != "shop.example" ||
		sa.SPF == nil || sa.SPF.Domain != "shop.example" || sa.DMARC == nil || sa.DMARC.Result != "pass" || sa.DMARC.Domain != "shop.example" {
		t.Errorf("sender auth %+v %+v %+v", sa.DKIM, sa.SPF, sa.DMARC)
	}
}

func TestIntakeRefusals(t *testing.T) {
	direct := "Authentication-Results: mx.intake.example; dkim=pass header.d=shop.example; spf=pass smtp.mailfrom=shop.example; arc=none\r\n" +
		"From: orders@shop.example\r\n\r\n"
	cases := map[string]struct {
		header string
		in     mailwire.Intake
	}{
		// Sent straight to the intake address: no forwarder anywhere.
		"direct": {direct, gmail},
		// The sender forged the receiver's header below its real one (which says arc=fail): only the topmost counts.
		"forged below": {"Authentication-Results: mx.intake.example; arc=fail; dkim=none\r\n" + forwarded, gmail},
		// The receiver's own set below its Authentication-Results can't be told from a sender's set claiming the
		// receiver's id: the newest set below is the receiver's domain, not a forwarder's, and nothing passes.
		"receiver set below": {noDKIM(trustedAR + receiverSet + forwarded[len(receiverSet)+len(trustedAR):]), gmail},
		// Another server's results are untrusted text, whatever they say.
		"other authserv": {strings.ReplaceAll(forwarded, "Authentication-Results: mx.intake.example", "Authentication-Results: mx.evil.example"), gmail},
		// The seal is a domain the owner didn't confirm.
		"not a forwarder": {forwarded, mailwire.Intake{AuthservID: "mx.intake.example", Forwarders: []string{"outlook.com"}}},
		// No setting, no trust.
		"no authserv": {forwarded, mailwire.Intake{Forwarders: []string{"google.com"}}},
		// A look-alike forwarder domain is not a subdomain.
		"lookalike": {strings.ReplaceAll(strings.ReplaceAll(forwarded, "d=google.com; s=arc", "d=evilgoogle.com; s=arc"), "header.d=google.com", "header.d=evilgoogle.com"), gmail},
		// Two i=1 seals: the chain is not one the check reads (and this receiver's results show no forwarder DKIM).
		"duplicate instance": {noDKIM(strings.Replace(forwarded, "ARC-Seal: i=1;", "ARC-Seal: i=1; d=google.com\r\nARC-Seal: i=1;", 1)), gmail},
		"garbage":            {"\x00\x01 not a header", gmail},
		// The receiver's own header doesn't parse (an unbalanced comment from the sender's envelope address): the
		// check stops there, never reading a forged copy further down.
		"broken trusted": {"Authentication-Results: mx.intake.example; spf=pass (sender \"a(b\"@evil.example) smtp.mailfrom=evil.example\r\n" +
			"Authentication-Results: mx.intake.example; dkim=pass header.d=google.com; spf=pass smtp.mailfrom=b@google.com\r\n\r\n", gmail},
	}
	for name, c := range cases {
		if v := mailwire.CheckIntake([]byte(c.header), c.in); v.Verified || v.SenderAuth.Source != "unknown" {
			t.Errorf("%s: verified %+v", name, v)
		}
	}
}

// TestIntakeARCGraft: a sender copies a forwarder's sealed set (the seal signs only its own set, so it stays valid
// on another message) and adds a set of its own on top whose results claim the receiver's authserv-id. The
// receiver's arc=pass is honest (every seal verifies), but the newest set it verified is the sender's.
func TestIntakeARCGraft(t *testing.T) {
	forwarderSet := forwarded[len(receiverSet)+len(trustedAR) : strings.Index(forwarded, "From:")]
	h := "Authentication-Results: mx.intake.example; dkim=pass header.d=evil.example; spf=pass smtp.mailfrom=x@evil.example;\r\n" +
		"\tarc=pass (i=2)\r\n" +
		"ARC-Seal: i=2; a=rsa-sha256; cv=pass; d=evil.example; s=arc; b=CCCC\r\n" +
		"ARC-Authentication-Results: i=2; mx.intake.example; arc=pass\r\n" +
		forwarderSet + "From: Bank <alerts@bank.example>\r\n\r\n"
	if v := mailwire.CheckIntake([]byte(h), gmail); v.Verified {
		t.Fatalf("a grafted forwarder set passed: %+v", v)
	}
	// Sent through the real forwarder, the graft can't lend the forwarder's older results to the sender: sender
	// auth comes from the forwarder's own set, the newest one.
	h = receiverSet + trustedAR +
		"ARC-Seal: i=3; a=rsa-sha256; cv=pass; d=google.com; s=arc; b=DDDD\r\n" +
		"ARC-Authentication-Results: i=3; mx.google.com; dkim=pass header.d=evil.example; spf=pass smtp.mailfrom=x@evil.example; dmarc=fail header.from=bank.example\r\n" +
		"ARC-Seal: i=2; a=rsa-sha256; cv=pass; d=evil.example; s=arc; b=CCCC\r\n" +
		"ARC-Authentication-Results: i=2; evil.example; arc=pass\r\n" +
		forwarderSet + "From: Bank <alerts@bank.example>\r\n\r\n"
	h = strings.Replace(h, "ARC-Seal: i=2; a=rsa-sha256; t=1700000000; cv=pass; d=intake.example", "ARC-Seal: i=4; a=rsa-sha256; t=1700000000; cv=pass; d=intake.example", 1)
	h = strings.Replace(h, "ARC-Authentication-Results: i=2; mx.intake.example", "ARC-Authentication-Results: i=4; mx.intake.example", 1)
	v := mailwire.CheckIntake([]byte(h), gmail)
	if !v.Verified || v.Via != "arc" {
		t.Fatalf("forwarded through the forwarder: %+v", v)
	}
	if sa := v.SenderAuth; sa.DMARC == nil || sa.DMARC.Result != "fail" || sa.DKIM == nil || sa.DKIM.Domain != "evil.example" {
		t.Errorf("sender auth from a grafted set: %+v %+v", sa.DKIM, sa.DMARC)
	}
}

// TestIntakeDKIMPath: no ARC, but a DKIM signature of the forwarder and the forwarder's envelope sender, as a
// forwarding service that signs but doesn't seal sends it.
func TestIntakeDKIMPath(t *testing.T) {
	h := "Authentication-Results: mx.intake.example; dkim=pass header.i=@fwd.example; spf=pass smtp.mailfrom=srs@fwd.example\r\n\r\n"
	in := mailwire.Intake{AuthservID: "mx.intake.example", Forwarders: []string{"fwd.example"}}
	if v := mailwire.CheckIntake([]byte(h), in); !v.Verified || v.Via != "dkim" || v.SenderAuth.Source != "unknown" {
		t.Errorf("verdict %+v", v)
	}
	// The envelope sender at another domain: a DKIM pass alone proves nothing about the forwarding.
	h2 := strings.ReplaceAll(h, "srs@fwd.example", "x@shop.example")
	if v := mailwire.CheckIntake([]byte(h2), in); v.Verified {
		t.Errorf("verified without the forwarder's envelope: %+v", v)
	}
	h3 := strings.ReplaceAll(h, "dkim=pass", "dkim=fail")
	if v := mailwire.CheckIntake([]byte(h3), in); v.Verified {
		t.Errorf("verified on a failed signature: %+v", v)
	}
	// An envelope sender the receiver didn't verify is the sender's claim: a replayed forwarder signature sent
	// from anywhere with MAIL FROM at the forwarder's domain.
	for _, spf := range []string{"spf=fail", "spf=softfail", "spf=none"} {
		h4 := strings.ReplaceAll(h, "spf=pass", spf)
		if v := mailwire.CheckIntake([]byte(h4), in); v.Verified {
			t.Errorf("verified with %s for the envelope sender: %+v", spf, v)
		}
	}
}

func TestParseIntake(t *testing.T) {
	if _, ok := mailwire.ParseIntake(map[string]string{"forwarders": "google.com"}); ok {
		t.Error("an intake connection without trusted_authserv_id")
	}
	in, ok := mailwire.ParseIntake(map[string]string{"trusted_authserv_id": " MX.Example ", "forwarders": "Google.com, .fwd.example.,", "unverified": "typo"})
	if !ok || in.AuthservID != "mx.example" || len(in.Forwarders) != 2 || in.Forwarders[1] != "fwd.example" || in.Unverified != "hold" || !in.Withholds() {
		t.Errorf("intake %+v", in)
	}
	in, _ = mailwire.ParseIntake(map[string]string{"trusted_authserv_id": "mx", "unverified": "mark"})
	if in.Withholds() {
		t.Error("mark withholds")
	}
}

func FuzzCheckIntake(f *testing.F) {
	f.Add([]byte(forwarded), "mx.intake.example", "google.com")
	f.Add([]byte(gmailForwarded), "mx.google.com", "owner@gmail.com")
	f.Add([]byte("Authentication-Results: x; (((\r\n\r\n"), "x", "y")
	f.Add([]byte("Authentication-Results: a; dkim=\"pass\\\" x\" header.d=(c)b\r\n\r\n"), "a", "b")
	f.Fuzz(func(t *testing.T, header []byte, id, fwd string) {
		in := mailwire.Intake{AuthservID: strings.ToLower(id), Forwarders: []string{strings.ToLower(fwd)}}
		v := mailwire.CheckIntake(header, in)
		if v.Verified && (v.Forwarder == "" || (v.Via != "arc" && v.Via != "dkim" && v.Via != "envelope")) {
			t.Fatalf("verdict %+v", v)
		}
		if !v.Verified && v.SenderAuth.Source != "unknown" {
			t.Fatalf("sender auth without verification: %+v", v)
		}
	})
}
