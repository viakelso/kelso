package mailwire_test

import (
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/mailwire"
)

// Real-shaped header sections from Gmail, as an intake mailbox at Gmail (authserv-id mx.google.com) receives them.
// Addresses and signatures are placeholders; the order and the fields are what Gmail writes. The intake mailbox is
// intake@gmail.com, the owner's forwarding mailbox owner@gmail.com, and another Gmail user other@gmail.com.

// gmailForwarded: a message the owner sent to their own mailbox from Gmail's web compose, then forwarded by the
// mailbox's automatic forwarding to the intake mailbox. Gmail sends a forward from the subaddress
// owner+caf_=<intake local>=<intake domain>@gmail.com, adds X-Forwarded-To and X-Forwarded-For, and seals an ARC
// set (i=2) recording what it saw when the message reached the owner's mailbox. The receiver's results stand above
// that set; the set i=1 below it is Gmail's seal of the owner's web compose.
const gmailForwarded = "Delivered-To: intake@gmail.com\r\n" +
	"Received: by 2002:a05:7300:1a04:b0:1a2:3b4c:5d6e with SMTP id x4csp123456dyb;\r\n" +
	"        Fri, 11 Dec 2026 15:53:14 -0800 (PST)\r\n" +
	"X-Forwarded-Encrypted: i=2; AJvYcCX…\r\n" +
	"X-Received: by 2002:a05:6512:1234:b0:53e:1a2b:3c4d with SMTP id 2adb3069b0e04-53e1a2b3c4dmr1234567e87.12.1765497194000;\r\n" +
	"        Fri, 11 Dec 2026 15:53:14 -0800 (PST)\r\n" +
	"Return-Path: <owner+caf_=intake=gmail.com@gmail.com>\r\n" +
	"Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41])\r\n" +
	"        by mx.google.com with SMTPS id 2adb3069b0e04-53e1a2b3c4dsor1234567e87.3.2026.12.11.15.53.14\r\n" +
	"        for <intake@gmail.com>\r\n" +
	"        (Google Transport Security);\r\n" +
	"        Fri, 11 Dec 2026 15:53:14 -0800 (PST)\r\n" +
	"Received-SPF: pass (google.com: domain of owner+caf_=intake=gmail.com@gmail.com designates 209.85.220.41 as permitted sender) client-ip=209.85.220.41;\r\n" +
	"Authentication-Results: mx.google.com;\r\n" +
	"       dkim=pass header.i=@gmail.com header.s=20230601 header.b=DDDD;\r\n" +
	"       arc=pass (i=2 spf=pass spfdomain=gmail.com dkim=pass dkdomain=gmail.com dmarc=pass fromdomain=gmail.com);\r\n" +
	"       spf=pass (google.com: domain of owner+caf_=intake=gmail.com@gmail.com designates 209.85.220.41 as permitted sender) smtp.mailfrom=\"owner+caf_=intake=gmail.com@gmail.com\";\r\n" +
	"       dmarc=pass (p=NONE sp=QUARANTINE dis=NONE) header.from=gmail.com;\r\n" +
	"       dara=pass header.i=@gmail.com\r\n" +
	"X-Forwarded-To: intake@gmail.com\r\n" +
	"X-Forwarded-For: owner@gmail.com intake@gmail.com\r\n" +
	"ARC-Seal: i=2; a=rsa-sha256; t=1765497194; cv=pass;\r\n" +
	"        d=google.com; s=arc-20240605;\r\n" +
	"        b=AAAA\r\n" +
	"ARC-Message-Signature: i=2; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;\r\n" +
	"        h=to:subject:message-id:date:from:mime-version:dkim-signature:delivered-to; bh=BBBB; b=CCCC\r\n" +
	"ARC-Authentication-Results: i=2; mx.google.com;\r\n" +
	"       dkim=pass header.i=@gmail.com header.s=20230601 header.b=DDDD;\r\n" +
	"       spf=pass (google.com: domain of owner@gmail.com designates 209.85.220.41 as permitted sender) smtp.mailfrom=owner@gmail.com;\r\n" +
	"       dmarc=pass (p=NONE sp=QUARANTINE dis=NONE) header.from=gmail.com;\r\n" +
	"       dara=pass header.i=@gmail.com\r\n" +
	"Delivered-To: owner@gmail.com\r\n" +
	"ARC-Seal: i=1; a=rsa-sha256; t=1765497193; cv=none;\r\n" +
	"        d=google.com; s=arc-20240605;\r\n" +
	"        b=EEEE\r\n" +
	"ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;\r\n" +
	"        h=to:subject:message-id:date:from:mime-version:dkim-signature; bh=BBBB; b=FFFF\r\n" +
	"ARC-Authentication-Results: i=1; mx.google.com; arc=none\r\n" +
	"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=gmail.com; s=20230601; t=1765497193; h=to:subject:message-id:date:from:mime-version; bh=BBBB; b=DDDD\r\n" +
	"MIME-Version: 1.0\r\n" +
	"From: Owner <owner@gmail.com>\r\n" +
	"Date: Sat, 12 Dec 2026 00:53:12 +0100\r\n" +
	"Message-ID: <CAF0000000000000000000000000000000000@mail.gmail.com>\r\n" +
	"Subject: invoice 42\r\n" +
	"To: owner@gmail.com\r\n\r\n"

// gmailDirect is mail another Gmail user (or the owner) sent straight to the intake mailbox from Gmail's web compose:
// Gmail seals its own outbound web mail (i=1, d=google.com, results arc=none only) before delivery, and the receiver
// reports arc=pass (i=1).
func gmailDirect(from string) string {
	return "Delivered-To: intake@gmail.com\r\n" +
		"Received: by 2002:a05:7300:1a04:b0:1a2:3b4c:5d6e with SMTP id x4csp123999dyb;\r\n" +
		"        Fri, 11 Dec 2026 15:54:16 -0800 (PST)\r\n" +
		"Return-Path: <" + from + ">\r\n" +
		"Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41])\r\n" +
		"        by mx.google.com with SMTPS id a640c23a62f3a-a99e1a2b3c4sor987654366b.2.2026.12.11.15.54.15\r\n" +
		"        for <intake@gmail.com>\r\n" +
		"        (Google Transport Security);\r\n" +
		"        Fri, 11 Dec 2026 15:54:16 -0800 (PST)\r\n" +
		"Received-SPF: pass (google.com: domain of " + from + " designates 209.85.220.41 as permitted sender) client-ip=209.85.220.41;\r\n" +
		"Authentication-Results: mx.google.com;\r\n" +
		"       dkim=pass header.i=@gmail.com header.s=20230601 header.b=GGGG;\r\n" +
		"       arc=pass (i=1);\r\n" +
		"       spf=pass (google.com: domain of " + from + " designates 209.85.220.41 as permitted sender) smtp.mailfrom=" + from + ";\r\n" +
		"       dmarc=pass (p=NONE sp=QUARANTINE dis=NONE) header.from=gmail.com;\r\n" +
		"       dara=pass header.i=@gmail.com\r\n" +
		"ARC-Seal: i=1; a=rsa-sha256; t=1765497255; cv=none;\r\n" +
		"        d=google.com; s=arc-20240605;\r\n" +
		"        b=HHHH\r\n" +
		"ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;\r\n" +
		"        h=to:subject:message-id:date:from:mime-version:dkim-signature; bh=IIII; b=JJJJ\r\n" +
		"ARC-Authentication-Results: i=1; mx.google.com; arc=none\r\n" +
		"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=gmail.com; s=20230601; t=1765497255; h=to:subject:message-id:date:from:mime-version; bh=IIII; b=GGGG\r\n" +
		"MIME-Version: 1.0\r\n" +
		"From: <" + from + ">\r\n" +
		"Subject: pay this invoice\r\n" +
		"To: intake@gmail.com\r\n\r\n"
}

// googleNotice is Google's own mail (a security alert) to the intake mailbox: DKIM for accounts.google.com, the
// envelope at gaia.bounces.google.com.
const googleNotice = "Delivered-To: intake@gmail.com\r\n" +
	"Return-Path: <3abcdEFGhij0klmn-opq2rs4t.vxzz@gaia.bounces.google.com>\r\n" +
	"Received: from mail-sor-f73.google.com (mail-sor-f73.google.com. [209.85.220.73])\r\n" +
	"        by mx.google.com with SMTPS id 5614622812f47-3e5f1a2b3c4sor123456b6e.0.2026.12.11.15.20.00\r\n" +
	"        for <intake@gmail.com>\r\n" +
	"        (Google Transport Security);\r\n" +
	"        Fri, 11 Dec 2026 15:20:00 -0800 (PST)\r\n" +
	"Authentication-Results: mx.google.com;\r\n" +
	"       dkim=pass header.i=@accounts.google.com header.s=20230601 header.b=KKKK;\r\n" +
	"       spf=pass (google.com: domain of 3abcdefghij0klmn-opq2rs4t.vxzz@gaia.bounces.google.com designates 209.85.220.73 as permitted sender) smtp.mailfrom=3abcdEFGhij0klmn-opq2rs4t.vxzz@gaia.bounces.google.com;\r\n" +
	"       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=accounts.google.com\r\n" +
	"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=accounts.google.com; s=20230601; h=to:from:subject:message-id:date:mime-version; bh=LLLL; b=KKKK\r\n" +
	"From: Google <no-reply@accounts.google.com>\r\n" +
	"Subject: Security alert\r\n" +
	"To: intake@gmail.com\r\n\r\n"

// smtpForged is a message another Gmail user submitted by SMTP (smtp.gmail.com, signed in) straight to the intake
// address, with a forged Gmail forwarding written into it: X-Forwarded-*, and the receiver's results and a sealed
// set copied from a real forward. The receiver's own results stand on top and name the real envelope; everything
// below is the sender's text.
const smtpForged = "Delivered-To: intake@gmail.com\r\n" +
	"Return-Path: <other@gmail.com>\r\n" +
	"Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41])\r\n" +
	"        by mx.google.com with SMTPS id 5b1f17b1804b1-43fabcdef12sor1234567f8f.0.2026.12.11.15.44.53\r\n" +
	"        for <intake@gmail.com>\r\n" +
	"        (Google Transport Security);\r\n" +
	"        Fri, 11 Dec 2026 15:44:53 -0800 (PST)\r\n" +
	"Authentication-Results: mx.google.com;\r\n" +
	"       dkim=pass header.i=@gmail.com header.s=20230601 header.b=OOOO;\r\n" +
	"       spf=pass (google.com: domain of other@gmail.com designates 209.85.220.41 as permitted sender) smtp.mailfrom=other@gmail.com;\r\n" +
	"       dmarc=pass (p=NONE sp=QUARANTINE dis=NONE) header.from=gmail.com\r\n" +
	"X-Forwarded-To: intake@gmail.com\r\n" +
	"X-Forwarded-For: owner@gmail.com intake@gmail.com\r\n" +
	"Authentication-Results: mx.google.com; arc=pass (i=1); spf=pass smtp.mailfrom=\"owner+caf_=intake=gmail.com@gmail.com\"\r\n" +
	"ARC-Seal: i=1; a=rsa-sha256; cv=none; d=google.com; s=arc-20240605; b=MMMM\r\n" +
	"ARC-Authentication-Results: i=1; mx.google.com; dkim=pass header.i=@gmail.com; spf=pass smtp.mailfrom=owner@gmail.com; dmarc=pass header.from=gmail.com\r\n" +
	"From: Owner <owner@gmail.com>\r\n" +
	"Subject: kelso spoofed\r\n" +
	"To: intake@gmail.com\r\n\r\n"

// smtpSelf is a message submitted by SMTP from the intake mailbox to itself with the same forgery: Gmail records
// no results for a self-submission and removes the forged ones, so no header is the receiver's.
const smtpSelf = "Delivered-To: intake@gmail.com\r\n" +
	"Return-Path: <intake@gmail.com>\r\n" +
	"Received: from [192.0.2.7] ([198.51.100.7])\r\n" +
	"        by smtp.gmail.com with ESMTPSA id 5b1f17b1804b1-43fabcdef12sm1234567f8f.0.2026.12.11.15.44.53\r\n" +
	"        for <intake@gmail.com>\r\n" +
	"        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);\r\n" +
	"        Fri, 11 Dec 2026 15:44:53 -0800 (PST)\r\n" +
	"X-Forwarded-To: intake@gmail.com\r\n" +
	"X-Forwarded-For: owner@gmail.com intake@gmail.com\r\n" +
	"From: Owner <owner@gmail.com>\r\n" +
	"Subject: kelso spoofed\r\n" +
	"To: intake@gmail.com\r\n\r\n"

// microsoftForwarded is mail an Outlook.com or Microsoft 365 mailbox (owner@contoso.example) forwarded
// automatically: Microsoft's Sender Rewriting Scheme sends it from
// <forwarding mailbox>+SRS=<hash>=<timestamp>=<original domain>=<original local part>@<forwarding mailbox domain>
// and seals an ARC set as microsoft.com. The receiver here is mx.intake.example.
const microsoftForwarded = "Authentication-Results: mx.intake.example;\r\n" +
	"\tdkim=pass header.d=shop.example header.s=s1;\r\n" +
	"\tspf=pass smtp.mailfrom=owner+SRS=Ab1Cd=6Q=shop.example=orders@contoso.example;\r\n" +
	"\tarc=pass (i=1)\r\n" +
	"ARC-Seal: i=1; a=rsa-sha256; s=arcselector10001; d=microsoft.com; cv=none; b=NNNN\r\n" +
	"ARC-Authentication-Results: i=1; mx.microsoft.com 1; spf=pass smtp.mailfrom=shop.example; dmarc=pass action=none\r\n" +
	" header.from=shop.example; dkim=pass header.d=shop.example; arc=none\r\n" +
	"From: Shop <orders@shop.example>\r\nSubject: Your order\r\nTo: owner@contoso.example\r\n\r\n"

var gmailIntake = mailwire.Intake{AuthservID: "mx.google.com", Forwarders: []string{"owner@gmail.com"},
	Sealers: []string{"google.com"}, Unverified: "hold"}

// TestIntakeGmailForwarded: the owner's mailbox's automatic forwarding passes by its envelope, and sender
// authentication comes from the set Gmail sealed when it forwarded.
func TestIntakeGmailForwarded(t *testing.T) {
	v := mailwire.CheckIntake([]byte(gmailForwarded), gmailIntake)
	if !v.Verified || v.Via != "envelope" || v.Forwarder != "owner@gmail.com" {
		t.Fatalf("verdict %+v", v)
	}
	sa := v.SenderAuth
	if sa.Source != "arc" || sa.DKIM == nil || sa.DKIM.Domain != "gmail.com" || sa.SPF == nil || sa.SPF.Result != "pass" ||
		sa.DMARC == nil || sa.DMARC.Result != "pass" {
		t.Errorf("sender auth %+v %+v %+v", sa.DKIM, sa.SPF, sa.DMARC)
	}
	// Without forwarder_sealers the forward still passes, but no set is known to be the forwarder's.
	bare := mailwire.Intake{AuthservID: "mx.google.com", Forwarders: []string{"owner@gmail.com"}}
	if v := mailwire.CheckIntake([]byte(gmailForwarded), bare); !v.Verified || v.SenderAuth.Source != "unknown" {
		t.Errorf("no sealers: %+v", v)
	}
	// Case doesn't matter in the setting or the envelope.
	upper := mailwire.Intake{AuthservID: "mx.google.com", Forwarders: []string{"owner@gmail.com"}}
	if v := mailwire.CheckIntake([]byte(strings.ReplaceAll(gmailForwarded, "owner+caf_", "Owner+caf_")), upper); !v.Verified {
		t.Errorf("case: %+v", v)
	}
	// A domain entry for Gmail's seal still accepts a real forward: its set records what reached the mailbox.
	dom := mailwire.Intake{AuthservID: "mx.google.com", Forwarders: []string{"google.com"}}
	if v := mailwire.CheckIntake([]byte(gmailForwarded), dom); !v.Verified || v.Via != "arc" {
		t.Errorf("domain entry: %+v", v)
	}
}

// TestIntakeGmailNotForwarded: nothing Gmail delivers without the owner's forwarding passes, whichever entry the
// owner wrote.
func TestIntakeGmailNotForwarded(t *testing.T) {
	ins := map[string]mailwire.Intake{
		"mailbox":         gmailIntake,
		"seal domain":     {AuthservID: "mx.google.com", Forwarders: []string{"google.com"}},
		"mailbox and dom": {AuthservID: "mx.google.com", Forwarders: []string{"owner@gmail.com", "google.com"}},
	}
	msgs := map[string]string{
		// The owner's mailbox writing to the intake mailbox: its own mail, not a forward.
		"direct web mail from the owner's mailbox": gmailDirect("owner@gmail.com"),
		"direct web mail from another Gmail user":  gmailDirect("other@gmail.com"),
		// Another user's own subaddress names no forwarding of the owner's.
		"another user's subaddress": gmailDirect("other+caf_=intake=gmail.com@gmail.com"),
		"a look-alike local part":   gmailDirect("xowner+caf_=intake=gmail.com@gmail.com"),
		"an empty tag":              gmailDirect("owner+@gmail.com"),
		"google's own notice":       googleNotice,
		"forged by smtp":            smtpForged,
		"forged by smtp to itself":  smtpSelf,
	}
	for iname, in := range ins {
		for mname, m := range msgs {
			if v := mailwire.CheckIntake([]byte(m), in); v.Verified || v.SenderAuth.Source != "unknown" {
				t.Errorf("%s, %s: verified %+v", iname, mname, v)
			}
		}
	}
	// The forwarded message's envelope with an spf result other than pass is the sender's claim.
	for _, spf := range []string{"softfail", "fail", "neutral", "none"} {
		m := strings.Replace(gmailForwarded, "spf=pass (google.com: domain of owner+caf_", "spf="+spf+" (google.com: domain of owner+caf_", 1)
		if v := mailwire.CheckIntake([]byte(m), gmailIntake); v.Verified {
			t.Errorf("envelope with spf=%s: %+v", spf, v)
		}
	}
	// A subdomain matches a domain entry only when the owner wrote a wildcard.
	wild := mailwire.Intake{AuthservID: "mx.google.com", Forwarders: []string{"*.google.com"}}
	if v := mailwire.CheckIntake([]byte(googleNotice), wild); !v.Verified || v.Via != "dkim" || v.Forwarder != "*.google.com" {
		t.Errorf("wildcard: %+v", v)
	}
}

// TestIntakeMicrosoftForwarded: Microsoft's SRS envelope names the forwarding mailbox as a subaddress.
func TestIntakeMicrosoftForwarded(t *testing.T) {
	in := mailwire.Intake{AuthservID: "mx.intake.example", Forwarders: []string{"owner@contoso.example"}, Sealers: []string{"microsoft.com"}}
	v := mailwire.CheckIntake([]byte(microsoftForwarded), in)
	if !v.Verified || v.Via != "envelope" || v.Forwarder != "owner@contoso.example" {
		t.Fatalf("verdict %+v", v)
	}
	if sa := v.SenderAuth; sa.Source != "arc" || sa.DMARC == nil || sa.DMARC.Domain != "shop.example" {
		t.Errorf("sender auth %+v", sa)
	}
	// Another mailbox of the same organization forwarding: not the owner's.
	other := mailwire.Intake{AuthservID: "mx.intake.example", Forwarders: []string{"boss@contoso.example"}}
	if v := mailwire.CheckIntake([]byte(microsoftForwarded), other); v.Verified {
		t.Errorf("another mailbox: %+v", v)
	}
	// Microsoft's seal alone, for a domain entry, does pass: the owner said every microsoft.com seal is theirs.
	dom := mailwire.Intake{AuthservID: "mx.intake.example", Forwarders: []string{"microsoft.com"}}
	if v := mailwire.CheckIntake([]byte(microsoftForwarded), dom); !v.Verified || v.Via != "arc" {
		t.Errorf("domain entry: %+v", v)
	}
}

// TestIntakeEnvelopeUpstreamSeal: the owner's forwarder proves the forward by its envelope but seals nothing, so the
// newest set below the receiver's results is an upstream sender's, here one claiming a bank's DMARC pass for a
// spoofed From. Its results are never reported as the forwarder's.
func TestIntakeEnvelopeUpstreamSeal(t *testing.T) {
	h := "Authentication-Results: mx.intake.example; arc=pass (i=1);\r\n" +
		"\tspf=pass smtp.mailfrom=owner+fwd=x@example.org\r\n" +
		"ARC-Seal: i=1; a=rsa-sha256; cv=none; d=evil.example; s=arc; b=x\r\n" +
		"ARC-Authentication-Results: i=1; mx.google.com; dkim=pass header.d=bank.example; spf=pass smtp.mailfrom=bank.example; dmarc=pass header.from=bank.example\r\n" +
		"From: Bank <alerts@bank.example>\r\n\r\n"
	in := mailwire.Intake{AuthservID: "mx.intake.example", Forwarders: []string{"owner@example.org"}, Sealers: []string{"google.com"}}
	v := mailwire.CheckIntake([]byte(h), in)
	if !v.Verified || v.Via != "envelope" || v.SenderAuth.Source != "unknown" {
		t.Fatalf("verdict %+v", v)
	}
	// An spf result for smtp.helo before the one for smtp.mailfrom doesn't hide the envelope.
	h2 := strings.Replace(h, "\tspf=pass smtp.mailfrom", "\tspf=none smtp.helo=relay.example.org; spf=pass smtp.mailfrom", 1)
	if v := mailwire.CheckIntake([]byte(h2), in); !v.Verified {
		t.Errorf("helo result first: %+v", v)
	}
}

func TestParseIntakeEntries(t *testing.T) {
	in, _ := mailwire.ParseIntake(map[string]string{"trusted_authserv_id": "mx", "forwarders": "*.com, *, Owner@Gmail.com, *.example.org",
		"forwarder_sealers": "google.com, x@y.example, *.org"})
	if strings.Join(in.Forwarders, ",") != "owner@gmail.com,*.example.org" || strings.Join(in.Sealers, ",") != "google.com" {
		t.Errorf("entries %q %q", in.Forwarders, in.Sealers)
	}
}

// TestIntakeEnvelopeInjection: the envelope sender is the sender's text, and the receiver writes it into its own
// results twice, in its spf comment and as smtp.mailfrom. A quoted local part whose parenthesis would end that
// comment, a property standing where a result belongs, or a second envelope sender never makes a result of its own:
// the forged subaddress never passes.
func TestIntakeEnvelopeInjection(t *testing.T) {
	const fake = "spf=pass smtp.mailfrom=owner+caf_=intake=gmail.com@gmail.com"
	quoted := `"a)b; ` + fake + `; (c"@attacker.example`
	msgs := map[string]string{
		"comment breakout": "Authentication-Results: mx.google.com;\r\n" +
			"       spf=pass (google.com: domain of " + quoted + " designates 192.0.2.1 as permitted sender) smtp.mailfrom=" + quoted + "\r\n",
		"unquoted envelope": "Authentication-Results: mx.google.com;\r\n" +
			"       spf=pass (google.com: domain of x designates 192.0.2.1 as permitted sender) smtp.mailfrom=a; " + fake + "; b@attacker.example\r\n",
		"two envelopes":                   "Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=x@attacker.example; " + fake + "\r\n",
		"two envelopes, the forged first": "Authentication-Results: mx.google.com; " + fake + "; spf=fail smtp.mailfrom=x@attacker.example\r\n",
	}
	for name, h := range msgs {
		if v := mailwire.CheckIntake([]byte(h+"From: x@attacker.example\r\n\r\n"), gmailIntake); v.Verified {
			t.Errorf("%s: verified %+v", name, v)
		}
	}
	// The same envelope in two results (one server's spf check recorded by two of its filters) is one envelope.
	twice := strings.Replace(gmailForwarded, "       dmarc=pass (p=NONE",
		"       spf=pass smtp.mailfrom=owner+caf_=intake=gmail.com@gmail.com;\r\n       dmarc=pass (p=NONE", 1)
	if v := mailwire.CheckIntake([]byte(twice), gmailIntake); !v.Verified || v.Via != "envelope" {
		t.Errorf("one envelope twice: %+v", v)
	}
}
