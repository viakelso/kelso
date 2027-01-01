package tokens_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

func (e *env) familyOf(id core.FamilyID) (f store.TokenFamily) {
	e.t.Helper()
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) (err error) {
		f, err = q.GetTokenFamily(e.ctx, string(e.wsp), string(id))
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return f
}

// An access ends when nobody used it for 30 days and its lag, or at the end chosen for it, whichever comes first, and not
// before. Every request then says why, before the background work marks it and after. What was revoked is only revoked.
func TestWhenAndWhyAnAccessEnds(t *testing.T) {
	for _, c := range []struct {
		name   string
		used   time.Duration // before now
		chosen time.Duration // from now, 0: none
		want   problem.Code
	}{
		{"used within the limit and the lag", 31*day - time.Hour, 0, ""},
		{"not used for longer", 31*day + time.Hour, 0, problem.AuthorizationInactive},
		{"used, and past its chosen end", 0, -time.Hour, problem.AuthorizationExpired},
		{"used, and before its chosen end", 0, time.Hour, ""},
		{"not used, long before its chosen end", 32 * day, 90 * day, problem.AuthorizationInactive},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := setup(t)
			dev, dk, p := e.device(allScope)
			a, ak := e.agent(p, "lent")
			lent := e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read"})
			e.usedBefore(p.Family, c.used, daySec)
			if c.chosen != 0 {
				storetest.EndFamilyAt(t, e.db, string(p.Family), c.chosen)
			}
			check := func(when string) {
				t.Helper()
				for who, x := range map[string]struct {
					tok string
					k   *tokenstest.Key
				}{"the access": {dev.AccessToken, dk}, "the agent it lent": {lent.AccessToken, ak}} {
					if _, err := e.verify(x.tok, x.k, "/v1"); code(err) != c.want {
						t.Errorf("%s, %s: %v, want %q", when, who, err, c.want)
					}
				}
			}
			check("before the background work")
			if _, err := e.svc.SweepSignedOut(e.ctx, e.wsp); err != nil {
				t.Fatal(err)
			}
			check("after it")
			f := e.familyOf(p.Family)
			if c.want == "" {
				if f.RevokedAt != nil {
					t.Errorf("revoked: %v", *f.RevokedReason)
				}
				return
			}
			if f.RevokedAt == nil || *f.RevokedReason != string(c.want) {
				t.Errorf("the entry says %v", f.RevokedReason)
			}
			if _, err := e.refreshAt(dk, dev.RefreshToken); oauthCode(err) != "invalid_grant" || !strings.Contains(err.Error(), "again") {
				t.Errorf("a renewal: %v", err)
			}
			e.noLeaks()
		})
	}

	e := setup(t)
	dev, dk, p := e.device(allScope)
	if err := e.svc.RevokeFamily(e.ctx, e.wsp, p.Family, "signed out"); err != nil {
		t.Fatal(err)
	}
	e.pass(40 * day)
	if _, err := e.svc.SweepSignedOut(e.ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(dev.AccessToken, dk, "/v1"); code(err) != problem.Unauthenticated {
		t.Errorf("a revoked access: %v", err)
	}
	if r := *e.familyOf(p.Family).RevokedReason; r != "signed out" {
		t.Errorf("the entry of a revoked access says %q", r)
	}
}

// Why an access ended is told only to who holds its key: to anyone else a stolen token says nothing about it.
func TestOnlyTheHolderLearnsWhy(t *testing.T) {
	e := setup(t)
	dev, _, p := e.device(allScope)
	e.usedBefore(p.Family, 40*day, daySec)
	thief := tokenstest.NewES256()
	if _, err := e.verify(dev.AccessToken, thief, "/v1"); code(err) == problem.AuthorizationInactive || err == nil {
		t.Errorf("a request with another key: %v", err)
	}
	bearer, _, bp := e.device(allScope)
	storetest.Unbind(t, e.db, string(bp.Family))
	e.usedBefore(bp.Family, 40*day, daySec)
	for name, token := range map[string]string{"with another key": dev.RefreshToken, "of a token that no key binds": bearer.RefreshToken} {
		_, err := e.refreshAt(thief, token)
		var oe *core.OAuthError
		if !errors.As(err, &oe) || oe.Problem != "" || strings.Contains(oe.Description, "ended") {
			t.Errorf("a renewal %s: %+v", name, oe)
		}
	}
}

// A refresh token lives as long as its access, however long nobody renewed it: an access that is in use would else end with
// its token. Without a key binding it ends 24 hours after its issue, whatever the access says.
func TestARefreshTokenLivesAsLongAsItsAccess(t *testing.T) {
	e := setup(t)
	dev, dk, p := e.device(allScope)
	bearer, bk, bp := e.device(allScope)
	storetest.Unbind(t, e.db, string(bp.Family))
	e.pass(25 * time.Hour)
	if _, err := e.refreshAt(bk, bearer.RefreshToken); oauthCode(err) != "invalid_grant" {
		t.Errorf("a bearer token after 25 hours: %v", err)
	}
	for range 60 {
		e.usedBefore(p.Family, 0, daySec)
		e.pass(7 * day)
	}
	if _, err := e.refreshAt(dk, dev.RefreshToken); err != nil {
		t.Errorf("a device's token after more than a year of use: %v", err)
	}
}

// Of a use and the end at the same moment one comes first. A use that is recorded first keeps the access; the background
// work, which has read it as ended, judges it again.
func TestAUseBeforeTheEndIsCommitted(t *testing.T) {
	e := setup(t)
	dev, dk, p := e.device(allScope)
	e.usedBefore(p.Family, 40*day, daySec)
	release, waited := storetest.HoldFamilyUsed(t, e.db, string(p.Family))
	done := make(chan error, 1)
	go func() { _, err := e.svc.SweepSignedOut(e.ctx, e.wsp); done <- err }()
	waited()
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := e.verify(dev.AccessToken, dk, "/v1"); err != nil {
		t.Errorf("ended after it was used: %v", err)
	}
	if d := e.familyOf(p.Family); d.RevokedAt != nil {
		t.Errorf("revoked: %v", *d.RevokedReason)
	}
}

// A top-level session has an end of its own: it isn't an access, and the clock marks none.
func TestTheClockLeavesTopSessionsAlone(t *testing.T) {
	e := setup(t)
	k := tokenstest.NewES256()
	e.signedIn(e.owner, k)
	top := e.topToken(k)
	p := e.mustVerify(top.AccessToken, k)
	storetest.EndFamilyAt(t, e.db, string(p.Family), -time.Second)
	if _, err := e.svc.SweepSignedOut(e.ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	if f := e.familyOf(p.Family); f.RevokedAt != nil {
		t.Errorf("marked: %v", *f.RevokedReason)
	}
	if _, err := e.verify(top.AccessToken, k, "/v1"); code(err) != problem.Unauthenticated {
		t.Errorf("after its end: %v", err)
	}
}

// The chosen end is a time of the database's clock, for the check, the renewal, the exchange and what a token gets of it. A
// gateway whose own clock is past it, as this one is by a century, neither refuses the access nor issues a token beyond it.
func TestTheChosenEndIsJudgedByOneClock(t *testing.T) {
	e := setup(t)
	dev, dk, p := e.device(allScope)
	a, ak := e.agent(p, "lent")
	storetest.EndFamilyAt(t, e.db, string(p.Family), time.Minute)
	if _, err := e.verify(dev.AccessToken, dk, "/v1"); err != nil {
		t.Errorf("a request: %v", err)
	}
	short := func(what string, res core.TokenResult, err error) {
		t.Helper()
		if err != nil {
			t.Errorf("%s: %v", what, err)
		} else if res.ExpiresIn <= 0 || res.ExpiresIn > 60 {
			t.Errorf("%s: a token for %d s, a minute before the end", what, res.ExpiresIn)
		}
	}
	next, err := e.refreshAt(dk, dev.RefreshToken)
	short("a renewal", next, err)
	lent := e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read"})
	short("a token lent to an agent", lent, nil)

	storetest.EndFamilyAt(t, e.db, string(p.Family), 2*time.Hour)
	limited := e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read", constraints: `{"ttl":"1h"}`})
	req := e.tokenReq(nil, core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: dev.AccessToken,
		SubjectTokenType: tokens.TokenTypeAccess, Resource: issuer + "/mcp", ClientID: "kelso-cli", KelsoConstraints: `{"ttl":"1h"}`})
	req.DPoP = e.proof(dk, req.Method, req.URL, tokenstest.ProofOpts{AccessToken: dev.AccessToken})
	other, err := e.svc.Token(e.ctx, e.wsp, req)
	if err != nil {
		t.Fatalf("an hour chosen for another resource: %v", err)
	}
	q, err := e.verify(other.AccessToken, dk, "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	for what, fam := range map[string]core.FamilyID{"an agent": e.mustVerify(limited.AccessToken, ak).Family, "another resource": q.Family} {
		if left := time.Until(*e.familyOf(fam).NotAfter); left < 59*time.Minute || left > time.Hour {
			t.Errorf("an hour chosen for %s ends in %v", what, left)
		}
	}

	storetest.EndFamilyAt(t, e.db, string(p.Family), -time.Second)
	if _, err := e.refreshAt(dk, next.RefreshToken); oauthCode(err) != "invalid_grant" {
		t.Errorf("a renewal past the end: %v", err)
	}
}

type login struct{ device, family string }

// overdue makes two accesses whose end has passed, in the order of their ids, and two devices to sign out, in the order of theirs.
func (e *env) overdue() (ended, lapsed []login) {
	e.t.Helper()
	for range 2 {
		_, _, p := e.device(allScope)
		ended = append(ended, login{string(p.ID), string(p.Family)})
	}
	e.pass(40 * day)
	for range 2 {
		_, _, p := e.device(allScope)
		if err := e.svc.RevokeFamily(e.ctx, e.wsp, p.Family, "test"); err != nil {
			e.t.Fatal(err)
		}
		lapsed = append(lapsed, login{string(p.ID), string(p.Family)})
	}
	slices.SortFunc(ended, func(a, b login) int { return strings.Compare(a.family, b.family) })
	slices.SortFunc(lapsed, func(a, b login) int { return strings.Compare(a.device, b.device) })
	return ended, lapsed
}

// One access that can't be ended, or one device that can't be signed out, keeps none that comes after it.
func TestWhatCantBeEndedKeepsNoOther(t *testing.T) {
	e := setup(t)
	ended, lapsed := e.overdue()
	var out []string
	e.audit.Fail = func(x core.AuditEntry) error {
		if f, ok := x.Fields["families"].([]string); ok && slices.Contains(f, ended[0].family) || x.Fields["principal"] == lapsed[0].device {
			return errors.New("no entry")
		}
		if x.Event == "device.signed_out" {
			out = append(out, x.Fields["principal"].(string))
		}
		return nil
	}
	if _, err := e.svc.SweepSignedOut(e.ctx, e.wsp); err == nil {
		t.Error("nobody is told of what failed")
	}
	if e.familyOf(core.FamilyID(ended[0].family)).RevokedAt != nil || e.familyOf(core.FamilyID(ended[1].family)).RevokedAt == nil {
		t.Error("the access after the one that can't be ended didn't end")
	}
	if slices.Contains(out, lapsed[0].device) || !slices.Contains(out, lapsed[1].device) {
		t.Errorf("signed out %v, want %s too", out, lapsed[1].device)
	}
}

// An access that somebody else has locked is passed over soon, and so is its device, which waits for it. The others end meanwhile, and
// these two in the next round after the lock is gone.
func TestWhatIsLockedKeepsNoOther(t *testing.T) {
	e := setup(t)
	ended, lapsed := e.overdue()
	release := storetest.HoldRows(t, e.db, "token_families", ended[0].family)
	sweep := func() error {
		ctx, cancel := context.WithTimeout(e.ctx, 12*time.Second)
		defer cancel()
		_, err := e.svc.SweepSignedOut(ctx, e.wsp)
		return err
	}
	out := func(device string) bool {
		return slices.ContainsFunc(e.audit.Entries(), func(x core.AuditEntry) bool {
			return x.Event == "device.signed_out" && x.Fields["principal"] == device
		})
	}
	err := sweep()
	if err == nil || !strings.Contains(err.Error(), ended[0].family) || !strings.Contains(err.Error(), ended[0].device) ||
		strings.Contains(err.Error(), ended[1].family) || strings.Contains(err.Error(), ended[1].device) {
		t.Errorf("%v, want the locked one and its device named", err)
	}
	if e.familyOf(core.FamilyID(ended[0].family)).RevokedAt != nil || e.familyOf(core.FamilyID(ended[1].family)).RevokedAt == nil {
		t.Error("the access after the locked one didn't end")
	}
	if out(ended[0].device) || !out(ended[1].device) || !out(lapsed[0].device) || !out(lapsed[1].device) {
		t.Error("the devices beside the locked one's weren't signed out")
	}
	release()
	if err := sweep(); err != nil {
		t.Error(err)
	}
	if e.familyOf(core.FamilyID(ended[0].family)).RevokedAt == nil || !out(ended[0].device) {
		t.Error("they didn't end after the lock was gone")
	}
}
