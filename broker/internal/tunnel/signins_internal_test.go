package tunnel

import (
	"testing"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// Host app changes must trigger the ordinary health-driven state report even in an empty store.
func TestSignInOffersAffectTheReportedCredentialDigest(t *testing.T) {
	unknown := credentialsDigest(nil, &brokerv1.ConsentReport{Number: 1})
	empty := &brokerv1.ConsentReport{Number: 2, SignIns: &brokerv1.SignInOffers{}}
	if credentialsDigest(nil, empty) == unknown {
		t.Fatal("known empty offers were indistinguishable from unknown")
	}
	offered := &brokerv1.ConsentReport{Number: 3, SignIns: &brokerv1.SignInOffers{Offers: []*brokerv1.SignInOffer{{Connector: "github", Major: 1, Authorization: "oauth", App: "shared"}}}}
	before := credentialsDigest(nil, offered)
	offered.Number++
	if credentialsDigest(nil, offered) != before {
		t.Fatal("report sequence alone changed the content digest")
	}
	offered.SignIns.Offers[0].App = ""
	offered.SignIns.Offers[0].Reason = "no_oauth_app"
	if credentialsDigest(nil, offered) == before {
		t.Fatal("app withdrawal did not change the report digest")
	}
	before = credentialsDigest(nil, offered)
	offered.SignIns.NewAccounts = "read_only"
	if credentialsDigest(nil, offered) == before {
		t.Fatal("a change of what new accounts may do isn't reported")
	}
}
