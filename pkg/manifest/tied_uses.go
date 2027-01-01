package manifest

import (
	"fmt"

	"viakelso.com/kelso/pkg/brokerlocal"
)

// UseHistory is the one use that a manifest can tie to an app so far: a long read (39).
const UseHistory = brokerlocal.UseHistory

// What a tied use asks of an app that an organisation made for itself.
const (
	OwnAppFree   = "free"   // the service leaves the use to the organisation's own work through it
	OwnAppStated = "stated" // an owner has to state first that the app is their own
)

// AppPermission is the rule for an outside product, through its own app or a customer's.
const AppPermission = "permission"

// TiedUse is a use that the service ties to the app that made the credential (40 Permitted use): through a shared app, and for
// an outside product through whatever app, it needs a permission.
type TiedUse struct {
	Use        string `json:"use"`
	OwnApp     string `json:"own_app"`
	ProductApp string `json:"product_app"`
}

// TiedHistory is OwnApp if op is a long read that the service ties to the app, else "".
func (m *Manifest) TiedHistory(op Op) string {
	for _, t := range m.TiedUses {
		if op.LongRead && t.Use == UseHistory {
			return t.OwnApp
		}
	}
	return ""
}

func (l *linter) tiedUses() {
	seen := map[string]bool{}
	for i, t := range l.m.TiedUses {
		at := fmt.Sprintf("tied_uses[%d]", i)
		if t.Use != UseHistory || seen[t.Use] {
			l.add(at+".use", "tied_use", "%q: a use is %q, and stands here once", t.Use, UseHistory)
		}
		seen[t.Use] = true
		if t.OwnApp != OwnAppFree && t.OwnApp != OwnAppStated {
			l.add(at+".own_app", "tied_use", "%q: an own app is %q or %q", t.OwnApp, OwnAppFree, OwnAppStated)
		}
		if t.ProductApp != AppPermission {
			l.add(at+".product_app", "tied_use", "%q: a product needs %q through its own app or a customer's", t.ProductApp, AppPermission)
		}
	}
}
