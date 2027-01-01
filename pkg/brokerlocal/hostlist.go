package brokerlocal

import (
	"cmp"
	"crypto/sha256"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// HostListID is the change-log id of a change to the host's list (kind "settings", local operator only): prev_digest and
// new_digest are SHA-256 of the encoded lists.
const HostListID = "host-list"

// HostList says whether the broker serves other people's workspaces, and which apps belong to one product (40 The host's list).
// Only the operator of the broker's host sets it.
type HostList struct {
	V        uint      `cbor:"v"`
	Hosted   bool      `cbor:"hosted,omitempty"`
	Products []Product `cbor:"products"`
	// OwnApps opens uses that a service ties to the app to the organisations' own work through their own apps. Without an entry
	// they are closed on a hosted install; where somebody runs kelso for themself nothing asks for one.
	OwnApps       []OwnAppUse     `cbor:"own_apps,omitempty"`
	SignInServers []SignInServers `cbor:"sign_in_servers,omitempty"`
}

// UseHistory is the use that a manifest can tie to an app and that OwnApps can open: a long read.
const UseHistory = "history"

// OwnAppUse is one opened use at one service.
type OwnAppUse struct {
	Service string `cbor:"service"`  // the connector's id
	Use     string `cbor:"use"`      // UseHistory
	RestsOn string `cbor:"rests_on"` // what whoever opened it goes by
}

// Product is one outside product and its apps in kelso, which nothing else ties together: an equal name or client id
// doesn't.
type Product struct {
	ID          string   `cbor:"id"`             // consents name it, so it stays
	Name        string   `cbor:"name,omitempty"` // display only
	ManagingApp string   `cbor:"managing_app,omitempty"`
	Apps        []string `cbor:"apps,omitempty"` // registered in workspaces that it doesn't manage
}

// Bounds of a host's list.
const (
	MaxProducts    = 256
	MaxProductApps = 256
	MaxOwnApps     = 64
	maxRestsOn     = 500
)

var (
	productID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	appID     = regexp.MustCompile(`^app_[0-9A-Za-z]{1,60}$`)
	serviceID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
)

// ValidateHostList checks a list: its version and bounds, the ids, and that no product and no app stands in it twice.
func ValidateHostList(l HostList) error {
	if l.V != Version {
		return invalid("v", "must be %d", Version)
	}
	if len(l.Products) > MaxProducts {
		return invalid("products", "at most %d", MaxProducts)
	}
	products, apps := map[string]bool{}, map[string]bool{}
	for _, p := range l.Products {
		if !productID.MatchString(p.ID) {
			return invalid("products", "an id is 1 to 63 of a-z, 0-9 and -, and doesn't begin with -")
		}
		if products[p.ID] {
			return invalid("products", "%s stands in the list twice", p.ID)
		}
		products[p.ID] = true
		if len(p.Name) > 100 || !utf8.ValidString(p.Name) || strings.ContainsFunc(p.Name, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return invalid("products", "%s: a name is at most 100 bytes of printable text", p.ID)
		}
		if len(p.Apps) > MaxProductApps {
			return invalid("products", "%s: at most %d apps", p.ID, MaxProductApps)
		}
		all := slices.Clone(p.Apps)
		if p.ManagingApp != "" {
			all = append(all, p.ManagingApp)
		}
		for _, a := range all {
			if !appID.MatchString(a) {
				return invalid("products", "%s: an app is named by its id, app_…", p.ID)
			}
			if apps[a] {
				return invalid("products", "%s stands in the list twice", a)
			}
			apps[a] = true
		}
	}
	if err := validateOwnApps(l.OwnApps); err != nil {
		return err
	}
	return validateSignInServers(l.SignInServers)
}

func validateOwnApps(opened []OwnAppUse) error {
	if len(opened) > MaxOwnApps {
		return invalid("own_apps", "at most %d", MaxOwnApps)
	}
	seen := map[[2]string]bool{}
	for _, o := range opened {
		if !serviceID.MatchString(o.Service) {
			return invalid("own_apps", "a service is named by its connector, such as slack")
		}
		if o.Use != UseHistory {
			return invalid("own_apps", "%s: the use is %q", o.Service, UseHistory)
		}
		if strings.TrimSpace(o.RestsOn) == "" || len(o.RestsOn) > maxRestsOn || !utf8.ValidString(o.RestsOn) ||
			strings.ContainsFunc(o.RestsOn, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return invalid("own_apps", "%s: rests_on says what opening it goes by, in at most %d bytes of printable text", o.Service, maxRestsOn)
		}
		if seen[[2]string{o.Service, o.Use}] {
			return invalid("own_apps", "%s stands in the list twice", o.Service)
		}
		seen[[2]string{o.Service, o.Use}] = true
	}
	return nil
}

// OpensOwnApps reports whether the list opens use at a service to the organisations' own apps.
func (l HostList) OpensOwnApps(service, use string) bool {
	return slices.ContainsFunc(l.OwnApps, func(o OwnAppUse) bool { return o.Service == service && o.Use == use })
}

// MarshalHostList validates a list and encodes it, its entries in order.
func MarshalHostList(l HostList) ([]byte, error) {
	if err := ValidateHostList(l); err != nil {
		return nil, err
	}
	out := HostList{V: l.V, Hosted: l.Hosted, Products: make([]Product, 0, len(l.Products))}
	for _, p := range l.Products {
		p.Apps = slices.Sorted(slices.Values(p.Apps))
		out.Products = append(out.Products, p)
	}
	slices.SortFunc(out.Products, func(a, b Product) int {
		if a.ID < b.ID {
			return -1
		}
		return 1
	})
	out.OwnApps = slices.SortedFunc(slices.Values(l.OwnApps), func(a, b OwnAppUse) int {
		return cmp.Or(strings.Compare(a.Service, b.Service), strings.Compare(a.Use, b.Use))
	})
	out.SignInServers = slices.Clone(l.SignInServers)
	for i := range out.SignInServers {
		out.SignInServers[i].Servers = slices.Sorted(slices.Values(out.SignInServers[i].Servers))
	}
	slices.SortFunc(out.SignInServers, func(a, b SignInServers) int { return strings.Compare(a.Service, b.Service) })
	b, err := Marshal(out)
	if len(b) > MaxHostListBytes {
		return nil, invalid("host-list", "larger than %d bytes", MaxHostListBytes)
	}
	return b, err
}

// HostListDigest is the SHA-256 of the encoded list, as the change log names it.
func HostListDigest(l HostList) ([]byte, error) {
	l.V = Version
	b, err := MarshalHostList(l)
	if err != nil {
		return nil, err
	}
	d := sha256.Sum256(b)
	return d[:], nil
}

// DecodeHostList decodes a list strictly and validates it.
func DecodeHostList(b []byte) (HostList, error) {
	var l HostList
	if err := decodeStrictLimit(b, &l, MaxHostListBytes); err != nil {
		return HostList{}, err
	}
	return l, ValidateHostList(l)
}

// ProductOf returns the product that an app registered in a workspace belongs to, "" for none.
func (l HostList) ProductOf(app string) string {
	for _, p := range l.Products {
		if slices.Contains(p.Apps, app) {
			return p.ID
		}
	}
	return ""
}

// AppsOf returns the apps registered in workspaces that belong to a product, none for one that isn't in the list.
func (l HostList) AppsOf(product string) []string {
	for _, p := range l.Products {
		if p.ID == product {
			return slices.Clone(p.Apps)
		}
	}
	return nil
}

// ProductManagedBy returns the product of a managing app, "" for none.
func (l HostList) ProductManagedBy(app string) string {
	for _, p := range l.Products {
		if app != "" && p.ManagingApp == app {
			return p.ID
		}
	}
	return ""
}
