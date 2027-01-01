package pool

import (
	"errors"
	"math"
	"slices"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// SignIns describes only the enrolled product's OAuth authorizations, without opening any app secret.
func (o AppsOf) SignIns(manifests []manifest.Manifest) (*brokerv1.SignInOffers, error) {
	list, err := o.s.r.HostList()
	if err != nil {
		return nil, err
	}
	all, err := o.s.All()
	if err != nil {
		return nil, err
	}
	known := o.managingApp != "" && list.ProductManagedBy(o.managingApp) != ""
	out := &brokerv1.SignInOffers{}
	for _, m := range manifests {
		if m.Account == nil {
			continue
		}
		app, err := signInApp(all, m.ID, o.managingApp)
		if err != nil && !errors.Is(err, ErrNoApp) {
			return nil, err
		}
		version, err := manifest.ParseSemver(m.Version)
		if err != nil {
			return nil, err
		}
		if version.Major < 0 || uint64(version.Major) > math.MaxUint32 {
			return nil, ErrInvalid
		}
		for _, v := range m.Auth.Variants {
			if v.Kind != manifest.AuthOAuth2 || v.OAuth == nil {
				continue
			}
			row := &brokerv1.SignInOffer{Connector: m.ID, Major: uint32(version.Major), Authorization: v.ID, Reason: "no_oauth_app"}
			target, err := netguard.ParseURL(v.OAuth.TokenURL)
			usable := known && err == nil && app.ClientID != "" && manifest.TokenURLListed(m, v.OAuth.TokenURL) && slices.Contains(app.Servers, "https://"+target.Authority())
			if m.RateShare != nil && m.RateShare.By == manifest.RateShareApp {
				usable = false
			}
			if usable {
				row.Reason, row.App = "", "shared"
				if app.Owner == o.managingApp {
					row.App = "product"
				}
			}
			out.Offers = append(out.Offers, row)
		}
	}
	return out, nil
}
