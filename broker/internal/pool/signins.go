package pool

import (
	"errors"
	"math"
	"slices"
	"strings"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	embedded "viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// SignIns describes the enrolled product's authorizations, without opening any app secret.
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
			if (m.ID == "mattermost" || m.ID == "gitlab") && v.ID == "token" && v.Kind == manifest.AuthBearer {
				row := &brokerv1.SignInOffer{Connector: m.ID, Major: uint32(version.Major), Authorization: v.ID, Method: "sealed", Reason: "staging_unsupported"}
				if known && state.StagedInputAuthorization(m, v.ID) {
					row.Reason = "destination_not_admitted"
					for _, rule := range list.SignInServers {
						if rule.Service == m.ID && (rule.Mode == brokerlocal.SignInPublic || slices.ContainsFunc(rule.Servers, func(origin string) bool {
							return strings.HasPrefix(origin, "https://") && strings.HasSuffix(origin, ":443")
						})) {
							row.Reason = ""
						}
					}
				}
				out.Offers = append(out.Offers, row)
				continue
			}
			if m.ID == "mail" && v.ID == "password" && v.Kind == manifest.AuthPassword {
				row := &brokerv1.SignInOffer{Connector: m.ID, Major: uint32(version.Major), Authorization: v.ID, Method: "sealed", Reason: "staging_unsupported"}
				if known && state.StagedInputAuthorization(m, v.ID) {
					row.Reason = "destination_not_admitted"
					for _, rule := range list.SignInServers {
						if rule.Service == "mail" && (rule.Mode == brokerlocal.SignInPublic || slices.ContainsFunc(rule.Servers, func(origin string) bool { return strings.HasPrefix(origin, "imap://") })) {
							row.Reason = ""
						}
					}
				}
				hints, err := embedded.MailProviders()
				if err != nil {
					return nil, err
				}
				for _, hint := range hints {
					row.MailProviders = append(row.MailProviders, &brokerv1.MailProviderDefaults{Id: hint.ID, Domains: hint.Domains, Config: hint.Config, Source: hint.Source, PasswordHelpUrl: hint.PasswordHelpURL, AppPassword: hint.AppPassword, PasswordUnavailable: hint.PasswordUnavailable, SetupHelpUrl: hint.SetupHelpURL, ImapMustBeEnabled: hint.IMAPMustBeEnabled})
				}
				out.Offers = append(out.Offers, row)
				continue
			}
			if m.ID == "telegram" && v.ID == "bot_token" && v.Kind == manifest.AuthPath {
				row := &brokerv1.SignInOffer{Connector: m.ID, Major: uint32(version.Major), Authorization: v.ID, Method: "sealed", Reason: "staging_unsupported"}
				if known && state.StagedInputAuthorization(m, v.ID) {
					row.Reason = ""
				}
				out.Offers = append(out.Offers, row)
				continue
			}
			if v.Kind != manifest.AuthOAuth2 || v.OAuth == nil {
				continue
			}
			fence, fenceErr := signInFence(m, v.OAuth.TokenURL)
			needsServers := fenceErr == nil && app.ClientID != "" && state.CheckServers(manifest.Manifest{}, brokerlocal.ConnectionRecord{Fence: fence}, app.meta()) != nil
			row := &brokerv1.SignInOffer{Connector: m.ID, Major: uint32(version.Major), Authorization: v.ID, Method: "oauth2", Reason: "no_oauth_app"}
			usable := known && fenceErr == nil && app.ClientID != "" && manifest.TokenURLListed(m, v.OAuth.TokenURL) && manifest.OAuthInFence(v.OAuth, fence)
			if m.RateShare != nil && m.RateShare.By == manifest.RateShareApp {
				usable = false
			}
			if usable && needsServers {
				row.Reason = "app_needs_servers"
			} else if usable {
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

// Only the app's complete OAuth fence matters here; unrelated required API settings aren't known before a connection exists.
func signInFence(m manifest.Manifest, tokenURL string) (map[string][]brokerlocal.FenceEntry, error) {
	app := manifest.Manifest{Fence: map[string][]string{brokerlocal.SlotOAuth: m.Fence[brokerlocal.SlotOAuth]}}
	target, err := netguard.ParseURL(tokenURL)
	if err != nil {
		return nil, err
	}
	config := map[string]string{}
	for _, field := range m.Config {
		if slices.ContainsFunc(app.Fence[brokerlocal.SlotOAuth], func(t string) bool { return strings.Contains(t, "{config."+field.Name+"}") }) {
			app.Config = append(app.Config, field)
			if _, exists := manifest.ConfigValue(m, nil, field.Name); !exists && slices.Contains(field.WellKnown, target.Host) {
				config[field.Name] = target.Host
			}
		}
	}
	return manifest.ResolveFence(app, config)
}
