// Package broker is the root of the kelso-broker module. It is a placeholder in Block 0: the
// blank imports pin the contracts the broker builds on, so the dependency allow-list check (broker/ALLOWED_DEPS,
// `make check`) covers them from the start. Remove them as real code imports these packages.
package broker

import (
	_ "viakelso.com/kelso/api/gen/kelso/broker/v1/brokerv1connect"
	_ "viakelso.com/kelso/api/manifests"
	_ "viakelso.com/kelso/pkg/brokerlocal"
	_ "viakelso.com/kelso/pkg/grant"
	_ "viakelso.com/kelso/pkg/hpke"
	_ "viakelso.com/kelso/pkg/keywrap"
	_ "viakelso.com/kelso/pkg/manifest"
	_ "viakelso.com/kelso/pkg/sas"
)
