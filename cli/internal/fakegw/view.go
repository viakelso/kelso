package fakegw

import "viakelso.com/kelso/sdk/go/view"

// View decodes the Kelso-View header the request carried (24 The view): view.ErrNoView when it carried none.
// The fake applies no view; tests read what the CLI sent.
func (r Request) View() (view.View, error) {
	return view.FromHeader(r.Header.Values(view.Header))
}
