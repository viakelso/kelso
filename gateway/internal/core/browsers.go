package core

// ConnectorBrowser is the connector of browser profiles (38 A profile is a connection). It has no manifest, so a profile
// has no operations in the catalog.
const ConnectorBrowser = "browser"

// OpBrowserOpenName is the operation that opens a browser session, as approvals name it.
const OpBrowserOpenName = "kelso.browser.open@1"

// OpBrowserOpen is that operation. It is explicit and high-risk: whoever opens a profile may do everything its signed-in
// accounts can do, so an allowed category never opens one. Only everything being allowed does.
func OpBrowserOpen() OpRef {
	return OpRef{ID: "kelso.browser.open", Version: 1, Kind: "write", Risk: 4, Effects: []string{"security"}, Wire: "multi", Explicit: true}
}
