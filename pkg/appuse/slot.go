package appuse

import (
	"slices"
	"strconv"
)

// Slot is what a broker knows of one slot's credential: whose app made it, for whom people agreed to it, and who withdrew.
// The broker decides by it and reports it, so that the gateway decides the same about what came by the credential.
// It names kelso's own apps and no product of the host's list.
type Slot struct {
	Mode     Mode        `json:"mode"`
	Occupied bool        `json:"occupied,omitempty"` // it holds a credential. One without can still say who withdrew
	NoList   bool        `json:"no_list,omitempty"`  // the host's list couldn't be read, so nobody knows whose an app is
	Pasted   bool        `json:"pasted,omitempty"`   // as in Credential
	Caller   Caller      `json:"caller"`
	Scopes   []string    `json:"scopes"` // as in Credential
	Entries  []SlotEntry `json:"entries"`
	// App is whose app made the credential. "", and any other value, isn't known.
	App Whose `json:"app,omitempty"`
	// OwnHistories: the host opened histories to the organisations' own apps at this service (Host.OwnHistories).
	OwnHistories bool `json:"own_histories,omitempty"`
}

// Whose is whose an app is.
type Whose string

// Values of Whose.
const (
	OwnApp    Whose = "own"     // the workspace's
	SharedApp Whose = "shared"  // the host's, for several workspaces
	SoleApp   Whose = "product" // that of the managed workspace's one consumer
	OtherApp  Whose = "other"   // another product's
)

// Caller is how a slot tells who uses it.
type Caller string

// Callers. Any other value counts as CallerUnknown.
const (
	CallerNamed   Caller = "named"   // a grant or a source names them
	CallerSole    Caller = "sole"    // a managed workspace has one consumer, its product, whoever is named
	CallerUnknown Caller = "unknown" // and here the host's list doesn't name that product
)

// SlotEntry is one Entry of a slot.
type SlotEntry struct {
	Workspace bool     `json:"workspace,omitempty"` // the workspace's. Otherwise a product's:
	Sole      bool     `json:"sole,omitempty"`      // that of the workspace's one consumer
	Apps      []string `json:"apps,omitempty"`      // the product's apps in the workspace, none when the host's list names none
	Scopes    []string `json:"scopes"`
	Withdrawn bool     `json:"withdrawn,omitempty"`
	Earlier   bool     `json:"earlier,omitempty"`
}

// Decide says whether whoever signed names (grant.Action.Consumer, "" when it isn't known) may use the slot for use.
func (s Slot) Decide(signed string, use Use) Reason {
	c, who := s.credential(signed)
	const service = "s" // a slot is of one service, so any name does
	c.App = App{Service: service, Client: "c"}
	host := Host{Read: !s.NoList}
	if s.OwnHistories {
		host.OwnHistories = []string{service}
	}
	switch s.App {
	case OwnApp:
	case SharedApp:
		host.Apps = []HostApp{{App: c.App}}
	case SoleApp:
		host.Apps = []HostApp{{App: c.App, Product: "sole"}}
	case OtherApp:
		host.Apps = []HostApp{{App: c.App, Product: "other"}}
	default:
		c.App.Client = ""
	}
	return Decide(c, who, use, host, s.Mode)
}

// Kept says whether whoever signed names may still have what came by the slot while it was permitted (Use.Made).
func (s Slot) Kept(signed string) Reason {
	c, who := s.credential(signed)
	if who == (Consumer{Kind: Product}) && !s.NoList {
		// The list no longer says whose this app is, or whose an entry is. They may be the same, so a withdrawal counts first.
		for i, e := range s.Entries {
			if !e.Workspace && !e.Sole && len(e.Apps) == 0 && (who.ID == "" || e.Withdrawn) {
				who.ID = strconv.Itoa(i)
			}
		}
	}
	return Decide(c, who, Use{Made: true}, Host{Read: !s.NoList}, s.Mode)
}

// credential is what the slot says, and who signed names there.
func (s Slot) credential(signed string) (Credential, Consumer) {
	c := Credential{Scopes: s.Scopes, Pasted: s.Pasted}
	who := Consumer{}
	switch {
	case s.Caller == CallerSole:
		who = Consumer{Kind: Product, ID: "sole"}
	case s.Caller != CallerNamed || signed == "":
	case signed == Kelso || signed == Programs:
		who = Consumer{Kind: signed}
	default:
		who = Consumer{Kind: Product}
	}
	for i, e := range s.Entries {
		of := Consumer{Kind: Workspace}
		if !e.Workspace {
			of = Consumer{Kind: Product, ID: strconv.Itoa(i)}
			if e.Sole {
				of.ID = "sole"
			}
			if who == (Consumer{Kind: Product}) && slices.Contains(e.Apps, signed) {
				who = of
			}
		}
		c.Entries = append(c.Entries, Entry{Consumer: of, Scopes: e.Scopes, Withdrawn: e.Withdrawn, Earlier: e.Earlier})
	}
	return c, who
}
