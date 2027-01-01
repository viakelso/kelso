package brokerlocal

import (
	"strings"
	"testing"
)

// What could tie an app to two products, or name none, is refused.
func TestValidateHostList(t *testing.T) {
	for name, tc := range map[string]struct {
		products []Product
		ok       bool
	}{
		"none":                          {nil, true},
		"two":                           {[]Product{{ID: "a", ManagingApp: "app_1", Apps: []string{"app_2"}}, {ID: "b", Apps: []string{"app_3"}}}, true},
		"a product twice":               {[]Product{{ID: "a"}, {ID: "a"}}, false},
		"an app of two products":        {[]Product{{ID: "a", Apps: []string{"app_1"}}, {ID: "b", Apps: []string{"app_1"}}}, false},
		"a managing app also as an app": {[]Product{{ID: "a", ManagingApp: "app_1"}, {ID: "b", Apps: []string{"app_1"}}}, false},
		"a name that moves the cursor":  {[]Product{{ID: "a", Name: "a\x1b[2J"}}, false},
		"no id":                         {[]Product{{Apps: []string{"app_1"}}}, false},
		"an id with a NUL":              {[]Product{{ID: "a\x00b"}}, false},
		"a client id for an app":        {[]Product{{ID: "a", Apps: []string{"Iv1.abc"}}}, false},
		"kelso as an app":               {[]Product{{ID: "a", Apps: []string{"kelso"}}}, false},
		"an app's id that is too long":  {[]Product{{ID: "a", Apps: []string{"app_" + strings.Repeat("a", 61)}}}, false},
	} {
		if err := ValidateHostList(HostList{V: Version, Products: tc.products}); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Opening a use at a service says what it goes by, and a name that no connector has can't look like one that was opened.
func TestOpenedOwnApps(t *testing.T) {
	good := OwnAppUse{Service: "slack", Use: UseHistory, RestsOn: "their answer of 2027-01-04"}
	for name, tc := range map[string]struct {
		opened []OwnAppUse
		ok     bool
	}{
		"one":              {[]OwnAppUse{good}, true},
		"twice":            {[]OwnAppUse{good, good}, false},
		"another use":      {[]OwnAppUse{{Service: "slack", Use: "search", RestsOn: "x"}}, false},
		"no reason":        {[]OwnAppUse{{Service: "slack", Use: UseHistory, RestsOn: " "}}, false},
		"a reason in two":  {[]OwnAppUse{{Service: "slack", Use: UseHistory, RestsOn: "a\nb"}}, false},
		"the name as read": {[]OwnAppUse{{Service: "Slack", Use: UseHistory, RestsOn: "x"}}, false},
	} {
		if err := ValidateHostList(HostList{V: Version, OwnApps: tc.opened}); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	l := HostList{V: Version, OwnApps: []OwnAppUse{good}}
	if !l.OpensOwnApps("slack", UseHistory) || l.OpensOwnApps("github", UseHistory) {
		t.Error("it opens the wrong service")
	}
}
