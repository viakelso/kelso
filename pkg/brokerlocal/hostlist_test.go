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
