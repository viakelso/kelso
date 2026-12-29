package kit

import (
	"errors"
	"math"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
)

// CountPattern is the manifest pattern of a count setting: a whole number from 1 up, without sign or leading zero.
const CountPattern = "^[1-9][0-9]*$"

// CountSetting reads a count setting of the connection (a sizing setting such as max_items: a manifest config field
// with CountPattern and a plain default): its value, or def when it has none. There is no upper
// bound, the owner chooses; a count too large for an int reads as the largest int, the machine's own bound.
//
// The gateway checks a value against the manifest's pattern before it stores it, so a value that isn't a count only
// reaches op code from a record written elsewhere: the op then refuses to run (conflict), naming the setting, rather
// than guessing.
func CountSetting(c Connection, name string, def int) (int, error) {
	v := strings.TrimSpace(c.Config[name])
	if v == "" {
		return def, nil
	}
	bad := &CallError{Code: problem.Conflict, Reason: "the connection's " + name + " setting is not a count from 1 up"}
	if strings.HasPrefix(v, "+") { // the pattern has no sign, however large the number
		return 0, bad
	}
	n, err := strconv.Atoi(v)
	switch {
	case errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(v, "-"):
		return math.MaxInt, nil
	case err != nil || n < 1:
		return 0, bad
	}
	return n, nil
}

// CheckCount refuses n items of an input field when they are more than the connection's count setting name (def
// when unset): invalid_input naming the field and the setting. A stored value that isn't a count refuses as
// CountSetting does. Ops call it from their preview and their Run, so an input over the setting is refused before
// anyone approves it.
func CheckCount(c Connection, name string, def int, field string, n int) error {
	most, err := CountSetting(c, name, def)
	if err != nil {
		return err
	}
	if n > most {
		return &CallError{Code: problem.InvalidInput, Reason: "input." + field + ": at most " + strconv.Itoa(most) + " (the connection's " + name + ")"}
	}
	return nil
}
