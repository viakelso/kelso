package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
)

// ConvertByName is a document stored before documents held ids, as one that does: every name becomes the id of the
// connection that has it now, and every condition on a name one on an id (conditionByID). It lists everything that can't be
// converted at once, by its place and with what to write instead, and then returns no document. A document that holds ids
// already comes back as it is.
func ConvertByName(stored []byte, cons []ConnectionName) ([]byte, []*ParseError) {
	var doc map[string]any
	if err := decodeNumbers(stored, &doc); err != nil {
		return nil, []*ParseError{{Msg: "the stored document doesn't parse"}}
	}
	var errs []*ParseError
	rules := func(v any, path string) {
		list, _ := v.([]any)
		for i, r := range list {
			errs = append(errs, convertCondition(r, fmt.Sprintf("%s[%d]", path, i), cons)...)
		}
	}
	rules(doc["rules"], "rules")
	entries, _ := doc["connections"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		if e, ok := entries[name].(map[string]any); ok {
			rules(e["rules"], "connections."+name+".rules")
		}
	}
	src, err := marshalNoEscape(doc)
	if err != nil {
		return nil, []*ParseError{{Msg: "the stored document can't be written back"}}
	}
	out, more := ResolveNames(src, cons)
	if errs = append(errs, more...); len(errs) > 0 {
		return nil, errs
	}
	return out, nil
}

// convertEntry is ConvertByName for the rules a personal connection's owner wrote. changed is false when they name no
// connection.
func convertEntry(stored []byte, cons []ConnectionName) (out []byte, changed bool, errs []*ParseError) {
	var entry map[string]any
	if err := decodeNumbers(stored, &entry); err != nil {
		return nil, false, []*ParseError{{Msg: "the stored entry doesn't parse"}}
	}
	list, _ := entry["rules"].([]any)
	for i, r := range list {
		rule, _ := r.(map[string]any)
		was := rule["when"]
		errs = append(errs, convertCondition(r, fmt.Sprintf("rules[%d]", i), cons)...)
		changed = changed || rule["when"] != was
	}
	if len(errs) > 0 || !changed {
		return nil, false, errs
	}
	out, err := marshalNoEscape(entry)
	if err != nil {
		return nil, false, []*ParseError{{Msg: "the stored entry can't be written back"}}
	}
	return out, true, nil
}

// decodeNumbers decodes src with its numbers as written.
func decodeNumbers(src []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(src))
	d.UseNumber()
	return d.Decode(v)
}

// convertCondition converts the condition of rule in place.
func convertCondition(rule any, path string, cons []ConnectionName) []*ParseError {
	r, ok := rule.(map[string]any)
	if !ok {
		return nil
	}
	when, _ := r["when"].(string)
	if when == "" {
		return nil
	}
	out, why := conditionByID(when, cons)
	if why != "" {
		id, _ := r["id"].(string)
		return []*ParseError{{Path: path + ".when", Msg: fmt.Sprintf("rule %s: %s", id, why)}}
	}
	r["when"] = out
	return nil
}
