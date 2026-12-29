package linear

// Documents maps each fixed document's operation name to its text, for TestDocuments.
var Documents = func() map[string]string {
	out := map[string]string{}
	for _, d := range documents {
		out[d.name] = d.text
	}
	return out
}()

// DefaultMaxItems is max_items' default, for the settings test.
const DefaultMaxItems = defaultMaxItems
