package kit

// Truncated says which lists (and texts) of one object a bound cut, the one rule for every read whose answer kelso
// cuts without a cursor to the rest (09 Catalog conventions, cut lists): a connection setting (max_items,
// max_recipients, max_attendees, max_body_chars), a fixed bound with its documented reason, or the service's own
// limit inside one answer (a page read that carries only the first labels and says more exist). Each key is the JSON
// name of a cut field of the same object; its value is how many the service has (items of a list, characters of a
// text), or null when the service doesn't say it in the answer kelso read. Null also stands where the service cuts at the
// length the field has and gives no sign of it, so such a field may be whole. Any other whole field is not named, and
// an object with nothing cut has no truncated at all (omitempty), so a client checks one name on any object.
//
// A list with a cursor to the rest (a page, a thread) says it with complete and next instead (Page): a cursor
// reaches what one call leaves out, so nothing is lost.
type Truncated map[string]*int

// TruncatedDoc is the description of every truncated field: the same text on every object, so a client reads one
// rule.
const TruncatedDoc = "Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): " +
	"the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."

// Cut records that field was cut, with the service's total (items or characters).
func (t *Truncated) Cut(field string, total int) {
	if *t == nil {
		*t = Truncated{}
	}
	n := total
	(*t)[field] = &n
}

// CutUnknown records that field was cut where the service doesn't say how many it has, or that it may have been: it is as long
// as the service gives at most.
func (t *Truncated) CutUnknown(field string) {
	if *t == nil {
		*t = Truncated{}
	}
	(*t)[field] = nil
}
