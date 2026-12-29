package files

import (
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/policy"
)

// The allowlist after the sniff (25 Types and the allowlist; Policy). Policy decided the declared type before the
// file step (policy.filesGate); once the head arrived, CheckSniffed decides again on what the bytes show:
//
//   - both the declared and the sniffed type must pass files.types (the stricter wins); a file whose bytes show
//     no type and that declares none is refused, since nothing says what it is;
//   - a file that declared a text type but sniffs binary is cut under files.binary ask or deny: the decision before
//     the fetch let it through as text.
//
// A refusal is file_type_refused naming the class, never the file name.

// typeAllowed reports whether a type of a family passes the rules ("" family: nothing to check).
func typeAllowed(r policy.FileRules, typ string) bool {
	fam := policy.FileFamily(typ)
	if typ == ooxmlGeneric {
		fam = policy.FamilyDocuments
	}
	return fam == "" || r.Allows(fam, typ)
}

// CheckSniffed applies the files rules to a sniffed file; nil passes.
func CheckSniffed(r policy.FileRules, s Sniffed) error {
	refuse := func() error {
		return kelso.New(problem.FileTypeRefused, "class "+string(s.Class))
	}
	if s.Declared == "" && s.Sniffed == "" {
		return refuse()
	}
	if !typeAllowed(r, s.Declared) || !typeAllowed(r, s.Sniffed) {
		return refuse()
	}
	declaredText := policy.FileClassOf(policy.FileFamily(s.Declared)) == string(core.FileClassText) && s.Declared != ""
	if s.Class == core.FileClassBinary && declaredText && r.Binary != policy.BinaryAllow {
		return refuse()
	}
	return nil
}
