package notion

import "net/url"

// SignedFile exposes signedFile to the package's external tests (FuzzSignedFile): it checks a hosted file object's
// URL, given as JSON's url and type.
func SignedFile(typ, rawURL string) (space, file, name string, query url.Values, err error) {
	return signedFile(nFile{Type: typ, File: &nFileURL{URL: rawURL}})
}

// ListedFileRef exposes listedFile: the file reference of a hosted pdf block whose parent is (parentType, parentID),
// listed under parent on page, or nil.
func ListedFileRef(parentType, parentID, parent, page string) *FileRef {
	b := nBlock{Object: "block", ID: "b1000000-0000-4000-8000-0000000000aa", Type: "pdf",
		Parent: nParent{Type: parentType, PageID: map[bool]string{true: parentID}[parentType == "page_id"],
			BlockID: map[bool]string{true: parentID}[parentType == "block_id"]}}
	b.content.nFile = nFile{Type: fileHosted}
	return listedFile(Block{}, b, parent, page, "").File
}
