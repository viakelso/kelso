// Command buildtool assembles and checks kelso's reproducible release tree. It is run
// by scripts/release/build*.sh, not by hand:
//
//	buildtool fetch-base -cache DIR -platforms linux/amd64,linux/arm64 REF@sha256:…
//	buildtool pack -bin DIR -out DIR -version V -commit C -source URI -epoch N -builder URI -base REF -cache DIR
//	               -image-repo REPO -images a,b -npm CMD=FILE -file NAME=PATH:SOURCE… -legal NAME=FILE… -toolchain k=v,…
//	buildtool notices -go-packages FILE -goroot DIR -npm FILE -npm-dir DIR… -copied FILE -out FILE
//	buildtool check DIR
//	buildtool compare REFERENCE_DIR REBUILT_DIR
//
// fetch-base is the only step that may use the network, and only for blobs missing from the cache; every blob is
// checked against its digest. check and compare exit 1 when a digest differs.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/scripts/release/buildtool/release"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: buildtool fetch-base|pack|notices|check|compare …")
		return 2
	}
	var err error
	code := 0
	switch args[0] {
	case "fetch-base":
		err = fetchBase(ctx, args[1:], stdout)
	case "pack":
		err = pack(args[1:], stdout)
	case "notices":
		err = notices(args[1:], stdout)
	case "check":
		code, err = check(args[1:], stdout)
	case "compare":
		code, err = compare(args[1:], stdout)
	default:
		err = fmt.Errorf("unknown command %q", args[0])
		code = 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "buildtool %s: %v\n", args[0], err)
		if code == 0 {
			code = 1
		}
		return code
	}
	return code
}

func fetchBase(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("fetch-base", flag.ContinueOnError)
	cache := fs.String("cache", "", "the base image cache directory")
	plats := fs.String("platforms", "linux/amd64,linux/arm64", "platforms to fetch")
	plain := fs.Bool("plain-http", false, "plain http for a loopback registry (tests)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || *cache == "" {
		return errors.New("usage: fetch-base -cache DIR [-platforms …] REF@sha256:…")
	}
	ref, err := release.ParseBaseRef(fs.Arg(0))
	if err != nil {
		return err
	}
	f := &release.Fetcher{Client: &http.Client{Timeout: 10 * time.Minute}, Cache: release.Cache{Dir: *cache}, PlainHTTP: *plain}
	if _, err := f.Fetch(ctx, ref, splitList(*plats)); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "base image %s cached\n", ref)
	return nil
}

type kvFlag map[string]string

func (k kvFlag) String() string { return "" }
func (k kvFlag) Set(s string) error {
	a, b, ok := strings.Cut(s, "=")
	if !ok || a == "" || b == "" {
		return fmt.Errorf("want NAME=VALUE, got %q", s)
	}
	if _, dup := k[a]; dup {
		return fmt.Errorf("%s given twice", a)
	}
	k[a] = b
	return nil
}

func pack(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	bin := fs.String("bin", "", "the built binaries, <os>_<arch>/<command>")
	out := fs.String("out", "", "the release tree to write (must not exist)")
	version := fs.String("version", "", "the release version")
	commit := fs.String("commit", "", "the source commit")
	source := fs.String("source", "", "the source URI")
	epoch := fs.String("epoch", "", "SOURCE_DATE_EPOCH")
	builder := fs.String("builder", "", "the builder id")
	base := fs.String("base", "", "the base image, pinned by digest")
	cache := fs.String("cache", "", "the base image cache")
	imageRepo := fs.String("image-repo", "", "the images' repository prefix")
	images := fs.String("images", "", "commands built as images, comma-separated")
	legal := kvFlag{}
	fs.Var(legal, "legal", "NAME=FILE: a licence or notice file every artefact carries as NAME (repeatable; LICENSE is required)")
	npm := kvFlag{}
	fs.Var(npm, "npm", "COMMAND=FILE: a pnpm listing of the npm packages built into COMMAND (repeatable)")
	extra := kvFlag{}
	fs.Var(extra, "file", "NAME=PATH:SOURCE: an extra file listed as NAME at PATH, read from SOURCE (repeatable)")
	toolchain := fs.String("toolchain", "", "the pinned toolchain, k=v,…")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	e, err := strconv.ParseInt(*epoch, 10, 64)
	if err != nil {
		return fmt.Errorf("-epoch: %w", err)
	}
	ref, err := release.ParseBaseRef(*base)
	if err != nil {
		return err
	}
	bimg, err := release.LoadBase(release.Cache{Dir: *cache}, ref, []string{"linux/amd64", "linux/arm64"})
	if err != nil {
		return err
	}
	spec := release.PackSpec{BinDir: *bin, Out: *out, Version: *version, Epoch: e, Builder: *builder,
		Source: release.Source{URI: *source, Commit: *commit}, Base: bimg, BaseRef: ref, ImageRepo: *imageRepo,
		Images: splitList(*images), Legal: map[string][]byte{}, NPM: map[string][]release.Component{}, Toolchain: map[string]string{}}
	for name, file := range legal {
		if spec.Legal[name], err = os.ReadFile(file); err != nil { //nolint:gosec // G304: the build script names the files to pack
			return err
		}
	}
	for cmd, file := range npm {
		data, err := os.ReadFile(file) //nolint:gosec // G304: the build script names the listing
		if err != nil {
			return err
		}
		comps, err := release.NPMComponents(data)
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		spec.NPM[cmd] = comps
	}
	for name, v := range extra {
		p, src, ok := strings.Cut(v, ":")
		if !ok {
			return fmt.Errorf("-file %s: want NAME=PATH:SOURCE", name)
		}
		data, err := os.ReadFile(src) //nolint:gosec // G304: the build script names the files to pack
		if err != nil {
			return err
		}
		spec.Extra = append(spec.Extra, release.ExtraFile{Name: name, Path: p, Data: data})
	}
	for _, kv := range splitList(*toolchain) {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return fmt.Errorf("-toolchain: want k=v, got %q", kv)
		}
		spec.Toolchain[k] = v
	}
	m, err := release.Pack(spec)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "packed %s: %d files, %d archives, %d images, %d SBOMs\n", m.Version, len(m.Files),
		len(m.Archives), len(m.Images), len(m.SBOMs))
	return nil
}

type listFlag []string

func (l *listFlag) String() string     { return "" }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

func notices(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("notices", flag.ContinueOnError)
	goPkgs := fs.String("go-packages", "", "the Go packages built in, one per line: module path, version, module directory, package directory, tab-separated")
	goroot := fs.String("goroot", "", "the GOROOT the binaries are built with")
	npm := fs.String("npm", "", "a pnpm listing of the npm packages built in")
	var npmDirs listFlag
	fs.Var(&npmDirs, "npm-dir", "the directory of an npm package whose code is built in though the listing lacks it (repeatable)")
	copied := fs.String("copied", "", "the notices of the code copied into the repository")
	out := fs.String("out", "", "the file to write")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *goPkgs == "" || *goroot == "" || *npm == "" || *copied == "" || *out == "" {
		return errors.New("usage: notices -go-packages FILE -goroot DIR -npm FILE [-npm-dir DIR…] -copied FILE -out FILE")
	}
	var in [3][]byte
	for i, f := range []string{*goPkgs, *npm, *copied} {
		var err error
		if in[i], err = os.ReadFile(f); err != nil { //nolint:gosec // G304: the build script names the files
			return err
		}
	}
	deps, err := release.GoNotices(in[0], *goroot)
	if err != nil {
		return err
	}
	npmDeps, err := release.NPMNotices(in[1], npmDirs)
	if err != nil {
		return err
	}
	deps = append(deps, npmDeps...)
	if err := os.WriteFile(*out, release.FormatNotices(in[2], deps), 0o644); err != nil { //nolint:gosec // G306: a public file
		return err
	}
	fmt.Fprintf(stdout, "%s: %d dependencies\n", *out, len(deps))
	return nil
}

func check(args []string, stdout io.Writer) (int, error) {
	if len(args) != 1 {
		return 2, errors.New("usage: check DIR")
	}
	r, err := release.Check(args[0])
	if err != nil {
		return 1, err
	}
	for _, u := range r.Unlisted {
		fmt.Fprintf(stdout, "not in the manifest (not checked): %s\n", u)
	}
	for _, p := range r.Problems {
		fmt.Fprintf(stdout, "FAIL %s\n", p)
	}
	if len(r.Problems) > 0 {
		fmt.Fprintf(stdout, "%s: %d problems\n", args[0], len(r.Problems))
		return 1, nil
	}
	fmt.Fprintf(stdout, "%s: every artefact matches its manifest (%s)\n", args[0], r.Manifest.Version)
	return 0, nil
}

func compare(args []string, stdout io.Writer) (int, error) {
	if len(args) != 2 {
		return 2, errors.New("usage: compare REFERENCE_DIR REBUILT_DIR")
	}
	c, err := release.Compare(args[0], args[1])
	if err != nil {
		return 1, err
	}
	for _, e := range c.Equal {
		fmt.Fprintf(stdout, "equal   %s\n", e)
	}
	for _, u := range c.Unlisted {
		fmt.Fprintf(stdout, "not in the manifest (not compared): %s\n", u)
	}
	for _, d := range c.Differences {
		fmt.Fprintf(stdout, "DIFFERS %s\n", d)
	}
	if len(c.Differences) > 0 {
		fmt.Fprintf(stdout, "%d digests equal, %d differences: the builds are NOT identical\n", len(c.Equal), len(c.Differences))
		return 1, nil
	}
	fmt.Fprintf(stdout, "every digest equal (%d): the builds are identical\n", len(c.Equal))
	return 0, nil
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}
