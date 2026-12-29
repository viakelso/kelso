package release

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
)

// OCI media types (image-spec v1.1) and the Docker v2 types a base image may use.
const (
	MediaOCIIndex    = "application/vnd.oci.image.index.v1+json"
	MediaOCIManifest = "application/vnd.oci.image.manifest.v1+json"
	MediaOCIConfig   = "application/vnd.oci.image.config.v1+json"
	MediaOCILayerGz  = "application/vnd.oci.image.layer.v1.tar+gzip"

	MediaDockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
	MediaDockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	MediaDockerConfig   = "application/vnd.docker.container.image.v1+json"
	MediaDockerLayerGz  = "application/vnd.docker.image.rootfs.diff.tar.gzip"
)

// Descriptor is an OCI content descriptor.
type Descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Platform    *Platform         `json:"platform,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Platform is a descriptor's platform.
type Platform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant,omitempty"`
}

// String is os/arch[/variant].
func (p Platform) String() string {
	s := p.OS + "/" + p.Architecture
	if p.Variant != "" {
		s += "/" + p.Variant
	}
	return s
}

// Index is an OCI image index (or a Docker manifest list, which has the same shape).
type Index struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType,omitempty"`
	Manifests     []Descriptor      `json:"manifests"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// ImageManifest is an OCI image manifest (or a Docker v2 manifest).
type ImageManifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType,omitempty"`
	Config        Descriptor        `json:"config"`
	Layers        []Descriptor      `json:"layers"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// Limits on what a base image or an image layout may hold; kelso's images are far below them.
const (
	maxJSONBlob  = 4 << 20
	maxLayerBlob = 512 << 20
	maxLayers    = 64
	maxPlatforms = 64
	// A layout read by CheckLayout (untrusted) is held in memory: kelso's are tens of MiB.
	maxLayoutBlob  = 256 << 20
	maxLayoutTotal = 1 << 30
)

// DigestOf is the sha256 digest of data, as sha256:<hex>.
func DigestOf(data []byte) string {
	s := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(s[:])
}

// SHA256Hex is the sha256 of data in hex.
func SHA256Hex(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// Blobs is a content-addressed store: digest → bytes.
type Blobs map[string][]byte

// Put stores data and returns its descriptor.
func (b Blobs) Put(mediaType string, data []byte) Descriptor {
	d := DigestOf(data)
	b[d] = data
	return Descriptor{MediaType: mediaType, Digest: d, Size: int64(len(data))}
}

// BaseImage is a base image's platform images, read from a cache whose every blob was checked against its digest.
type BaseImage struct {
	// Ref is the base's reference as pinned (repository[:tag]@sha256:…); Digest is its index digest.
	Ref    string
	Digest string
	// Platforms maps os/arch to that platform's manifest descriptor.
	Platforms map[string]Descriptor
	Blobs     Blobs
}

// ImageSpec says what to put on a base image.
type ImageSpec struct {
	// Binaries maps os/arch (linux/amd64, …) to the static binary for that platform. Every platform must be in
	// the base image.
	Binaries map[string][]byte
	// Files go into the layer beside the binary, on every platform (licences and notices).
	Files []Entry
	// Path is where the binary goes (absolute), and the entrypoint.
	Path string
	// User is the config's user (uid:gid).
	User string
	// Epoch is the time every created field and file time is set to (SOURCE_DATE_EPOCH).
	Epoch time.Time
	// Labels go into each image config and, as annotations, on the index and manifests.
	Labels map[string]string
	// CreatedBy is the history entry of the added layer.
	CreatedBy string
}

// BuiltImage is an image built by BuildImage: its multi-arch index and the blobs it references.
type BuiltImage struct {
	Index Descriptor
	Blobs Blobs
}

// BuildImage puts one binary per platform on the base image, deterministically: one gzip layer per platform with the
// binary at spec.Path (mode 0555, owner 0), spec.Files and their parent directories, the base config with the entrypoint, user,
// labels, created time and history set, and an OCI index over the platform manifests. Base layers keep their bytes;
// their media types are given as the OCI equivalents.
func BuildImage(base *BaseImage, spec ImageSpec) (*BuiltImage, error) {
	if !strings.HasPrefix(spec.Path, "/") || !ValidPath(strings.TrimPrefix(spec.Path, "/")) {
		return nil, fmt.Errorf("image: invalid binary path %q", spec.Path)
	}
	if len(spec.Binaries) == 0 {
		return nil, errors.New("image: no binaries")
	}
	created := spec.Epoch.UTC().Truncate(time.Second)
	out := &BuiltImage{Blobs: Blobs{}}
	var manifests []Descriptor
	for _, plat := range slices.Sorted(maps.Keys(spec.Binaries)) {
		bd, ok := base.Platforms[plat]
		if !ok {
			return nil, fmt.Errorf("image: the base image has no %s", plat)
		}
		var bm ImageManifest
		if err := strictJSON(base.Blobs[bd.Digest], &bm); err != nil {
			return nil, fmt.Errorf("image: base manifest for %s: %w", plat, err)
		}
		cfgBytes, ok := base.Blobs[bm.Config.Digest]
		if !ok {
			return nil, fmt.Errorf("image: base config for %s is missing", plat)
		}

		layerTar := &bytes.Buffer{}
		entries := append([]Entry{{Name: strings.TrimPrefix(spec.Path, "/"), Mode: 0o555, Data: spec.Binaries[plat]}}, spec.Files...)
		if err := WriteTar(layerTar, entries, created); err != nil {
			return nil, err
		}
		diffID := DigestOf(layerTar.Bytes())
		gz, err := Gzip(layerTar.Bytes())
		if err != nil {
			return nil, err
		}

		cfg, err := editConfig(cfgBytes, created, diffID, spec)
		if err != nil {
			return nil, fmt.Errorf("image: base config for %s: %w", plat, err)
		}
		m := ImageManifest{SchemaVersion: 2, MediaType: MediaOCIManifest}
		m.Config = out.Blobs.Put(MediaOCIConfig, cfg)
		for _, l := range bm.Layers {
			data, ok := base.Blobs[l.Digest]
			if !ok {
				return nil, fmt.Errorf("image: base layer %s is missing", l.Digest)
			}
			mt, err := ociLayerType(l.MediaType)
			if err != nil {
				return nil, err
			}
			m.Layers = append(m.Layers, out.Blobs.Put(mt, data))
		}
		m.Layers = append(m.Layers, out.Blobs.Put(MediaOCILayerGz, gz))
		ann := maps.Clone(spec.Labels)
		if ann == nil {
			ann = map[string]string{}
		}
		ann["org.opencontainers.image.base.name"] = base.Ref
		ann["org.opencontainers.image.base.digest"] = bd.Digest
		m.Annotations = ann
		mb, err := canonicalJSON(m)
		if err != nil {
			return nil, err
		}
		d := out.Blobs.Put(MediaOCIManifest, mb)
		p := bd.Platform
		if p == nil {
			return nil, fmt.Errorf("image: base descriptor for %s has no platform", plat)
		}
		d.Platform = &Platform{OS: p.OS, Architecture: p.Architecture, Variant: p.Variant}
		manifests = append(manifests, d)
	}
	idx := Index{SchemaVersion: 2, MediaType: MediaOCIIndex, Manifests: manifests, Annotations: maps.Clone(spec.Labels)}
	ib, err := canonicalJSON(idx)
	if err != nil {
		return nil, err
	}
	out.Index = out.Blobs.Put(MediaOCIIndex, ib)
	return out, nil
}

func ociLayerType(mt string) (string, error) {
	switch mt {
	case MediaOCILayerGz, MediaDockerLayerGz:
		return MediaOCILayerGz, nil
	}
	return "", fmt.Errorf("image: unsupported base layer media type %q", mt)
}

// editConfig sets the image config fields kelso owns and keeps the base's others (as raw JSON, re-encoded with
// sorted keys, so the output is canonical).
func editConfig(base []byte, created time.Time, diffID string, spec ImageSpec) ([]byte, error) {
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(base, &cfg); err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, errors.New("config is not an object")
	}
	ts := created.Format(time.RFC3339)
	var inner map[string]json.RawMessage
	if raw, ok := cfg["config"]; ok && string(raw) != "null" {
		if err := json.Unmarshal(raw, &inner); err != nil {
			return nil, fmt.Errorf("config.config: %w", err)
		}
	}
	if inner == nil {
		inner = map[string]json.RawMessage{}
	}
	labels := map[string]string{}
	if raw, ok := inner["Labels"]; ok && string(raw) != "null" {
		if err := json.Unmarshal(raw, &labels); err != nil {
			return nil, fmt.Errorf("config.config.Labels: %w", err)
		}
	}
	maps.Copy(labels, spec.Labels)
	set := func(m map[string]json.RawMessage, k string, v any) error {
		b, err := canonicalJSON(v)
		if err != nil {
			return err
		}
		m[k] = b
		return nil
	}
	if err := set(inner, "Entrypoint", []string{spec.Path}); err != nil {
		return nil, err
	}
	delete(inner, "Cmd")
	if err := set(inner, "User", spec.User); err != nil {
		return nil, err
	}
	if err := set(inner, "Labels", labels); err != nil {
		return nil, err
	}
	if err := set(cfg, "config", inner); err != nil {
		return nil, err
	}
	if err := set(cfg, "created", ts); err != nil {
		return nil, err
	}

	var rootfs struct {
		Type    string   `json:"type"`
		DiffIDs []string `json:"diff_ids"`
	}
	if err := json.Unmarshal(cfg["rootfs"], &rootfs); err != nil {
		return nil, fmt.Errorf("config.rootfs: %w", err)
	}
	rootfs.DiffIDs = append(rootfs.DiffIDs, diffID)
	if err := set(cfg, "rootfs", rootfs); err != nil {
		return nil, err
	}
	var history []json.RawMessage
	if raw, ok := cfg["history"]; ok && string(raw) != "null" {
		if err := json.Unmarshal(raw, &history); err != nil {
			return nil, fmt.Errorf("config.history: %w", err)
		}
	}
	h, err := canonicalJSON(map[string]string{"created": ts, "created_by": spec.CreatedBy})
	if err != nil {
		return nil, err
	}
	history = append(history, h)
	if err := set(cfg, "history", history); err != nil {
		return nil, err
	}
	return canonicalJSON(cfg)
}

// canonicalJSON marshals v without HTML escaping, with map keys sorted (encoding/json's order) and raw messages
// compacted, so equal values give equal bytes.
func canonicalJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// strictJSON decodes data into v, refusing trailing data.
func strictJSON(data []byte, v any) error {
	if data == nil {
		return errors.New("missing")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

// Layout is an OCI image layout with one image index, as a deterministic tar: oci-layout, index.json (naming the
// image index with ref.name = tag, and io.containerd.image.name = repository:tag, which `docker load` uses), and
// blobs/sha256/<hex> for every blob.
func Layout(img *BuiltImage, repository, tag string, mtime time.Time) ([]byte, error) {
	top := img.Index
	top.Annotations = map[string]string{
		"org.opencontainers.image.ref.name": tag,
		"io.containerd.image.name":          repository + ":" + tag,
	}
	idx, err := canonicalJSON(Index{SchemaVersion: 2, MediaType: MediaOCIIndex, Manifests: []Descriptor{top}})
	if err != nil {
		return nil, err
	}
	entries := []Entry{
		{Name: "oci-layout", Mode: 0o644, Data: []byte(`{"imageLayoutVersion":"1.0.0"}`)},
		{Name: "index.json", Mode: 0o644, Data: idx},
	}
	for d, data := range img.Blobs {
		entries = append(entries, Entry{Name: "blobs/sha256/" + strings.TrimPrefix(d, "sha256:"), Mode: 0o644, Data: data})
	}
	var b bytes.Buffer
	if err := WriteTar(&b, entries, mtime); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// CheckLayout reads an OCI layout tar (untrusted) and checks it: every blob's content matches its name, index.json
// names exactly one image index, whose digest is returned, and every blob that index reaches (manifests, configs,
// layers) is present. Blobs nothing reaches are refused, so the layout holds exactly the image.
func CheckLayout(r io.Reader) (string, error) {
	blobs := Blobs{}
	var indexJSON, layoutJSON []byte
	tr := tar.NewReader(r)
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("layout: %w", err)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if h.Name != "blobs/" && h.Name != "blobs/sha256/" {
				return "", fmt.Errorf("layout: unexpected directory %q", h.Name)
			}
			continue
		case tar.TypeReg:
		default:
			return "", fmt.Errorf("layout: %q is not a regular file or directory", h.Name)
		}
		if h.Size < 0 || h.Size > maxLayoutBlob {
			return "", fmt.Errorf("layout: %q is too large", h.Name)
		}
		total += h.Size
		if total > maxLayoutTotal {
			return "", errors.New("layout: too large")
		}
		data, err := io.ReadAll(io.LimitReader(tr, h.Size))
		if err != nil {
			return "", fmt.Errorf("layout: %q: %w", h.Name, err)
		}
		switch {
		case h.Name == "index.json":
			// Tools disagree on whether the first or the last of two entries counts; neither is accepted.
			if indexJSON != nil {
				return "", errors.New("layout: index.json given twice")
			}
			indexJSON = data
		case h.Name == "oci-layout":
			if layoutJSON != nil {
				return "", errors.New("layout: oci-layout given twice")
			}
			layoutJSON = data
		case strings.HasPrefix(h.Name, "blobs/sha256/"):
			d := "sha256:" + strings.TrimPrefix(h.Name, "blobs/sha256/")
			if !validDigest(d) {
				return "", fmt.Errorf("layout: unexpected blob name %q", h.Name)
			}
			if DigestOf(data) != d {
				return "", fmt.Errorf("layout: blob %s does not match its digest", d)
			}
			if _, dup := blobs[d]; dup {
				return "", fmt.Errorf("layout: blob %s given twice", d)
			}
			blobs[d] = data
		default:
			return "", fmt.Errorf("layout: unexpected file %q", h.Name)
		}
	}
	var lay struct {
		Version string `json:"imageLayoutVersion"`
	}
	if err := strictJSON(layoutJSON, &lay); err != nil || lay.Version != "1.0.0" {
		return "", errors.New("layout: missing or invalid oci-layout")
	}
	var top Index
	if err := strictJSON(indexJSON, &top); err != nil {
		return "", fmt.Errorf("layout: index.json: %w", err)
	}
	if len(top.Manifests) != 1 || top.Manifests[0].MediaType != MediaOCIIndex {
		return "", errors.New("layout: index.json must name exactly one image index")
	}
	reached := map[string]bool{}
	get := func(d Descriptor, limit int64) ([]byte, error) {
		data, ok := blobs[d.Digest]
		if !ok {
			return nil, fmt.Errorf("layout: blob %s is missing", d.Digest)
		}
		if int64(len(data)) != d.Size || d.Size > limit {
			return nil, fmt.Errorf("layout: blob %s has the wrong size", d.Digest)
		}
		reached[d.Digest] = true
		return data, nil
	}
	ib, err := get(top.Manifests[0], maxJSONBlob)
	if err != nil {
		return "", err
	}
	var idx Index
	if err := strictJSON(ib, &idx); err != nil {
		return "", fmt.Errorf("layout: image index: %w", err)
	}
	if len(idx.Manifests) == 0 || len(idx.Manifests) > maxPlatforms {
		return "", errors.New("layout: the image index has no or too many manifests")
	}
	for _, md := range idx.Manifests {
		if md.MediaType != MediaOCIManifest {
			return "", fmt.Errorf("layout: unexpected manifest media type %q", md.MediaType)
		}
		mb, err := get(md, maxJSONBlob)
		if err != nil {
			return "", err
		}
		var m ImageManifest
		if err := strictJSON(mb, &m); err != nil {
			return "", fmt.Errorf("layout: manifest %s: %w", md.Digest, err)
		}
		if _, err := get(m.Config, maxJSONBlob); err != nil {
			return "", err
		}
		if len(m.Layers) > maxLayers {
			return "", errors.New("layout: too many layers")
		}
		for _, l := range m.Layers {
			if _, err := get(l, maxLayoutBlob); err != nil {
				return "", err
			}
		}
	}
	for d := range blobs {
		if !reached[d] {
			return "", fmt.Errorf("layout: blob %s is not part of the image", d)
		}
	}
	return top.Manifests[0].Digest, nil
}
