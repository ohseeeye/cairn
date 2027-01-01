package packages

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
)

const (
	// DefaultIndexTag is the conventional OCI tag holding per-package index state.
	DefaultIndexTag = "_index"
	// DefaultCASRetries is the default retry budget for optimistic If-Match CAS loops.
	DefaultCASRetries = 10

	maxManifestReadBytes = 4 << 20
	maxIndexConfigBytes  = 16 << 20
)

// PushImageManifest marshals and pushes a schemaVersion 2 OCI image manifest
// tagged with tag (and guarded by If-Match when ifMatch is non-empty).
func PushImageManifest(
	ctx context.Context,
	reg oci.Registry,
	repo, tag, artifactType string,
	config *oci.Descriptor,
	layers []oci.Descriptor,
	annotations map[string]string,
	ifMatch oci.Digest,
) (oci.TaggedDescriptor, error) {
	if layers == nil {
		layers = []oci.Descriptor{}
	}
	m := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  artifactType,
		Config:        config,
		Layers:        layers,
		Annotations:   annotations,
	}
	mBytes, err := json.Marshal(m)
	if err != nil {
		return oci.TaggedDescriptor{}, err
	}
	params := &oci.PushManifestParameters{Tags: []string{tag}}
	if ifMatch != "" {
		params.IfMatch = strconv.Quote(ifMatch.String())
	}
	return reg.PushManifest(ctx, repo, mBytes, oci.MediaTypeImageManifest, params)
}

// PushImageManifestCAS marshals and pushes a schemaVersion 2 OCI image manifest
// tagged with tag using optimistic CAS (If-Match when prevDigest != "", or
// atomic create-if-absent when prevDigest == "").
func PushImageManifestCAS(
	ctx context.Context,
	reg oci.Registry,
	repo, tag, artifactType string,
	config *oci.Descriptor,
	layers []oci.Descriptor,
	annotations map[string]string,
	prevDigest oci.Digest,
) (oci.TaggedDescriptor, error) {
	if layers == nil {
		layers = []oci.Descriptor{}
	}
	m := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  artifactType,
		Config:        config,
		Layers:        layers,
		Annotations:   annotations,
	}
	mBytes, err := json.Marshal(m)
	if err != nil {
		return oci.TaggedDescriptor{}, err
	}
	return storage.PushManifestCAS(ctx, reg, repo, mBytes, oci.MediaTypeImageManifest, tag, prevDigest)
}

// ReadManifest reads and unmarshals the OCI manifest at repo:tag.
func ReadManifest(ctx context.Context, reg oci.Registry, repo, tag string) (*oci.IndexOrManifest, oci.Digest, error) {
	if tag == "" {
		tag = DefaultIndexTag
	}
	mr, err := reg.GetTag(ctx, repo, tag)
	if err != nil {
		return nil, "", err
	}
	desc := mr.Descriptor()
	raw, readErr := storage.ReadAllBounded(mr, maxManifestReadBytes)
	_ = mr.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var m oci.IndexOrManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, "", oci.ErrManifestInvalid
	}
	return &m, desc.Digest, nil
}

// ReadJSONIndex reads an OCI manifest at repo:tag and unmarshals its JSON
// config blob into T, returning the decoded struct and the manifest digest.
func ReadJSONIndex[T any](ctx context.Context, reg oci.Registry, repo, tag string) (*T, oci.Digest, error) {
	m, digest, err := ReadManifest(ctx, reg, repo, tag)
	if err != nil {
		return nil, "", err
	}
	if m.Config == nil {
		return nil, "", oci.ErrManifestInvalid
	}
	br, err := reg.GetBlob(ctx, repo, m.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	cfgRaw, readErr := storage.ReadAllBounded(br, maxIndexConfigBytes)
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var idx T
	if err := json.Unmarshal(cfgRaw, &idx); err != nil {
		return nil, "", err
	}
	return &idx, digest, nil
}

// JSONIndexSpec configures [UpdateJSONIndex].
type JSONIndexSpec[T any] struct {
	Tag             string // defaults to "_index"
	ArtifactType    string
	ConfigMediaType string
	MaxRetries      int // defaults to DefaultCASRetries
	Init            func() *T
	Layers          func(*T) []oci.Descriptor
	Annotate        func(*T) map[string]string
}

// UpdateJSONIndex atomically reads, mutates, and commits a per-package JSON
// index manifest using OCI If-Match CAS with bounded retries.
func UpdateJSONIndex[T any](
	ctx context.Context,
	reg oci.Registry,
	repo string,
	spec JSONIndexSpec[T],
	mutate func(*T) error,
) error {
	tag := spec.Tag
	if tag == "" {
		tag = DefaultIndexTag
	}
	retries := spec.MaxRetries
	if retries <= 0 {
		retries = DefaultCASRetries
	}
	var lastErr error
	for range retries {
		idx, prevDigest, err := ReadJSONIndex[T](ctx, reg, repo, tag)
		if err != nil {
			if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
				if spec.Init != nil {
					idx = spec.Init()
				} else {
					idx = new(T)
				}
				prevDigest = ""
			} else {
				return err
			}
		}
		if err := mutate(idx); err != nil {
			return err
		}
		cfgBytes, err := json.Marshal(idx)
		if err != nil {
			return err
		}
		cfgDesc, err := PushBytesBlob(ctx, reg, repo, spec.ConfigMediaType, cfgBytes)
		if err != nil {
			return err
		}
		var ann map[string]string
		if spec.Annotate != nil {
			ann = spec.Annotate(idx)
		}
		var layers []oci.Descriptor
		if spec.Layers != nil {
			layers = spec.Layers(idx)
		}
		if _, err := PushImageManifestCAS(ctx, reg, repo, tag, spec.ArtifactType, &cfgDesc, layers, ann, prevDigest); err != nil {
			if errors.Is(err, oci.ErrPreconditionFailed) {
				lastErr = err
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("index CAS conflict after %d retries: %w", retries, lastErr)
}

// UpsertLayerSpec configures [UpsertVersionLayer].
type UpsertLayerSpec struct {
	Tag             string
	ArtifactType    string
	ConfigMediaType string
	MaxRetries      int
	Annotations     map[string]string
	BuildConfig     func(layers []oci.Descriptor) ([]byte, error)
}

// UpsertVersionLayer merges layer (matched by its "org.opencontainers.image.title"
// annotation) into the multi-layer version manifest at repo:spec.Tag via If-Match CAS.
func UpsertVersionLayer(ctx context.Context, reg oci.Registry, repo string, spec UpsertLayerSpec, layer oci.Descriptor) error {
	retries := spec.MaxRetries
	if retries <= 0 {
		retries = DefaultCASRetries
	}
	filename := layer.Annotations["org.opencontainers.image.title"]
	var lastErr error
	for range retries {
		var (
			layers     []oci.Descriptor
			prevDigest oci.Digest
		)
		cur, d, err := ReadManifest(ctx, reg, repo, spec.Tag)
		if err == nil {
			prevDigest = d
			layers = cur.Layers
		} else if !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) {
			return err
		}
		replaced := false
		for i := range layers {
			if layers[i].Annotations["org.opencontainers.image.title"] == filename {
				layers[i] = layer
				replaced = true
				break
			}
		}
		if !replaced {
			layers = append(layers, layer)
		}

		var (
			cfgBytes []byte
			cfgErr   error
		)
		if spec.BuildConfig != nil {
			cfgBytes, cfgErr = spec.BuildConfig(layers)
		} else {
			cfgBytes, cfgErr = json.Marshal(map[string]any{"files": len(layers)})
		}
		if cfgErr != nil {
			return cfgErr
		}
		cfgDesc, err := PushBytesBlob(ctx, reg, repo, spec.ConfigMediaType, cfgBytes)
		if err != nil {
			return err
		}

		if _, err := PushImageManifestCAS(ctx, reg, repo, spec.Tag, spec.ArtifactType, &cfgDesc, layers, spec.Annotations, prevDigest); err != nil {
			if errors.Is(err, oci.ErrPreconditionFailed) {
				lastErr = err
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("version manifest CAS conflict after %d retries: %w", retries, lastErr)
}

// RemoveVersionLayer removes the layer titled filename from the multi-layer
// manifest at repo:tag using OCI If-Match CAS.
func RemoveVersionLayer(ctx context.Context, reg oci.Registry, repo, tag, filename string) error {
	var lastErr error
	for range DefaultCASRetries {
		cur, prevDigest, err := ReadManifest(ctx, reg, repo, tag)
		if err != nil {
			return err
		}
		kept := make([]oci.Descriptor, 0, len(cur.Layers))
		for _, l := range cur.Layers {
			if l.Annotations["org.opencontainers.image.title"] == filename {
				continue
			}
			kept = append(kept, l)
		}
		if len(kept) == len(cur.Layers) {
			return nil
		}
		cfgMediaType := "application/vnd.oci.image.config.v1+json"
		if cur.Config != nil && cur.Config.MediaType != "" {
			cfgMediaType = cur.Config.MediaType
		}
		cfgBytes, err := json.Marshal(map[string]any{"files": len(kept)})
		if err != nil {
			return err
		}
		cfgDesc, err := PushBytesBlob(ctx, reg, repo, cfgMediaType, cfgBytes)
		if err != nil {
			return err
		}
		cur.Config = &cfgDesc
		cur.Layers = kept
		mBytes, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		_, err = storage.PushManifestCAS(ctx, reg, repo, mBytes, oci.MediaTypeImageManifest, tag, prevDigest)
		if errors.Is(err, oci.ErrPreconditionFailed) {
			lastErr = err
			continue
		}
		return err
	}
	return fmt.Errorf("remove version layer CAS conflict after %d retries: %w", DefaultCASRetries, lastErr)
}

// ListRepos returns sorted OCI repository names matching artifactType or
// "/<moduleName>" suffix that principal is authorized to pull.
func ListRepos(ctx context.Context, deps Deps, principal auth.Principal, moduleName, artifactType, query string, excludeCached bool) ([]string, error) {
	suffix := "/" + moduleName
	seen := make(map[string]struct{})
	if deps.Catalog != nil {
		params := &storage.CatalogParameters{Query: query}
		if artifactType != "" {
			params.ArtifactTypes = []string{artifactType}
		}
		for s, err := range deps.Catalog.Catalog(ctx, params) {
			if err != nil {
				return nil, err
			}
			if !principal.Can(s.Name, auth.ActionPull) {
				continue
			}
			if excludeCached && deps.Labels != nil && deps.Labels.IsCachedContext(ctx, s.Name) {
				continue
			}
			seen[s.Name] = struct{}{}
		}
	} else {
		for name, err := range deps.Registry.Repositories(ctx, "") {
			if err != nil {
				return nil, err
			}
			if !strings.HasSuffix(name, suffix) {
				continue
			}
			if !principal.Can(name, auth.ActionPull) {
				continue
			}
			if excludeCached && deps.Labels != nil && deps.Labels.IsCachedContext(ctx, name) {
				continue
			}
			seen[name] = struct{}{}
		}
	}
	repos := make([]string, 0, len(seen))
	for r := range seen {
		repos = append(repos, r)
	}
	slices.Sort(repos)
	return repos, nil
}
