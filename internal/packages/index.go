package packages

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"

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

// ReadJSONIndex reads an OCI manifest at repo:tag and unmarshals its JSON
// config blob into T, returning the decoded struct and the manifest digest.
func ReadJSONIndex[T any](ctx context.Context, reg oci.Registry, repo, tag string) (*T, oci.Digest, error) {
	if tag == "" {
		tag = DefaultIndexTag
	}
	mr, err := reg.GetTag(ctx, repo, tag)
	if err != nil {
		return nil, "", err
	}
	desc := mr.Descriptor()
	raw, readErr := io.ReadAll(io.LimitReader(mr, maxManifestReadBytes))
	_ = mr.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var m oci.IndexOrManifest
	if err := json.Unmarshal(raw, &m); err != nil || m.Config == nil {
		return nil, "", oci.ErrManifestInvalid
	}
	br, err := reg.GetBlob(ctx, repo, m.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	cfgRaw, readErr := io.ReadAll(io.LimitReader(br, maxIndexConfigBytes))
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var idx T
	if err := json.Unmarshal(cfgRaw, &idx); err != nil {
		return nil, "", err
	}
	return &idx, desc.Digest, nil
}

// JSONIndexSpec configures [UpdateJSONIndex].
type JSONIndexSpec[T any] struct {
	Tag             string // defaults to "_index"
	ArtifactType    string
	ConfigMediaType string
	MaxRetries      int // defaults to DefaultCASRetries
	Init            func() *T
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
		m := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  spec.ArtifactType,
			Config:        &cfgDesc,
			Layers:        []oci.Descriptor{},
			Annotations:   ann,
		}
		mBytes, err := json.Marshal(m)
		if err != nil {
			return err
		}
		params := &oci.PushManifestParameters{Tags: []string{tag}}
		if prevDigest != "" {
			params.IfMatch = strconv.Quote(prevDigest.String())
		}
		if _, err := reg.PushManifest(ctx, repo, mBytes, oci.MediaTypeImageManifest, params); err != nil {
			if prevDigest != "" && errors.Is(err, oci.ErrManifestInvalid) {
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
		if mr, err := reg.GetTag(ctx, repo, spec.Tag); err == nil {
			prevDigest = mr.Descriptor().Digest
			raw, readErr := io.ReadAll(io.LimitReader(mr, maxManifestReadBytes))
			_ = mr.Close()
			if readErr == nil {
				var cur oci.IndexOrManifest
				if json.Unmarshal(raw, &cur) == nil {
					layers = cur.Layers
				}
			}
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
			err      error
		)
		if spec.BuildConfig != nil {
			cfgBytes, err = spec.BuildConfig(layers)
		} else {
			cfgBytes, err = json.Marshal(map[string]any{"files": len(layers)})
		}
		if err != nil {
			return err
		}
		cfgDesc, err := PushBytesBlob(ctx, reg, repo, spec.ConfigMediaType, cfgBytes)
		if err != nil {
			return err
		}

		m := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  spec.ArtifactType,
			Config:        &cfgDesc,
			Layers:        layers,
			Annotations:   spec.Annotations,
		}
		mBytes, err := json.Marshal(m)
		if err != nil {
			return err
		}
		params := &oci.PushManifestParameters{Tags: []string{spec.Tag}}
		if prevDigest != "" {
			params.IfMatch = strconv.Quote(prevDigest.String())
		}
		if _, err := reg.PushManifest(ctx, repo, mBytes, oci.MediaTypeImageManifest, params); err != nil {
			if errors.Is(err, oci.ErrManifestInvalid) {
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
	for range DefaultCASRetries {
		mr, err := reg.GetTag(ctx, repo, tag)
		if err != nil {
			return err
		}
		prevDigest := mr.Descriptor().Digest
		raw, readErr := io.ReadAll(io.LimitReader(mr, maxManifestReadBytes))
		_ = mr.Close()
		if readErr != nil {
			return readErr
		}
		var cur oci.IndexOrManifest
		if err := json.Unmarshal(raw, &cur); err != nil {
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
		cur.Layers = kept
		mBytes, err := json.Marshal(cur)
		if err != nil {
			return err
		}
		_, err = reg.PushManifest(ctx, repo, mBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{
			Tags:    []string{tag},
			IfMatch: strconv.Quote(prevDigest.String()),
		})
		if errors.Is(err, oci.ErrManifestInvalid) {
			continue
		}
		return err
	}
	return nil
}
