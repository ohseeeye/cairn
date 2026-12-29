package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"sync"

	"github.com/ohseeeye/oci"
)

const (
	ociLabelsRepo         = "cairn-internal/labels"
	ociLabelsTag          = "_index"
	ociLabelsArtifactType = "application/vnd.ohseeeye.cairn.labels.v1"
	ociLabelsConfigType   = "application/vnd.ohseeeye.cairn.labels.v1+json"
	ociLabelsCASRetries   = 10
)

type ociLabelsDoc struct {
	Version int                          `json:"version"`
	Repos   map[string]map[string]string `json:"repos"`
}

// OCILabelStore implements [LabelStore] on top of any [oci.Registry] (such as
// ocis3 or ocimem) by storing the label table inside a reserved internal
// manifest (_cairn/labels:_index) updated atomically via CAS (IfMatch).
type OCILabelStore struct {
	reg oci.Registry
	mu  sync.Mutex
}

var _ LabelStore = (*OCILabelStore)(nil)

// NewOCILabelStore creates a [LabelStore] persisted in reg at _cairn/labels:_index.
func NewOCILabelStore(reg oci.Registry) *OCILabelStore {
	return &OCILabelStore{reg: reg}
}

func (s *OCILabelStore) load(ctx context.Context) (map[string]map[string]string, oci.Digest, error) {
	mr, err := s.reg.GetTag(ctx, ociLabelsRepo, ociLabelsTag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return make(map[string]map[string]string), "", nil
		}
		return nil, "", err
	}
	desc := mr.Descriptor()
	raw, readErr := io.ReadAll(io.LimitReader(mr, 4<<20))
	_ = mr.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var m oci.IndexOrManifest
	if err := json.Unmarshal(raw, &m); err != nil || m.Config == nil {
		return nil, "", fmt.Errorf("corrupt %s manifest", ociLabelsRepo)
	}
	br, err := s.reg.GetBlob(ctx, ociLabelsRepo, m.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	cfgRaw, readErr := io.ReadAll(io.LimitReader(br, 16<<20))
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var doc ociLabelsDoc
	if err := json.Unmarshal(cfgRaw, &doc); err != nil {
		return nil, "", fmt.Errorf("decode %s config: %w", ociLabelsRepo, err)
	}
	if doc.Repos == nil {
		doc.Repos = make(map[string]map[string]string)
	}
	return doc.Repos, desc.Digest, nil
}

func (s *OCILabelStore) mutate(ctx context.Context, fn func(repos map[string]map[string]string) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var lastErr error
	for range ociLabelsCASRetries {
		repos, prevDigest, err := s.load(ctx)
		if err != nil {
			return err
		}
		if !fn(repos) {
			return nil
		}
		cfgBytes, err := json.Marshal(ociLabelsDoc{Version: 1, Repos: repos})
		if err != nil {
			return err
		}
		cfgSum := sha256.Sum256(cfgBytes)
		cfgDesc := oci.Descriptor{
			MediaType: ociLabelsConfigType,
			Digest:    oci.Digest("sha256:" + hex.EncodeToString(cfgSum[:])),
			Size:      int64(len(cfgBytes)),
		}
		if _, err := s.reg.PushBlob(ctx, ociLabelsRepo, cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
			return err
		}
		m := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ociLabelsArtifactType,
			Config:        &cfgDesc,
		}
		mBytes, err := json.Marshal(m)
		if err != nil {
			return err
		}
		params := &oci.PushManifestParameters{Tags: []string{ociLabelsTag}}
		if prevDigest != "" {
			params.IfMatch = `"` + string(prevDigest) + `"`
		}
		if _, err := s.reg.PushManifest(ctx, ociLabelsRepo, mBytes, oci.MediaTypeImageManifest, params); err != nil {
			if errors.Is(err, oci.ErrManifestInvalid) {
				lastErr = err
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("concurrent label update failed after %d retries: %w", ociLabelsCASRetries, lastErr)
}

func (s *OCILabelStore) GetLabels(ctx context.Context, repo string) (map[string]string, error) {
	repos, _, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	return maps.Clone(repos[repo]), nil
}

func (s *OCILabelStore) AllLabels(ctx context.Context) (map[string]map[string]string, error) {
	repos, _, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	return repos, nil
}

func (s *OCILabelStore) SetLabels(ctx context.Context, repo string, labels map[string]string) error {
	if len(labels) == 0 {
		return nil
	}
	return s.mutate(ctx, func(repos map[string]map[string]string) bool {
		cur := repos[repo]
		if cur == nil {
			cur = make(map[string]string, len(labels))
			repos[repo] = cur
		}
		changed := false
		for k, v := range labels {
			if cur[k] != v {
				cur[k] = v
				changed = true
			}
		}
		return changed
	})
}

func (s *OCILabelStore) DeleteLabel(ctx context.Context, repo, key string) error {
	return s.mutate(ctx, func(repos map[string]map[string]string) bool {
		cur := repos[repo]
		if cur == nil {
			return false
		}
		if _, ok := cur[key]; !ok {
			return false
		}
		delete(cur, key)
		if len(cur) == 0 {
			delete(repos, repo)
		}
		return true
	})
}

func (s *OCILabelStore) DeleteRepoLabels(ctx context.Context, repo string) error {
	return s.mutate(ctx, func(repos map[string]map[string]string) bool {
		if _, ok := repos[repo]; !ok {
			return false
		}
		delete(repos, repo)
		return true
	})
}
