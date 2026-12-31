package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/ohseeeye/oci"
)

const (
	MRStateOpen   = "open"
	MRStateMerged = "merged"
	MRStateClosed = "closed"

	ociMRRepo         = "cairn-internal/merge-requests"
	ociMRTag          = "_index"
	ociMRArtifactType = "application/vnd.ohseeeye.cairn.merge-requests.v1"
	ociMRConfigType   = "application/vnd.ohseeeye.cairn.merge-requests.v1+json"
	ociMRCASRetries   = 10
)

// ErrMergeRequestNotFound is returned when a requested MR does not exist.
var ErrMergeRequestNotFound = errors.New("merge request not found")

// MergeRequest represents a lightweight Git merge request tracked by Cairn.
type MergeRequest struct {
	Repo         string     `json:"repo"` // OCI repo name, e.g. "acme/app/git"
	Number       int        `json:"number"`
	Title        string     `json:"title"`
	Description  string     `json:"description"`
	Author       string     `json:"author"`
	SourceBranch string     `json:"source_branch"`
	TargetBranch string     `json:"target_branch"`
	State        string     `json:"state"` // "open", "merged", "closed"
	BaseSHA      string     `json:"base_sha"`
	HeadSHA      string     `json:"head_sha"`
	MergeSHA     string     `json:"merge_sha,omitempty"`
	MergeMethod  string     `json:"merge_method,omitempty"` // "ff", "merge", "squash"
	MergedBy     string     `json:"merged_by,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	MergedAt     *time.Time `json:"merged_at,omitempty"`
	ClosedAt     *time.Time `json:"closed_at,omitempty"`
}

// MRComment represents a single discussion or inline diff review comment on a
// [MergeRequest]. When FilePath is non-empty, the comment is anchored to
// (FilePath, Line, Side) inside the MR diff viewer.
type MRComment struct {
	ID        string    `json:"id"`
	Repo      string    `json:"repo"`
	MRNumber  int       `json:"mr_number"`
	Author    string    `json:"author"`
	Body      string    `json:"body"`
	FilePath  string    `json:"file_path,omitempty"`
	Line      int       `json:"line,omitempty"`
	Side      string    `json:"side,omitempty"` // "additions" or "deletions"
	CreatedAt time.Time `json:"created_at"`
}

// MergeRequestStore persists Git merge requests and discussion comments.
type MergeRequestStore interface {
	ListMergeRequests(ctx context.Context, repo, state string) ([]MergeRequest, error)
	GetMergeRequest(ctx context.Context, repo string, number int) (*MergeRequest, error)
	CreateMergeRequest(ctx context.Context, mr MergeRequest) (MergeRequest, error)
	UpdateMergeRequest(ctx context.Context, mr MergeRequest) error
	ListMRComments(ctx context.Context, repo string, number int) ([]MRComment, error)
	AddMRComment(ctx context.Context, comment MRComment) (MRComment, error)
	DeleteRepoMergeRequests(ctx context.Context, repo string) error
}

type ociMRDoc struct {
	Version  int            `json:"version"`
	Requests []MergeRequest `json:"requests"`
	Comments []MRComment    `json:"comments"`
}

// OCIMergeRequestStore implements [MergeRequestStore] on top of any [oci.Registry]
// (such as ocis3 or ocimem) using CAS-updated cairn-internal/merge-requests:_index.
type OCIMergeRequestStore struct {
	reg oci.Registry
	mu  sync.Mutex
}

var _ MergeRequestStore = (*OCIMergeRequestStore)(nil)

// NewOCIMergeRequestStore constructs an OCI-manifest-backed [MergeRequestStore].
func NewOCIMergeRequestStore(reg oci.Registry) *OCIMergeRequestStore {
	return &OCIMergeRequestStore{reg: reg}
}

func (s *OCIMergeRequestStore) load(ctx context.Context) (*ociMRDoc, oci.Digest, error) {
	mr, err := s.reg.GetTag(ctx, ociMRRepo, ociMRTag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return &ociMRDoc{Version: 1}, "", nil
		}
		return nil, "", err
	}
	desc := mr.Descriptor()
	raw, readErr := ReadAllBounded(mr, 4<<20)
	_ = mr.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var m oci.IndexOrManifest
	if err := json.Unmarshal(raw, &m); err != nil || m.Config == nil {
		return nil, "", fmt.Errorf("corrupt %s manifest", ociMRRepo)
	}
	br, err := s.reg.GetBlob(ctx, ociMRRepo, m.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	cfgRaw, readErr := ReadAllBounded(br, 16<<20)
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var doc ociMRDoc
	if err := json.Unmarshal(cfgRaw, &doc); err != nil {
		return nil, "", fmt.Errorf("decode %s config: %w", ociMRRepo, err)
	}
	if doc.Version == 0 {
		doc.Version = 1
	}
	return &doc, desc.Digest, nil
}

func (s *OCIMergeRequestStore) mutate(ctx context.Context, fn func(doc *ociMRDoc) (bool, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var lastErr error
	for range ociMRCASRetries {
		doc, prevDigest, err := s.load(ctx)
		if err != nil {
			return err
		}
		changed, err := fn(doc)
		if err != nil {
			return err
		}
		if !changed {
			return nil
		}
		cfgBytes, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		cfgSum := sha256.Sum256(cfgBytes)
		cfgDesc := oci.Descriptor{
			MediaType: ociMRConfigType,
			Digest:    oci.Digest("sha256:" + hex.EncodeToString(cfgSum[:])),
			Size:      int64(len(cfgBytes)),
		}
		if _, err := s.reg.PushBlob(ctx, ociMRRepo, cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
			return err
		}
		m := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ociMRArtifactType,
			Config:        &cfgDesc,
		}
		mBytes, err := json.Marshal(m)
		if err != nil {
			return err
		}
		if _, err := PushManifestCAS(ctx, s.reg, ociMRRepo, mBytes, oci.MediaTypeImageManifest, ociMRTag, prevDigest); err != nil {
			if errors.Is(err, oci.ErrPreconditionFailed) {
				lastErr = err
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("concurrent merge request update failed after %d retries: %w", ociMRCASRetries, lastErr)
}

func (s *OCIMergeRequestStore) ListMergeRequests(ctx context.Context, repo, state string) ([]MergeRequest, error) {
	doc, _, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	var out []MergeRequest
	for _, mr := range doc.Requests {
		if repo != "" && mr.Repo != repo {
			continue
		}
		if state != "" && mr.State != state {
			continue
		}
		out = append(out, mr)
	}
	slices.SortFunc(out, func(a, b MergeRequest) int {
		if a.Number != b.Number {
			return b.Number - a.Number
		}
		return bytes.Compare([]byte(a.Repo), []byte(b.Repo))
	})
	return out, nil
}

func (s *OCIMergeRequestStore) GetMergeRequest(ctx context.Context, repo string, number int) (*MergeRequest, error) {
	doc, _, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	for _, mr := range doc.Requests {
		if mr.Repo == repo && mr.Number == number {
			cp := mr
			return &cp, nil
		}
	}
	return nil, ErrMergeRequestNotFound
}

func (s *OCIMergeRequestStore) CreateMergeRequest(ctx context.Context, mr MergeRequest) (MergeRequest, error) {
	now := time.Now().UTC()
	if mr.CreatedAt.IsZero() {
		mr.CreatedAt = now
	}
	if mr.UpdatedAt.IsZero() {
		mr.UpdatedAt = now
	}
	if mr.State == "" {
		mr.State = MRStateOpen
	}
	var created MergeRequest
	err := s.mutate(ctx, func(doc *ociMRDoc) (bool, error) {
		maxNum := 0
		for _, cur := range doc.Requests {
			if cur.Repo == mr.Repo && cur.Number > maxNum {
				maxNum = cur.Number
			}
		}
		mr.Number = maxNum + 1
		doc.Requests = append(doc.Requests, mr)
		created = mr
		return true, nil
	})
	if err != nil {
		return MergeRequest{}, err
	}
	return created, nil
}

func (s *OCIMergeRequestStore) UpdateMergeRequest(ctx context.Context, mr MergeRequest) error {
	if mr.UpdatedAt.IsZero() {
		mr.UpdatedAt = time.Now().UTC()
	}
	return s.mutate(ctx, func(doc *ociMRDoc) (bool, error) {
		for i := range doc.Requests {
			if doc.Requests[i].Repo == mr.Repo && doc.Requests[i].Number == mr.Number {
				doc.Requests[i] = mr
				return true, nil
			}
		}
		return false, ErrMergeRequestNotFound
	})
}

func (s *OCIMergeRequestStore) ListMRComments(ctx context.Context, repo string, number int) ([]MRComment, error) {
	doc, _, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	var out []MRComment
	for _, c := range doc.Comments {
		if c.Repo == repo && c.MRNumber == number {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b MRComment) int {
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return 1
		}
		return bytes.Compare([]byte(a.ID), []byte(b.ID))
	})
	return out, nil
}

func (s *OCIMergeRequestStore) AddMRComment(ctx context.Context, comment MRComment) (MRComment, error) {
	if comment.CreatedAt.IsZero() {
		comment.CreatedAt = time.Now().UTC()
	}
	err := s.mutate(ctx, func(doc *ociMRDoc) (bool, error) {
		found := false
		for _, mr := range doc.Requests {
			if mr.Repo == comment.Repo && mr.Number == comment.MRNumber {
				found = true
				break
			}
		}
		if !found {
			return false, ErrMergeRequestNotFound
		}
		doc.Comments = append(doc.Comments, comment)
		return true, nil
	})
	if err != nil {
		return MRComment{}, err
	}
	return comment, nil
}

func (s *OCIMergeRequestStore) DeleteRepoMergeRequests(ctx context.Context, repo string) error {
	return s.mutate(ctx, func(doc *ociMRDoc) (bool, error) {
		changed := false
		nextReqs := doc.Requests[:0]
		for _, mr := range doc.Requests {
			if mr.Repo == repo {
				changed = true
				continue
			}
			nextReqs = append(nextReqs, mr)
		}
		doc.Requests = nextReqs
		nextComments := doc.Comments[:0]
		for _, c := range doc.Comments {
			if c.Repo == repo {
				changed = true
				continue
			}
			nextComments = append(nextComments, c)
		}
		doc.Comments = nextComments
		return changed, nil
	})
}
