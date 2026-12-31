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
	PRStateOpen   = "open"
	PRStateMerged = "merged"
	PRStateClosed = "closed"

	ociPRRepo         = "cairn-internal/pull-requests"
	ociPRTag          = "_index"
	ociPRArtifactType = "application/vnd.ohseeeye.cairn.pull-requests.v1"
	ociPRConfigType   = "application/vnd.ohseeeye.cairn.pull-requests.v1+json"
	ociPRCASRetries   = 10
)

// ErrPullRequestNotFound is returned when a requested PR does not exist.
var ErrPullRequestNotFound = errors.New("pull request not found")

// PullRequest represents a lightweight Git pull request tracked by Cairn.
type PullRequest struct {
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

// PRComment represents a single discussion or inline diff review comment on a
// [PullRequest]. When FilePath is non-empty, the comment is anchored to
// (FilePath, Line, Side) inside the PR diff viewer.
type PRComment struct {
	ID        string    `json:"id"`
	Repo      string    `json:"repo"`
	PRNumber  int       `json:"pr_number"`
	Author    string    `json:"author"`
	Body      string    `json:"body"`
	FilePath  string    `json:"file_path,omitempty"`
	Line      int       `json:"line,omitempty"`
	Side      string    `json:"side,omitempty"` // "additions" or "deletions"
	CreatedAt time.Time `json:"created_at"`
}

// PullRequestStore persists Git pull requests and discussion comments.
type PullRequestStore interface {
	ListPullRequests(ctx context.Context, repo, state string) ([]PullRequest, error)
	GetPullRequest(ctx context.Context, repo string, number int) (*PullRequest, error)
	CreatePullRequest(ctx context.Context, pr PullRequest) (PullRequest, error)
	UpdatePullRequest(ctx context.Context, pr PullRequest) error
	ListPRComments(ctx context.Context, repo string, number int) ([]PRComment, error)
	AddPRComment(ctx context.Context, comment PRComment) (PRComment, error)
	DeleteRepoPullRequests(ctx context.Context, repo string) error
}

type ociPRDoc struct {
	Version  int           `json:"version"`
	Requests []PullRequest `json:"requests"`
	Comments []PRComment   `json:"comments"`
}

// OCIPullRequestStore implements [PullRequestStore] on top of any [oci.Registry]
// (such as ocis3 or ocimem) using CAS-updated cairn-internal/pull-requests:_index.
type OCIPullRequestStore struct {
	reg oci.Registry
	mu  sync.Mutex
}

var _ PullRequestStore = (*OCIPullRequestStore)(nil)

// NewOCIPullRequestStore constructs an OCI-manifest-backed [PullRequestStore].
func NewOCIPullRequestStore(reg oci.Registry) *OCIPullRequestStore {
	return &OCIPullRequestStore{reg: reg}
}

func (s *OCIPullRequestStore) load(ctx context.Context) (*ociPRDoc, oci.Digest, error) {
	mr, err := s.reg.GetTag(ctx, ociPRRepo, ociPRTag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return &ociPRDoc{Version: 1}, "", nil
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
		return nil, "", fmt.Errorf("corrupt %s manifest", ociPRRepo)
	}
	br, err := s.reg.GetBlob(ctx, ociPRRepo, m.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	cfgRaw, readErr := ReadAllBounded(br, 16<<20)
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var doc ociPRDoc
	if err := json.Unmarshal(cfgRaw, &doc); err != nil {
		return nil, "", fmt.Errorf("decode %s config: %w", ociPRRepo, err)
	}
	if doc.Version == 0 {
		doc.Version = 1
	}
	return &doc, desc.Digest, nil
}

func (s *OCIPullRequestStore) mutate(ctx context.Context, fn func(doc *ociPRDoc) (bool, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var lastErr error
	for range ociPRCASRetries {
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
			MediaType: ociPRConfigType,
			Digest:    oci.Digest("sha256:" + hex.EncodeToString(cfgSum[:])),
			Size:      int64(len(cfgBytes)),
		}
		if _, err := s.reg.PushBlob(ctx, ociPRRepo, cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
			return err
		}
		m := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ociPRArtifactType,
			Config:        &cfgDesc,
		}
		mBytes, err := json.Marshal(m)
		if err != nil {
			return err
		}
		if _, err := PushManifestCAS(ctx, s.reg, ociPRRepo, mBytes, oci.MediaTypeImageManifest, ociPRTag, prevDigest); err != nil {
			if errors.Is(err, oci.ErrPreconditionFailed) {
				lastErr = err
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("concurrent pull request update failed after %d retries: %w", ociPRCASRetries, lastErr)
}

func (s *OCIPullRequestStore) ListPullRequests(ctx context.Context, repo, state string) ([]PullRequest, error) {
	doc, _, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	var out []PullRequest
	for _, pr := range doc.Requests {
		if repo != "" && pr.Repo != repo {
			continue
		}
		if state != "" && pr.State != state {
			continue
		}
		out = append(out, pr)
	}
	slices.SortFunc(out, func(a, b PullRequest) int {
		if a.Number != b.Number {
			return b.Number - a.Number
		}
		return bytes.Compare([]byte(a.Repo), []byte(b.Repo))
	})
	return out, nil
}

func (s *OCIPullRequestStore) GetPullRequest(ctx context.Context, repo string, number int) (*PullRequest, error) {
	doc, _, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	for _, pr := range doc.Requests {
		if pr.Repo == repo && pr.Number == number {
			cp := pr
			return &cp, nil
		}
	}
	return nil, ErrPullRequestNotFound
}

func (s *OCIPullRequestStore) CreatePullRequest(ctx context.Context, pr PullRequest) (PullRequest, error) {
	now := time.Now().UTC()
	if pr.CreatedAt.IsZero() {
		pr.CreatedAt = now
	}
	if pr.UpdatedAt.IsZero() {
		pr.UpdatedAt = now
	}
	if pr.State == "" {
		pr.State = PRStateOpen
	}
	var created PullRequest
	err := s.mutate(ctx, func(doc *ociPRDoc) (bool, error) {
		maxNum := 0
		for _, cur := range doc.Requests {
			if cur.Repo == pr.Repo && cur.Number > maxNum {
				maxNum = cur.Number
			}
		}
		pr.Number = maxNum + 1
		doc.Requests = append(doc.Requests, pr)
		created = pr
		return true, nil
	})
	if err != nil {
		return PullRequest{}, err
	}
	return created, nil
}

func (s *OCIPullRequestStore) UpdatePullRequest(ctx context.Context, pr PullRequest) error {
	if pr.UpdatedAt.IsZero() {
		pr.UpdatedAt = time.Now().UTC()
	}
	return s.mutate(ctx, func(doc *ociPRDoc) (bool, error) {
		for i := range doc.Requests {
			if doc.Requests[i].Repo == pr.Repo && doc.Requests[i].Number == pr.Number {
				doc.Requests[i] = pr
				return true, nil
			}
		}
		return false, ErrPullRequestNotFound
	})
}

func (s *OCIPullRequestStore) ListPRComments(ctx context.Context, repo string, number int) ([]PRComment, error) {
	doc, _, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	var out []PRComment
	for _, c := range doc.Comments {
		if c.Repo == repo && c.PRNumber == number {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b PRComment) int {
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

func (s *OCIPullRequestStore) AddPRComment(ctx context.Context, comment PRComment) (PRComment, error) {
	if comment.CreatedAt.IsZero() {
		comment.CreatedAt = time.Now().UTC()
	}
	err := s.mutate(ctx, func(doc *ociPRDoc) (bool, error) {
		found := false
		for _, pr := range doc.Requests {
			if pr.Repo == comment.Repo && pr.Number == comment.PRNumber {
				found = true
				break
			}
		}
		if !found {
			return false, ErrPullRequestNotFound
		}
		doc.Comments = append(doc.Comments, comment)
		return true, nil
	})
	if err != nil {
		return PRComment{}, err
	}
	return comment, nil
}

func (s *OCIPullRequestStore) DeleteRepoPullRequests(ctx context.Context, repo string) error {
	return s.mutate(ctx, func(doc *ociPRDoc) (bool, error) {
		changed := false
		nextReqs := doc.Requests[:0]
		for _, pr := range doc.Requests {
			if pr.Repo == repo {
				changed = true
				continue
			}
			nextReqs = append(nextReqs, pr)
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
