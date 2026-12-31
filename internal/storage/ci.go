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
	"slices"
	"sync"
	"time"

	"github.com/ohseeeye/oci"
)

const (
	CIStatusQueued   = "queued"
	CIStatusRunning  = "running"
	CIStatusPassed   = "passed"
	CIStatusFailed   = "failed"
	CIStatusCanceled = "canceled"
	CIStatusSkipped  = "skipped"

	CIEventPush   = "push"
	CIEventTag    = "tag"
	CIEventPR     = "pr"
	CIEventManual = "manual"

	ociCIRepo         = "cairn-internal/ci-runs"
	ociCITag          = "_index"
	ociCIArtifactType = "application/vnd.ohseeeye.cairn.ci.v1"
	ociCIConfigType   = "application/vnd.ohseeeye.cairn.ci.v1+json"
	ociCICASRetries   = 10
	maxOCICIRunsKept  = 200
)

// ErrCIRunNotFound is returned when a requested CI run does not exist.
var ErrCIRunNotFound = errors.New("CI run not found")

// PublishedArtifact records a container image, release binary, or package
// uploaded by a CI job back into Cairn.
type PublishedArtifact struct {
	Type    string `json:"type"`              // "oci", "generic", "npm", "pypi", "go", "apt", etc.
	Name    string `json:"name"`              // e.g. "ohseeeye/cairn:v1.2.3" or "cairn-linux-amd64"
	Version string `json:"version,omitempty"` // e.g. "v1.2.3"
	URL     string `json:"url,omitempty"`     // Cairn UI link
}

// CIRun tracks a single pipeline execution triggered by a Git push, tag, MR, or
// manual action.
type CIRun struct {
	ID           string     `json:"id"`
	Repo         string     `json:"repo"` // OCI repo name, e.g. "acme/app/git"
	Number       int        `json:"number"`
	Event        string     `json:"event"`         // "push", "tag", "pr", "manual"
	Ref          string     `json:"ref"`           // e.g. "refs/heads/main", "refs/tags/v1.0.0"
	RefName      string     `json:"ref_name"`      // short name, e.g. "main", "v1.0.0"
	TargetBranch string     `json:"target_branch"` // set for PR events
	PRNumber     int        `json:"pr_number,omitempty"`
	CommitSHA    string     `json:"commit_sha"`
	TriggerUser  string     `json:"trigger_user,omitempty"`
	Status       string     `json:"status"` // queued, running, passed, failed, canceled, skipped
	ReleaseTag   string     `json:"release_tag,omitempty"`
	Error        string     `json:"error,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
}

// CIJob tracks one Compose service step inside a [CIRun].
type CIJob struct {
	RunID      string              `json:"run_id"`
	Repo       string              `json:"repo"`
	RunNumber  int                 `json:"run_number"`
	Name       string              `json:"name"`
	Status     string              `json:"status"` // queued, running, passed, failed, skipped, canceled
	ExitCode   int                 `json:"exit_code"`
	Logs       string              `json:"logs,omitempty"`
	Artifacts  []PublishedArtifact `json:"artifacts,omitempty"`
	StartedAt  *time.Time          `json:"started_at,omitempty"`
	FinishedAt *time.Time          `json:"finished_at,omitempty"`
}

// CIStore persists CI pipeline runs, per-job statuses, logs, and published
// artifact links.
type CIStore interface {
	ListCIRuns(ctx context.Context, repo string, limit int) ([]CIRun, error)
	GetCIRun(ctx context.Context, repo string, number int) (*CIRun, []CIJob, error)
	LatestCIRunForCommit(ctx context.Context, repo, sha string) (*CIRun, error)
	CreateCIRun(ctx context.Context, run CIRun, jobs []CIJob) (CIRun, error)
	UpdateCIRun(ctx context.Context, run CIRun) error
	UpdateCIJob(ctx context.Context, job CIJob) error
	FailIncompleteCIRuns(ctx context.Context, reason string) (int, error)
	DeleteRepoCIRuns(ctx context.Context, repo string) error
}

type ociCIDoc struct {
	Version int     `json:"version"`
	Runs    []CIRun `json:"runs"`
	Jobs    []CIJob `json:"jobs"`
}

// OCICIStore implements [CIStore] on top of any [oci.Registry] (such as ocis3
// or ocimem) using CAS-updated cairn-internal/ci-runs:_index.
type OCICIStore struct {
	reg oci.Registry
	mu  sync.Mutex
}

var _ CIStore = (*OCICIStore)(nil)

// NewOCICIStore constructs an OCI-manifest-backed [CIStore].
func NewOCICIStore(reg oci.Registry) *OCICIStore {
	return &OCICIStore{reg: reg}
}

func (s *OCICIStore) load(ctx context.Context) (*ociCIDoc, oci.Digest, error) {
	mr, err := s.reg.GetTag(ctx, ociCIRepo, ociCITag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return &ociCIDoc{Version: 1}, "", nil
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
		return nil, "", fmt.Errorf("corrupt %s manifest", ociCIRepo)
	}
	br, err := s.reg.GetBlob(ctx, ociCIRepo, m.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	cfgRaw, readErr := io.ReadAll(io.LimitReader(br, 32<<20))
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var doc ociCIDoc
	if err := json.Unmarshal(cfgRaw, &doc); err != nil {
		return nil, "", fmt.Errorf("decode %s config: %w", ociCIRepo, err)
	}
	if doc.Version == 0 {
		doc.Version = 1
	}
	return &doc, desc.Digest, nil
}

func (s *OCICIStore) mutate(ctx context.Context, fn func(doc *ociCIDoc) (bool, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var lastErr error
	for range ociCICASRetries {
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
			MediaType: ociCIConfigType,
			Digest:    oci.Digest("sha256:" + hex.EncodeToString(cfgSum[:])),
			Size:      int64(len(cfgBytes)),
		}
		if _, err := s.reg.PushBlob(ctx, ociCIRepo, cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
			return err
		}
		m := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ociCIArtifactType,
			Config:        &cfgDesc,
		}
		mBytes, err := json.Marshal(m)
		if err != nil {
			return err
		}
		if _, err := PushManifestCAS(ctx, s.reg, ociCIRepo, mBytes, oci.MediaTypeImageManifest, ociCITag, prevDigest); err != nil {
			if errors.Is(err, oci.ErrPreconditionFailed) {
				lastErr = err
				continue
			}
			return err
		}
		return nil
	}
	return fmt.Errorf("concurrent CI store update failed after %d retries: %w", ociCICASRetries, lastErr)
}

func (s *OCICIStore) ListCIRuns(ctx context.Context, repo string, limit int) ([]CIRun, error) {
	doc, _, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	var out []CIRun
	for _, r := range doc.Runs {
		if repo != "" && r.Repo != repo {
			continue
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b CIRun) int {
		if a.Number != b.Number {
			return b.Number - a.Number
		}
		return bytes.Compare([]byte(a.Repo), []byte(b.Repo))
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *OCICIStore) GetCIRun(ctx context.Context, repo string, number int) (*CIRun, []CIJob, error) {
	doc, _, err := s.load(ctx)
	if err != nil {
		return nil, nil, err
	}
	var found *CIRun
	for _, r := range doc.Runs {
		if r.Repo == repo && r.Number == number {
			cp := r
			found = &cp
			break
		}
	}
	if found == nil {
		return nil, nil, ErrCIRunNotFound
	}
	var jobs []CIJob
	for _, j := range doc.Jobs {
		if j.Repo == repo && j.RunNumber == number {
			jobs = append(jobs, j)
		}
	}
	return found, jobs, nil
}

func (s *OCICIStore) LatestCIRunForCommit(ctx context.Context, repo, sha string) (*CIRun, error) {
	doc, _, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	var latest *CIRun
	for _, r := range doc.Runs {
		if r.Repo == repo && r.CommitSHA == sha {
			if latest == nil || r.Number > latest.Number {
				cp := r
				latest = &cp
			}
		}
	}
	return latest, nil
}

func (s *OCICIStore) CreateCIRun(ctx context.Context, run CIRun, jobs []CIJob) (CIRun, error) {
	if run.CreatedAt.IsZero() {
		run.CreatedAt = time.Now().UTC()
	}
	if run.Status == "" {
		run.Status = CIStatusQueued
	}
	var created CIRun
	err := s.mutate(ctx, func(doc *ociCIDoc) (bool, error) {
		maxNum := 0
		for _, cur := range doc.Runs {
			if cur.Repo == run.Repo && cur.Number > maxNum {
				maxNum = cur.Number
			}
		}
		run.Number = maxNum + 1
		doc.Runs = append(doc.Runs, run)
		for _, j := range jobs {
			j.RunID = run.ID
			j.Repo = run.Repo
			j.RunNumber = run.Number
			if j.Status == "" {
				j.Status = CIStatusQueued
			}
			doc.Jobs = append(doc.Jobs, j)
		}
		// Keep OCI manifest size bounded by pruning oldest runs if total exceeds cap.
		if len(doc.Runs) > maxOCICIRunsKept {
			excess := len(doc.Runs) - maxOCICIRunsKept
			dropped := make(map[string]bool, excess)
			for _, old := range doc.Runs[:excess] {
				dropped[old.ID] = true
			}
			doc.Runs = doc.Runs[excess:]
			keptJobs := doc.Jobs[:0]
			for _, j := range doc.Jobs {
				if !dropped[j.RunID] {
					keptJobs = append(keptJobs, j)
				}
			}
			doc.Jobs = keptJobs
		}
		created = run
		return true, nil
	})
	if err != nil {
		return CIRun{}, err
	}
	return created, nil
}

func (s *OCICIStore) UpdateCIRun(ctx context.Context, run CIRun) error {
	return s.mutate(ctx, func(doc *ociCIDoc) (bool, error) {
		for i := range doc.Runs {
			if doc.Runs[i].Repo == run.Repo && doc.Runs[i].Number == run.Number {
				doc.Runs[i] = run
				return true, nil
			}
		}
		return false, ErrCIRunNotFound
	})
}

func (s *OCICIStore) UpdateCIJob(ctx context.Context, job CIJob) error {
	return s.mutate(ctx, func(doc *ociCIDoc) (bool, error) {
		for i := range doc.Jobs {
			if doc.Jobs[i].Repo == job.Repo && doc.Jobs[i].RunNumber == job.RunNumber && doc.Jobs[i].Name == job.Name {
				doc.Jobs[i] = job
				return true, nil
			}
		}
		doc.Jobs = append(doc.Jobs, job)
		return true, nil
	})
}

func (s *OCICIStore) FailIncompleteCIRuns(ctx context.Context, reason string) (int, error) {
	if reason == "" {
		reason = "interrupted by server restart"
	}
	now := time.Now().UTC()
	var count int
	err := s.mutate(ctx, func(doc *ociCIDoc) (bool, error) {
		changed := false
		affected := make(map[string]bool)
		for i := range doc.Runs {
			st := doc.Runs[i].Status
			if st == CIStatusQueued || st == CIStatusRunning {
				doc.Runs[i].Status = CIStatusFailed
				if doc.Runs[i].Error == "" {
					doc.Runs[i].Error = reason
				}
				doc.Runs[i].FinishedAt = &now
				affected[doc.Runs[i].ID] = true
				count++
				changed = true
			}
		}
		if changed {
			for i := range doc.Jobs {
				st := doc.Jobs[i].Status
				if affected[doc.Jobs[i].RunID] && (st == CIStatusQueued || st == CIStatusRunning) {
					doc.Jobs[i].Status = CIStatusFailed
					if doc.Jobs[i].ExitCode == 0 {
						doc.Jobs[i].ExitCode = 1
					}
					if doc.Jobs[i].Logs != "" && !bytes.HasSuffix([]byte(doc.Jobs[i].Logs), []byte("\n")) {
						doc.Jobs[i].Logs += "\n"
					}
					doc.Jobs[i].Logs += "ERROR: " + reason + "\n"
					doc.Jobs[i].FinishedAt = &now
				}
			}
		}
		return changed, nil
	})
	return count, err
}

func (s *OCICIStore) DeleteRepoCIRuns(ctx context.Context, repo string) error {
	return s.mutate(ctx, func(doc *ociCIDoc) (bool, error) {
		changed := false
		nextRuns := doc.Runs[:0]
		for _, r := range doc.Runs {
			if r.Repo == repo {
				changed = true
				continue
			}
			nextRuns = append(nextRuns, r)
		}
		doc.Runs = nextRuns
		nextJobs := doc.Jobs[:0]
		for _, j := range doc.Jobs {
			if j.Repo == repo {
				changed = true
				continue
			}
			nextJobs = append(nextJobs, j)
		}
		doc.Jobs = nextJobs
		return changed, nil
	})
}
