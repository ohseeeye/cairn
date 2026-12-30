package ui

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/format/diff"
	"github.com/go-git/go-git/v5/plumbing/object"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage"
)

//go:embed static/cairn-diffs.js.gz
var cairnDiffsJSGz []byte

//go:embed static/cairn-diffs-worker.js.gz
var cairnDiffsWorkerJSGz []byte

var (
	cairnDiffsJSETag       = computeAssetETag(cairnDiffsJSGz)
	cairnDiffsWorkerJSETag = computeAssetETag(cairnDiffsWorkerJSGz)
)

const (
	maxDiffPatchBytes   = 25 << 20 // 25 MiB full patch limit for client-side @pierre/diffs
	maxDiffFileReadSize = 4 << 20  // 4 MiB per-file limit for on-demand hunk expansion
	maxCIAnnotations    = 100
)

func computeAssetETag(b []byte) string {
	sum := sha256.Sum256(b)
	return `"` + hex.EncodeToString(sum[:8]) + `"`
}

func serveEmbeddedGzipJS(w http.ResponseWriter, r *http.Request, gz []byte, etag string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("Vary", "Accept-Encoding")
	w.Header().Set("ETag", etag)
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", strconv.Itoa(len(gz)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(gz)
		return
	}

	gr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		http.Error(w, "asset error", http.StatusInternalServerError)
		return
	}
	defer gr.Close()
	raw, err := io.ReadAll(gr)
	if err != nil {
		http.Error(w, "asset error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(raw)
}

type inlineCommentJSON struct {
	ID        string `json:"id"`
	Author    string `json:"author"`
	Body      string `json:"body"`
	CreatedAt string `json:"created_at"`
	FilePath  string `json:"file_path"`
	Line      int    `json:"line"`
	Side      string `json:"side"`
}

type ciAnnotationJSON struct {
	Job      string `json:"job"`
	FilePath string `json:"file_path"`
	Line     int    `json:"line"`
	Level    string `json:"level"` // "error" or "warning"
	Message  string `json:"message"`
}

type diffDataResponse struct {
	Patch         string              `json:"patch"`
	BaseSHA       string              `json:"base_sha"`
	HeadSHA       string              `json:"head_sha"`
	TotalFiles    int                 `json:"total_files"`
	TotalAdd      int                 `json:"total_add"`
	TotalDel      int                 `json:"total_del"`
	Truncated     bool                `json:"truncated,omitempty"`
	Comments      []inlineCommentJSON `json:"comments,omitempty"`
	CIAnnotations []ciAnnotationJSON  `json:"ci_annotations,omitempty"`
}

type diffFileResponse struct {
	OldContents string `json:"old_contents"`
	NewContents string `json:"new_contents"`
	HasOld      bool   `json:"has_old"`
	HasNew      bool   `json:"has_new"`
}

func (h *handler) handleGitDiffData(
	w http.ResponseWriter,
	r *http.Request,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ociRepo string,
) {
	q := r.URL.Query()
	var (
		fromTree   *object.Tree
		toTree     *object.Tree
		baseSHA    string
		headSHA    string
		comments   []inlineCommentJSON
		ciJobs     []storage.CIJob
		resolveErr error
	)

	switch {
	case q.Get("mr") != "":
		if h.opts.MergeRequests == nil {
			http.NotFound(w, r)
			return
		}
		num, err := strconv.Atoi(strings.TrimSpace(q.Get("mr")))
		if err != nil || num <= 0 {
			http.Error(w, "invalid mr parameter", http.StatusBadRequest)
			return
		}
		mr, err := h.opts.MergeRequests.GetMergeRequest(r.Context(), ociRepo, num)
		if err != nil {
			if errors.Is(err, storage.ErrMergeRequestNotFound) {
				http.NotFound(w, r)
				return
			}
			http.Error(w, "failed to load merge request", http.StatusInternalServerError)
			return
		}
		baseSHA = mr.BaseSHA
		headSHA = mr.HeadSHA
		if mr.State == storage.MRStateOpen {
			if liveTarget := st.Refs["refs/heads/"+mr.TargetBranch]; liveTarget != "" {
				baseSHA = liveTarget
			}
			if liveSource := st.Refs["refs/heads/"+mr.SourceBranch]; liveSource != "" {
				headSHA = liveSource
			}
		}
		if len(baseSHA) == 40 && len(headSHA) == 40 {
			baseCommit, bErr := object.GetCommit(objStore, plumbing.NewHash(baseSHA))
			headCommit, hErr := object.GetCommit(objStore, plumbing.NewHash(headSHA))
			if bErr == nil && hErr == nil && baseCommit.Hash != headCommit.Hash {
				diffBase := baseCommit
				if bases, err := baseCommit.MergeBase(headCommit); err == nil && len(bases) > 0 {
					diffBase = bases[0]
					baseSHA = diffBase.Hash.String()
				}
				fromTree, _ = diffBase.Tree()
				toTree, _ = headCommit.Tree()
			}
		}
		if rawComments, err := h.opts.MergeRequests.ListMRComments(r.Context(), ociRepo, num); err == nil {
			for _, c := range rawComments {
				if c.FilePath == "" || c.Line <= 0 {
					continue
				}
				side := c.Side
				if side != "deletions" {
					side = "additions"
				}
				comments = append(comments, inlineCommentJSON{
					ID:        c.ID,
					Author:    c.Author,
					Body:      c.Body,
					CreatedAt: c.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
					FilePath:  c.FilePath,
					Line:      c.Line,
					Side:      side,
				})
			}
		}
		if h.opts.CIStore != nil && headSHA != "" {
			if run, err := h.opts.CIStore.LatestCIRunForCommit(r.Context(), ociRepo, headSHA); err == nil && run != nil && run.Status == storage.CIStatusFailed {
				if _, jobs, err := h.opts.CIStore.GetCIRun(r.Context(), ociRepo, run.Number); err == nil {
					ciJobs = jobs
				}
			}
		}

	case q.Get("commit") != "":
		sha := strings.TrimSpace(q.Get("commit"))
		if len(sha) != 40 || !isHexString(sha) {
			http.Error(w, "invalid commit sha", http.StatusBadRequest)
			return
		}
		commit, err := object.GetCommit(objStore, plumbing.NewHash(sha))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		headSHA = commit.Hash.String()
		toTree, resolveErr = commit.Tree()
		if resolveErr != nil {
			http.Error(w, "failed to load commit tree", http.StatusInternalServerError)
			return
		}
		if len(commit.ParentHashes) > 0 {
			if parent, err := object.GetCommit(objStore, commit.ParentHashes[0]); err == nil {
				baseSHA = parent.Hash.String()
				fromTree, _ = parent.Tree()
			}
		}
		if h.opts.CIStore != nil {
			if run, err := h.opts.CIStore.LatestCIRunForCommit(r.Context(), ociRepo, headSHA); err == nil && run != nil && run.Status == storage.CIStatusFailed {
				if _, jobs, err := h.opts.CIStore.GetCIRun(r.Context(), ociRepo, run.Number); err == nil {
					ciJobs = jobs
				}
			}
		}

	case q.Get("base") != "" && q.Get("head") != "":
		baseCommit, bErr := resolveCommitForRef(st, objStore, strings.TrimSpace(q.Get("base")))
		headCommit, hErr := resolveCommitForRef(st, objStore, strings.TrimSpace(q.Get("head")))
		if bErr != nil || hErr != nil {
			http.NotFound(w, r)
			return
		}
		diffBase := baseCommit
		if q.Get("mode") != "two" {
			if bases, err := baseCommit.MergeBase(headCommit); err == nil && len(bases) > 0 {
				diffBase = bases[0]
			}
		}
		baseSHA = diffBase.Hash.String()
		headSHA = headCommit.Hash.String()
		if diffBase.Hash != headCommit.Hash {
			fromTree, _ = diffBase.Tree()
			toTree, _ = headCommit.Tree()
		}

	default:
		http.Error(w, "missing mr, commit, or base+head parameters", http.StatusBadRequest)
		return
	}

	resp := diffDataResponse{
		BaseSHA:  baseSHA,
		HeadSHA:  headSHA,
		Comments: comments,
	}

	if fromTree != nil || toTree != nil {
		if fromTree == nil {
			fromTree = &object.Tree{}
		}
		if toTree == nil {
			toTree = &object.Tree{}
		}
		patch, err := fromTree.Patch(toTree)
		if err != nil {
			http.Error(w, "failed to compute diff patch", http.StatusInternalServerError)
			return
		}

		changedFiles := make(map[string]bool)
		var patchBuf bytes.Buffer
		encoder := diff.NewUnifiedEncoder(&patchBuf, diff.DefaultContextLines)
		for _, fp := range patch.FilePatches() {
			from, to := fp.Files()
			if to != nil {
				changedFiles[to.Path()] = true
			} else if from != nil {
				changedFiles[from.Path()] = true
			}
			resp.TotalFiles++
			if !fp.IsBinary() {
				for _, ch := range fp.Chunks() {
					content := ch.Content()
					if content == "" {
						continue
					}
					n := strings.Count(strings.TrimSuffix(content, "\n"), "\n") + 1
					switch ch.Type() {
					case diff.Add:
						resp.TotalAdd += n
					case diff.Delete:
						resp.TotalDel += n
					}
				}
			}
		}

		if err := encoder.Encode(patch); err == nil {
			if patchBuf.Len() > maxDiffPatchBytes {
				resp.Patch = patchBuf.String()[:maxDiffPatchBytes]
				resp.Truncated = true
			} else {
				resp.Patch = patchBuf.String()
			}
		}

		if len(ciJobs) > 0 && len(changedFiles) > 0 {
			resp.CIAnnotations = extractCIAnnotations(ciJobs, changedFiles)
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

func (h *handler) handleGitDiffFile(
	w http.ResponseWriter,
	r *http.Request,
	objStore *gitpkg.ObjectStore,
) {
	q := r.URL.Query()
	baseSHA := strings.TrimSpace(q.Get("base"))
	headSHA := strings.TrimSpace(q.Get("head"))
	filePath := cleanSubPath(q.Get("path"))
	oldPath := cleanSubPath(q.Get("old_path"))
	if oldPath == "" {
		oldPath = filePath
	}
	if filePath == "" {
		http.Error(w, "missing path", http.StatusBadRequest)
		return
	}

	readFileAt := func(sha, p string) (string, bool) {
		if len(sha) != 40 || !isHexString(sha) || p == "" {
			return "", false
		}
		c, err := object.GetCommit(objStore, plumbing.NewHash(sha))
		if err != nil {
			return "", false
		}
		t, err := c.Tree()
		if err != nil {
			return "", false
		}
		f, err := t.File(p)
		if err != nil || f.Size > maxDiffFileReadSize {
			return "", false
		}
		rc, err := f.Reader()
		if err != nil {
			return "", false
		}
		defer rc.Close()
		raw, err := io.ReadAll(io.LimitReader(rc, maxDiffFileReadSize))
		if err != nil {
			return "", false
		}
		return string(raw), true
	}

	oldContents, hasOld := readFileAt(baseSHA, oldPath)
	newContents, hasNew := readFileAt(headSHA, filePath)

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(diffFileResponse{
		OldContents: oldContents,
		NewContents: newContents,
		HasOld:      hasOld,
		HasNew:      hasNew,
	})
}

// ciDiagRE matches common compiler, go vet, go test, eslint, rustc, and linter
// file:line[:col]: message lines in CI job logs.
var ciDiagRE = regexp.MustCompile(`(?m)^(?:\s*(?:\./)?)([A-Za-z0-9_./-]+\.[A-Za-z0-9]+):(\d+)(?::\d+)?:\s+(.+)$`)

func extractCIAnnotations(jobs []storage.CIJob, changedFiles map[string]bool) []ciAnnotationJSON {
	// Build unique basename lookup so go test's relative filenames (e.g. "git_test.go:572:")
	// map cleanly to "internal/git/git_test.go".
	byBase := make(map[string]string, len(changedFiles))
	ambiguous := make(map[string]bool)
	for f := range changedFiles {
		b := path.Base(f)
		if existing, ok := byBase[b]; ok && existing != f {
			ambiguous[b] = true
		} else {
			byBase[b] = f
		}
	}

	type dedupKey struct {
		job  string
		file string
		line int
		msg  string
	}
	seen := make(map[dedupKey]bool)
	var out []ciAnnotationJSON

	for _, job := range jobs {
		if job.Status != storage.CIStatusFailed || job.Logs == "" {
			continue
		}
		for _, m := range ciDiagRE.FindAllStringSubmatch(job.Logs, -1) {
			rawFile := strings.TrimPrefix(path.Clean(m[1]), "./")
			lineNum, err := strconv.Atoi(m[2])
			if err != nil || lineNum <= 0 {
				continue
			}
			msg := strings.TrimSpace(m[3])
			if msg == "" {
				continue
			}

			resolved := ""
			if changedFiles[rawFile] {
				resolved = rawFile
			} else if !strings.Contains(rawFile, "/") && !ambiguous[rawFile] && byBase[rawFile] != "" {
				resolved = byBase[rawFile]
			} else {
				for cf := range changedFiles {
					if strings.HasSuffix(cf, "/"+rawFile) {
						resolved = cf
						break
					}
				}
			}
			if resolved == "" {
				continue
			}
			dk := dedupKey{job: job.Name, file: resolved, line: lineNum, msg: msg}
			if seen[dk] {
				continue
			}
			seen[dk] = true

			level := "error"
			if strings.HasPrefix(strings.ToLower(msg), "warning:") {
				level = "warning"
			}
			out = append(out, ciAnnotationJSON{
				Job:      job.Name,
				FilePath: resolved,
				Line:     lineNum,
				Level:    level,
				Message:  msg,
			})
			if len(out) >= maxCIAnnotations {
				return out
			}
		}
	}
	return out
}
