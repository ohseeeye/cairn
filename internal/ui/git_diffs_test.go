package ui_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/cairn/internal/ui"
)

func TestPierreDiffsAssetsEndpointsInlineCommentsAndCIAnnotations(t *testing.T) {
	backend, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	gStore := gitpkg.NewStore(backend)
	ociRepo := "acme/diffs/git"
	baseCommit := seedTestGitCommit(t, gStore, ociRepo, "acme/diffs", "refs/heads/main", plumbing.ZeroHash, "init", map[string]string{
		"main.go": "package main\n\nfunc main() {\n\tprintln(\"v1\")\n}\n",
	})
	headCommit := seedTestGitCommit(t, gStore, ociRepo, "acme/diffs", "refs/heads/feat", baseCommit, "update greeting", map[string]string{
		"main.go": "package main\n\nfunc main() {\n\tprintln(\"v2\")\n\tprintln(\"extra\")\n}\n",
	})

	mr, err := backend.CreateMergeRequest(t.Context(), storage.MergeRequest{
		Repo:         ociRepo,
		Title:        "Update greeting",
		Author:       "alice",
		SourceBranch: "feat",
		TargetBranch: "main",
		State:        storage.MRStateOpen,
		BaseSHA:      baseCommit.String(),
		HeadSHA:      headCommit.String(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Seed a failed CI run with a go vet diagnostic pointing at main.go:4.
	now := time.Now().UTC()
	if _, err := backend.CreateCIRun(t.Context(), storage.CIRun{
		ID:        "ci-fail-1",
		Repo:      ociRepo,
		Event:     storage.CIEventMR,
		Ref:       "refs/heads/feat",
		RefName:   "feat",
		MRNumber:  mr.Number,
		CommitSHA: headCommit.String(),
		Status:    storage.CIStatusFailed,
		CreatedAt: now,
	}, []storage.CIJob{{
		RunID:     "ci-fail-1",
		Repo:      ociRepo,
		Name:      "lint",
		Status:    storage.CIStatusFailed,
		ExitCode:  1,
		Logs:      "# acme/diffs\n./main.go:4:2: unreachable code after println\n",
		StartedAt: &now,
	}}); err != nil {
		t.Fatal(err)
	}

	h, err := ui.New(ui.Options{
		Registry:      backend,
		Catalog:       backend,
		Manifests:     backend,
		MergeRequests: backend,
		CIStore:       backend,
		AllowManage:   true,
		GitEnabled:    true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Embedded JS assets serve gzipped + ETag 304 + transparent gunzip.
	for _, assetPath := range []string{"/assets/cairn-diffs.js", "/assets/cairn-diffs-worker.js"} {
		req := httptest.NewRequest(http.MethodGet, "http://cairn.local"+assetPath, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" || rec.Header().Get("ETag") == "" {
			t.Fatalf("GET %s (gzip) = (%d, enc=%q, etag=%q)", assetPath, rec.Code, rec.Header().Get("Content-Encoding"), rec.Header().Get("ETag"))
		}

		req304 := httptest.NewRequest(http.MethodGet, "http://cairn.local"+assetPath, nil)
		req304.Header.Set("If-None-Match", rec.Header().Get("ETag"))
		rec304 := httptest.NewRecorder()
		h.ServeHTTP(rec304, req304)
		if rec304.Code != http.StatusNotModified {
			t.Fatalf("GET %s (If-None-Match) = %d; want 304", assetPath, rec304.Code)
		}

		reqPlain := httptest.NewRequest(http.MethodGet, "http://cairn.local"+assetPath, nil)
		recPlain := httptest.NewRecorder()
		h.ServeHTTP(recPlain, reqPlain)
		if recPlain.Code != http.StatusOK || recPlain.Header().Get("Content-Encoding") != "" || recPlain.Body.Len() < 1024 {
			t.Fatalf("GET %s (plain) = (%d, enc=%q, len=%d)", assetPath, recPlain.Code, recPlain.Header().Get("Content-Encoding"), recPlain.Body.Len())
		}
	}

	// 2. Post an inline review comment via JSON.
	commentPayload := `{"body":"Consider using log.Println instead.","file_path":"main.go","line":4,"side":"additions"}`
	postReq := httptest.NewRequest(http.MethodPost, "http://cairn.local/git/acme/diffs/-/mrs/1/comment", bytes.NewBufferString(commentPayload))
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set("Accept", "application/json")
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusCreated {
		t.Fatalf("POST inline comment = %d %q; want 201", postRec.Code, postRec.Body.String())
	}

	// 3. GET /-/diff-data?mr=1 returns full patch, inline comment, and CI annotation.
	diffRec := httptest.NewRecorder()
	h.ServeHTTP(diffRec, httptest.NewRequest(http.MethodGet, "http://cairn.local/git/acme/diffs/-/diff-data?mr=1", nil))
	if diffRec.Code != http.StatusOK {
		t.Fatalf("GET diff-data?mr=1 = %d %q", diffRec.Code, diffRec.Body.String())
	}
	var diffResp struct {
		Patch      string `json:"patch"`
		BaseSHA    string `json:"base_sha"`
		HeadSHA    string `json:"head_sha"`
		TotalFiles int    `json:"total_files"`
		TotalAdd   int    `json:"total_add"`
		TotalDel   int    `json:"total_del"`
		Comments   []struct {
			FilePath string `json:"file_path"`
			Line     int    `json:"line"`
			Body     string `json:"body"`
		} `json:"comments"`
		CIAnnotations []struct {
			Job      string `json:"job"`
			FilePath string `json:"file_path"`
			Line     int    `json:"line"`
			Message  string `json:"message"`
		} `json:"ci_annotations"`
	}
	if err := json.Unmarshal(diffRec.Body.Bytes(), &diffResp); err != nil {
		t.Fatalf("decode diff-data: %v", err)
	}
	if diffResp.TotalFiles != 1 || diffResp.TotalAdd != 2 || diffResp.TotalDel != 1 || !strings.Contains(diffResp.Patch, "+	println(\"v2\")") {
		t.Fatalf("unexpected diff-data stats/patch: files=%d +%d -%d patch=%q", diffResp.TotalFiles, diffResp.TotalAdd, diffResp.TotalDel, diffResp.Patch)
	}
	if len(diffResp.Comments) != 1 || diffResp.Comments[0].FilePath != "main.go" || diffResp.Comments[0].Line != 4 {
		t.Fatalf("unexpected inline comments: %+v", diffResp.Comments)
	}
	if len(diffResp.CIAnnotations) != 1 || diffResp.CIAnnotations[0].Job != "lint" || diffResp.CIAnnotations[0].FilePath != "main.go" || diffResp.CIAnnotations[0].Line != 4 {
		t.Fatalf("unexpected CI annotations: %+v", diffResp.CIAnnotations)
	}

	// 4. GET /-/diff-file returns full old & new file contents for hunk expansion.
	fileRec := httptest.NewRecorder()
	h.ServeHTTP(fileRec, httptest.NewRequest(http.MethodGet, "http://cairn.local/git/acme/diffs/-/diff-file?base="+baseCommit.String()+"&head="+headCommit.String()+"&path=main.go", nil))
	if fileRec.Code != http.StatusOK {
		t.Fatalf("GET diff-file = %d %q", fileRec.Code, fileRec.Body.String())
	}
	if !strings.Contains(fileRec.Body.String(), "v1") || !strings.Contains(fileRec.Body.String(), "v2") {
		t.Fatalf("unexpected diff-file payload: %s", fileRec.Body.String())
	}

	// 5. MR, Commit, and Compare HTML pages mount cairn-diff-app + script.
	for _, p := range []string{
		"/git/acme/diffs/-/mrs/1",
		"/git/acme/diffs/-/commit/" + headCommit.String(),
		"/git/acme/diffs/-/compare/main...feat",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://cairn.local"+p, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", p, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `class="cairn-diff-app"`) || !strings.Contains(body, `/assets/cairn-diffs.js`) {
			t.Errorf("GET %s missing cairn-diff-app mount or script tag", p)
		}
	}
}
