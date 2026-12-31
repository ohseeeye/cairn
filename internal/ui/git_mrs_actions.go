package ui

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
)

func (h *handler) handleGitMRCreateSubmit(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName string) {
	if !p.Can(ociRepo, auth.ActionPush) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	store := gitpkg.NewStore(h.scopedReg)
	st, _, err := store.LoadState(r.Context(), ociRepo)
	if err != nil || st == nil {
		http.NotFound(w, r)
		return
	}
	if st.Name != "" {
		displayName = st.Name
	}

	sourceBranch := strings.TrimPrefix(strings.TrimSpace(r.FormValue("source_branch")), "refs/heads/")
	targetBranch := strings.TrimPrefix(strings.TrimSpace(r.FormValue("target_branch")), "refs/heads/")
	title := strings.TrimSpace(r.FormValue("title"))
	desc := strings.TrimSpace(r.FormValue("description"))
	baseURL := packages.ExternalBaseURL(r, h.opts.ExternalURL)

	renderErr := func(status int, msg string) {
		h.renderGitMRNew(w, r, p, st, ociRepo, displayName, baseURL, status, sourceBranch, targetBranch, title, desc, msg)
	}

	if sourceBranch == "" || targetBranch == "" {
		renderErr(http.StatusBadRequest, "Source and target branches are required.")
		return
	}
	if sourceBranch == targetBranch {
		renderErr(http.StatusBadRequest, "Source and target branches must be different.")
		return
	}
	headSHA := st.Refs["refs/heads/"+sourceBranch]
	baseSHA := st.Refs["refs/heads/"+targetBranch]
	if headSHA == "" {
		renderErr(http.StatusBadRequest, fmt.Sprintf("Source branch %q does not exist.", sourceBranch))
		return
	}
	if baseSHA == "" {
		renderErr(http.StatusBadRequest, fmt.Sprintf("Target branch %q does not exist.", targetBranch))
		return
	}
	const (
		maxMRTitleBytes = 256
		maxMRBodyBytes  = 64 << 10 // 64 KiB
	)
	if title == "" {
		title = fmt.Sprintf("Merge %s into %s", sourceBranch, targetBranch)
	}
	if len(title) > maxMRTitleBytes {
		renderErr(http.StatusBadRequest, fmt.Sprintf("Title must not exceed %d characters.", maxMRTitleBytes))
		return
	}
	if len(desc) > maxMRBodyBytes {
		renderErr(http.StatusBadRequest, "Description exceeds the 64 KiB limit.")
		return
	}

	author := p.DisplayName()
	if author == "" {
		author = "local"
	}
	created, err := h.opts.MergeRequests.CreateMergeRequest(r.Context(), storage.MergeRequest{
		Repo:         ociRepo,
		Title:        title,
		Description:  desc,
		Author:       author,
		SourceBranch: sourceBranch,
		TargetBranch: targetBranch,
		State:        storage.MRStateOpen,
		BaseSHA:      baseSHA,
		HeadSHA:      headSHA,
	})
	if err != nil {
		renderErr(http.StatusInternalServerError, "Failed to create merge request: "+err.Error())
		return
	}
	if h.opts.CIManager != nil {
		_, _ = h.opts.CIManager.TriggerMR(r.Context(), ociRepo, displayName, created.Number, sourceBranch, targetBranch, headSHA, author)
	}
	redirectWithFlash(w, r, fmt.Sprintf("/git/%s/-/mrs/%d", displayName, created.Number), "msg", fmt.Sprintf("Opened merge request #%d", created.Number))
}

func (h *handler) handleGitMRCommentSubmit(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName string, number int) {
	if !p.Can(ociRepo, auth.ActionPull) || (h.opts.Auth != nil && p.Anonymous) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	isJSON := strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") ||
		strings.Contains(r.Header.Get("Accept"), "application/json")
	detailURL := fmt.Sprintf("/git/%s/-/mrs/%d", displayName, number)

	var (
		body     string
		filePath string
		line     int
		side     string
	)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var req struct {
			Body     string `json:"body"`
			FilePath string `json:"file_path"`
			Line     int    `json:"line"`
			Side     string `json:"side"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON payload", http.StatusBadRequest)
			return
		}
		body = strings.TrimSpace(req.Body)
		filePath = cleanSubPath(req.FilePath)
		line = req.Line
		side = strings.TrimSpace(req.Side)
	} else {
		body = strings.TrimSpace(r.FormValue("body"))
		filePath = cleanSubPath(r.FormValue("file_path"))
		if rawLine := strings.TrimSpace(r.FormValue("line")); rawLine != "" {
			if n, err := strconv.Atoi(rawLine); err == nil && n > 0 {
				line = n
			}
		}
		side = strings.TrimSpace(r.FormValue("side"))
	}
	if filePath != "" {
		if line <= 0 {
			line = 1
		}
		if side != "deletions" {
			side = "additions"
		}
	} else {
		line = 0
		side = ""
	}

	fail := func(status int, msg string) {
		if isJSON {
			http.Error(w, msg, status)
			return
		}
		redirectWithFlash(w, r, detailURL, "err", msg)
	}

	if body == "" {
		fail(http.StatusBadRequest, "Comment body must not be empty")
		return
	}
	if len(body) > 64<<10 {
		fail(http.StatusRequestEntityTooLarge, "Comment body exceeds 64 KiB limit")
		return
	}
	author := p.DisplayName()
	if author == "" {
		author = "local"
	}
	var idBytes [12]byte
	_, _ = rand.Read(idBytes[:])
	created, err := h.opts.MergeRequests.AddMRComment(r.Context(), storage.MRComment{
		ID:       hex.EncodeToString(idBytes[:]),
		Repo:     ociRepo,
		MRNumber: number,
		Author:   author,
		Body:     body,
		FilePath: filePath,
		Line:     line,
		Side:     side,
	})
	if err != nil {
		fail(http.StatusInternalServerError, "Failed to post comment: "+err.Error())
		return
	}
	if isJSON {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(inlineCommentJSON{
			ID:        created.ID,
			Author:    created.Author,
			Body:      created.Body,
			CreatedAt: created.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
			FilePath:  created.FilePath,
			Line:      created.Line,
			Side:      created.Side,
		})
		return
	}
	redirectWithFlash(w, r, detailURL, "msg", "Comment added")
}

func (h *handler) handleGitMRMergeSubmit(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName string, number int) {
	if !p.Can(ociRepo, auth.ActionPush) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	detailURL := fmt.Sprintf("/git/%s/-/mrs/%d", displayName, number)
	mr, err := h.opts.MergeRequests.GetMergeRequest(r.Context(), ociRepo, number)
	if err != nil {
		if errors.Is(err, storage.ErrMergeRequestNotFound) {
			http.NotFound(w, r)
			return
		}
		redirectWithFlash(w, r, detailURL, "err", err.Error())
		return
	}
	if mr.State != storage.MRStateOpen {
		redirectWithFlash(w, r, detailURL, "err", "Only open merge requests can be merged")
		return
	}

	expectedHeadSHA := strings.TrimSpace(r.FormValue("head_sha"))
	if expectedHeadSHA == "" {
		redirectWithFlash(w, r, detailURL, "err", "Missing head_sha; reload and review the latest commits before merging")
		return
	}

	method := gitpkg.MergeMethod(strings.TrimSpace(r.FormValue("method")))
	if method == "" {
		if h.opts.Status.RequireSignedPushes {
			method = gitpkg.MergeMethodFF
		} else {
			method = gitpkg.MergeMethodMerge
		}
	}
	if h.opts.Status.RequireSignedPushes && method != gitpkg.MergeMethodFF {
		redirectWithFlash(w, r, detailURL, "err", "Only fast-forward merges are permitted when require_signed_pushes is enabled")
		return
	}
	deleteSource := r.FormValue("delete_source") == "1"
	if deleteSource && !p.Can(ociRepo, auth.ActionDelete) {
		deleteSource = false
	}

	authorName := p.DisplayName()
	if authorName == "" {
		authorName = "Cairn"
	}
	authorEmail := authorName
	if !strings.Contains(authorEmail, "@") {
		authorEmail += "@cairn.local"
	}

	commitMsg := fmt.Sprintf("%s (!%d)", mr.Title, mr.Number)
	if method == gitpkg.MergeMethodMerge {
		commitMsg = fmt.Sprintf("Merge branch %q into %s (!%d)\n\n%s", mr.SourceBranch, mr.TargetBranch, mr.Number, mr.Title)
	} else if method == gitpkg.MergeMethodSquash && strings.TrimSpace(mr.Description) != "" {
		commitMsg = fmt.Sprintf("%s (!%d)\n\n%s", mr.Title, mr.Number, strings.TrimSpace(mr.Description))
	}

	store := gitpkg.NewStore(h.scopedReg)
	res, err := store.MergeBranches(r.Context(), ociRepo, gitpkg.MergeOptions{
		SourceBranch:       mr.SourceBranch,
		TargetBranch:       mr.TargetBranch,
		Method:             method,
		AuthorName:         authorName,
		AuthorEmail:        authorEmail,
		CommitMessage:      commitMsg,
		DeleteSourceBranch: deleteSource,
		ExpectedHeadSHA:    expectedHeadSHA,
	})
	if err != nil {
		if errors.Is(err, gitpkg.ErrMergeRefChanged) {
			if st, _, loadErr := store.LoadState(r.Context(), ociRepo); loadErr == nil && st != nil {
				if liveHead := st.Refs["refs/heads/"+mr.SourceBranch]; liveHead != "" && liveHead != mr.HeadSHA {
					mr.HeadSHA = liveHead
					mr.UpdatedAt = time.Now().UTC()
					_ = h.opts.MergeRequests.UpdateMergeRequest(r.Context(), *mr)
				}
			}
			redirectWithFlash(w, r, detailURL, "err", "Source branch changed since you loaded this page; please review the updated diff before merging")
			return
		}
		redirectWithFlash(w, r, detailURL, "err", err.Error())
		return
	}

	now := time.Now().UTC()
	mr.State = storage.MRStateMerged
	mr.BaseSHA = res.BaseSHA
	mr.HeadSHA = res.HeadSHA
	mr.MergeSHA = res.MergeSHA
	mr.MergeMethod = string(res.Method)
	mr.MergedBy = authorName
	mr.MergedAt = &now
	mr.UpdatedAt = now
	if err := h.opts.MergeRequests.UpdateMergeRequest(r.Context(), *mr); err != nil {
		redirectWithFlash(w, r, detailURL, "err", "Merged in Git, but failed to update MR record: "+err.Error())
		return
	}
	if h.opts.CIManager != nil {
		_, _ = h.opts.CIManager.TriggerPush(r.Context(), ociRepo, displayName, "refs/heads/"+mr.TargetBranch, res.MergeSHA, authorName)
	}

	msg := fmt.Sprintf("Merged !%d into %s (%s)", mr.Number, mr.TargetBranch, res.Method)
	if res.DeletedSourceBranch {
		msg += fmt.Sprintf(" and deleted %s", mr.SourceBranch)
	}
	redirectWithFlash(w, r, detailURL, "msg", msg)
}

func (h *handler) handleGitMRStateChange(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName string, number int, newState string) {
	if !p.Can(ociRepo, auth.ActionPush) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	detailURL := fmt.Sprintf("/git/%s/-/mrs/%d", displayName, number)
	mr, err := h.opts.MergeRequests.GetMergeRequest(r.Context(), ociRepo, number)
	if err != nil {
		if errors.Is(err, storage.ErrMergeRequestNotFound) {
			http.NotFound(w, r)
			return
		}
		redirectWithFlash(w, r, detailURL, "err", err.Error())
		return
	}
	if mr.State == storage.MRStateMerged {
		redirectWithFlash(w, r, detailURL, "err", "Merged requests cannot change state")
		return
	}
	now := time.Now().UTC()
	mr.State = newState
	mr.UpdatedAt = now
	if newState == storage.MRStateClosed {
		mr.ClosedAt = &now
	} else {
		mr.ClosedAt = nil
	}
	if err := h.opts.MergeRequests.UpdateMergeRequest(r.Context(), *mr); err != nil {
		redirectWithFlash(w, r, detailURL, "err", err.Error())
		return
	}
	verb := "Closed"
	if newState == storage.MRStateOpen {
		verb = "Reopened"
	}
	redirectWithFlash(w, r, detailURL, "msg", fmt.Sprintf("%s merge request #%d", verb, mr.Number))
}
