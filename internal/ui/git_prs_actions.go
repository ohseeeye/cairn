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

const (
	maxPRTitleBytes = 256
	maxPRBodyBytes  = 64 << 10 // 64 KiB
)

func (h *handler) handleGitPRCreateSubmit(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName string) {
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
		h.renderGitPRNew(w, r, p, st, ociRepo, displayName, baseURL, status, sourceBranch, targetBranch, title, desc, msg)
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
	if title == "" {
		title = fmt.Sprintf("Merge %s into %s", sourceBranch, targetBranch)
	}
	if len(title) > maxPRTitleBytes {
		renderErr(http.StatusBadRequest, fmt.Sprintf("Title must not exceed %d characters.", maxPRTitleBytes))
		return
	}
	if len(desc) > maxPRBodyBytes {
		renderErr(http.StatusBadRequest, "Description exceeds the 64 KiB limit.")
		return
	}

	author := p.DisplayName()
	if author == "" {
		author = "local"
	}
	created, err := h.opts.PullRequests.CreatePullRequest(r.Context(), storage.PullRequest{
		Repo:         ociRepo,
		Title:        title,
		Description:  desc,
		Author:       author,
		SourceBranch: sourceBranch,
		TargetBranch: targetBranch,
		State:        storage.PRStateOpen,
		BaseSHA:      baseSHA,
		HeadSHA:      headSHA,
	})
	if err != nil {
		renderErr(http.StatusInternalServerError, "Failed to create pull request: "+err.Error())
		return
	}
	if h.opts.CIManager != nil {
		_, _ = h.opts.CIManager.TriggerPR(r.Context(), ociRepo, displayName, created.Number, sourceBranch, targetBranch, headSHA, author)
	}
	redirectWithFlash(w, r, fmt.Sprintf("/git/%s/-/prs/%d", displayName, created.Number), "msg", fmt.Sprintf("Opened pull request #%d", created.Number))
}

func (h *handler) handleGitPREditSubmit(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName string, number int) {
	if !p.Can(ociRepo, auth.ActionPush) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	detailURL := fmt.Sprintf("/git/%s/-/prs/%d", displayName, number)
	pr, err := h.opts.PullRequests.GetPullRequest(r.Context(), ociRepo, number)
	if err != nil {
		if errors.Is(err, storage.ErrPullRequestNotFound) {
			http.NotFound(w, r)
			return
		}
		redirectWithFlash(w, r, detailURL, "err", err.Error())
		return
	}
	title := strings.TrimSpace(r.FormValue("title"))
	desc := strings.TrimSpace(r.FormValue("description"))
	if title == "" {
		redirectWithFlash(w, r, detailURL, "err", "Title must not be empty")
		return
	}
	if len(title) > maxPRTitleBytes {
		redirectWithFlash(w, r, detailURL, "err", fmt.Sprintf("Title must not exceed %d characters", maxPRTitleBytes))
		return
	}
	if len(desc) > maxPRBodyBytes {
		redirectWithFlash(w, r, detailURL, "err", "Description exceeds the 64 KiB limit")
		return
	}
	pr.Title = title
	pr.Description = desc
	pr.UpdatedAt = time.Now().UTC()
	if err := h.opts.PullRequests.UpdatePullRequest(r.Context(), *pr); err != nil {
		redirectWithFlash(w, r, detailURL, "err", err.Error())
		return
	}
	redirectWithFlash(w, r, detailURL, "msg", fmt.Sprintf("Updated pull request #%d", pr.Number))
}

func (h *handler) handleGitPRCommentSubmit(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName string, number int) {
	if !p.Can(ociRepo, auth.ActionPull) || (h.opts.Auth != nil && p.Anonymous) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	isJSON := strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") ||
		strings.Contains(r.Header.Get("Accept"), "application/json")
	detailURL := fmt.Sprintf("/git/%s/-/prs/%d", displayName, number)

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
	if len(body) > maxPRBodyBytes {
		fail(http.StatusRequestEntityTooLarge, "Comment body exceeds 64 KiB limit")
		return
	}
	author := p.DisplayName()
	if author == "" {
		author = "local"
	}
	var idBytes [12]byte
	_, _ = rand.Read(idBytes[:])
	created, err := h.opts.PullRequests.AddPRComment(r.Context(), storage.PRComment{
		ID:       hex.EncodeToString(idBytes[:]),
		Repo:     ociRepo,
		PRNumber: number,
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

func (h *handler) handleGitPRMergeSubmit(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName string, number int) {
	if !p.Can(ociRepo, auth.ActionPush) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	detailURL := fmt.Sprintf("/git/%s/-/prs/%d", displayName, number)
	pr, err := h.opts.PullRequests.GetPullRequest(r.Context(), ociRepo, number)
	if err != nil {
		if errors.Is(err, storage.ErrPullRequestNotFound) {
			http.NotFound(w, r)
			return
		}
		redirectWithFlash(w, r, detailURL, "err", err.Error())
		return
	}
	if pr.State != storage.PRStateOpen {
		redirectWithFlash(w, r, detailURL, "err", "Only open pull requests can be merged")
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

	commitMsg := fmt.Sprintf("%s (#%d)", pr.Title, pr.Number)
	if method == gitpkg.MergeMethodMerge {
		commitMsg = fmt.Sprintf("Merge pull request #%d from %s\n\n%s", pr.Number, pr.SourceBranch, pr.Title)
	} else if method == gitpkg.MergeMethodSquash && strings.TrimSpace(pr.Description) != "" {
		commitMsg = fmt.Sprintf("%s (#%d)\n\n%s", pr.Title, pr.Number, strings.TrimSpace(pr.Description))
	}

	store := gitpkg.NewStore(h.scopedReg)
	res, err := store.MergeBranches(r.Context(), ociRepo, gitpkg.MergeOptions{
		SourceBranch:       pr.SourceBranch,
		TargetBranch:       pr.TargetBranch,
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
				if liveHead := st.Refs["refs/heads/"+pr.SourceBranch]; liveHead != "" && liveHead != pr.HeadSHA {
					pr.HeadSHA = liveHead
					pr.UpdatedAt = time.Now().UTC()
					_ = h.opts.PullRequests.UpdatePullRequest(r.Context(), *pr)
				}
			}
			redirectWithFlash(w, r, detailURL, "err", "Source branch changed since you loaded this page; please review the updated diff before merging")
			return
		}
		redirectWithFlash(w, r, detailURL, "err", err.Error())
		return
	}

	now := time.Now().UTC()
	pr.State = storage.PRStateMerged
	pr.BaseSHA = res.BaseSHA
	pr.HeadSHA = res.HeadSHA
	pr.MergeSHA = res.MergeSHA
	pr.MergeMethod = string(res.Method)
	pr.MergedBy = authorName
	pr.MergedAt = &now
	pr.UpdatedAt = now
	if err := h.opts.PullRequests.UpdatePullRequest(r.Context(), *pr); err != nil {
		redirectWithFlash(w, r, detailURL, "err", "Merged in Git, but failed to update PR record: "+err.Error())
		return
	}
	if h.opts.CIManager != nil {
		_, _ = h.opts.CIManager.TriggerPush(r.Context(), ociRepo, displayName, "refs/heads/"+pr.TargetBranch, res.MergeSHA, authorName)
	}

	msg := fmt.Sprintf("Merged #%d into %s (%s)", pr.Number, pr.TargetBranch, res.Method)
	if res.DeletedSourceBranch {
		msg += fmt.Sprintf(" and deleted %s", pr.SourceBranch)
	}
	redirectWithFlash(w, r, detailURL, "msg", msg)
}

func (h *handler) handleGitPRStateChange(w http.ResponseWriter, r *http.Request, p auth.Principal, ociRepo, displayName string, number int, newState string) {
	if !p.Can(ociRepo, auth.ActionPush) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	detailURL := fmt.Sprintf("/git/%s/-/prs/%d", displayName, number)
	pr, err := h.opts.PullRequests.GetPullRequest(r.Context(), ociRepo, number)
	if err != nil {
		if errors.Is(err, storage.ErrPullRequestNotFound) {
			http.NotFound(w, r)
			return
		}
		redirectWithFlash(w, r, detailURL, "err", err.Error())
		return
	}
	if pr.State == storage.PRStateMerged {
		redirectWithFlash(w, r, detailURL, "err", "Merged pull requests cannot change state")
		return
	}
	now := time.Now().UTC()
	pr.State = newState
	pr.UpdatedAt = now
	if newState == storage.PRStateClosed {
		pr.ClosedAt = &now
	} else {
		pr.ClosedAt = nil
	}
	if err := h.opts.PullRequests.UpdatePullRequest(r.Context(), *pr); err != nil {
		redirectWithFlash(w, r, detailURL, "err", err.Error())
		return
	}
	verb := "Closed"
	if newState == storage.PRStateOpen {
		verb = "Reopened"
	}
	redirectWithFlash(w, r, detailURL, "msg", fmt.Sprintf("%s pull request #%d", verb, pr.Number))
}
