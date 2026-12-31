package ui

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/format/diff"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
)

type gitDiffLine struct {
	Class string
	Text  string
}

type gitDiffFile struct {
	Name     string
	Status   string // added, deleted, modified, renamed, binary
	Added    int
	Deleted  int
	IsBinary bool
	Lines    []gitDiffLine
}

type gitCommitsPageData struct {
	basePageData
	Repo    gitRepoHeader
	Commits []gitCommitSummary
	NextURL string
}

type gitCommitDetailPageData struct {
	basePageData
	Repo        gitRepoHeader
	Commit      gitCommitSummary
	Files       []gitDiffFile
	TotalAdd    int
	TotalDel    int
	DiffTrimmed bool
	DiffDataURL string
	DiffFileURL string
}

type gitComparePageData struct {
	basePageData
	Repo           gitRepoHeader
	BaseRef        string
	HeadRef        string
	ThreeDot       bool
	MergeBaseShort string
	SwapURL        string
	CreateMRURL    string
	SameRef        bool
	Error          string
	Commits        []gitCommitSummary
	CommitsTrimmed bool
	Files          []gitDiffFile
	TotalAdd       int
	TotalDel       int
	DiffTrimmed    bool
	DiffDataURL    string
	DiffFileURL    string
}

func (h *handler) renderGitCommits(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ociRepo, displayName, baseURL, ref string,
) {
	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, ref, "commits")

	startRef := ref
	if after := strings.TrimSpace(r.URL.Query().Get("after")); len(after) == 40 && isHexString(after) {
		startRef = after
	}

	startCommit, err := resolveCommitForRef(st, objStore, startRef)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	// Walk first-parent/BFS history in reverse chronological order (capped to
	// commitsPerPage + 1 to detect whether a next page exists).
	commits := make([]gitCommitSummary, 0, commitsPerPage)
	seen := make(map[plumbing.Hash]bool)
	cur := startCommit
	var nextHash string
	for cur != nil {
		if seen[cur.Hash] {
			break
		}
		seen[cur.Hash] = true
		if len(commits) == commitsPerPage {
			nextHash = cur.Hash.String()
			break
		}
		commits = append(commits, h.commitSummaryFrom(r, objStore, cur, header.BasePath))
		if len(cur.ParentHashes) == 0 {
			break
		}
		next, err := object.GetCommit(objStore, cur.ParentHashes[0])
		if err != nil {
			break
		}
		cur = next
	}

	nextURL := ""
	if nextHash != "" {
		nextURL = header.BasePath + "/-/commits/" + escapePathSegments(ref) + "?after=" + nextHash
	}

	data := gitCommitsPageData{
		basePageData: h.baseData(r, p, "Commits · "+displayName, "catalog"),
		Repo:         header,
		Commits:      commits,
		NextURL:      nextURL,
	}
	renderTemplate(w, r, gitCommitsTmpl, data)
}

func (h *handler) renderGitCommitDetail(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ociRepo, displayName, baseURL, sha string,
) {
	if len(sha) != 40 || !isHexString(sha) {
		http.NotFound(w, r)
		return
	}
	commit, err := object.GetCommit(objStore, plumbing.NewHash(sha))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	commitTree, err := commit.Tree()
	if err != nil {
		http.Error(w, "failed to load commit tree", http.StatusInternalServerError)
		return
	}

	var parentTree *object.Tree
	if len(commit.ParentHashes) > 0 {
		if parent, err := object.GetCommit(objStore, commit.ParentHashes[0]); err == nil {
			parentTree, _ = parent.Tree()
		}
	}
	if parentTree == nil {
		parentTree = &object.Tree{}
	}

	files, totalAdd, totalDel, trimmed, err := buildTreeDiff(parentTree, commitTree)
	if err != nil {
		http.Error(w, "failed to generate commit diff", http.StatusInternalServerError)
		return
	}

	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, defaultRefName(st), "commits")
	sum := h.commitSummaryFrom(r, objStore, commit, header.BasePath)
	h.attachCommitCI(r, ociRepo, header.BasePath, &sum)
	base := h.baseData(r, p, sum.ShortHash+" · "+displayName, "catalog")
	base.HasDiffs = len(files) > 0
	data := gitCommitDetailPageData{
		basePageData: base,
		Repo:         header,
		Commit:       sum,
		Files:        files,
		TotalAdd:     totalAdd,
		TotalDel:     totalDel,
		DiffTrimmed:  trimmed,
		DiffDataURL:  header.BasePath + "/-/diff-data?commit=" + url.QueryEscape(sum.Hash),
		DiffFileURL:  header.BasePath + "/-/diff-file",
	}
	renderTemplate(w, r, gitCommitDetailTmpl, data)
}

func buildTreeDiff(fromTree, toTree *object.Tree) (files []gitDiffFile, totalAdd, totalDel int, trimmed bool, err error) {
	if fromTree == nil {
		fromTree = &object.Tree{}
	}
	if toTree == nil {
		toTree = &object.Tree{}
	}
	patch, err := fromTree.Patch(toTree)
	if err != nil {
		return nil, 0, 0, false, err
	}

	totalLines := 0
	for _, fp := range patch.FilePatches() {
		if len(files) >= maxDiffFiles || totalLines >= maxDiffLines {
			trimmed = true
			break
		}
		from, to := fp.Files()
		df := gitDiffFile{IsBinary: fp.IsBinary()}
		switch {
		case from == nil && to != nil:
			df.Name = to.Path()
			df.Status = "added"
		case from != nil && to == nil:
			df.Name = from.Path()
			df.Status = "deleted"
		case from != nil && to != nil && from.Path() != to.Path():
			df.Name = from.Path() + " → " + to.Path()
			df.Status = "renamed"
		case to != nil:
			df.Name = to.Path()
			df.Status = "modified"
		}

		if !fp.IsBinary() {
			for _, chunk := range fp.Chunks() {
				content := chunk.Content()
				if content == "" {
					continue
				}
				lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
				var prefix, cls string
				switch chunk.Type() {
				case diff.Add:
					prefix, cls = "+", "diff-add"
				case diff.Delete:
					prefix, cls = "-", "diff-del"
				default:
					prefix, cls = " ", ""
				}
				for _, ln := range lines {
					if totalLines >= maxDiffLines {
						trimmed = true
						break
					}
					if chunk.Type() == diff.Add {
						df.Added++
						totalAdd++
					} else if chunk.Type() == diff.Delete {
						df.Deleted++
						totalDel++
					}
					df.Lines = append(df.Lines, gitDiffLine{Class: cls, Text: prefix + ln})
					totalLines++
				}
			}
		}
		files = append(files, df)
	}
	return files, totalAdd, totalDel, trimmed, nil
}

func (h *handler) collectCompareCommits(r *http.Request, objStore *gitpkg.ObjectStore, baseCommit, headCommit *object.Commit, basePath string) ([]gitCommitSummary, bool) {
	if baseCommit.Hash == headCommit.Hash {
		return nil, false
	}
	baseAncestors := map[plumbing.Hash]bool{baseCommit.Hash: true}
	queue := []*object.Commit{baseCommit}
	for len(queue) > 0 && len(baseAncestors) < maxBaseAncestorWalk {
		cur := queue[0]
		queue = queue[1:]
		for _, ph := range cur.ParentHashes {
			if baseAncestors[ph] {
				continue
			}
			baseAncestors[ph] = true
			if parent, err := object.GetCommit(objStore, ph); err == nil {
				queue = append(queue, parent)
			}
		}
	}

	seen := map[plumbing.Hash]bool{}
	walk := []*object.Commit{headCommit}
	rawCommits := make([]*object.Commit, 0, 16)
	trimmed := false
	for len(walk) > 0 {
		cur := walk[0]
		walk = walk[1:]
		if baseAncestors[cur.Hash] || seen[cur.Hash] {
			continue
		}
		seen[cur.Hash] = true
		if len(rawCommits) >= maxCompareCommits {
			trimmed = true
			break
		}
		rawCommits = append(rawCommits, cur)
		for _, ph := range cur.ParentHashes {
			if !baseAncestors[ph] && !seen[ph] {
				if parent, err := object.GetCommit(objStore, ph); err == nil {
					walk = append(walk, parent)
				}
			}
		}
	}
	slices.SortFunc(rawCommits, func(a, b *object.Commit) int {
		if a.Committer.When.After(b.Committer.When) {
			return -1
		}
		if a.Committer.When.Before(b.Committer.When) {
			return 1
		}
		return strings.Compare(a.Hash.String(), b.Hash.String())
	})
	out := make([]gitCommitSummary, 0, len(rawCommits))
	for _, c := range rawCommits {
		out = append(out, h.commitSummaryFrom(r, objStore, c, basePath))
	}
	return out, trimmed
}

func (h *handler) renderGitCompare(
	w http.ResponseWriter,
	r *http.Request,
	p auth.Principal,
	st *gitpkg.RepoState,
	objStore *gitpkg.ObjectStore,
	ociRepo, displayName, baseURL, spec string,
) {
	defRef := defaultRefName(st)
	header := h.buildRepoHeader(r, p, st, ociRepo, displayName, baseURL, defRef, "compare")

	// Canonicalize ?base=X&head=Y form submissions to /-/compare/X...Y.
	if spec == "" {
		qBase := strings.TrimSpace(r.URL.Query().Get("base"))
		qHead := strings.TrimSpace(r.URL.Query().Get("head"))
		if qBase != "" && qHead != "" {
			http.Redirect(w, r, header.BasePath+"/-/compare/"+escapePathSegments(qBase)+"..."+escapePathSegments(qHead), http.StatusSeeOther)
			return
		}
	}

	baseRef := defRef
	headRef := defRef
	threeDot := true
	if spec != "" {
		if b, hd, ok := strings.Cut(spec, "..."); ok {
			baseRef, headRef, threeDot = b, hd, true
		} else if b, hd, ok := strings.Cut(spec, ".."); ok {
			baseRef, headRef, threeDot = b, hd, false
		} else {
			headRef = spec
		}
	} else {
		// Default head to the first non-default branch when one exists.
		for _, opt := range header.RefOptions {
			if opt.Kind == "branch" && opt.Name != baseRef {
				headRef = opt.Name
				break
			}
		}
	}

	sep := "..."
	if !threeDot {
		sep = ".."
	}
	data := gitComparePageData{
		basePageData: h.baseData(r, p, fmt.Sprintf("Compare %s%s%s · %s", baseRef, sep, headRef, displayName), "catalog"),
		Repo:         header,
		BaseRef:      baseRef,
		HeadRef:      headRef,
		ThreeDot:     threeDot,
		SwapURL:      header.BasePath + "/-/compare/" + escapePathSegments(headRef) + sep + escapePathSegments(baseRef),
	}
	if header.HasMRs && header.CanPush && baseRef != headRef && st.Refs["refs/heads/"+baseRef] != "" && st.Refs["refs/heads/"+headRef] != "" {
		data.CreateMRURL = mrCreateURL(header.BasePath, headRef, baseRef)
	}

	if len(st.Refs) == 0 {
		data.SameRef = true
		renderTemplate(w, r, gitCompareTmpl, data)
		return
	}

	baseCommit, err := resolveCommitForRef(st, objStore, baseRef)
	if err != nil {
		data.Error = fmt.Sprintf("Base ref %q not found.", baseRef)
		renderTemplateStatus(w, r, http.StatusNotFound, gitCompareTmpl, data)
		return
	}
	headCommit, err := resolveCommitForRef(st, objStore, headRef)
	if err != nil {
		data.Error = fmt.Sprintf("Head ref %q not found.", headRef)
		renderTemplateStatus(w, r, http.StatusNotFound, gitCompareTmpl, data)
		return
	}

	if baseCommit.Hash == headCommit.Hash {
		data.SameRef = true
		renderTemplate(w, r, gitCompareTmpl, data)
		return
	}

	diffBaseCommit := baseCommit
	if threeDot {
		if bases, err := baseCommit.MergeBase(headCommit); err == nil && len(bases) > 0 {
			diffBaseCommit = bases[0]
			data.MergeBaseShort = bases[0].Hash.String()[:8]
		}
	}
	fromTree, err := diffBaseCommit.Tree()
	if err != nil {
		http.Error(w, "failed to load base tree", http.StatusInternalServerError)
		return
	}
	toTree, err := headCommit.Tree()
	if err != nil {
		http.Error(w, "failed to load head tree", http.StatusInternalServerError)
		return
	}

	files, totalAdd, totalDel, diffTrimmed, err := buildTreeDiff(fromTree, toTree)
	if err != nil {
		http.Error(w, "failed to compute compare diff", http.StatusInternalServerError)
		return
	}
	commits, commitsTrimmed := h.collectCompareCommits(r, objStore, baseCommit, headCommit, header.BasePath)

	data.Commits = commits
	data.CommitsTrimmed = commitsTrimmed
	data.Files = files
	data.TotalAdd = totalAdd
	data.TotalDel = totalDel
	data.DiffTrimmed = diffTrimmed
	if len(files) > 0 {
		mode := "three"
		if !threeDot {
			mode = "two"
		}
		data.HasDiffs = true
		data.DiffDataURL = fmt.Sprintf("%s/-/diff-data?base=%s&head=%s&mode=%s", header.BasePath, url.QueryEscape(baseRef), url.QueryEscape(headRef), mode)
		data.DiffFileURL = header.BasePath + "/-/diff-file"
	}
	renderTemplate(w, r, gitCompareTmpl, data)
}
