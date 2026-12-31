package git

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"
)

// MergeMethod selects how [Store.MergeBranches] integrates source into target.
type MergeMethod string

const (
	MergeMethodFF     MergeMethod = "ff"
	MergeMethodMerge  MergeMethod = "merge"
	MergeMethodSquash MergeMethod = "squash"
)

var (
	// ErrNothingToMerge is returned when source is already an ancestor of target.
	ErrNothingToMerge = errors.New("source branch has no unmerged commits")
	// ErrNotFastForward is returned when MergeMethodFF is requested on diverged branches.
	ErrNotFastForward = errors.New("target branch has diverged; fast-forward is not possible")
	// ErrMergeRefChanged is returned when source or target moved concurrently during a merge.
	ErrMergeRefChanged = errors.New("branch updated concurrently during merge; please retry")
)

// MergeConflictError lists file paths that modified the same file differently
// on both source and target branches.
type MergeConflictError struct {
	Paths []string
}

func (e *MergeConflictError) Error() string {
	if len(e.Paths) == 0 {
		return "merge conflict"
	}
	return "merge conflict in: " + strings.Join(e.Paths, ", ")
}

// MergeCheck summarizes whether sourceBranch can be merged into targetBranch.
type MergeCheck struct {
	Mergeable      bool
	CanFastForward bool
	AlreadyMerged  bool
	Conflicts      []string
	BaseSHA        string
	HeadSHA        string
	MergeBaseSHA   string
}

// MergeOptions configures [Store.MergeBranches].
type MergeOptions struct {
	SourceBranch       string
	TargetBranch       string
	Method             MergeMethod // "ff", "merge", or "squash"
	AuthorName         string
	AuthorEmail        string
	CommitMessage      string
	DeleteSourceBranch bool
	ExpectedBaseSHA    string // optional optimistic check
	ExpectedHeadSHA    string // optional optimistic check
}

// MergeResult reports the outcome of [Store.MergeBranches].
type MergeResult struct {
	BaseSHA             string
	HeadSHA             string
	MergeSHA            string
	Method              MergeMethod
	DeletedSourceBranch bool
}

type treeLeaf struct {
	Hash plumbing.Hash
	Mode filemode.FileMode
}

// IsAncestor reports whether ancestorOID is equal to or an ancestor of descendantOID.
func (s *Store) IsAncestor(ctx context.Context, ociRepo, ancestorOID, descendantOID string) (bool, error) {
	if ancestorOID == "" || descendantOID == "" {
		return false, nil
	}
	if ancestorOID == descendantOID {
		return true, nil
	}
	st, _, err := s.LoadState(ctx, ociRepo)
	if err != nil || st == nil {
		return false, err
	}
	objStore := s.OpenObjectStore(ctx, ociRepo, st.Packs)
	defer func() { _ = objStore.Close() }()

	anc, err := object.GetCommit(objStore, plumbing.NewHash(ancestorOID))
	if err != nil {
		return false, nil
	}
	desc, err := object.GetCommit(objStore, plumbing.NewHash(descendantOID))
	if err != nil {
		return false, nil
	}
	return anc.IsAncestor(desc)
}

// CheckMergeability inspects whether sourceBranch can cleanly merge into
// targetBranch without writing any objects to OCI storage.
func (s *Store) CheckMergeability(ctx context.Context, ociRepo, sourceBranch, targetBranch string) (MergeCheck, error) {
	st, _, err := s.LoadState(ctx, ociRepo)
	if err != nil {
		return MergeCheck{}, err
	}
	if st == nil {
		return MergeCheck{}, ErrRepoNotFound
	}
	objStore := s.OpenObjectStore(ctx, ociRepo, st.Packs)
	defer func() { _ = objStore.Close() }()

	_, _, _, check, err := computeMergePlan(st, objStore, sourceBranch, targetBranch)
	return check, err
}

// MergeBranches merges sourceBranch into targetBranch directly in Cairn's OCI
// pack store using fast-forward, 2-parent merge commit, or squash commit.
func (s *Store) MergeBranches(ctx context.Context, ociRepo string, opts MergeOptions) (MergeResult, error) {
	method := opts.Method
	if method == "" {
		method = MergeMethodMerge
	}
	if method != MergeMethodFF && method != MergeMethodMerge && method != MergeMethodSquash {
		return MergeResult{}, fmt.Errorf("unsupported merge method %q", method)
	}

	st, _, err := s.LoadState(ctx, ociRepo)
	if err != nil {
		return MergeResult{}, err
	}
	if st == nil {
		return MergeResult{}, ErrRepoNotFound
	}
	objStore := s.OpenObjectStore(ctx, ociRepo, st.Packs)
	defer func() { _ = objStore.Close() }()

	targetCommit, sourceCommit, mergedLeaves, check, err := computeMergePlan(st, objStore, opts.SourceBranch, opts.TargetBranch)
	if err != nil {
		return MergeResult{}, err
	}
	if opts.ExpectedBaseSHA != "" && check.BaseSHA != opts.ExpectedBaseSHA {
		return MergeResult{}, ErrMergeRefChanged
	}
	if opts.ExpectedHeadSHA != "" && check.HeadSHA != opts.ExpectedHeadSHA {
		return MergeResult{}, ErrMergeRefChanged
	}
	if check.AlreadyMerged {
		return MergeResult{}, ErrNothingToMerge
	}
	if !check.Mergeable {
		return MergeResult{}, &MergeConflictError{Paths: check.Conflicts}
	}
	if method == MergeMethodFF && !check.CanFastForward {
		return MergeResult{}, ErrNotFastForward
	}

	sourceRef := "refs/heads/" + strings.TrimPrefix(opts.SourceBranch, "refs/heads/")
	targetRef := "refs/heads/" + strings.TrimPrefix(opts.TargetBranch, "refs/heads/")

	var (
		finalSHA string
		newPack  *PackEntry
	)

	if method == MergeMethodFF {
		finalSHA = check.HeadSHA
	} else {
		mem := memory.NewStorage()
		var newHashes []plumbing.Hash

		var treeHash plumbing.Hash
		if check.CanFastForward {
			// Source is a direct descendant of target; reuse source's exact tree!
			treeHash = sourceCommit.TreeHash
		} else {
			treeHash, newHashes, err = buildGitTree(mem, objStore, mergedLeaves)
			if err != nil {
				return MergeResult{}, err
			}
		}

		authorName := strings.TrimSpace(opts.AuthorName)
		if authorName == "" {
			authorName = "Cairn"
		}
		authorEmail := strings.TrimSpace(opts.AuthorEmail)
		if authorEmail == "" {
			authorEmail = authorName + "@cairn.local"
		}
		msg := strings.TrimSpace(opts.CommitMessage)
		if msg == "" {
			msg = fmt.Sprintf("Merge branch %q into %s", opts.SourceBranch, opts.TargetBranch)
		}
		if !strings.HasSuffix(msg, "\n") {
			msg += "\n"
		}
		sig := object.Signature{
			Name:  authorName,
			Email: authorEmail,
			When:  time.Now().UTC().Truncate(time.Second),
		}
		parents := []plumbing.Hash{targetCommit.Hash}
		if method == MergeMethodMerge {
			parents = append(parents, sourceCommit.Hash)
		}
		commitObj := &object.Commit{
			Author:       sig,
			Committer:    sig,
			Message:      msg,
			TreeHash:     treeHash,
			ParentHashes: parents,
		}
		enc := &plumbing.MemoryObject{}
		if err := commitObj.Encode(enc); err != nil {
			return MergeResult{}, fmt.Errorf("encode merge commit: %w", err)
		}
		commitHash, err := mem.SetEncodedObject(enc)
		if err != nil {
			return MergeResult{}, fmt.Errorf("store merge commit: %w", err)
		}
		newHashes = append(newHashes, commitHash)

		var packBuf bytes.Buffer
		pe := packfile.NewEncoder(&packBuf, mem, false)
		if _, err := pe.Encode(newHashes, 0); err != nil {
			return MergeResult{}, fmt.Errorf("encode merge pack: %w", err)
		}
		packEntry, err := s.IngestPack(ctx, ociRepo, bytes.NewReader(packBuf.Bytes()), objStore)
		if err != nil {
			return MergeResult{}, fmt.Errorf("ingest merge pack: %w", err)
		}
		newPack = packEntry
		finalSHA = commitHash.String()
	}

	deletedSource := false
	updatedState, err := s.UpdateState(ctx, ociRepo, st.Name, func(cur *RepoState) error {
		if cur.Refs[targetRef] != check.BaseSHA || cur.Refs[sourceRef] != check.HeadSHA {
			return ErrMergeRefChanged
		}
		cur.Refs[targetRef] = finalSHA
		if newPack != nil && !packDigestReferenced(cur.Packs, newPack.PackDigest) {
			cur.Packs = append(cur.Packs, *newPack)
		}
		deletedSource = false
		if opts.DeleteSourceBranch && sourceRef != targetRef && sourceRef != cur.Head {
			delete(cur.Refs, sourceRef)
			deletedSource = true
		}
		return nil
	})
	if err != nil {
		return MergeResult{}, err
	}

	if newPack != nil {
		s.MaybeCompact(ctx, ociRepo, updatedState)
	}

	return MergeResult{
		BaseSHA:             check.BaseSHA,
		HeadSHA:             check.HeadSHA,
		MergeSHA:            finalSHA,
		Method:              method,
		DeletedSourceBranch: deletedSource,
	}, nil
}

func computeMergePlan(
	st *RepoState,
	objStore *ObjectStore,
	sourceBranch, targetBranch string,
) (targetCommit, sourceCommit *object.Commit, mergedLeaves map[string]treeLeaf, check MergeCheck, err error) {
	sourceRef := "refs/heads/" + strings.TrimPrefix(sourceBranch, "refs/heads/")
	targetRef := "refs/heads/" + strings.TrimPrefix(targetBranch, "refs/heads/")

	baseHex := st.Refs[targetRef]
	headHex := st.Refs[sourceRef]
	if baseHex == "" || headHex == "" {
		return nil, nil, nil, MergeCheck{}, ErrRefNotFound
	}
	targetCommit, err = object.GetCommit(objStore, plumbing.NewHash(baseHex))
	if err != nil {
		return nil, nil, nil, MergeCheck{}, err
	}
	sourceCommit, err = object.GetCommit(objStore, plumbing.NewHash(headHex))
	if err != nil {
		return nil, nil, nil, MergeCheck{}, err
	}

	check = MergeCheck{
		BaseSHA: baseHex,
		HeadSHA: headHex,
	}

	if baseHex == headHex {
		check.AlreadyMerged = true
		return targetCommit, sourceCommit, nil, check, nil
	}

	var baseCommit *object.Commit
	bases, mbErr := targetCommit.MergeBase(sourceCommit)
	if mbErr != nil {
		return nil, nil, nil, MergeCheck{}, fmt.Errorf("compute merge base: %w", mbErr)
	}
	if len(bases) > 0 {
		baseCommit = bases[0]
		check.MergeBaseSHA = baseCommit.Hash.String()
	}

	if baseCommit != nil && baseCommit.Hash == sourceCommit.Hash {
		check.AlreadyMerged = true
		return targetCommit, sourceCommit, nil, check, nil
	}
	if baseCommit != nil && baseCommit.Hash == targetCommit.Hash {
		check.Mergeable = true
		check.CanFastForward = true
		return targetCommit, sourceCommit, nil, check, nil
	}

	baseLeaves := make(map[string]treeLeaf)
	if baseCommit != nil {
		if baseTree, err := baseCommit.Tree(); err == nil {
			if err := flattenTree(objStore, baseTree, "", baseLeaves); err != nil {
				return nil, nil, nil, MergeCheck{}, err
			}
		}
	}
	targetTree, err := targetCommit.Tree()
	if err != nil {
		return nil, nil, nil, MergeCheck{}, err
	}
	targetLeaves := make(map[string]treeLeaf)
	if err := flattenTree(objStore, targetTree, "", targetLeaves); err != nil {
		return nil, nil, nil, MergeCheck{}, err
	}
	sourceTree, err := sourceCommit.Tree()
	if err != nil {
		return nil, nil, nil, MergeCheck{}, err
	}
	sourceLeaves := make(map[string]treeLeaf)
	if err := flattenTree(objStore, sourceTree, "", sourceLeaves); err != nil {
		return nil, nil, nil, MergeCheck{}, err
	}

	merged, conflicts := mergeLeafMaps(baseLeaves, targetLeaves, sourceLeaves)
	if len(conflicts) > 0 {
		check.Conflicts = conflicts
		return targetCommit, sourceCommit, nil, check, nil
	}
	check.Mergeable = true
	return targetCommit, sourceCommit, merged, check, nil
}

func flattenTree(objStore *ObjectStore, tree *object.Tree, prefix string, out map[string]treeLeaf) error {
	for _, entry := range tree.Entries {
		full := entry.Name
		if prefix != "" {
			full = prefix + "/" + entry.Name
		}
		if entry.Mode == filemode.Dir {
			sub, err := object.GetTree(objStore, entry.Hash)
			if err != nil {
				return err
			}
			if err := flattenTree(objStore, sub, full, out); err != nil {
				return err
			}
			continue
		}
		out[full] = treeLeaf{Hash: entry.Hash, Mode: entry.Mode}
	}
	return nil
}

func mergeLeafMaps(base, target, source map[string]treeLeaf) (map[string]treeLeaf, []string) {
	allPaths := make(map[string]struct{}, len(base)+len(target)+len(source))
	for p := range base {
		allPaths[p] = struct{}{}
	}
	for p := range target {
		allPaths[p] = struct{}{}
	}
	for p := range source {
		allPaths[p] = struct{}{}
	}

	merged := make(map[string]treeLeaf, len(allPaths))
	var conflicts []string

	for p := range allPaths {
		b, hasB := base[p]
		t, hasT := target[p]
		s, hasS := source[p]

		switch {
		case hasT == hasS && (!hasT || t == s):
			if hasT {
				merged[p] = t
			}
		case hasT == hasB && (!hasT || t == b):
			if hasS {
				merged[p] = s
			}
		case hasS == hasB && (!hasS || s == b):
			if hasT {
				merged[p] = t
			}
		default:
			conflicts = append(conflicts, p)
		}
	}

	// Detect file-vs-directory path prefix collisions (e.g. file "a" vs "a/b").
	dirPrefixes := make(map[string]struct{})
	for p := range merged {
		for idx := strings.IndexByte(p, '/'); idx >= 0; {
			dirPrefixes[p[:idx]] = struct{}{}
			next := strings.IndexByte(p[idx+1:], '/')
			if next < 0 {
				break
			}
			idx = idx + 1 + next
		}
	}
	for p := range merged {
		if _, collides := dirPrefixes[p]; collides {
			conflicts = append(conflicts, p)
		}
	}

	slices.Sort(conflicts)
	return merged, conflicts
}

type dirNode struct {
	dirs  map[string]*dirNode
	files map[string]treeLeaf
}

func newDirNode() *dirNode {
	return &dirNode{
		dirs:  make(map[string]*dirNode),
		files: make(map[string]treeLeaf),
	}
}

func buildGitTree(mem *memory.Storage, existing *ObjectStore, leaves map[string]treeLeaf) (plumbing.Hash, []plumbing.Hash, error) {
	root := newDirNode()
	for fullPath, leaf := range leaves {
		parts := strings.Split(fullPath, "/")
		cur := root
		for _, seg := range parts[:len(parts)-1] {
			child := cur.dirs[seg]
			if child == nil {
				child = newDirNode()
				cur.dirs[seg] = child
			}
			cur = child
		}
		cur.files[parts[len(parts)-1]] = leaf
	}

	var newHashes []plumbing.Hash
	seen := make(map[plumbing.Hash]bool)

	var encodeNode func(n *dirNode) (plumbing.Hash, error)
	encodeNode = func(n *dirNode) (plumbing.Hash, error) {
		entries := make([]object.TreeEntry, 0, len(n.dirs)+len(n.files))
		for name, child := range n.dirs {
			h, err := encodeNode(child)
			if err != nil {
				return plumbing.ZeroHash, err
			}
			entries = append(entries, object.TreeEntry{
				Name: name,
				Mode: filemode.Dir,
				Hash: h,
			})
		}
		for name, leaf := range n.files {
			entries = append(entries, object.TreeEntry{
				Name: name,
				Mode: leaf.Mode,
				Hash: leaf.Hash,
			})
		}
		slices.SortFunc(entries, func(a, b object.TreeEntry) int {
			return strings.Compare(gitTreeSortKey(a), gitTreeSortKey(b))
		})

		treeObj := &object.Tree{Entries: entries}
		enc := &plumbing.MemoryObject{}
		if err := treeObj.Encode(enc); err != nil {
			return plumbing.ZeroHash, err
		}
		h := enc.Hash()
		if existing.HasEncodedObject(h) != nil && !seen[h] {
			if _, err := mem.SetEncodedObject(enc); err != nil {
				return plumbing.ZeroHash, err
			}
			seen[h] = true
			newHashes = append(newHashes, h)
		}
		return h, nil
	}

	rootHash, err := encodeNode(root)
	if err != nil {
		return plumbing.ZeroHash, nil, err
	}
	return rootHash, newHashes, nil
}

// gitTreeSortKey returns the canonical Git tree ordering key (directories sort
// as if followed by '/').
func gitTreeSortKey(e object.TreeEntry) string {
	if e.Mode == filemode.Dir {
		return e.Name + "/"
	}
	return e.Name
}
