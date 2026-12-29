package git

import (
	"errors"
	"fmt"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/storer"
)

type shallowResult struct {
	Shallows   []plumbing.Hash
	Unshallows []plumbing.Hash
}

// collectObjects computes the set of Git object hashes reachable from wants
// while excluding objects reachable from haves. When depth > 0, commit parent
// traversal stops at depth and returns the shallow boundary commits (plus any
// clientShallows that are now within depth and should be unshallowed).
func collectObjects(
	store storer.EncodedObjectStorer,
	wants []plumbing.Hash,
	haves []plumbing.Hash,
	clientShallows []plumbing.Hash,
	depth int,
	includeTag bool,
	allRefs map[string]string,
) ([]plumbing.Hash, shallowResult, error) {
	clientShallowSet := make(map[plumbing.Hash]bool, len(clientShallows))
	for _, h := range clientShallows {
		clientShallowSet[h] = true
	}

	// 1. Mark objects reachable from known haves as excluded.
	excluded := make(map[plumbing.Hash]bool)
	for _, h := range haves {
		if err := markReachable(store, h, excluded, clientShallowSet, true); err != nil {
			return nil, shallowResult{}, err
		}
	}

	// 2. Collect reachable objects from wants.
	collectedSet := make(map[plumbing.Hash]bool)
	var collected []plumbing.Hash
	addObj := func(h plumbing.Hash) bool {
		if excluded[h] || collectedSet[h] {
			return false
		}
		collectedSet[h] = true
		collected = append(collected, h)
		return true
	}

	var sres shallowResult

	if depth > 0 {
		// Depth-limited BFS for shallow clones / fetches.
		type qItem struct {
			h plumbing.Hash
			d int
		}
		commitDepth := make(map[plumbing.Hash]int)
		var queue []qItem
		for _, w := range wants {
			obj, err := store.EncodedObject(plumbing.AnyObject, w)
			if err != nil {
				return nil, shallowResult{}, err
			}
			target, err := collectNonCommitOrPeel(store, obj, addObj)
			if err != nil {
				return nil, shallowResult{}, err
			}
			if !target.IsZero() {
				if prev, ok := commitDepth[target]; !ok || 1 < prev {
					commitDepth[target] = 1
					queue = append(queue, qItem{h: target, d: 1})
				}
			}
		}

		shallowBoundary := make(map[plumbing.Hash]bool)
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if cur.d > commitDepth[cur.h] {
				continue
			}
			c, err := object.GetCommit(store, cur.h)
			if err != nil {
				return nil, shallowResult{}, err
			}
			if !excluded[cur.h] {
				addObj(cur.h)
				if err := walkTree(store, c.TreeHash, excluded, addObj); err != nil {
					return nil, shallowResult{}, err
				}
			}
			if cur.d < depth {
				delete(shallowBoundary, cur.h)
				for _, p := range c.ParentHashes {
					nd := cur.d + 1
					if prev, ok := commitDepth[p]; !ok || nd < prev {
						commitDepth[p] = nd
						queue = append(queue, qItem{h: p, d: nd})
					}
				}
			} else if len(c.ParentHashes) > 0 {
				shallowBoundary[cur.h] = true
			}
		}

		for h := range shallowBoundary {
			if !clientShallowSet[h] {
				sres.Shallows = append(sres.Shallows, h)
			}
		}
		for h := range clientShallowSet {
			if d, ok := commitDepth[h]; ok && d < depth {
				sres.Unshallows = append(sres.Unshallows, h)
			}
		}
	} else {
		// Full reachability walk.
		visited := make(map[plumbing.Hash]bool)
		var walkCommit func(h plumbing.Hash) error
		walkCommit = func(h plumbing.Hash) error {
			if excluded[h] || visited[h] {
				return nil
			}
			visited[h] = true
			c, err := object.GetCommit(store, h)
			if err != nil {
				return err
			}
			addObj(h)
			if err := walkTree(store, c.TreeHash, excluded, addObj); err != nil {
				return err
			}
			if clientShallowSet[h] {
				return nil
			}
			for _, p := range c.ParentHashes {
				if err := walkCommit(p); err != nil {
					return err
				}
			}
			return nil
		}

		for _, w := range wants {
			obj, err := store.EncodedObject(plumbing.AnyObject, w)
			if err != nil {
				return nil, shallowResult{}, err
			}
			target, err := collectNonCommitOrPeel(store, obj, addObj)
			if err != nil {
				return nil, shallowResult{}, err
			}
			if !target.IsZero() {
				if err := walkCommit(target); err != nil {
					return nil, shallowResult{}, err
				}
			}
		}
	}

	// 3. include-tag: include annotated tags whose peeled target is in the pack.
	if includeTag && len(allRefs) > 0 {
		for refName, oidHex := range allRefs {
			if len(refName) <= len("refs/tags/") || refName[:len("refs/tags/")] != "refs/tags/" {
				continue
			}
			tagHash := plumbing.NewHash(oidHex)
			if tagHash.IsZero() || excluded[tagHash] || collectedSet[tagHash] {
				continue
			}
			peeled, isTag := peelTag(store, tagHash)
			if isTag && collectedSet[peeled] {
				addObj(tagHash)
			}
		}
	}

	return collected, sres, nil
}

// collectNonCommitOrPeel handles want objects of any Git type:
//   - Commit: returns its hash for commit-graph traversal
//   - Tag: records the tag chain and returns the peeled commit (or walks tree/blob)
//   - Tree: walks the tree and returns ZeroHash
//   - Blob: adds the blob and returns ZeroHash
func collectNonCommitOrPeel(
	store storer.EncodedObjectStorer,
	obj plumbing.EncodedObject,
	addObj func(plumbing.Hash) bool,
) (plumbing.Hash, error) {
	switch obj.Type() {
	case plumbing.CommitObject:
		return obj.Hash(), nil
	case plumbing.BlobObject:
		addObj(obj.Hash())
		return plumbing.ZeroHash, nil
	case plumbing.TreeObject:
		if err := walkTree(store, obj.Hash(), nil, addObj); err != nil {
			return plumbing.ZeroHash, err
		}
		return plumbing.ZeroHash, nil
	case plumbing.TagObject:
		addObj(obj.Hash())
		tag, err := object.DecodeTag(store, obj)
		if err != nil {
			return plumbing.ZeroHash, err
		}
		nextObj, err := store.EncodedObject(plumbing.AnyObject, tag.Target)
		if err != nil {
			return plumbing.ZeroHash, err
		}
		return collectNonCommitOrPeel(store, nextObj, addObj)
	default:
		return plumbing.ZeroHash, fmt.Errorf("unsupported git object type %s", obj.Type())
	}
}

func walkTree(
	store storer.EncodedObjectStorer,
	treeHash plumbing.Hash,
	excluded map[plumbing.Hash]bool,
	addObj func(plumbing.Hash) bool,
) error {
	if excluded != nil && excluded[treeHash] {
		return nil
	}
	if !addObj(treeHash) {
		return nil
	}
	tree, err := object.GetTree(store, treeHash)
	if err != nil {
		return err
	}
	for _, entry := range tree.Entries {
		switch entry.Mode {
		case filemode.Submodule:
			// Gitlink entries point to external repositories, not local objects.
			continue
		case filemode.Dir:
			if err := walkTree(store, entry.Hash, excluded, addObj); err != nil {
				return err
			}
		default:
			addObj(entry.Hash)
		}
	}
	return nil
}

func markReachable(
	store storer.EncodedObjectStorer,
	h plumbing.Hash,
	seen map[plumbing.Hash]bool,
	stopCommits map[plumbing.Hash]bool,
	allowMissing bool,
) error {
	if seen[h] {
		return nil
	}
	obj, err := store.EncodedObject(plumbing.AnyObject, h)
	if err != nil {
		if allowMissing && errors.Is(err, plumbing.ErrObjectNotFound) {
			return nil
		}
		return err
	}
	seen[h] = true
	switch obj.Type() {
	case plumbing.CommitObject:
		c, err := object.DecodeCommit(store, obj)
		if err != nil {
			return err
		}
		if err := markTree(store, c.TreeHash, seen, allowMissing); err != nil {
			return err
		}
		if stopCommits[h] {
			return nil
		}
		for _, p := range c.ParentHashes {
			if err := markReachable(store, p, seen, stopCommits, allowMissing); err != nil {
				return err
			}
		}
	case plumbing.TreeObject:
		return markTree(store, h, seen, allowMissing)
	case plumbing.TagObject:
		tag, err := object.DecodeTag(store, obj)
		if err != nil {
			return err
		}
		return markReachable(store, tag.Target, seen, stopCommits, allowMissing)
	}
	return nil
}

func markTree(store storer.EncodedObjectStorer, treeHash plumbing.Hash, seen map[plumbing.Hash]bool, allowMissing bool) error {
	if seen[treeHash] {
		return nil
	}
	tree, err := object.GetTree(store, treeHash)
	if err != nil {
		if allowMissing && errors.Is(err, plumbing.ErrObjectNotFound) {
			return nil
		}
		return err
	}
	seen[treeHash] = true
	for _, entry := range tree.Entries {
		switch entry.Mode {
		case filemode.Submodule:
			continue
		case filemode.Dir:
			if err := markTree(store, entry.Hash, seen, allowMissing); err != nil {
				return err
			}
		default:
			seen[entry.Hash] = true
		}
	}
	return nil
}

// peelTag resolves an annotated tag (or chain of annotated tags) to its target
// non-tag object hash. Returns (ZeroHash, false) if h is not a tag object.
func peelTag(store storer.EncodedObjectStorer, h plumbing.Hash) (plumbing.Hash, bool) {
	cur := h
	isTag := false
	for range 16 {
		obj, err := store.EncodedObject(plumbing.TagObject, cur)
		if err != nil {
			if isTag {
				return cur, true
			}
			return plumbing.ZeroHash, false
		}
		tag, err := object.DecodeTag(store, obj)
		if err != nil {
			return plumbing.ZeroHash, false
		}
		isTag = true
		cur = tag.Target
	}
	return plumbing.ZeroHash, false
}

// verifyConnectivity checks that every pushed non-zero OID exists in combined
// and that all newly introduced commits/trees/tags reference existing objects.
func verifyConnectivity(combined storer.EncodedObjectStorer, existing storer.EncodedObjectStorer, newOIDs []plumbing.Hash) error {
	checked := make(map[plumbing.Hash]bool)
	var checkObj func(h plumbing.Hash) error
	checkObj = func(h plumbing.Hash) error {
		if checked[h] {
			return nil
		}
		// Any object already committed in earlier packs is already verified.
		if existing != nil && existing.HasEncodedObject(h) == nil {
			checked[h] = true
			return nil
		}
		obj, err := combined.EncodedObject(plumbing.AnyObject, h)
		if err != nil {
			return fmt.Errorf("missing referenced object %s: %w", h, err)
		}
		checked[h] = true
		switch obj.Type() {
		case plumbing.CommitObject:
			c, err := object.DecodeCommit(combined, obj)
			if err != nil {
				return fmt.Errorf("corrupt commit %s: %w", h, err)
			}
			if err := checkObj(c.TreeHash); err != nil {
				return err
			}
			for _, p := range c.ParentHashes {
				if err := checkObj(p); err != nil {
					return err
				}
			}
		case plumbing.TreeObject:
			tree, err := object.DecodeTree(combined, obj)
			if err != nil {
				return fmt.Errorf("corrupt tree %s: %w", h, err)
			}
			for _, entry := range tree.Entries {
				if entry.Mode == filemode.Submodule {
					continue
				}
				if entry.Mode == filemode.Dir {
					if err := checkObj(entry.Hash); err != nil {
						return err
					}
				} else if !checked[entry.Hash] {
					if err := combined.HasEncodedObject(entry.Hash); err != nil {
						return fmt.Errorf("missing blob %s: %w", entry.Hash, err)
					}
					checked[entry.Hash] = true
				}
			}
		case plumbing.TagObject:
			tag, err := object.DecodeTag(combined, obj)
			if err != nil {
				return fmt.Errorf("corrupt tag %s: %w", h, err)
			}
			return checkObj(tag.Target)
		}
		return nil
	}

	for _, oid := range newOIDs {
		if oid.IsZero() {
			continue
		}
		if err := checkObj(oid); err != nil {
			return err
		}
	}
	return nil
}
