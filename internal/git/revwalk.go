package git

import (
	"container/heap"
	"errors"
	"fmt"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/storer"
)

const maxTagPeelHops = 16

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

	excluded := make(map[plumbing.Hash]bool)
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
		for _, h := range haves {
			if err := markReachable(store, h, excluded, clientShallowSet, true); err != nil {
				return nil, shallowResult{}, err
			}
		}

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
	} else if len(haves) > 0 {
		// Bounded incremental commit-graph painting ordered by committer
		// timestamp so a 1-commit fetch stops at the have boundary without
		// walking tens of thousands of historical commits and trees to root.
		if err := collectIncremental(store, wants, haves, clientShallowSet, excluded, addObj); err != nil {
			return nil, shallowResult{}, err
		}
	} else {
		// Full iterative reachability walk (no haves).
		var wantCommits []plumbing.Hash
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
				wantCommits = append(wantCommits, target)
			}
		}

		visited := make(map[plumbing.Hash]bool)
		stack := wantCommits
		for len(stack) > 0 {
			h := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if excluded[h] || visited[h] {
				continue
			}
			visited[h] = true
			c, err := object.GetCommit(store, h)
			if err != nil {
				return nil, shallowResult{}, err
			}
			addObj(h)
			if err := walkTree(store, c.TreeHash, excluded, addObj); err != nil {
				return nil, shallowResult{}, err
			}
			if clientShallowSet[h] {
				continue
			}
			for i := len(c.ParentHashes) - 1; i >= 0; i-- {
				p := c.ParentHashes[i]
				if !excluded[p] && !visited[p] {
					stack = append(stack, p)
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

const (
	paintWant uint8 = 1 << iota
	paintHave
	paintPopped
)

type commitNode struct {
	hash   plumbing.Hash
	commit *object.Commit
	when   int64 // Committer.When.UnixNano()
	flags  uint8
	inHeap bool
}

type commitPQ []*commitNode

func (pq commitPQ) Len() int { return len(pq) }
func (pq commitPQ) Less(i, j int) bool {
	if pq[i].when != pq[j].when {
		return pq[i].when > pq[j].when // max-heap: newest committer timestamp first
	}
	return pq[i].hash.String() > pq[j].hash.String()
}
func (pq commitPQ) Swap(i, j int) { pq[i], pq[j] = pq[j], pq[i] }
func (pq *commitPQ) Push(x any)   { *pq = append(*pq, x.(*commitNode)) }
func (pq *commitPQ) Pop() any {
	old := *pq
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*pq = old[:n-1]
	return item
}

// collectIncremental paints commits from wants vs haves in reverse committer-date
// order, stopping once all interesting want frontiers have been dominated by
// haves (plus a 24h clock-slop safety margin). Only trees of boundary have
// commits are marked excluded, avoiding O(history) tree walks on small fetches.
func collectIncremental(
	store storer.EncodedObjectStorer,
	wants []plumbing.Hash,
	haves []plumbing.Hash,
	clientShallowSet map[plumbing.Hash]bool,
	excluded map[plumbing.Hash]bool,
	addObj func(plumbing.Hash) bool,
) error {
	nodes := make(map[plumbing.Hash]*commitNode)
	var pq commitPQ
	interestingInPQ := 0
	var minWantTime int64
	hasWantTime := false

	getNode := func(h plumbing.Hash, allowMissing bool) (*commitNode, error) {
		if n, ok := nodes[h]; ok {
			return n, nil
		}
		c, err := object.GetCommit(store, h)
		if err != nil {
			if allowMissing && errors.Is(err, plumbing.ErrObjectNotFound) {
				return nil, nil
			}
			return nil, err
		}
		n := &commitNode{
			hash:   h,
			commit: c,
			when:   c.Committer.When.UnixNano(),
		}
		nodes[h] = n
		return n, nil
	}

	enqueue := func(n *commitNode, flag uint8) {
		wasInteresting := n.inHeap && (n.flags&paintWant != 0) && (n.flags&paintHave == 0)
		n.flags |= flag
		if !n.inHeap && (n.flags&paintPopped == 0) {
			n.inHeap = true
			heap.Push(&pq, n)
		}
		isInteresting := n.inHeap && (n.flags&paintWant != 0) && (n.flags&paintHave == 0)
		if !wasInteresting && isInteresting {
			interestingInPQ++
		} else if wasInteresting && !isInteresting {
			interestingInPQ--
		}
	}

	// 1. Seed haves (peeling tags, marking non-commit haves directly).
	var boundaryHaveTrees []plumbing.Hash
	for _, h := range haves {
		cur := h
		for range maxTagPeelHops {
			obj, err := store.EncodedObject(plumbing.AnyObject, cur)
			if err != nil {
				if errors.Is(err, plumbing.ErrObjectNotFound) {
					cur = plumbing.ZeroHash
					break
				}
				return err
			}
			excluded[cur] = true
			switch obj.Type() {
			case plumbing.CommitObject:
				n, err := getNode(cur, true)
				if err != nil {
					return err
				}
				if n != nil {
					enqueue(n, paintHave)
					boundaryHaveTrees = append(boundaryHaveTrees, n.commit.TreeHash)
				}
				cur = plumbing.ZeroHash
			case plumbing.TreeObject:
				if err := markTree(store, cur, excluded, true); err != nil {
					return err
				}
				cur = plumbing.ZeroHash
			case plumbing.TagObject:
				tag, err := object.DecodeTag(store, obj)
				if err != nil {
					return err
				}
				cur = tag.Target
			default:
				cur = plumbing.ZeroHash
			}
			if cur.IsZero() {
				break
			}
		}
	}

	// 2. Seed wants (peeling tags, collecting non-commit wants directly).
	var pendingNonCommitWants []plumbing.EncodedObject
	for _, w := range wants {
		if excluded[w] {
			continue
		}
		obj, err := store.EncodedObject(plumbing.AnyObject, w)
		if err != nil {
			return err
		}
		if obj.Type() == plumbing.CommitObject {
			n, err := getNode(w, false)
			if err != nil {
				return err
			}
			if !hasWantTime || n.when < minWantTime {
				minWantTime = n.when
				hasWantTime = true
			}
			enqueue(n, paintWant)
		} else {
			pendingNonCommitWants = append(pendingNonCommitWants, obj)
		}
	}

	// Handle tag/tree/blob wants after haves are marked.
	for _, obj := range pendingNonCommitWants {
		target, err := collectNonCommitOrPeel(store, obj, addObj)
		if err != nil {
			return err
		}
		if !target.IsZero() && !excluded[target] {
			n, err := getNode(target, false)
			if err != nil {
				return err
			}
			if !hasWantTime || n.when < minWantTime {
				minWantTime = n.when
				hasWantTime = true
			}
			enqueue(n, paintWant)
		}
	}

	// 3. Paint commits in reverse committer-timestamp order.
	const clockSlop = int64(24 * time.Hour)
	var wantCommits []*object.Commit
	for pq.Len() > 0 {
		if interestingInPQ == 0 {
			if !hasWantTime || pq[0].when < minWantTime-clockSlop {
				break
			}
		}
		n := heap.Pop(&pq).(*commitNode)
		n.inHeap = false
		wasInteresting := (n.flags&paintWant != 0) && (n.flags&paintHave == 0)
		if wasInteresting {
			interestingInPQ--
		}
		n.flags |= paintPopped

		if n.flags&paintHave != 0 {
			excluded[n.hash] = true
			boundaryHaveTrees = append(boundaryHaveTrees, n.commit.TreeHash)
			if clientShallowSet[n.hash] {
				continue
			}
			// Propagate paintHave to parents; if any already-popped want commit
			// turns out to be reachable from have (due to clock skew), we also
			// mark it excluded below.
			for _, p := range n.commit.ParentHashes {
				pn, err := getNode(p, true)
				if err != nil {
					return err
				}
				if pn == nil {
					continue
				}
				if pn.flags&paintHave == 0 {
					if pn.flags&paintPopped != 0 {
						// Clock-skew correction: mark popped commit and its ancestors as have.
						propagateHaveToPopped(pn, nodes, excluded)
					} else {
						enqueue(pn, paintHave)
					}
				}
			}
			continue
		}

		// Pure want commit.
		if !hasWantTime || n.when < minWantTime {
			minWantTime = n.when
			hasWantTime = true
		}
		wantCommits = append(wantCommits, n.commit)
		if clientShallowSet[n.hash] {
			continue
		}
		for _, p := range n.commit.ParentHashes {
			pn, err := getNode(p, false)
			if err != nil {
				return err
			}
			if pn.flags&paintPopped == 0 {
				enqueue(pn, paintWant)
			}
		}
	}

	// 4. Mark trees of boundary have commits as excluded, then emit surviving want commits and their trees.
	for _, th := range boundaryHaveTrees {
		if err := markTree(store, th, excluded, true); err != nil {
			return err
		}
	}
	for _, c := range wantCommits {
		if excluded[c.Hash] {
			continue
		}
		addObj(c.Hash)
		if err := walkTree(store, c.TreeHash, excluded, addObj); err != nil {
			return err
		}
	}
	return nil
}

func propagateHaveToPopped(start *commitNode, nodes map[plumbing.Hash]*commitNode, excluded map[plumbing.Hash]bool) {
	stack := []*commitNode{start}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur.flags&paintHave != 0 {
			continue
		}
		cur.flags |= paintHave
		excluded[cur.hash] = true
		for _, p := range cur.commit.ParentHashes {
			if pn, ok := nodes[p]; ok && pn.flags&paintHave == 0 {
				stack = append(stack, pn)
			}
		}
	}
}

// collectNonCommitOrPeel handles want objects of any Git type iteratively
// (peeling nested annotated tags up to maxTagPeelHops):
//   - Commit: returns its hash for commit-graph traversal
//   - Tag: records the tag chain and returns the peeled commit (or walks tree/blob)
//   - Tree: walks the tree and returns ZeroHash
//   - Blob: adds the blob and returns ZeroHash
func collectNonCommitOrPeel(
	store storer.EncodedObjectStorer,
	obj plumbing.EncodedObject,
	addObj func(plumbing.Hash) bool,
) (plumbing.Hash, error) {
	cur := obj
	for range maxTagPeelHops {
		switch cur.Type() {
		case plumbing.CommitObject:
			return cur.Hash(), nil
		case plumbing.BlobObject:
			addObj(cur.Hash())
			return plumbing.ZeroHash, nil
		case plumbing.TreeObject:
			if err := walkTree(store, cur.Hash(), nil, addObj); err != nil {
				return plumbing.ZeroHash, err
			}
			return plumbing.ZeroHash, nil
		case plumbing.TagObject:
			addObj(cur.Hash())
			tag, err := object.DecodeTag(store, cur)
			if err != nil {
				return plumbing.ZeroHash, err
			}
			nextObj, err := store.EncodedObject(plumbing.AnyObject, tag.Target)
			if err != nil {
				return plumbing.ZeroHash, err
			}
			cur = nextObj
		default:
			return plumbing.ZeroHash, fmt.Errorf("unsupported git object type %s", cur.Type())
		}
	}
	return plumbing.ZeroHash, fmt.Errorf("tag nesting exceeds %d hops", maxTagPeelHops)
}

func walkTree(
	store storer.EncodedObjectStorer,
	treeHash plumbing.Hash,
	excluded map[plumbing.Hash]bool,
	addObj func(plumbing.Hash) bool,
) error {
	stack := []plumbing.Hash{treeHash}
	for len(stack) > 0 {
		h := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if excluded != nil && excluded[h] {
			continue
		}
		if !addObj(h) {
			continue
		}
		tree, err := object.GetTree(store, h)
		if err != nil {
			return err
		}
		for i := len(tree.Entries) - 1; i >= 0; i-- {
			entry := tree.Entries[i]
			switch entry.Mode {
			case filemode.Submodule:
				// Gitlink entries point to external repositories, not local objects.
				continue
			case filemode.Dir:
				if excluded == nil || !excluded[entry.Hash] {
					stack = append(stack, entry.Hash)
				}
			default:
				addObj(entry.Hash)
			}
		}
	}
	return nil
}

func markReachable(
	store storer.EncodedObjectStorer,
	root plumbing.Hash,
	seen map[plumbing.Hash]bool,
	stopCommits map[plumbing.Hash]bool,
	allowMissing bool,
) error {
	stack := []plumbing.Hash{root}
	for len(stack) > 0 {
		h := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[h] {
			continue
		}
		obj, err := store.EncodedObject(plumbing.AnyObject, h)
		if err != nil {
			if allowMissing && errors.Is(err, plumbing.ErrObjectNotFound) {
				continue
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
				continue
			}
			for _, p := range c.ParentHashes {
				if !seen[p] {
					stack = append(stack, p)
				}
			}
		case plumbing.TreeObject:
			if err := markTree(store, h, seen, allowMissing); err != nil {
				return err
			}
		case plumbing.TagObject:
			cur := obj
			for range maxTagPeelHops {
				tag, err := object.DecodeTag(store, cur)
				if err != nil {
					return err
				}
				if seen[tag.Target] {
					break
				}
				nextObj, err := store.EncodedObject(plumbing.AnyObject, tag.Target)
				if err != nil {
					if allowMissing && errors.Is(err, plumbing.ErrObjectNotFound) {
						break
					}
					return err
				}
				if nextObj.Type() == plumbing.TagObject {
					seen[tag.Target] = true
					cur = nextObj
					continue
				}
				stack = append(stack, tag.Target)
				break
			}
		}
	}
	return nil
}

func markTree(store storer.EncodedObjectStorer, treeHash plumbing.Hash, seen map[plumbing.Hash]bool, allowMissing bool) error {
	stack := []plumbing.Hash{treeHash}
	for len(stack) > 0 {
		h := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[h] {
			continue
		}
		tree, err := object.GetTree(store, h)
		if err != nil {
			if allowMissing && errors.Is(err, plumbing.ErrObjectNotFound) {
				continue
			}
			return err
		}
		seen[h] = true
		for _, entry := range tree.Entries {
			switch entry.Mode {
			case filemode.Submodule:
				continue
			case filemode.Dir:
				if !seen[entry.Hash] {
					stack = append(stack, entry.Hash)
				}
			default:
				seen[entry.Hash] = true
			}
		}
	}
	return nil
}

// peelTag resolves an annotated tag (or chain of annotated tags) to its target
// non-tag object hash. Returns (ZeroHash, false) if h is not a tag object.
func peelTag(store storer.EncodedObjectStorer, h plumbing.Hash) (plumbing.Hash, bool) {
	cur := h
	isTag := false
	for range maxTagPeelHops {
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

// verifyConnectivity checks iteratively that every pushed non-zero OID exists
// in combined and that all newly introduced commits/trees/tags reference
// existing objects.
func verifyConnectivity(combined storer.EncodedObjectStorer, existing storer.EncodedObjectStorer, newOIDs []plumbing.Hash) error {
	checked := make(map[plumbing.Hash]bool)
	stack := make([]plumbing.Hash, 0, len(newOIDs))
	for _, oid := range newOIDs {
		if !oid.IsZero() {
			stack = append(stack, oid)
		}
	}

	for len(stack) > 0 {
		h := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if checked[h] {
			continue
		}
		// Any object already committed in earlier packs is already verified.
		if existing != nil && existing.HasEncodedObject(h) == nil {
			checked[h] = true
			continue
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
			if !checked[c.TreeHash] {
				stack = append(stack, c.TreeHash)
			}
			for _, p := range c.ParentHashes {
				if !checked[p] {
					stack = append(stack, p)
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
					if !checked[entry.Hash] {
						stack = append(stack, entry.Hash)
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
			if !checked[tag.Target] {
				stack = append(stack, tag.Target)
			}
		}
	}
	return nil
}
