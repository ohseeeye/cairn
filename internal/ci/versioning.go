package ci

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/storage"
)

// BumpKind represents a SemVer version increment level.
type BumpKind int

const (
	BumpNone BumpKind = iota
	BumpPatch
	BumpMinor
	BumpMajor
)

func (b BumpKind) String() string {
	switch b {
	case BumpMajor:
		return "major"
	case BumpMinor:
		return "minor"
	case BumpPatch:
		return "patch"
	default:
		return "none"
	}
}

// SemVer is a parsed Semantic Version (major.minor.patch[-prerelease]).
type SemVer struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease string
}

var semverRE = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)

// ParseSemVer parses a SemVer tag with an optional leading prefix (such as "v").
func ParseSemVer(raw, prefix string) (SemVer, bool) {
	s := strings.TrimSpace(raw)
	if prefix != "" {
		if !strings.HasPrefix(s, prefix) {
			return SemVer{}, false
		}
		s = strings.TrimPrefix(s, prefix)
	} else {
		s = strings.TrimPrefix(s, "v")
	}
	m := semverRE.FindStringSubmatch(s)
	if m == nil {
		return SemVer{}, false
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return SemVer{}, false
	}
	return SemVer{
		Major:      maj,
		Minor:      min,
		Patch:      pat,
		Prerelease: m[4],
	}, true
}

// Format renders v with prefix (e.g. "v1.2.3").
func (v SemVer) Format(prefix string) string {
	base := fmt.Sprintf("%s%d.%d.%d", prefix, v.Major, v.Minor, v.Patch)
	if v.Prerelease != "" {
		return base + "-" + v.Prerelease
	}
	return base
}

// Compare compares v and o according to SemVer precedence.
func (v SemVer) Compare(o SemVer) int {
	if v.Major != o.Major {
		if v.Major < o.Major {
			return -1
		}
		return 1
	}
	if v.Minor != o.Minor {
		if v.Minor < o.Minor {
			return -1
		}
		return 1
	}
	if v.Patch != o.Patch {
		if v.Patch < o.Patch {
			return -1
		}
		return 1
	}
	// Stable release > prerelease.
	if v.Prerelease == "" && o.Prerelease != "" {
		return 1
	}
	if v.Prerelease != "" && o.Prerelease == "" {
		return -1
	}
	return strings.Compare(v.Prerelease, o.Prerelease)
}

// Bump returns the incremented stable SemVer for kind.
func (v SemVer) Bump(kind BumpKind) SemVer {
	switch kind {
	case BumpMajor:
		return SemVer{Major: v.Major + 1}
	case BumpMinor:
		return SemVer{Major: v.Major, Minor: v.Minor + 1}
	case BumpPatch:
		return SemVer{Major: v.Major, Minor: v.Minor, Patch: v.Patch + 1}
	default:
		return v
	}
}

var (
	wordMajorRE         = regexp.MustCompile(`\bMAJOR\b`)
	wordMinorRE         = regexp.MustCompile(`\bMINOR\b`)
	conventionalMajorRE = regexp.MustCompile(`(?m)^[a-zA-Z]+(?:\([^)]+\))?!:`)
	conventionalFeatRE  = regexp.MustCompile(`(?m)^feat(?:\([^)]+\))?:`)
)

// ClassifyCommitMessage inspects a commit message for release directives:
//   - `[skip release]`, `[no-release]`, or `[ci skip release]` → (BumpNone, skip=true)
//   - `MAJOR`, `BREAKING CHANGE`, `BREAKING-CHANGE`, or `type!:` → BumpMajor
//   - `MINOR` or `feat:` / `feat(scope):` → BumpMinor
//   - default (including `PATCH` / `fix:`) → BumpPatch
func ClassifyCommitMessage(msg string) (kind BumpKind, skip bool) {
	low := strings.ToLower(msg)
	if strings.Contains(low, "[skip release]") || strings.Contains(low, "[no-release]") || strings.Contains(low, "[ci skip release]") {
		return BumpNone, true
	}
	if wordMajorRE.MatchString(msg) ||
		strings.Contains(msg, "BREAKING CHANGE") ||
		strings.Contains(msg, "BREAKING-CHANGE") ||
		conventionalMajorRE.MatchString(msg) {
		return BumpMajor, false
	}
	if wordMinorRE.MatchString(msg) || conventionalFeatRE.MatchString(msg) {
		return BumpMinor, false
	}
	return BumpPatch, false
}

// VersionDecision is the outcome of auto-SemVer calculation for a commit.
type VersionDecision struct {
	PrevTag string
	NextTag string
	Bump    BumpKind
	Skip    bool
	Commits int
}

const maxVersionWalkCommits = 2000

type semverTagEntry struct {
	name   string
	ver    SemVer
	commit plumbing.Hash
}

func highestSemverTag(tags []semverTagEntry) semverTagEntry {
	best := tags[0]
	for _, t := range tags[1:] {
		if t.ver.Compare(best.ver) > 0 {
			best = t
		}
	}
	return best
}

// ComputeNextVersion walks commits reachable from headOID up to the highest
// reachable SemVer tag matching cfg.EffectivePrefix() and computes the next
// SemVer tag according to commit messages.
func ComputeNextVersion(ctx context.Context, store *git.Store, ociRepo, headOID string, cfg VersioningConfig) (*VersionDecision, error) {
	return computeNextVersion(ctx, store, ociRepo, "", headOID, cfg)
}

// PreviewMRVersion estimates the SemVer tag that merging headOID into targetOID
// will release when `x-cairn.versioning: auto` is enabled.
func PreviewMRVersion(ctx context.Context, store *git.Store, ociRepo, targetOID, headOID string, cfg VersioningConfig) (*VersionDecision, error) {
	return computeNextVersion(ctx, store, ociRepo, targetOID, headOID, cfg)
}

func computeNextVersion(ctx context.Context, store *git.Store, ociRepo, extraTagRootOID, headOID string, cfg VersioningConfig) (*VersionDecision, error) {
	st, _, err := store.LoadState(ctx, ociRepo)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, git.ErrRepoNotFound
	}
	objStore := store.OpenObjectStore(ctx, ociRepo, st.Packs)
	defer objStore.Close()

	prefix := cfg.EffectivePrefix()

	// Collect all existing stable SemVer tags peeled to their target commit hash.
	tagsByCommit := make(map[plumbing.Hash][]semverTagEntry)
	for ref, oidHex := range st.Refs {
		tagName, ok := strings.CutPrefix(ref, "refs/tags/")
		if !ok {
			continue
		}
		ver, ok := ParseSemVer(tagName, prefix)
		if !ok || ver.Prerelease != "" {
			continue
		}
		target := peelToCommit(objStore, plumbing.NewHash(oidHex))
		if target.IsZero() {
			continue
		}
		tagsByCommit[target] = append(tagsByCommit[target], semverTagEntry{
			name:   tagName,
			ver:    ver,
			commit: target,
		})
	}

	headHash := plumbing.NewHash(headOID)
	headCommit, err := object.GetCommit(objStore, headHash)
	if err != nil {
		return nil, fmt.Errorf("load head commit %s: %w", headOID, err)
	}

	// If head itself already has a SemVer tag, no new auto-tag is needed.
	if existing, ok := tagsByCommit[headHash]; ok && len(existing) > 0 {
		best := highestSemverTag(existing)
		return &VersionDecision{
			PrevTag: best.name,
			NextTag: best.name,
			Bump:    BumpNone,
			Skip:    true,
		}, nil
	}

	// Check head commit skip directive first.
	if _, skipHead := ClassifyCommitMessage(headCommit.Message); skipHead {
		return &VersionDecision{Skip: true}, nil
	}

	// BFS from headHash (and optional target branch head for MR previews) to
	// find the highest reachable SemVer tag.
	reachable := make(map[plumbing.Hash]bool)
	queue := []plumbing.Hash{headHash}
	if extraTagRootOID != "" {
		extraHash := plumbing.NewHash(extraTagRootOID)
		if !extraHash.IsZero() && extraHash != headHash {
			queue = append(queue, extraHash)
		}
	}
	var foundTags []semverTagEntry
	for len(queue) > 0 && len(reachable) < maxVersionWalkCommits {
		cur := queue[0]
		queue = queue[1:]
		if reachable[cur] {
			continue
		}
		reachable[cur] = true
		if entries, ok := tagsByCommit[cur]; ok {
			foundTags = append(foundTags, entries...)
		}
		c, err := object.GetCommit(objStore, cur)
		if err != nil {
			continue
		}
		for _, p := range c.ParentHashes {
			if !reachable[p] {
				queue = append(queue, p)
			}
		}
	}

	var baseVer SemVer
	var baseCommit plumbing.Hash
	var prevTag string
	if len(foundTags) > 0 {
		best := highestSemverTag(foundTags)
		baseVer = best.ver
		baseCommit = best.commit
		prevTag = best.name
	}

	// Collect commits reachable from baseCommit (and target branch for MR preview)
	// so we exclude already-released commits from bump inspection.
	baseAncestors := make(map[plumbing.Hash]bool)
	var excludeRoots []plumbing.Hash
	if !baseCommit.IsZero() {
		excludeRoots = append(excludeRoots, baseCommit)
	}
	if extraTagRootOID != "" {
		if h := plumbing.NewHash(extraTagRootOID); !h.IsZero() {
			excludeRoots = append(excludeRoots, h)
		}
	}
	if len(excludeRoots) > 0 {
		q := append([]plumbing.Hash(nil), excludeRoots...)
		for len(q) > 0 && len(baseAncestors) < maxVersionWalkCommits {
			cur := q[0]
			q = q[1:]
			if baseAncestors[cur] {
				continue
			}
			baseAncestors[cur] = true
			c, err := object.GetCommit(objStore, cur)
			if err != nil {
				continue
			}
			for _, p := range c.ParentHashes {
				if !baseAncestors[p] {
					q = append(q, p)
				}
			}
		}
	}

	// Walk commits in headHash \ baseAncestors and take the highest bump.
	visited := make(map[plumbing.Hash]bool)
	q := []plumbing.Hash{headHash}
	highestBump := BumpNone
	commitCount := 0
	allSkipped := true

	for len(q) > 0 && len(visited) < maxVersionWalkCommits {
		cur := q[0]
		q = q[1:]
		if visited[cur] || baseAncestors[cur] {
			continue
		}
		visited[cur] = true
		c, err := object.GetCommit(objStore, cur)
		if err != nil {
			continue
		}
		commitCount++
		bump, skip := ClassifyCommitMessage(c.Message)
		if !skip {
			allSkipped = false
			if bump > highestBump {
				highestBump = bump
			}
		}
		for _, p := range c.ParentHashes {
			if !visited[p] && !baseAncestors[p] {
				q = append(q, p)
			}
		}
	}

	if commitCount == 0 || allSkipped {
		return &VersionDecision{
			PrevTag: prevTag,
			Skip:    true,
		}, nil
	}
	if highestBump == BumpNone {
		highestBump = BumpPatch
	}
	nextVer := baseVer.Bump(highestBump)
	return &VersionDecision{
		PrevTag: prevTag,
		NextTag: nextVer.Format(prefix),
		Bump:    highestBump,
		Commits: commitCount,
	}, nil
}

// CreateAutoTag atomically creates refs/tags/<tagName> pointing to commitOID
// via OCI CAS. If the tag already points to commitOID, it succeeds idempotently.
func CreateAutoTag(ctx context.Context, store *git.Store, ociRepo, displayName, tagName, commitOID string) error {
	fullRef := "refs/tags/" + strings.TrimPrefix(tagName, "refs/tags/")
	_, err := store.UpdateState(ctx, ociRepo, displayName, func(st *git.RepoState) error {
		if existing, ok := st.Refs[fullRef]; ok {
			if existing == commitOID {
				return nil
			}
			return fmt.Errorf("tag %s already exists at %s", tagName, existing)
		}
		st.Refs[fullRef] = commitOID
		return nil
	})
	return err
}

func peelToCommit(objStore *git.ObjectStore, h plumbing.Hash) plumbing.Hash {
	if _, err := object.GetCommit(objStore, h); err == nil {
		return h
	}
	cur := h
	for range 8 {
		tag, err := object.GetTag(objStore, cur)
		if err != nil {
			return plumbing.ZeroHash
		}
		if tag.TargetType == plumbing.CommitObject {
			return tag.Target
		}
		if tag.TargetType == plumbing.TagObject {
			cur = tag.Target
			continue
		}
		return plumbing.ZeroHash
	}
	return plumbing.ZeroHash
}

// ComputeContainerTags determines the OCI image tags to push for a job.
//
// Default rules when pub.Tags is empty:
//   - Stable SemVer tag (v1.2.3): ["v1.2.3", "sha-<short>", "latest"] (+ ["v1.2", "v1"] when pub.SemverTags)
//   - Prerelease SemVer tag (v1.2.3-rc.1): ["v1.2.3-rc.1", "sha-<short>"] (never moves "latest")
//   - Non-SemVer tag (nightly): ["nightly", "sha-<short>"]
//   - Branch push (main / feature/x): ["<sanitized-branch>", "sha-<short>"]
func ComputeContainerTags(event, refName, commitSHA, releaseTag string, pub PublishConfig) []string {
	shortSHA := commitSHA
	if len(shortSHA) > 12 {
		shortSHA = shortSHA[:12]
	}
	effectiveTag := releaseTag
	if effectiveTag == "" && event == storage.CIEventTag {
		effectiveTag = refName
	}

	if len(pub.Tags) > 0 {
		repl := strings.NewReplacer(
			"$CAIRN_TAG", effectiveTag,
			"${CAIRN_TAG}", effectiveTag,
			"$CAIRN_VERSION", strings.TrimPrefix(effectiveTag, "v"),
			"${CAIRN_VERSION}", strings.TrimPrefix(effectiveTag, "v"),
			"$CAIRN_SHA", commitSHA,
			"${CAIRN_SHA}", commitSHA,
			"$CAIRN_SHORT_SHA", shortSHA,
			"${CAIRN_SHORT_SHA}", shortSHA,
			"$CAIRN_REF_NAME", sanitizeOCITag(refName),
			"${CAIRN_REF_NAME}", sanitizeOCITag(refName),
		)
		var out []string
		for _, tmpl := range pub.Tags {
			t := sanitizeOCITag(repl.Replace(tmpl))
			if t != "" && !slices.Contains(out, t) {
				out = append(out, t)
			}
		}
		return out
	}

	var out []string
	add := func(t string) {
		t = sanitizeOCITag(t)
		if t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}

	if effectiveTag != "" {
		add(effectiveTag)
		if shortSHA != "" {
			add("sha-" + shortSHA)
		}
		prefix := ""
		if strings.HasPrefix(effectiveTag, "v") {
			prefix = "v"
		}
		if sv, ok := ParseSemVer(effectiveTag, prefix); ok && sv.Prerelease == "" {
			if pub.SemverTags {
				add(fmt.Sprintf("%s%d.%d", prefix, sv.Major, sv.Minor))
				add(fmt.Sprintf("%s%d", prefix, sv.Major))
			}
			add("latest")
		}
		return out
	}

	// Branch or manual push without a tag.
	if refName != "" {
		add(refName)
	}
	if shortSHA != "" {
		add("sha-" + shortSHA)
	}
	if len(out) == 0 {
		add("latest")
	}
	return out
}

// NormalizePackageVersion formats a release tag for the target package
// ecosystem: ecosystems that prohibit leading "v" strip it; Go, Generic, and
// OCI preserve it.
func NormalizePackageVersion(ecosystem, rawVersion string) string {
	rawVersion = strings.TrimSpace(rawVersion)
	switch strings.ToLower(ecosystem) {
	case "npm", "cargo", "pypi", "nuget", "rubygems", "maven", "apt", "composer":
		return strings.TrimPrefix(rawVersion, "v")
	default:
		return rawVersion
	}
}

func sanitizeOCITag(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.TrimLeft(b.String(), ".-")
	if len(out) > 128 {
		out = out[:128]
	}
	return out
}

// errSkipRelease is used internally when auto-versioning skips a release.
var errSkipRelease = errors.New("release skipped by commit message directive")
