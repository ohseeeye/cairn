package apt

import (
	"context"
	"errors"
	"time"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

func (h *handler) loadPackageIndex(ctx context.Context, repo string) (*PackageIndex, oci.Digest, error) {
	idx, d, err := packages.ReadJSONIndex[PackageIndex](ctx, h.deps.Registry, repo, indexTag)
	if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
		return nil, "", nil
	}
	return idx, d, err
}

func (h *handler) updatePackageIndex(ctx context.Context, repo, pkgName string, mutate func(*PackageIndex) error) error {
	return packages.UpdateJSONIndex(ctx, h.deps.Registry, repo, packages.JSONIndexSpec[PackageIndex]{
		Tag:             indexTag,
		ArtifactType:    ArtifactType,
		ConfigMediaType: MediaTypeIndex,
		MaxRetries:      maxCASRetries,
		Init:            func() *PackageIndex { return &PackageIndex{Name: pkgName} },
		Annotate: func(idx *PackageIndex) map[string]string {
			ann := map[string]string{
				"org.opencontainers.image.title": idx.Name,
				AnnotationPackage:                idx.Name,
			}
			if idx.Description != "" {
				ann["org.opencontainers.image.description"] = idx.Description
			}
			if idx.Latest != "" {
				ann["org.opencontainers.image.version"] = idx.Latest
			}
			return ann
		},
	}, mutate)
}

func (h *handler) loadDistIndex(ctx context.Context, distRepo string) (*ReleaseMeta, oci.Digest, error) {
	idx, d, err := packages.ReadJSONIndex[ReleaseMeta](ctx, h.deps.Registry, distRepo, indexTag)
	if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
		return nil, "", nil
	}
	return idx, d, err
}

func (h *handler) loadBinaryShard(ctx context.Context, distRepo, comp, arch string) ([]DistBinaryEntry, error) {
	shard, _, err := packages.ReadJSONIndex[BinaryShard](ctx, h.deps.Registry, distRepo, binShardTag(comp, arch))
	if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
		return nil, nil
	}
	if err != nil || shard == nil {
		return nil, err
	}
	return shard.Entries, nil
}

func (h *handler) loadSourceShard(ctx context.Context, distRepo, comp string) ([]DistSourceEntry, error) {
	shard, _, err := packages.ReadJSONIndex[SourceShard](ctx, h.deps.Registry, distRepo, srcShardTag(comp))
	if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
		return nil, nil
	}
	if err != nil || shard == nil {
		return nil, err
	}
	return shard.Entries, nil
}

func (h *handler) loadStagedSources(ctx context.Context, distRepo string) (*StagedSourcesIndex, error) {
	idx, _, err := packages.ReadJSONIndex[StagedSourcesIndex](ctx, h.deps.Registry, distRepo, stagedTag)
	if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
		return nil, nil
	}
	return idx, err
}

func (h *handler) updateStagedSources(ctx context.Context, dist string, mutate func(*StagedSourcesIndex)) error {
	distRepo := RepoForDist(dist)
	now := time.Now().UTC()
	return packages.UpdateJSONIndex(ctx, h.deps.Registry, distRepo, packages.JSONIndexSpec[StagedSourcesIndex]{
		Tag:             stagedTag,
		ArtifactType:    ArtifactTypeDist,
		ConfigMediaType: MediaTypeIndex,
		MaxRetries:      maxCASRetries,
		Init:            func() *StagedSourcesIndex { return &StagedSourcesIndex{Files: make(map[string]StagedSourceFile)} },
		Layers: func(idx *StagedSourcesIndex) []oci.Descriptor {
			seen := make(map[oci.Digest]bool, len(idx.Files))
			layers := make([]oci.Descriptor, 0, len(idx.Files))
			for _, sf := range idx.Files {
				if !seen[sf.Digest] {
					seen[sf.Digest] = true
					layers = append(layers, oci.Descriptor{
						MediaType: MediaTypeSourceFile,
						Digest:    sf.Digest,
						Size:      sf.Size,
					})
				}
			}
			return layers
		},
		Annotate: func(*StagedSourcesIndex) map[string]string {
			return map[string]string{
				"org.opencontainers.image.title": dist,
				AnnotationDist:                   dist,
			}
		},
	}, func(idx *StagedSourcesIndex) error {
		// Sweep abandoned staged source tarballs older than 24h on every write.
		for k, sf := range idx.Files {
			if sf.UploadedAt == "" {
				continue
			}
			if ts, err := time.Parse(time.RFC3339, sf.UploadedAt); err == nil && now.Sub(ts) > stagedSourceTTL {
				delete(idx.Files, k)
			}
		}
		if mutate != nil {
			mutate(idx)
		}
		return nil
	})
}

func (h *handler) pushRenderedFiles(ctx context.Context, distRepo string, rendered []renderedFile) (map[string]GeneratedIndexFile, error) {
	out := make(map[string]GeneratedIndexFile, len(rendered))
	for _, rf := range rendered {
		desc, err := packages.PushBytesBlob(ctx, h.deps.Registry, distRepo, MediaTypeIndexFile, rf.Data)
		if err != nil {
			return nil, err
		}
		out[rf.RelPath] = GeneratedIndexFile{
			Path:   rf.RelPath,
			Digest: desc.Digest,
			Size:   int64(len(rf.Data)),
			SHA256: rf.SHA256,
			SHA1:   rf.SHA1,
			MD5:    rf.MD5,
		}
	}
	return out, nil
}

func (h *handler) upsertDistBinary(ctx context.Context, dist, comp, arch string, entry DistBinaryEntry) error {
	distRepo := RepoForDist(dist)
	var updatedEntries []DistBinaryEntry
	if err := packages.UpdateJSONIndex(ctx, h.deps.Registry, distRepo, packages.JSONIndexSpec[BinaryShard]{
		Tag:             binShardTag(comp, arch),
		ArtifactType:    ArtifactTypeDist,
		ConfigMediaType: MediaTypeIndex,
		MaxRetries:      maxCASRetries,
		Init:            func() *BinaryShard { return &BinaryShard{Component: comp, Architecture: arch} },
		Annotate: func(*BinaryShard) map[string]string {
			return map[string]string{
				"org.opencontainers.image.title": dist,
				AnnotationDist:                   dist,
				AnnotationComponent:              comp,
				AnnotationArch:                   arch,
			}
		},
	}, func(shard *BinaryShard) error {
		shard.Component = comp
		shard.Architecture = arch
		replaced := false
		for i, existing := range shard.Entries {
			if existing.Package == entry.Package && existing.Version == entry.Version && existing.Architecture == entry.Architecture {
				shard.Entries[i] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			shard.Entries = append(shard.Entries, entry)
		}
		updatedEntries = append([]DistBinaryEntry(nil), shard.Entries...)
		return nil
	}); err != nil {
		return err
	}

	return h.updateReleaseMeta(ctx, dist, func(meta *ReleaseMeta) error {
		if meta.NonEmptyUnits == nil {
			meta.NonEmptyUnits = make(map[string]bool)
		}
		meta.NonEmptyUnits[binUnitKey(comp, arch)] = true
		return h.syncReleaseMetaFiles(ctx, distRepo, meta, comp, arch, true, false, updatedEntries, nil)
	})
}

func (h *handler) deleteDistBinary(ctx context.Context, dist, comp, pkgName, version, arch string, errNotFound error) error {
	distRepo := RepoForDist(dist)
	var remaining []DistBinaryEntry
	if err := packages.UpdateJSONIndex(ctx, h.deps.Registry, distRepo, packages.JSONIndexSpec[BinaryShard]{
		Tag:             binShardTag(comp, arch),
		ArtifactType:    ArtifactTypeDist,
		ConfigMediaType: MediaTypeIndex,
		MaxRetries:      maxCASRetries,
		Init:            func() *BinaryShard { return &BinaryShard{Component: comp, Architecture: arch} },
		Annotate: func(*BinaryShard) map[string]string {
			return map[string]string{
				"org.opencontainers.image.title": dist,
				AnnotationDist:                   dist,
				AnnotationComponent:              comp,
				AnnotationArch:                   arch,
			}
		},
	}, func(shard *BinaryShard) error {
		next := make([]DistBinaryEntry, 0, len(shard.Entries))
		removed := false
		for _, b := range shard.Entries {
			if b.Component == comp && b.Package == pkgName && b.Version == version && b.Architecture == arch {
				removed = true
				continue
			}
			next = append(next, b)
		}
		if !removed {
			return errNotFound
		}
		shard.Entries = next
		remaining = append([]DistBinaryEntry(nil), next...)
		return nil
	}); err != nil {
		return err
	}

	if len(remaining) == 0 {
		_ = h.deps.Registry.DeleteTag(ctx, distRepo, binShardTag(comp, arch))
	}

	return h.updateReleaseMeta(ctx, dist, func(meta *ReleaseMeta) error {
		if meta.NonEmptyUnits == nil {
			meta.NonEmptyUnits = make(map[string]bool)
		}
		if len(remaining) == 0 {
			delete(meta.NonEmptyUnits, binUnitKey(comp, arch))
		}
		return h.syncReleaseMetaFiles(ctx, distRepo, meta, comp, arch, true, false, remaining, nil)
	})
}

func (h *handler) upsertDistSource(ctx context.Context, dist, comp string, entry DistSourceEntry, consumedStageKeys []string) error {
	distRepo := RepoForDist(dist)
	if len(consumedStageKeys) > 0 {
		if err := h.updateStagedSources(ctx, dist, func(idx *StagedSourcesIndex) {
			for _, k := range consumedStageKeys {
				delete(idx.Files, k)
			}
		}); err != nil {
			return err
		}
	}

	var updatedSources []DistSourceEntry
	if err := packages.UpdateJSONIndex(ctx, h.deps.Registry, distRepo, packages.JSONIndexSpec[SourceShard]{
		Tag:             srcShardTag(comp),
		ArtifactType:    ArtifactTypeDist,
		ConfigMediaType: MediaTypeIndex,
		MaxRetries:      maxCASRetries,
		Init:            func() *SourceShard { return &SourceShard{Component: comp} },
		Annotate: func(*SourceShard) map[string]string {
			return map[string]string{
				"org.opencontainers.image.title": dist,
				AnnotationDist:                   dist,
				AnnotationComponent:              comp,
				AnnotationArch:                   "source",
			}
		},
	}, func(shard *SourceShard) error {
		shard.Component = comp
		replaced := false
		for i, existing := range shard.Entries {
			if existing.Source == entry.Source && existing.Version == entry.Version {
				shard.Entries[i] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			shard.Entries = append(shard.Entries, entry)
		}
		updatedSources = append([]DistSourceEntry(nil), shard.Entries...)
		return nil
	}); err != nil {
		return err
	}

	return h.updateReleaseMeta(ctx, dist, func(meta *ReleaseMeta) error {
		if meta.NonEmptyUnits == nil {
			meta.NonEmptyUnits = make(map[string]bool)
		}
		meta.NonEmptyUnits[srcUnitKey(comp)] = true
		return h.syncReleaseMetaFiles(ctx, distRepo, meta, comp, "", false, true, nil, updatedSources)
	})
}

func (h *handler) deleteDistSource(ctx context.Context, dist, comp, sourceName, version string, errNotFound error) error {
	distRepo := RepoForDist(dist)
	var remaining []DistSourceEntry
	if err := packages.UpdateJSONIndex(ctx, h.deps.Registry, distRepo, packages.JSONIndexSpec[SourceShard]{
		Tag:             srcShardTag(comp),
		ArtifactType:    ArtifactTypeDist,
		ConfigMediaType: MediaTypeIndex,
		MaxRetries:      maxCASRetries,
		Init:            func() *SourceShard { return &SourceShard{Component: comp} },
		Annotate: func(*SourceShard) map[string]string {
			return map[string]string{
				"org.opencontainers.image.title": dist,
				AnnotationDist:                   dist,
				AnnotationComponent:              comp,
				AnnotationArch:                   "source",
			}
		},
	}, func(shard *SourceShard) error {
		next := make([]DistSourceEntry, 0, len(shard.Entries))
		removed := false
		for _, s := range shard.Entries {
			if s.Component == comp && s.Source == sourceName && s.Version == version {
				removed = true
				continue
			}
			next = append(next, s)
		}
		if !removed {
			return errNotFound
		}
		shard.Entries = next
		remaining = append([]DistSourceEntry(nil), next...)
		return nil
	}); err != nil {
		return err
	}

	if len(remaining) == 0 {
		_ = h.deps.Registry.DeleteTag(ctx, distRepo, srcShardTag(comp))
	}

	return h.updateReleaseMeta(ctx, dist, func(meta *ReleaseMeta) error {
		if meta.NonEmptyUnits == nil {
			meta.NonEmptyUnits = make(map[string]bool)
		}
		if len(remaining) == 0 {
			delete(meta.NonEmptyUnits, srcUnitKey(comp))
		}
		return h.syncReleaseMetaFiles(ctx, distRepo, meta, comp, "", false, true, nil, remaining)
	})
}

// syncReleaseMetaFiles incrementally updates only the affected Packages[.gz]
// and/or Sources[.gz] blobs inside meta.Files, ensures matrix completeness when
// a component or architecture is newly added or removed, and regenerates
// Release / InRelease / Release.gpg from meta.Files descriptors.
func (h *handler) syncReleaseMetaFiles(
	ctx context.Context,
	distRepo string,
	meta *ReleaseMeta,
	changedComp, changedArch string,
	binChanged, srcChanged bool,
	updatedBin []DistBinaryEntry,
	updatedSrc []DistSourceEntry,
) error {
	if meta.Files == nil {
		meta.Files = make(map[string]GeneratedIndexFile)
	}
	comps, archs := deriveComponentsAndArchs(meta.NonEmptyUnits)
	meta.Components = comps
	meta.Architectures = archs

	// Determine the exact set of valid index paths for active (components × archs) + sources.
	validPaths := make(map[string]bool, len(comps)*(len(archs)*2+2))
	for _, c := range comps {
		validPaths[c+"/source/Sources"] = true
		validPaths[c+"/source/Sources.gz"] = true
		for _, a := range archs {
			validPaths[c+"/binary-"+a+"/Packages"] = true
			validPaths[c+"/binary-"+a+"/Packages.gz"] = true
		}
	}
	for p := range meta.Files {
		if p == "Release" || p == "InRelease" || p == "Release.gpg" {
			continue
		}
		if !validPaths[p] {
			delete(meta.Files, p)
		}
	}

	// Render any changed unit and any newly introduced missing matrix cells.
	var toPush []renderedFile
	allCache := make(map[string][]DistBinaryEntry)
	loadAll := func(c string) ([]DistBinaryEntry, error) {
		if entries, ok := allCache[c]; ok {
			return entries, nil
		}
		if binChanged && c == changedComp && changedArch == "all" {
			allCache[c] = updatedBin
			return updatedBin, nil
		}
		entries, err := h.loadBinaryShard(ctx, distRepo, c, "all")
		if err != nil {
			return nil, err
		}
		allCache[c] = entries
		return entries, nil
	}

	for _, c := range comps {
		// Binary Packages[.gz] for each active arch.
		for _, a := range archs {
			plainPath := c + "/binary-" + a + "/Packages"
			needRender := false
			if _, exists := meta.Files[plainPath]; !exists {
				needRender = true
			} else if binChanged && c == changedComp && (changedArch == "all" || changedArch == a) {
				needRender = true
			}
			if !needRender {
				continue
			}
			allEntries, err := loadAll(c)
			if err != nil {
				return err
			}
			var archEntries []DistBinaryEntry
			if a != "all" {
				if binChanged && c == changedComp && changedArch == a {
					archEntries = updatedBin
				} else {
					archEntries, err = h.loadBinaryShard(ctx, distRepo, c, a)
					if err != nil {
						return err
					}
				}
			}
			rf, err := renderArchPackagesFiles(c, a, archEntries, allEntries)
			if err != nil {
				return err
			}
			toPush = append(toPush, rf...)
		}

		// Source Sources[.gz] for each active component.
		srcPath := c + "/source/Sources"
		needSrc := false
		if _, exists := meta.Files[srcPath]; !exists {
			needSrc = true
		} else if srcChanged && c == changedComp {
			needSrc = true
		}
		if needSrc {
			var srcEntries []DistSourceEntry
			if srcChanged && c == changedComp {
				srcEntries = updatedSrc
			} else {
				var err error
				srcEntries, err = h.loadSourceShard(ctx, distRepo, c)
				if err != nil {
					return err
				}
			}
			rf, err := renderCompSourcesFiles(c, srcEntries)
			if err != nil {
				return err
			}
			toPush = append(toPush, rf...)
		}
	}

	pushed, err := h.pushRenderedFiles(ctx, distRepo, toPush)
	if err != nil {
		return err
	}
	for k, v := range pushed {
		meta.Files[k] = v
	}

	// Regenerate Release / InRelease / Release.gpg from meta.Files descriptors.
	signer, err := h.signerForContext(ctx)
	if err != nil {
		return err
	}
	relFiles, err := renderReleaseMetadataFiles(meta.Dist, h.origin, h.label, archs, comps, meta.Files, signer, time.Now().UTC())
	if err != nil {
		return err
	}
	delete(meta.Files, "Release")
	delete(meta.Files, "InRelease")
	delete(meta.Files, "Release.gpg")
	pushedRel, err := h.pushRenderedFiles(ctx, distRepo, relFiles)
	if err != nil {
		return err
	}
	for k, v := range pushedRel {
		meta.Files[k] = v
	}
	return nil
}

func (h *handler) updateReleaseMeta(ctx context.Context, dist string, mutate func(*ReleaseMeta) error) error {
	distRepo := RepoForDist(dist)
	return packages.UpdateJSONIndex(ctx, h.deps.Registry, distRepo, packages.JSONIndexSpec[ReleaseMeta]{
		Tag:             indexTag,
		ArtifactType:    ArtifactTypeDist,
		ConfigMediaType: MediaTypeIndex,
		MaxRetries:      maxCASRetries,
		Init:            func() *ReleaseMeta { return &ReleaseMeta{Dist: dist} },
		Layers: func(idx *ReleaseMeta) []oci.Descriptor {
			seenLayer := make(map[oci.Digest]bool, len(idx.Files))
			layers := make([]oci.Descriptor, 0, len(idx.Files))
			for _, f := range idx.Files {
				if !seenLayer[f.Digest] {
					seenLayer[f.Digest] = true
					layers = append(layers, oci.Descriptor{
						MediaType:   MediaTypeIndexFile,
						Digest:      f.Digest,
						Size:        f.Size,
						Annotations: map[string]string{"org.opencontainers.image.title": f.Path},
					})
				}
			}
			return layers
		},
		Annotate: func(*ReleaseMeta) map[string]string {
			return map[string]string{
				"org.opencontainers.image.title": dist,
				AnnotationDist:                   dist,
			}
		},
	}, mutate)
}
