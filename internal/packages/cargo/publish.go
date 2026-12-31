package cargo

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

func (h *handler) handlePublish(w http.ResponseWriter, r *http.Request) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPush, writeCargoError)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMetaBytes+maxCrateBytes+16)

	var metaLen uint32
	if err := binary.Read(r.Body, binary.LittleEndian, &metaLen); err != nil {
		writeCargoError(w, http.StatusBadRequest, "failed to read metadata length")
		return
	}
	if metaLen == 0 || metaLen > maxMetaBytes {
		writeCargoError(w, http.StatusBadRequest, "invalid metadata length")
		return
	}
	metaBytes := make([]byte, metaLen)
	if _, err := io.ReadFull(r.Body, metaBytes); err != nil {
		writeCargoError(w, http.StatusBadRequest, "truncated metadata payload")
		return
	}

	var meta publishMetadata
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		writeCargoError(w, http.StatusBadRequest, "invalid metadata JSON")
		return
	}
	repo, err := RepoForCrate(meta.Name)
	if err != nil {
		writeCargoError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, repo, auth.ActionPush, writeCargoError) {
		return
	}
	if meta.Vers == "" || strings.HasPrefix(meta.Vers, "_") || strings.ContainsAny(meta.Vers, "/\\ \t\r\n") {
		writeCargoError(w, http.StatusBadRequest, fmt.Sprintf("invalid crate version %q", meta.Vers))
		return
	}
	tag := packages.EncodeTag(meta.Vers)
	if !ociref.IsValidTag(tag) {
		writeCargoError(w, http.StatusBadRequest, fmt.Sprintf("invalid crate version %q", meta.Vers))
		return
	}

	var crateLen uint32
	if err := binary.Read(r.Body, binary.LittleEndian, &crateLen); err != nil {
		writeCargoError(w, http.StatusBadRequest, "failed to read crate length")
		return
	}
	if crateLen == 0 || crateLen > maxCrateBytes {
		writeCargoError(w, http.StatusRequestEntityTooLarge, "invalid crate length")
		return
	}

	// Fast-path duplicate & naming conflict check before streaming the .crate blob.
	if existing, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "cargo: load index before publish", "repo", repo, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	} else if existing != nil {
		if existing.Name != "" && existing.Name != meta.Name {
			writeCargoError(w, http.StatusConflict, fmt.Sprintf("crate %q already exists under spelling %q", meta.Name, existing.Name))
			return
		}
		for _, v := range existing.Versions {
			if v.Entry.Vers == meta.Vers {
				writeCargoError(w, http.StatusConflict, fmt.Sprintf("crate %s version %s already exists", meta.Name, meta.Vers))
				return
			}
		}
	}

	// Stream the .crate payload directly into the OCI blob store while enforcing
	// exact crateLen and rejecting trailing bytes before commit.
	streamed, err := packages.StreamBlob(r.Context(), h.deps.Registry, repo, &exactBodyReader{
		r:         r.Body,
		remaining: int64(crateLen),
	}, packages.StreamOptions{
		MaxBytes:    maxCrateBytes,
		MediaType:   MediaTypeCrate,
		RejectEmpty: true,
	})
	if err != nil {
		switch {
		case errors.Is(err, errTruncatedCrate):
			writeCargoError(w, http.StatusBadRequest, "truncated crate payload")
		case errors.Is(err, errTrailingData):
			writeCargoError(w, http.StatusBadRequest, "unexpected trailing data after crate payload")
		case errors.Is(err, packages.ErrStreamTooLarge):
			writeCargoError(w, http.StatusRequestEntityTooLarge, "invalid crate length")
		default:
			h.deps.Logger.ErrorContext(r.Context(), "cargo: stream crate blob", "repo", repo, "version", meta.Vers, "error", err)
			writeCargoError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}
	cksum := streamed.SHA256
	crateDesc := streamed.Descriptor
	crateDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": fmt.Sprintf("%s-%s.crate", meta.Name, meta.Vers),
		AnnotationCrate:                  meta.Name,
		AnnotationVersion:                meta.Vers,
		AnnotationChecksum:               cksum,
	}

	cfgDesc, err := packages.PushBytesBlob(r.Context(), h.deps.Registry, repo, MediaTypeMeta, metaBytes)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "cargo: push metadata config", "repo", repo, "version", meta.Vers, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	now := time.Now().UTC().Truncate(time.Second)
	ann := map[string]string{
		"org.opencontainers.image.title":   meta.Name,
		"org.opencontainers.image.version": meta.Vers,
		"org.opencontainers.image.created": now.Format(time.RFC3339),
		AnnotationCrate:                    meta.Name,
		AnnotationVersion:                  meta.Vers,
		AnnotationChecksum:                 cksum,
		AnnotationYanked:                   "false",
	}
	if meta.Description != "" {
		ann["org.opencontainers.image.description"] = meta.Description
	}

	if _, err := packages.PushImageManifest(r.Context(), h.deps.Registry, repo, tag, ArtifactType, &cfgDesc, []oci.Descriptor{crateDesc}, ann, ""); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "cargo: push version manifest", "repo", repo, "version", meta.Vers, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	entry := buildIndexEntry(meta, cksum)
	err = h.updateIndex(r.Context(), repo, meta.Name, func(idx *crateIndex) error {
		if idx.Name != "" && idx.Name != meta.Name {
			return errNameConflict
		}
		for _, v := range idx.Versions {
			if v.Entry.Vers == meta.Vers {
				return errVersionExists
			}
		}
		idx.Name = meta.Name
		if meta.Description != "" {
			idx.Description = meta.Description
		}
		if idx.MaxVersion == "" || packages.CompareVersions(meta.Vers, idx.MaxVersion) > 0 {
			idx.MaxVersion = meta.Vers
		}
		idx.Versions = append(idx.Versions, storedVersion{
			Entry:  entry,
			Digest: crateDesc.Digest,
			Size:   crateDesc.Size,
		})
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, errVersionExists):
			writeCargoError(w, http.StatusConflict, fmt.Sprintf("crate %s version %s already exists", meta.Name, meta.Vers))
		case errors.Is(err, errNameConflict):
			writeCargoError(w, http.StatusConflict, "crate name conflicts with an existing crate")
		default:
			h.deps.Logger.ErrorContext(r.Context(), "cargo: update _index", "repo", repo, "error", err)
			writeCargoError(w, http.StatusInternalServerError, "internal server error")
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"warnings": map[string][]string{
			"invalid_categories": {},
			"invalid_badges":     {},
			"other":              {},
		},
	})
}

func buildIndexEntry(meta publishMetadata, cksum string) IndexEntry {
	deps := make([]IndexDep, 0, len(meta.Deps))
	for _, d := range meta.Deps {
		kind := d.Kind
		if kind == "" {
			kind = "normal"
		}
		feats := d.Features
		if feats == nil {
			feats = []string{}
		}
		dep := IndexDep{
			Name:            d.Name,
			Req:             d.VersionReq,
			Features:        feats,
			Optional:        d.Optional,
			DefaultFeatures: d.DefaultFeatures,
			Target:          d.Target,
			Kind:            kind,
			Registry:        d.Registry,
		}
		if d.ExplicitNameInToml != nil && *d.ExplicitNameInToml != "" {
			pkg := d.Name
			dep.Name = *d.ExplicitNameInToml
			dep.Package = &pkg
		}
		deps = append(deps, dep)
	}
	features := meta.Features
	if features == nil {
		features = map[string][]string{}
	}
	return IndexEntry{
		Name:        meta.Name,
		Vers:        meta.Vers,
		Deps:        deps,
		Cksum:       cksum,
		Features:    features,
		Yanked:      false,
		Links:       meta.Links,
		V:           2,
		RustVersion: meta.RustVersion,
	}
}

func (h *handler) handleYank(w http.ResponseWriter, r *http.Request, crateName, version string, yanked bool) {
	repo, err := RepoForCrate(crateName)
	if err != nil {
		writeCargoError(w, http.StatusBadRequest, err.Error())
		return
	}
	action := auth.ActionPush
	if yanked {
		action = auth.ActionDelete
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, action, writeCargoError); !ok {
		return
	}
	err = h.updateIndex(r.Context(), repo, crateName, func(idx *crateIndex) error {
		if len(idx.Versions) == 0 {
			return errVersionNotFound
		}
		for i := range idx.Versions {
			if idx.Versions[i].Entry.Vers == version {
				idx.Versions[i].Entry.Yanked = yanked
				return nil
			}
		}
		return errVersionNotFound
	})
	if err != nil {
		if errors.Is(err, errVersionNotFound) {
			writeCargoError(w, http.StatusNotFound, "crate version not found")
			return
		}
		h.deps.Logger.ErrorContext(r.Context(), "cargo: yank update", "repo", repo, "version", version, "yanked", yanked, "error", err)
		writeCargoError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}
