package postgres

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ocidigest"
	"github.com/ohseeeye/oci/pkg/ociref"
)

// PushBlob verifies and publishes content to object storage before recording
// repository membership in PostgreSQL.
func (r *Registry) PushBlob(ctx context.Context, repo string, desc oci.Descriptor, content io.Reader) (oci.Descriptor, error) {
	if err := ctx.Err(); err != nil {
		return oci.Descriptor{}, err
	}
	if !ociref.IsValidRepository(repo) || len(repo) > 255 {
		return oci.Descriptor{}, oci.ErrNameInvalid
	}
	if desc.Size < 0 {
		return oci.Descriptor{}, oci.ErrSizeInvalid
	}
	if _, err := r.blobKey(desc.Digest); err != nil {
		return oci.Descriptor{}, err
	}
	dw, err := ocidigest.NewWriter(nil, desc.Digest.Algorithm())
	if err != nil {
		return oci.Descriptor{}, err
	}
	desc, existed, err := r.writeBlob(ctx, desc, content, dw)
	if err != nil {
		return oci.Descriptor{}, err
	}
	err = r.withTx(ctx, true, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared($1)", advisoryLockGC); err != nil {
			return err
		}
		id, err := repository(ctx, tx, repo, true)
		if err != nil {
			return err
		}
		inserted, err := addBlob(ctx, tx, id, desc)
		if err != nil {
			return err
		}
		if existed && inserted {
			key, err := r.blobKey(desc.Digest)
			if err != nil {
				return err
			}
			if _, statErr := r.bucket.Stat(ctx, key); missing(statErr) {
				return fmt.Errorf("%w: blob removed concurrently during GC; retry upload", oci.ErrBlobUnknown)
			} else if statErr != nil {
				return statErr
			}
		}
		return nil
	})
	if err != nil {
		return oci.Descriptor{}, err
	}
	return desc, nil
}

// MountBlob adds repository membership without copying content.
func (r *Registry) MountBlob(ctx context.Context, fromRepo, toRepo string, digest oci.Digest) (desc oci.Descriptor, err error) {
	err = r.withTx(ctx, true, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared($1)", advisoryLockGC); err != nil {
			return err
		}
		from, err := repository(ctx, tx, fromRepo, false)
		if err != nil {
			return err
		}
		desc, err = resolveBlob(ctx, tx, from, digest)
		if err != nil {
			return err
		}
		to, err := repository(ctx, tx, toRepo, true)
		if err != nil {
			return err
		}
		_, err = addBlob(ctx, tx, to, desc)
		return err
	})
	return desc, err
}

// PushManifest stores a manifest and updates its tags and history atomically.
// Required children must already be present in the same repository; subjects
// may be dangling and layers with external URLs need not be stored locally.
// IfMatch and IfNoneMatch check one tag's state inside the advisory-locked
// write transaction before publishing content. A mismatch returns
// [oci.ErrPreconditionFailed].
func (r *Registry) PushManifest(ctx context.Context, repo string, data []byte, mediaType string, params *oci.PushManifestParameters) (oci.TaggedDescriptor, error) {
	if err := ctx.Err(); err != nil {
		return oci.TaggedDescriptor{}, err
	}
	if !ociref.IsValidRepository(repo) || len(repo) > 255 {
		return oci.TaggedDescriptor{}, oci.ErrNameInvalid
	}
	if mediaType == "" || len(mediaType) > oci.MaxMediaTypeLen {
		return oci.TaggedDescriptor{}, oci.ErrManifestInvalid
	}
	// Own the content while validating, publishing, and deriving metadata.
	data = slices.Clone(data)
	digest := ocidigest.FromBytes(data)
	var tags []string
	var ifMatch, ifNoneMatch string
	if params != nil {
		ifMatch = params.IfMatch
		ifNoneMatch = params.IfNoneMatch
		if ifMatch != "" && ifNoneMatch != "" {
			return oci.TaggedDescriptor{}, fmt.Errorf("%w: If-Match and If-None-Match cannot both be set", oci.ErrManifestInvalid)
		}
		if ifMatch != "" {
			if len(params.Tags) != 1 {
				return oci.TaggedDescriptor{}, fmt.Errorf("%w: If-Match requires exactly one tag", oci.ErrManifestInvalid)
			}
			unq, err := strconv.Unquote(ifMatch)
			if err != nil || oci.Digest(unq).Validate() != nil {
				return oci.TaggedDescriptor{}, fmt.Errorf("%w: If-Match must be a quoted digest", oci.ErrManifestInvalid)
			}
		}
		if ifNoneMatch != "" {
			if len(params.Tags) != 1 {
				return oci.TaggedDescriptor{}, fmt.Errorf("%w: If-None-Match requires exactly one tag", oci.ErrManifestInvalid)
			}
			if ifNoneMatch != "*" {
				return oci.TaggedDescriptor{}, fmt.Errorf("%w: If-None-Match only supports *", oci.ErrManifestInvalid)
			}
		}
		tags = slices.Compact(slices.Sorted(slices.Values(params.Tags)))
		if params.Digest != "" {
			digest = params.Digest
		}
	}
	for _, tag := range tags {
		if !ociref.IsValidTag(tag) {
			return oci.TaggedDescriptor{}, oci.ErrNameInvalid
		}
	}
	if err := digest.Validate(); err != nil {
		return oci.TaggedDescriptor{}, oci.ErrDigestInvalid
	}
	if params != nil && params.Digest != "" {
		dw, err := ocidigest.NewWriter(nil, digest.Algorithm())
		if err != nil {
			return oci.TaggedDescriptor{}, err
		}
		if _, err := dw.Write(data); err != nil {
			return oci.TaggedDescriptor{}, err
		}
		got, err := dw.Digest()
		if err != nil {
			return oci.TaggedDescriptor{}, err
		}
		if got != digest {
			return oci.TaggedDescriptor{}, oci.ErrDigestInvalid
		}
	}
	info, err := manifestInfoFromBytes(mediaType, data)
	if err != nil {
		return oci.TaggedDescriptor{}, fmt.Errorf("%w: %w", oci.ErrManifestInvalid, err)
	}
	desc := oci.Descriptor{Digest: digest, Size: int64(len(data)), MediaType: mediaType}
	conditional := ifMatch != "" || ifNoneMatch != ""
	var existed bool
	if !conditional {
		existed, err = r.writeBlobBytes(ctx, desc, data)
		if err != nil {
			return oci.TaggedDescriptor{}, err
		}
	}
	var inlineContent []byte
	if len(data) <= maxInlineManifestSize {
		inlineContent = data
	}

	err = r.withTx(ctx, true, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared($1)", advisoryLockGC); err != nil {
			return err
		}
		// Lock all target tags in deterministic sorted order to serialize CAS
		// checks and preserve monotonic tag_history timestamps across replicas.
		for _, tag := range tags {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('cairn_tag:' || $1), hashtext($2))", repo, tag); err != nil {
				return err
			}
		}
		id, err := repository(ctx, tx, repo, true)
		if err != nil {
			return err
		}
		if conditional {
			current, _, err := resolveManifest(ctx, tx, id, "", tags[0])
			if err != nil && !errors.Is(err, oci.ErrManifestUnknown) {
				return err
			}
			if ifMatch != "" && (current.Digest == "" || ifMatch != strconv.Quote(current.Digest.String())) {
				return fmt.Errorf("%w: If-Match does not match the current tag digest", oci.ErrPreconditionFailed)
			}
			if ifNoneMatch != "" && current.Digest != "" {
				return fmt.Errorf("%w: If-None-Match failed: tag already exists", oci.ErrPreconditionFailed)
			}
			existed, err = r.writeBlobBytes(ctx, desc, data)
			if err != nil {
				return err
			}
		}
		for _, child := range info.children {
			if r.allowSparseManifests {
				break
			}
			if !child.manifest && len(child.desc.URLs) > 0 {
				continue
			}
			var got oci.Descriptor
			if child.manifest {
				got, _, err = resolveManifest(ctx, tx, id, child.desc.Digest, "")
			} else {
				got, err = resolveBlob(ctx, tx, id, child.desc.Digest)
			}
			if err != nil {
				return fmt.Errorf("%w: child %s: %w", oci.ErrManifestInvalid, child.desc.Digest, err)
			}
			if got.Size != child.desc.Size || (child.manifest && got.MediaType != child.desc.MediaType) {
				return fmt.Errorf("%w: child descriptor mismatch", oci.ErrManifestInvalid)
			}
		}
		inserted, err := addBlob(ctx, tx, id, desc)
		if err != nil {
			return err
		}
		if existed && inserted {
			key, err := r.blobKey(desc.Digest)
			if err != nil {
				return err
			}
			if _, statErr := r.bucket.Stat(ctx, key); missing(statErr) {
				if _, putErr := r.writeBlobBytes(ctx, desc, data); putErr != nil {
					return putErr
				}
			} else if statErr != nil {
				return statErr
			}
		}
		// Content is immutable, including its interpretation as a manifest.
		existing, _, err := resolveManifest(ctx, tx, id, digest, "")
		if err == nil && existing.MediaType != mediaType {
			return fmt.Errorf("%w: mismatched manifest media type", oci.ErrDenied)
		}
		if err != nil && !errors.Is(err, oci.ErrManifestUnknown) {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO manifests(repository_id, digest, media_type, artifact_type, subject, content, created_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7)
			 ON CONFLICT(repository_id, digest) DO NOTHING`,
			id, digest.String(), mediaType, info.artifactType, info.subject.String(), inlineContent, time.Now().UnixNano()); err != nil {
			return err
		}
		for _, child := range info.children {
			if !child.manifest && len(child.desc.URLs) > 0 {
				continue
			}
			query := `INSERT INTO manifest_blob(repository_id, manifest, blob_digest) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`
			if child.manifest {
				query = `INSERT INTO manifest_manifest(repository_id, manifest, child_digest) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`
			}
			if _, err := tx.Exec(ctx, query, id, digest.String(), child.desc.Digest.String()); err != nil {
				return err
			}
		}
		for key, value := range info.annotations {
			if _, err := tx.Exec(ctx,
				`INSERT INTO manifest_annotations(repository_id, manifest, annotation_key, annotation_value)
				 VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
				id, digest.String(), key, value); err != nil {
				return err
			}
		}
		historyDesc := desc
		historyDesc.ArtifactType = info.artifactType
		for _, tag := range tags {
			if _, err := tx.Exec(ctx,
				`INSERT INTO tag(repository_id, name, digest, created_at) VALUES ($1, $2, $3, $4)
				 ON CONFLICT(repository_id, name) DO UPDATE SET digest = EXCLUDED.digest, created_at = EXCLUDED.created_at`,
				id, tag, digest.String(), time.Now().UnixNano()); err != nil {
				return err
			}
			if err := recordTagEvent(ctx, tx, id, tag, historyDesc, oci.TagHistoryEventCreated); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return oci.TaggedDescriptor{}, err
	}
	return oci.TaggedDescriptor{Descriptor: desc, Tags: tags}, nil
}
