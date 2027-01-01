package postgres

import (
	"bytes"
	"context"
	"errors"
	"io"

	"github.com/jackc/pgx/v5"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

func resolveBlob(ctx context.Context, tx pgx.Tx, repoID int64, digest oci.Digest) (oci.Descriptor, error) {
	if err := digest.Validate(); err != nil {
		return oci.Descriptor{}, oci.ErrDigestInvalid
	}
	var size int64
	err := tx.QueryRow(ctx,
		`SELECT b.size FROM blobs b JOIN repository_blob rb USING(digest) WHERE rb.repository_id = $1 AND rb.digest = $2`,
		repoID, digest.String()).Scan(&size)
	if errors.Is(err, pgx.ErrNoRows) {
		return oci.Descriptor{}, oci.ErrBlobUnknown
	}
	if err != nil {
		return oci.Descriptor{}, err
	}
	return oci.Descriptor{Digest: digest, Size: size, MediaType: "application/octet-stream"}, nil
}

func resolveManifest(ctx context.Context, tx pgx.Tx, repoID int64, digest oci.Digest, tag string) (oci.Descriptor, []byte, error) {
	var query string
	var value string
	if tag != "" {
		query = `SELECT m.digest, m.media_type, b.size, m.content
			FROM tag t
			JOIN manifests m ON m.repository_id = t.repository_id AND m.digest = t.digest
			JOIN blobs b ON b.digest = m.digest
			WHERE t.repository_id = $1 AND t.name = $2`
		value = tag
	} else {
		if err := digest.Validate(); err != nil {
			return oci.Descriptor{}, nil, oci.ErrDigestInvalid
		}
		query = `SELECT m.digest, m.media_type, b.size, m.content
			FROM manifests m
			JOIN blobs b USING(digest)
			WHERE m.repository_id = $1 AND m.digest = $2`
		value = digest.String()
	}
	var gotDigest, mediaType string
	var size int64
	var content []byte
	err := tx.QueryRow(ctx, query, repoID, value).Scan(&gotDigest, &mediaType, &size, &content)
	if errors.Is(err, pgx.ErrNoRows) {
		return oci.Descriptor{}, nil, oci.ErrManifestUnknown
	}
	if err != nil {
		return oci.Descriptor{}, nil, err
	}
	return oci.Descriptor{Digest: oci.Digest(gotDigest), MediaType: mediaType, Size: size}, content, nil
}

// ResolveBlob returns a descriptor for content present in repo.
func (r *Registry) ResolveBlob(ctx context.Context, repo string, digest oci.Digest) (desc oci.Descriptor, err error) {
	err = r.withTx(ctx, false, func(tx pgx.Tx) error {
		id, err := repository(ctx, tx, repo, false)
		if err != nil {
			return err
		}
		desc, err = resolveBlob(ctx, tx, id, digest)
		return err
	})
	return desc, err
}

// ResolveManifest returns the descriptor for a manifest in repo.
func (r *Registry) ResolveManifest(ctx context.Context, repo string, digest oci.Digest) (desc oci.Descriptor, err error) {
	err = r.withTx(ctx, false, func(tx pgx.Tx) error {
		id, err := repository(ctx, tx, repo, false)
		if err != nil {
			return err
		}
		desc, _, err = resolveManifest(ctx, tx, id, digest, "")
		return err
	})
	return desc, err
}

// ResolveTag returns the descriptor for the manifest assigned to tag.
func (r *Registry) ResolveTag(ctx context.Context, repo, tag string) (desc oci.Descriptor, err error) {
	if !ociref.IsValidTag(tag) {
		return desc, oci.ErrNameInvalid
	}
	err = r.withTx(ctx, false, func(tx pgx.Tx) error {
		id, err := repository(ctx, tx, repo, false)
		if err != nil {
			return err
		}
		desc, _, err = resolveManifest(ctx, tx, id, "", tag)
		return err
	})
	return desc, err
}

// GetBlob opens a blob's content from object storage.
func (r *Registry) GetBlob(ctx context.Context, repo string, digest oci.Digest) (oci.BlobReader, error) {
	return r.GetBlobRange(ctx, repo, digest, 0, -1)
}

// GetBlobRange opens the half-open byte range [start,end). A negative end or an
// end beyond the content size selects all remaining bytes.
func (r *Registry) GetBlobRange(ctx context.Context, repo string, digest oci.Digest, start, end int64) (oci.BlobReader, error) {
	desc, err := r.ResolveBlob(ctx, repo, digest)
	if err != nil {
		return nil, err
	}
	return r.openBlob(ctx, desc, start, end)
}

// GetManifest opens a manifest's content, serving directly from Postgres when
// cached inline and falling back to object storage otherwise.
func (r *Registry) GetManifest(ctx context.Context, repo string, digest oci.Digest) (oci.BlobReader, error) {
	var desc oci.Descriptor
	var content []byte
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		id, err := repository(ctx, tx, repo, false)
		if err != nil {
			return err
		}
		desc, content, err = resolveManifest(ctx, tx, id, digest, "")
		return err
	})
	if err != nil {
		return nil, err
	}
	if content != nil {
		return &blobReader{ReadCloser: io.NopCloser(bytes.NewReader(content)), desc: desc}, nil
	}
	return r.openBlob(ctx, desc, 0, -1)
}

// GetTag opens the manifest assigned to tag.
func (r *Registry) GetTag(ctx context.Context, repo, tag string) (oci.BlobReader, error) {
	if !ociref.IsValidTag(tag) {
		return nil, oci.ErrNameInvalid
	}
	var desc oci.Descriptor
	var content []byte
	err := r.withTx(ctx, false, func(tx pgx.Tx) error {
		id, err := repository(ctx, tx, repo, false)
		if err != nil {
			return err
		}
		desc, content, err = resolveManifest(ctx, tx, id, "", tag)
		return err
	})
	if err != nil {
		return nil, err
	}
	if content != nil {
		return &blobReader{ReadCloser: io.NopCloser(bytes.NewReader(content)), desc: desc}, nil
	}
	return r.openBlob(ctx, desc, 0, -1)
}
