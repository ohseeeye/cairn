// Package apt implements a composable Debian/Ubuntu APT repository (binary
// .deb and deb-src source packages with pure-Go OpenPGP Release signing)
// backed directly by Cairn's OCI registry storage.
//
// Endpoints mounted at /pkg/apt:
//   - GET    /pkg/apt/key.gpg (or /key.asc)                                  ASCII-armored PGP public key
//   - GET    /pkg/apt/dists/<dist>/{InRelease,Release,Release.gpg}           signed Release metadata
//   - GET    /pkg/apt/dists/<dist>/<comp>/binary-<arch>/Packages{,.gz}       binary package index
//   - GET    /pkg/apt/dists/<dist>/<comp>/source/Sources{,.gz}               source package index (deb-src)
//   - GET    /pkg/apt/pool/<comp>/<prefix>/<pkg>/<filename>                  download .deb / .dsc / .tar.*
//   - PUT    /pkg/apt/pool/<dist>/<comp>[/<filename>.deb]                    upload binary .deb package
//   - POST   /pkg/apt/pool/<dist>/<comp>                                     upload binary .deb (raw or multipart)
//   - DELETE /pkg/apt/pool/<dist>/<comp>/<pkg>/<version>/<arch>              remove binary package
//   - POST   /pkg/apt/source/<dist>/<comp>                                   multipart source upload (.dsc + tarballs)
//   - PUT    /pkg/apt/source/<dist>/<comp>/<filename>                        staged source upload (tarballs, then .dsc)
//   - DELETE /pkg/apt/source/<dist>/<comp>/<source>/<version>                remove source package
package apt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ociref"
)

const (
	// ModuleName is the mount segment (/pkg/apt) and OCI repository suffix (<pkg>/apt).
	ModuleName = "apt"

	// ArtifactType identifies APT package manifests stored in OCI.
	ArtifactType = "application/vnd.ohseeeye.apt.v1"
	// ArtifactTypeDist identifies per-distribution APT index manifests (dists/<dist>/apt).
	ArtifactTypeDist = "application/vnd.ohseeeye.apt.dist.v1"

	// MediaTypeIndex is the config media type for per-package and per-dist _index state.
	MediaTypeIndex = "application/vnd.ohseeeye.apt.index.v1+json"
	// MediaTypePackageMeta is the config media type for a single release's parsed metadata.
	MediaTypePackageMeta = "application/vnd.ohseeeye.apt.package.v1+json"
	// MediaTypeDeb is the layer media type for a binary .deb archive.
	MediaTypeDeb = "application/vnd.ohseeeye.apt.deb.v1"
	// MediaTypeDSC is the layer media type for a Debian .dsc source control file.
	MediaTypeDSC = "application/vnd.ohseeeye.apt.dsc.v1"
	// MediaTypeSourceFile is the layer media type for a Debian source tarball.
	MediaTypeSourceFile = "application/vnd.ohseeeye.apt.source.v1"
	// MediaTypeIndexFile is the layer media type for pre-built Release/Packages/Sources files.
	MediaTypeIndexFile = "application/vnd.ohseeeye.apt.indexfile.v1"

	// AnnotationPackage stores the canonical Debian package/source name.
	AnnotationPackage = "org.ohseeeye.apt.package"
	// AnnotationVersion stores the Debian package version string.
	AnnotationVersion = "org.ohseeeye.apt.version"
	// AnnotationArch stores the Debian architecture (or "source").
	AnnotationArch = "org.ohseeeye.apt.arch"
	// AnnotationDist stores the Debian distribution codename.
	AnnotationDist = "org.ohseeeye.apt.dist"
	// AnnotationComponent stores the Debian archive component (e.g. "main").
	AnnotationComponent = "org.ohseeeye.apt.component"

	indexTag      = "_index"
	maxDebBytes   = 512 << 20 // 512 MiB
	maxCASRetries = 10
)

// Options configures the Debian/APT registry module.
type Options struct {
	Signer *Signer
	Origin string
	Label  string
}

// Module implements [packages.Module] for Debian/Ubuntu APT repositories.
type Module struct {
	signer *Signer
	origin string
	label  string
}

var _ packages.Module = (*Module)(nil)

// New constructs an APT module with optional signing key and Release headers.
func NewWithOptions(opts *Options) *Module {
	m := &Module{
		origin: "Cairn",
		label:  "Cairn",
	}
	if opts != nil {
		m.signer = opts.Signer
		if strings.TrimSpace(opts.Origin) != "" {
			m.origin = strings.TrimSpace(opts.Origin)
		}
		if strings.TrimSpace(opts.Label) != "" {
			m.label = strings.TrimSpace(opts.Label)
		}
	}
	return m
}

func (*Module) Name() string         { return ModuleName }
func (*Module) ArtifactType() string { return ArtifactType }

func (m *Module) Handler(deps packages.Deps) http.Handler {
	return &handler{
		deps:   deps,
		signer: m.signer,
		origin: m.origin,
		label:  m.label,
	}
}

// RepoForPackage maps a Debian package name to its OCI repository name (<pkg>/apt).
// Package names containing '+' or OCI-incompatible separator runs are mapped
// deterministically with a -h<8hex> suffix so distinct packages never collide.
func RepoForPackage(pkgName string) (string, error) {
	if !validDebPackageRe.MatchString(pkgName) {
		return "", fmt.Errorf("invalid Debian package name %q", pkgName)
	}
	candidate := pkgName + "/" + ModuleName
	if ociref.IsValidRepository(candidate) && len(candidate) <= 255 {
		return candidate, nil
	}
	san := packages.SanitizeOCISegment(pkgName)
	if san == "" {
		san = "pkg"
	}
	sum := sha256.Sum256([]byte(pkgName))
	candidate = san + "-h" + hex.EncodeToString(sum[:4]) + "/" + ModuleName
	if !ociref.IsValidRepository(candidate) || len(candidate) > 255 {
		return "", fmt.Errorf("Debian package %q cannot be mapped to a valid OCI repository", pkgName)
	}
	return candidate, nil
}

// RepoForDist returns the OCI repository storing a distribution's _index and
// generated Release/Packages/Sources files.
func RepoForDist(dist string) string {
	return "dists/" + dist + "/" + ModuleName
}

// PackageFromRepo extracts the Debian package name from an OCI repo suffixed
// with "/apt", returning false for internal distribution index repos ("dists/.../apt").
func PackageFromRepo(ociRepo string) (string, bool) {
	if strings.HasPrefix(ociRepo, "dists/") {
		return "", false
	}
	name, ok := strings.CutSuffix(ociRepo, "/"+ModuleName)
	if !ok || name == "" {
		return "", false
	}
	return name, true
}

// EncodeAPTTag reversibly encodes Debian version/arch strings (including epochs
// ':' and tilde pre-releases '~') into valid OCI tag names.
func EncodeAPTTag(s string) string {
	s = strings.ReplaceAll(s, "_", "_5f_")
	s = strings.ReplaceAll(s, "+", "_2b_")
	s = strings.ReplaceAll(s, ":", "_3a_")
	s = strings.ReplaceAll(s, "~", "_7e_")
	return s
}

type handler struct {
	deps   packages.Deps
	signer *Signer
	origin string
	label  string
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, h.deps.MountPrefix)
	if !ok {
		http.NotFound(w, r)
		return
	}
	rest = strings.TrimPrefix(rest, "/")

	switch {
	case rest == "key.gpg" || rest == "key.asc":
		h.handlePublicKey(w, r)
	case strings.HasPrefix(rest, "dists/"):
		h.handleDists(w, r, strings.TrimPrefix(rest, "dists/"))
	case strings.HasPrefix(rest, "pool/"):
		h.handlePool(w, r, strings.TrimPrefix(rest, "pool/"))
	case strings.HasPrefix(rest, "source/"):
		h.handleSource(w, r, strings.TrimPrefix(rest, "source/"))
	default:
		http.NotFound(w, r)
	}
}

func (h *handler) handlePublicKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.signer == nil {
		http.Error(w, "APT signing key is not configured", http.StatusNotFound)
		return
	}
	packages.WriteBytes(w, r, "application/pgp-keys", "public, max-age=3600", h.signer.PublicKeyArmor())
}

func (h *handler) handleDists(w http.ResponseWriter, r *http.Request, sub string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	dist, relFile, ok := strings.Cut(sub, "/")
	if !ok || relFile == "" || validateDistOrComponent(dist) != nil {
		http.NotFound(w, r)
		return
	}
	distRepo := RepoForDist(dist)
	if _, ok := packages.Authorize(w, r, h.deps.Auth, distRepo, auth.ActionPull, nil); !ok {
		return
	}

	idx, _, err := h.loadDistIndex(r.Context(), distRepo)
	if err != nil {
		h.deps.Logger.Error("apt load dist index failed", "dist", dist, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if idx == nil {
		http.NotFound(w, r)
		return
	}
	entry, exists := idx.Files[relFile]
	if !exists {
		http.NotFound(w, r)
		return
	}

	ct := "text/plain; charset=utf-8"
	if strings.HasSuffix(relFile, ".gz") {
		ct = "application/gzip"
	} else if strings.HasSuffix(relFile, ".gpg") {
		ct = "application/pgp-signature"
	}
	served, err := packages.ServeBlob(w, r, h.deps.Registry, distRepo, oci.Descriptor{
		Digest: entry.Digest,
		Size:   entry.Size,
	}, packages.ServeBlobOptions{
		ContentType:  ct,
		CacheControl: "no-cache",
		SkipRedirect: true,
	})
	if err != nil || !served {
		http.NotFound(w, r)
	}
}

func (h *handler) handlePool(w http.ResponseWriter, r *http.Request, sub string) {
	parts := strings.Split(strings.Trim(sub, "/"), "/")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		// GET /pkg/apt/pool/<comp>/<prefix>/<pkg>/<filename>
		if len(parts) != 4 {
			http.NotFound(w, r)
			return
		}
		_, _, pkgName, filename := parts[0], parts[1], parts[2], parts[3]
		if err := validatePoolFilename(filename); err != nil {
			http.NotFound(w, r)
			return
		}
		h.handlePoolDownload(w, r, pkgName, filename)

	case http.MethodPut, http.MethodPost:
		// PUT/POST /pkg/apt/pool/<dist>/<comp>[/<filename>]
		if len(parts) < 2 || len(parts) > 3 {
			http.Error(w, "expected /pkg/apt/pool/<dist>/<component>", http.StatusBadRequest)
			return
		}
		dist, comp := parts[0], parts[1]
		if err := validateDistOrComponent(dist); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateDistOrComponent(comp); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		h.handleDebUpload(w, r, dist, comp)

	case http.MethodDelete:
		// DELETE /pkg/apt/pool/<dist>/<comp>/<pkg>/<version>/<arch>
		if len(parts) != 5 {
			http.Error(w, "expected /pkg/apt/pool/<dist>/<component>/<pkg>/<version>/<arch>", http.StatusBadRequest)
			return
		}
		h.handleDebDelete(w, r, parts[0], parts[1], parts[2], parts[3], parts[4])

	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *handler) handleSource(w http.ResponseWriter, r *http.Request, sub string) {
	parts := strings.Split(strings.Trim(sub, "/"), "/")
	switch r.Method {
	case http.MethodPost:
		// POST /pkg/apt/source/<dist>/<comp> (multipart upload of .dsc + tarballs)
		if len(parts) != 2 {
			http.Error(w, "expected /pkg/apt/source/<dist>/<component>", http.StatusBadRequest)
			return
		}
		if err := validateDistOrComponent(parts[0]); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateDistOrComponent(parts[1]); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		h.handleSourceMultipartUpload(w, r, parts[0], parts[1])

	case http.MethodPut:
		// PUT /pkg/apt/source/<dist>/<comp>/<filename> (tarballs first, .dsc last)
		if len(parts) != 3 {
			http.Error(w, "expected /pkg/apt/source/<dist>/<component>/<filename>", http.StatusBadRequest)
			return
		}
		if err := validateDistOrComponent(parts[0]); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateDistOrComponent(parts[1]); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := validatePoolFilename(parts[2]); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		h.handleSourcePutUpload(w, r, parts[0], parts[1], parts[2])

	case http.MethodDelete:
		// DELETE /pkg/apt/source/<dist>/<comp>/<source>/<version>
		if len(parts) != 4 {
			http.Error(w, "expected /pkg/apt/source/<dist>/<component>/<source>/<version>", http.StatusBadRequest)
			return
		}
		h.handleSourceDelete(w, r, parts[0], parts[1], parts[2], parts[3])

	default:
		w.Header().Set("Allow", "POST, PUT, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *handler) handlePoolDownload(w http.ResponseWriter, r *http.Request, pkgName, filename string) {
	pkgRepo, err := RepoForPackage(pkgName)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, pkgRepo, auth.ActionPull, nil); !ok {
		return
	}

	idx, _, err := h.loadPackageIndex(r.Context(), pkgRepo)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if idx == nil {
		http.NotFound(w, r)
		return
	}

	var digest oci.Digest
	var size int64
	var mediaType string
	for _, b := range idx.Binaries {
		if b.Filename == filename {
			digest, size, mediaType = b.Digest, b.Size, MediaTypeDeb
			break
		}
	}
	if digest == "" {
		for _, s := range idx.Sources {
			for _, f := range s.Files {
				if f.Filename == filename {
					digest, size = f.Digest, f.Size
					if strings.HasSuffix(filename, ".dsc") {
						mediaType = MediaTypeDSC
					} else {
						mediaType = MediaTypeSourceFile
					}
					break
				}
			}
			if digest != "" {
				break
			}
		}
	}
	if digest == "" {
		http.NotFound(w, r)
		return
	}

	ct := "application/octet-stream"
	switch {
	case strings.HasSuffix(filename, ".deb"):
		ct = "application/vnd.debian.binary-package"
	case strings.HasSuffix(filename, ".dsc"):
		ct = "text/plain; charset=utf-8"
	}
	served, err := packages.ServeBlob(w, r, h.deps.Registry, pkgRepo, oci.Descriptor{
		MediaType: mediaType,
		Digest:    digest,
		Size:      size,
	}, packages.ServeBlobOptions{
		ContentType:          ct,
		CacheControl:         "public, max-age=31536000, immutable",
		RedirectCacheControl: "private, max-age=60",
	})
	if err != nil || !served {
		http.NotFound(w, r)
	}
}

func (h *handler) handleDebUpload(w http.ResponseWriter, r *http.Request, dist, comp string) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPush, nil)
	if !ok {
		return
	}
	distRepo := RepoForDist(dist)
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, distRepo, auth.ActionPush, nil) {
		return
	}

	var src io.Reader = r.Body
	if ct := r.Header.Get("Content-Type"); ct != "" {
		if mt, _, err := mime.ParseMediaType(ct); err == nil && strings.HasPrefix(mt, "multipart/") {
			mr, err := r.MultipartReader()
			if err != nil {
				http.Error(w, "invalid multipart upload", http.StatusBadRequest)
				return
			}
			var partReader io.Reader
			for {
				p, err := mr.NextPart()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					http.Error(w, "invalid multipart upload", http.StatusBadRequest)
					return
				}
				if p.FileName() != "" {
					partReader = p
					break
				}
				_ = p.Close()
			}
			if partReader == nil {
				http.Error(w, "multipart upload missing .deb file", http.StatusBadRequest)
				return
			}
			src = partReader
		}
	}

	// Stream directly to OCI staging (zero /tmp, computes SHA-256 + SHA-1 + MD5 on the fly).
	staged, err := packages.StreamBlob(r.Context(), h.deps.Registry, packages.StagingRepo, src, packages.StreamOptions{
		MaxBytes:    maxDebBytes,
		MediaType:   MediaTypeDeb,
		RejectEmpty: true,
		ComputeSHA1: true,
		ComputeMD5:  true,
	})
	if err != nil {
		if errors.Is(err, packages.ErrStreamTooLarge) {
			http.Error(w, "package exceeds maximum size", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "failed to stream .deb upload: "+err.Error(), http.StatusBadRequest)
		return
	}
	defer packages.CleanupStagedBlob(r.Context(), h.deps.Registry, staged.Descriptor.Digest)

	ra := packages.NewBlobReaderAt(r.Context(), h.deps.Registry, packages.StagingRepo, staged.Descriptor.Digest, staged.Size)
	ctrl, err := ParseDebFromReaderAt(ra, staged.Size)
	if err != nil {
		http.Error(w, "invalid .deb package: "+err.Error(), http.StatusBadRequest)
		return
	}

	pkgRepo, err := RepoForPackage(ctrl.Package)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, pkgRepo, auth.ActionPush, nil) {
		return
	}

	debDesc, err := packages.PromoteStagedBlob(r.Context(), h.deps.Registry, staged.Descriptor, pkgRepo, MediaTypeDeb)
	if err != nil {
		h.deps.Logger.Error("apt promote deb blob failed", "repo", pkgRepo, "error", err)
		http.Error(w, "failed to store .deb blob", http.StatusInternalServerError)
		return
	}

	filename := fmt.Sprintf("%s_%s_%s.deb", ctrl.Package, ctrl.Version, ctrl.Architecture)
	poolPath := fmt.Sprintf("pool/%s/%s/%s/%s", comp, poolPrefix(ctrl.Package), ctrl.Package, filename)

	// Push per-version OCI manifest <pkg>/apt:<ver>-<arch>.
	metaBytes, err := json.Marshal(ctrl)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	cfgDesc, err := packages.PushBytesBlob(r.Context(), h.deps.Registry, pkgRepo, MediaTypePackageMeta, metaBytes)
	if err != nil {
		http.Error(w, "failed to store package metadata", http.StatusInternalServerError)
		return
	}
	tag := EncodeAPTTag(ctrl.Version + "-" + ctrl.Architecture)
	if _, err := packages.PushImageManifest(r.Context(), h.deps.Registry, pkgRepo, tag, ArtifactType, &cfgDesc, []oci.Descriptor{debDesc}, map[string]string{
		"org.opencontainers.image.title":       ctrl.Package,
		"org.opencontainers.image.version":     ctrl.Version,
		"org.opencontainers.image.description": firstLine(ctrl.Description),
		AnnotationPackage:                      ctrl.Package,
		AnnotationVersion:                      ctrl.Version,
		AnnotationArch:                         ctrl.Architecture,
		AnnotationDist:                         dist,
		AnnotationComponent:                    comp,
	}, ""); err != nil {
		http.Error(w, "failed to store package manifest", http.StatusInternalServerError)
		return
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	if err := h.updatePackageIndex(r.Context(), pkgRepo, ctrl.Package, func(idx *PackageIndex) error {
		idx.Name = ctrl.Package
		if d := firstLine(ctrl.Description); d != "" {
			idx.Description = d
		}
		if idx.Latest == "" || packages.CompareVersions(ctrl.Version, idx.Latest) > 0 {
			idx.Latest = ctrl.Version
		}
		entry := PackageBinaryEntry{
			Dist:         dist,
			Component:    comp,
			Package:      ctrl.Package,
			Version:      ctrl.Version,
			Architecture: ctrl.Architecture,
			Filename:     filename,
			Digest:       debDesc.Digest,
			Size:         staged.Size,
			SHA256:       staged.SHA256,
			SHA1:         staged.SHA1,
			MD5:          staged.MD5,
			Maintainer:   ctrl.Maintainer,
			Description:  firstLine(ctrl.Description),
			Section:      ctrl.Section,
			UploadedAt:   nowStr,
		}
		replaced := false
		for i, existing := range idx.Binaries {
			if existing.Dist == dist && existing.Component == comp && existing.Version == ctrl.Version && existing.Architecture == ctrl.Architecture {
				idx.Binaries[i] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			idx.Binaries = append(idx.Binaries, entry)
		}
		return nil
	}); err != nil {
		http.Error(w, "failed to update package index: "+err.Error(), http.StatusInternalServerError)
		return
	}

	entry := DistBinaryEntry{
		Component:    comp,
		Package:      ctrl.Package,
		Version:      ctrl.Version,
		Architecture: ctrl.Architecture,
		Filename:     filename,
		PoolPath:     poolPath,
		Size:         staged.Size,
		SHA256:       staged.SHA256,
		SHA1:         staged.SHA1,
		MD5:          staged.MD5,
		Fields:       ctrl.Fields,
	}
	if err := h.upsertDistBinary(r.Context(), dist, comp, ctrl.Architecture, entry); err != nil {
		h.deps.Logger.Error("apt update dist index failed", "dist", dist, "error", err)
		http.Error(w, "failed to update distribution index: "+err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"package":      ctrl.Package,
		"version":      ctrl.Version,
		"architecture": ctrl.Architecture,
		"dist":         dist,
		"component":    comp,
		"filename":     filename,
	})
}

func (h *handler) handleDebDelete(w http.ResponseWriter, r *http.Request, dist, comp, pkgName, version, arch string) {
	if validateDistOrComponent(dist) != nil || validateDistOrComponent(comp) != nil {
		http.Error(w, "invalid dist or component", http.StatusBadRequest)
		return
	}
	pkgRepo, err := RepoForPackage(pkgName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	principal, ok := packages.Authorize(w, r, h.deps.Auth, pkgRepo, auth.ActionDelete, nil)
	if !ok {
		return
	}
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, RepoForDist(dist), auth.ActionDelete, nil) {
		return
	}

	errNotFound := errors.New("not found")
	err = h.deleteDistBinary(r.Context(), dist, comp, pkgName, version, arch, errNotFound)
	if errors.Is(err, errNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "failed to update dist index: "+err.Error(), http.StatusInternalServerError)
		return
	}

	stillReferenced := false
	if err := h.updatePackageIndex(r.Context(), pkgRepo, pkgName, func(idx *PackageIndex) error {
		next := make([]PackageBinaryEntry, 0, len(idx.Binaries))
		stillReferenced = false
		for _, b := range idx.Binaries {
			if b.Dist == dist && b.Component == comp && b.Version == version && b.Architecture == arch {
				continue
			}
			if b.Version == version && b.Architecture == arch {
				stillReferenced = true
			}
			next = append(next, b)
		}
		idx.Binaries = next
		return nil
	}); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "apt: update package index on deb delete", "repo", pkgRepo, "error", err)
		http.Error(w, "failed to update package index: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !stillReferenced {
		tag := EncodeAPTTag(version + "-" + arch)
		if err := h.deps.Registry.DeleteTag(r.Context(), pkgRepo, tag); err != nil && !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) {
			h.deps.Logger.WarnContext(r.Context(), "apt: delete orphaned deb version tag", "repo", pkgRepo, "tag", tag, "error", err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) handleSourceMultipartUpload(w http.ResponseWriter, r *http.Request, dist, comp string) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPush, nil)
	if !ok {
		return
	}
	distRepo := RepoForDist(dist)
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, distRepo, auth.ActionPush, nil) {
		return
	}

	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "expected multipart/form-data upload containing .dsc and source tarballs", http.StatusBadRequest)
		return
	}

	type stagedPart struct {
		filename string
		blob     packages.StreamedBlob
		rawDSC   []byte
	}
	stagedParts := make(map[string]stagedPart)
	var dscPart *stagedPart
	defer func() {
		for _, sp := range stagedParts {
			packages.CleanupStagedBlob(r.Context(), h.deps.Registry, sp.blob.Descriptor.Digest)
		}
	}()

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			http.Error(w, "invalid multipart upload: "+err.Error(), http.StatusBadRequest)
			return
		}
		fname := path.Base(strings.TrimSpace(part.FileName()))
		if fname == "" || fname == "." || fname == "/" {
			_ = part.Close()
			continue
		}
		if err := validatePoolFilename(fname); err != nil {
			_ = part.Close()
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if strings.HasSuffix(fname, ".dsc") {
			raw, readErr := io.ReadAll(io.LimitReader(part, maxControlBytes+1))
			_ = part.Close()
			if readErr != nil || len(raw) > maxControlBytes {
				http.Error(w, "invalid or oversized .dsc file", http.StatusBadRequest)
				return
			}
			sb, streamErr := packages.StreamBlob(r.Context(), h.deps.Registry, packages.StagingRepo, strings.NewReader(string(raw)), packages.StreamOptions{
				MaxBytes:    maxControlBytes,
				MediaType:   MediaTypeDSC,
				RejectEmpty: true,
				ComputeSHA1: true,
				ComputeMD5:  true,
			})
			if streamErr != nil {
				http.Error(w, "failed to store .dsc: "+streamErr.Error(), http.StatusInternalServerError)
				return
			}
			sp := stagedPart{filename: fname, blob: sb, rawDSC: raw}
			stagedParts[fname] = sp
			cp := sp
			dscPart = &cp
			continue
		}

		sb, streamErr := packages.StreamBlob(r.Context(), h.deps.Registry, packages.StagingRepo, part, packages.StreamOptions{
			MaxBytes:    maxDebBytes,
			MediaType:   MediaTypeSourceFile,
			RejectEmpty: true,
			ComputeSHA1: true,
			ComputeMD5:  true,
		})
		_ = part.Close()
		if streamErr != nil {
			if errors.Is(streamErr, packages.ErrStreamTooLarge) {
				http.Error(w, "source tarball exceeds maximum size", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "failed to stream source file: "+streamErr.Error(), http.StatusBadRequest)
			return
		}
		stagedParts[fname] = stagedPart{filename: fname, blob: sb}
	}

	if dscPart == nil {
		http.Error(w, "multipart upload must include a .dsc file", http.StatusBadRequest)
		return
	}

	dsc, err := ParseDSC(dscPart.rawDSC)
	if err != nil {
		http.Error(w, "invalid .dsc file: "+err.Error(), http.StatusBadRequest)
		return
	}

	pkgRepo, err := RepoForPackage(dsc.Source)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, pkgRepo, auth.ActionPush, nil) {
		return
	}

	// Verify all referenced tarballs are present and match exact sizes/checksums.
	type resolvedFile struct {
		sourceRepo string
		file       PackageSourceFile
	}
	var toPromote []resolvedFile
	for _, ref := range dsc.Files {
		sp, ok := stagedParts[ref.Filename]
		if !ok {
			http.Error(w, fmt.Sprintf("missing referenced source file %q in upload", ref.Filename), http.StatusBadRequest)
			return
		}
		if err := verifySourceFileChecksums(ref, sp.blob.Size, sp.blob.SHA256, sp.blob.SHA1, sp.blob.MD5); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		toPromote = append(toPromote, resolvedFile{
			sourceRepo: packages.StagingRepo,
			file: PackageSourceFile{
				Filename: ref.Filename,
				Digest:   sp.blob.Descriptor.Digest,
				Size:     sp.blob.Size,
				SHA256:   sp.blob.SHA256,
				SHA1:     sp.blob.SHA1,
				MD5:      sp.blob.MD5,
			},
		})
	}

	dscFile := PackageSourceFile{
		Filename: dscPart.filename,
		Digest:   dscPart.blob.Descriptor.Digest,
		Size:     dscPart.blob.Size,
		SHA256:   dscPart.blob.SHA256,
		SHA1:     dscPart.blob.SHA1,
		MD5:      dscPart.blob.MD5,
	}

	allFiles := make([]PackageSourceFile, 0, len(toPromote)+1)
	if _, err := h.deps.Registry.MountBlob(r.Context(), packages.StagingRepo, pkgRepo, dscFile.Digest); err != nil {
		http.Error(w, "failed to store .dsc blob", http.StatusInternalServerError)
		return
	}
	allFiles = append(allFiles, dscFile)
	for _, rf := range toPromote {
		if _, err := h.deps.Registry.MountBlob(r.Context(), rf.sourceRepo, pkgRepo, rf.file.Digest); err != nil {
			http.Error(w, "failed to store source file blob", http.StatusInternalServerError)
			return
		}
		allFiles = append(allFiles, rf.file)
	}

	if err := h.publishSourceRelease(r.Context(), dist, comp, pkgRepo, dsc, allFiles, nil); err != nil {
		h.deps.Logger.Error("apt publish source release failed", "source", dsc.Source, "error", err)
		http.Error(w, "failed to publish source package: "+err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"source":    dsc.Source,
		"version":   dsc.Version,
		"dist":      dist,
		"component": comp,
		"files":     len(allFiles),
	})
}

func (h *handler) handleSourcePutUpload(w http.ResponseWriter, r *http.Request, dist, comp, filename string) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPush, nil)
	if !ok {
		return
	}
	distRepo := RepoForDist(dist)
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, distRepo, auth.ActionPush, nil) {
		return
	}

	// Non-.dsc files are staged directly in dists/<dist>/apt so multi-node
	// ordered PUTs (tarballs -> .dsc) work statelessly across SQLite or S3.
	if !strings.HasSuffix(filename, ".dsc") {
		streamed, err := packages.StreamBlob(r.Context(), h.deps.Registry, distRepo, r.Body, packages.StreamOptions{
			MaxBytes:    maxDebBytes,
			MediaType:   MediaTypeSourceFile,
			RejectEmpty: true,
			ComputeSHA1: true,
			ComputeMD5:  true,
		})
		if err != nil {
			if errors.Is(err, packages.ErrStreamTooLarge) {
				http.Error(w, "source file exceeds maximum size", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "failed to stream source file: "+err.Error(), http.StatusBadRequest)
			return
		}
		stageKey := comp + "/" + filename
		if err := h.updateStagedSources(r.Context(), dist, func(idx *StagedSourcesIndex) {
			if idx.Files == nil {
				idx.Files = make(map[string]StagedSourceFile)
			}
			idx.Files[stageKey] = StagedSourceFile{
				Component:  comp,
				Filename:   filename,
				Digest:     streamed.Descriptor.Digest,
				Size:       streamed.Size,
				SHA256:     streamed.SHA256,
				SHA1:       streamed.SHA1,
				MD5:        streamed.MD5,
				UploadedAt: time.Now().UTC().Format(time.RFC3339),
			}
		}); err != nil {
			http.Error(w, "failed to stage source file: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"staged": filename,
			"size":   streamed.Size,
			"sha256": streamed.SHA256,
		})
		return
	}

	// .dsc upload seals the source release by verifying all referenced tarballs.
	rawDSC, err := io.ReadAll(io.LimitReader(r.Body, maxControlBytes+1))
	if err != nil || len(rawDSC) == 0 || len(rawDSC) > maxControlBytes {
		http.Error(w, "invalid or oversized .dsc file", http.StatusBadRequest)
		return
	}
	dsc, err := ParseDSC(rawDSC)
	if err != nil {
		http.Error(w, "invalid .dsc file: "+err.Error(), http.StatusBadRequest)
		return
	}
	pkgRepo, err := RepoForPackage(dsc.Source)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, pkgRepo, auth.ActionPush, nil) {
		return
	}

	stagedIdx, err := h.loadStagedSources(r.Context(), distRepo)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	pkgIdx, _, _ := h.loadPackageIndex(r.Context(), pkgRepo)

	existingByFile := make(map[string]PackageSourceFile)
	if pkgIdx != nil {
		for _, s := range pkgIdx.Sources {
			for _, f := range s.Files {
				existingByFile[f.Filename] = f
			}
		}
	}

	dscStreamed, err := packages.StreamBlob(r.Context(), h.deps.Registry, pkgRepo, strings.NewReader(string(rawDSC)), packages.StreamOptions{
		MaxBytes:    maxControlBytes,
		MediaType:   MediaTypeDSC,
		RejectEmpty: true,
		ComputeSHA1: true,
		ComputeMD5:  true,
	})
	if err != nil {
		http.Error(w, "failed to store .dsc blob", http.StatusInternalServerError)
		return
	}
	allFiles := []PackageSourceFile{{
		Filename: filename,
		Digest:   dscStreamed.Descriptor.Digest,
		Size:     dscStreamed.Size,
		SHA256:   dscStreamed.SHA256,
		SHA1:     dscStreamed.SHA1,
		MD5:      dscStreamed.MD5,
	}}
	var consumedStageKeys []string

	for _, ref := range dsc.Files {
		stageKey := comp + "/" + ref.Filename
		if stagedIdx != nil {
			if stFile, ok := stagedIdx.Files[stageKey]; ok {
				if err := verifySourceFileChecksums(ref, stFile.Size, stFile.SHA256, stFile.SHA1, stFile.MD5); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				if _, err := h.deps.Registry.MountBlob(r.Context(), distRepo, pkgRepo, stFile.Digest); err != nil {
					http.Error(w, "failed to promote staged source file", http.StatusInternalServerError)
					return
				}
				allFiles = append(allFiles, PackageSourceFile{
					Filename: ref.Filename,
					Digest:   stFile.Digest,
					Size:     stFile.Size,
					SHA256:   stFile.SHA256,
					SHA1:     stFile.SHA1,
					MD5:      stFile.MD5,
				})
				consumedStageKeys = append(consumedStageKeys, stageKey)
				continue
			}
		}
		// Allow reusing an already-published .orig.tar.* for a new Debian revision.
		if prev, ok := existingByFile[ref.Filename]; ok {
			if err := verifySourceFileChecksums(ref, prev.Size, prev.SHA256, prev.SHA1, prev.MD5); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			allFiles = append(allFiles, prev)
			continue
		}
		http.Error(w, fmt.Sprintf("referenced source file %q has not been uploaded yet", ref.Filename), http.StatusBadRequest)
		return
	}

	if err := h.publishSourceRelease(r.Context(), dist, comp, pkgRepo, dsc, allFiles, consumedStageKeys); err != nil {
		h.deps.Logger.Error("apt publish source release failed", "source", dsc.Source, "error", err)
		http.Error(w, "failed to publish source package: "+err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"source":    dsc.Source,
		"version":   dsc.Version,
		"dist":      dist,
		"component": comp,
		"files":     len(allFiles),
	})
}

func verifySourceFileChecksums(ref DSCFileRef, size int64, sha256Hex, sha1Hex, md5Hex string) error {
	if size != ref.Size {
		return fmt.Errorf("source file %q size mismatch: got %d, want %d", ref.Filename, size, ref.Size)
	}
	if ref.SHA256 != "" && ref.SHA256 != sha256Hex {
		return fmt.Errorf("source file %q sha256 mismatch: got %s, want %s", ref.Filename, sha256Hex, ref.SHA256)
	}
	if ref.SHA1 != "" && ref.SHA1 != sha1Hex {
		return fmt.Errorf("source file %q sha1 mismatch: got %s, want %s", ref.Filename, sha1Hex, ref.SHA1)
	}
	if ref.MD5 != "" && ref.MD5 != md5Hex {
		return fmt.Errorf("source file %q md5 mismatch: got %s, want %s", ref.Filename, md5Hex, ref.MD5)
	}
	return nil
}

func (h *handler) publishSourceRelease(
	ctx context.Context,
	dist, comp, pkgRepo string,
	dsc *DSCControl,
	allFiles []PackageSourceFile,
	consumedStageKeys []string,
) error {
	metaBytes, err := json.Marshal(dsc)
	if err != nil {
		return err
	}
	cfgDesc, err := packages.PushBytesBlob(ctx, h.deps.Registry, pkgRepo, MediaTypePackageMeta, metaBytes)
	if err != nil {
		return err
	}
	layers := make([]oci.Descriptor, 0, len(allFiles))
	for i, f := range allFiles {
		mt := MediaTypeSourceFile
		if i == 0 || strings.HasSuffix(f.Filename, ".dsc") {
			mt = MediaTypeDSC
		}
		layers = append(layers, oci.Descriptor{
			MediaType: mt,
			Digest:    f.Digest,
			Size:      f.Size,
			Annotations: map[string]string{
				"org.opencontainers.image.title": f.Filename,
			},
		})
	}
	tag := EncodeAPTTag(dsc.Version + "-source")
	if _, err := packages.PushImageManifest(ctx, h.deps.Registry, pkgRepo, tag, ArtifactType, &cfgDesc, layers, map[string]string{
		"org.opencontainers.image.title":   dsc.Source,
		"org.opencontainers.image.version": dsc.Version,
		AnnotationPackage:                  dsc.Source,
		AnnotationVersion:                  dsc.Version,
		AnnotationArch:                     "source",
		AnnotationDist:                     dist,
		AnnotationComponent:                comp,
	}, ""); err != nil {
		return err
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	if err := h.updatePackageIndex(ctx, pkgRepo, dsc.Source, func(idx *PackageIndex) error {
		idx.Name = dsc.Source
		if idx.Latest == "" || packages.CompareVersions(dsc.Version, idx.Latest) > 0 {
			idx.Latest = dsc.Version
		}
		entry := PackageSourceEntry{
			Dist:       dist,
			Component:  comp,
			Source:     dsc.Source,
			Version:    dsc.Version,
			Binary:     dsc.Binary,
			Maintainer: dsc.Maintainer,
			DSCFile:    allFiles[0].Filename,
			Files:      allFiles,
			UploadedAt: nowStr,
		}
		replaced := false
		for i, existing := range idx.Sources {
			if existing.Dist == dist && existing.Component == comp && existing.Version == dsc.Version {
				idx.Sources[i] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			idx.Sources = append(idx.Sources, entry)
		}
		return nil
	}); err != nil {
		return err
	}

	dir := fmt.Sprintf("pool/%s/%s/%s", comp, poolPrefix(dsc.Source), dsc.Source)
	entry := DistSourceEntry{
		Component: comp,
		Source:    dsc.Source,
		Version:   dsc.Version,
		Directory: dir,
		Files:     allFiles,
		Fields:    dsc.Fields,
	}
	return h.upsertDistSource(ctx, dist, comp, entry, consumedStageKeys)
}

func (h *handler) handleSourceDelete(w http.ResponseWriter, r *http.Request, dist, comp, sourceName, version string) {
	if validateDistOrComponent(dist) != nil || validateDistOrComponent(comp) != nil {
		http.Error(w, "invalid dist or component", http.StatusBadRequest)
		return
	}
	pkgRepo, err := RepoForPackage(sourceName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	principal, ok := packages.Authorize(w, r, h.deps.Auth, pkgRepo, auth.ActionDelete, nil)
	if !ok {
		return
	}
	if !packages.AuthorizeRepo(w, h.deps.Auth, principal, RepoForDist(dist), auth.ActionDelete, nil) {
		return
	}

	errNotFound := errors.New("not found")
	err = h.deleteDistSource(r.Context(), dist, comp, sourceName, version, errNotFound)
	if errors.Is(err, errNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "failed to update dist index: "+err.Error(), http.StatusInternalServerError)
		return
	}

	stillReferenced := false
	if err := h.updatePackageIndex(r.Context(), pkgRepo, sourceName, func(idx *PackageIndex) error {
		next := make([]PackageSourceEntry, 0, len(idx.Sources))
		stillReferenced = false
		for _, s := range idx.Sources {
			if s.Dist == dist && s.Component == comp && s.Version == version {
				continue
			}
			if s.Version == version {
				stillReferenced = true
			}
			next = append(next, s)
		}
		idx.Sources = next
		return nil
	}); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "apt: update package index on source delete", "repo", pkgRepo, "error", err)
		http.Error(w, "failed to update package index: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if !stillReferenced {
		tag := EncodeAPTTag(version + "-source")
		if err := h.deps.Registry.DeleteTag(r.Context(), pkgRepo, tag); err != nil && !errors.Is(err, oci.ErrNameUnknown) && !errors.Is(err, oci.ErrManifestUnknown) {
			h.deps.Logger.WarnContext(r.Context(), "apt: delete orphaned source version tag", "repo", pkgRepo, "tag", tag, "error", err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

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
	relFiles, err := renderReleaseMetadataFiles(meta.Dist, h.origin, h.label, archs, comps, meta.Files, h.signer, time.Now().UTC())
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

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(line)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
