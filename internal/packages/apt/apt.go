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
	"strconv"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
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
	pub := h.signer.PublicKeyArmor()
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Length", strconv.Itoa(len(pub)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(pub)
	}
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

	br, err := h.deps.Registry.GetBlob(r.Context(), distRepo, entry.Digest)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer br.Close()

	ct := "text/plain; charset=utf-8"
	if strings.HasSuffix(relFile, ".gz") {
		ct = "application/gzip"
	} else if strings.HasSuffix(relFile, ".gpg") {
		ct = "application/pgp-signature"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.FormatInt(entry.Size, 10))
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, br)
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

	if rd, ok := h.deps.Registry.(ociserver.Redirecter); ok {
		desc := oci.Descriptor{MediaType: mediaType, Digest: digest, Size: size}
		if redirected, target, err := rd.Redirect(r, desc, pkgRepo); err == nil && redirected && target != "" {
			w.Header().Set("Location", target)
			w.Header().Set("Cache-Control", "private, max-age=60")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
	}

	br, err := h.deps.Registry.GetBlob(r.Context(), pkgRepo, digest)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer br.Close()

	ct := "application/octet-stream"
	switch {
	case strings.HasSuffix(filename, ".deb"):
		ct = "application/vnd.debian.binary-package"
	case strings.HasSuffix(filename, ".dsc"):
		ct = "text/plain; charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, br)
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
	relManifest := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  ArtifactType,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{debDesc},
		Annotations: map[string]string{
			"org.opencontainers.image.title":       ctrl.Package,
			"org.opencontainers.image.version":     ctrl.Version,
			"org.opencontainers.image.description": firstLine(ctrl.Description),
			AnnotationPackage:                      ctrl.Package,
			AnnotationVersion:                      ctrl.Version,
			AnnotationArch:                         ctrl.Architecture,
			AnnotationDist:                         dist,
			AnnotationComponent:                    comp,
		},
	}
	relBytes, err := json.Marshal(relManifest)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	tag := EncodeAPTTag(ctrl.Version + "-" + ctrl.Architecture)
	if _, err := h.deps.Registry.PushManifest(r.Context(), pkgRepo, relBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{Tags: []string{tag}}); err != nil {
		http.Error(w, "failed to store package manifest", http.StatusInternalServerError)
		return
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	if err := h.updatePackageIndex(r.Context(), pkgRepo, ctrl.Package, func(idx *PackageIndex) error {
		idx.Name = ctrl.Package
		if d := firstLine(ctrl.Description); d != "" {
			idx.Description = d
		}
		idx.Latest = ctrl.Version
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

	if err := h.updateDistIndex(r.Context(), dist, func(idx *DistIndex) error {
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
		replaced := false
		for i, existing := range idx.Binaries {
			if existing.Component == comp && existing.Package == ctrl.Package && existing.Version == ctrl.Version && existing.Architecture == ctrl.Architecture {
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
	err = h.updateDistIndex(r.Context(), dist, func(idx *DistIndex) error {
		next := make([]DistBinaryEntry, 0, len(idx.Binaries))
		removed := false
		for _, b := range idx.Binaries {
			if b.Component == comp && b.Package == pkgName && b.Version == version && b.Architecture == arch {
				removed = true
				continue
			}
			next = append(next, b)
		}
		if !removed {
			return errNotFound
		}
		idx.Binaries = next
		return nil
	})
	if errors.Is(err, errNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "failed to update dist index: "+err.Error(), http.StatusInternalServerError)
		return
	}

	_ = h.updatePackageIndex(r.Context(), pkgRepo, pkgName, func(idx *PackageIndex) error {
		next := make([]PackageBinaryEntry, 0, len(idx.Binaries))
		for _, b := range idx.Binaries {
			if b.Dist == dist && b.Component == comp && b.Version == version && b.Architecture == arch {
				continue
			}
			next = append(next, b)
		}
		idx.Binaries = next
		return nil
	})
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
		if err := h.updateDistIndexNoRebuild(r.Context(), dist, func(idx *DistIndex) error {
			if idx.StagedSourceFiles == nil {
				idx.StagedSourceFiles = make(map[string]StagedSourceFile)
			}
			idx.StagedSourceFiles[stageKey] = StagedSourceFile{
				Component:  comp,
				Filename:   filename,
				Digest:     streamed.Descriptor.Digest,
				Size:       streamed.Size,
				SHA256:     streamed.SHA256,
				SHA1:       streamed.SHA1,
				MD5:        streamed.MD5,
				UploadedAt: time.Now().UTC().Format(time.RFC3339),
			}
			return nil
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

	distIdx, _, err := h.loadDistIndex(r.Context(), distRepo)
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
		if distIdx != nil {
			if stFile, ok := distIdx.StagedSourceFiles[stageKey]; ok {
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
	relManifest := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  ArtifactType,
		Config:        &cfgDesc,
		Layers:        layers,
		Annotations: map[string]string{
			"org.opencontainers.image.title":   dsc.Source,
			"org.opencontainers.image.version": dsc.Version,
			AnnotationPackage:                  dsc.Source,
			AnnotationVersion:                  dsc.Version,
			AnnotationArch:                     "source",
			AnnotationDist:                     dist,
			AnnotationComponent:                comp,
		},
	}
	relBytes, err := json.Marshal(relManifest)
	if err != nil {
		return err
	}
	tag := EncodeAPTTag(dsc.Version + "-source")
	if _, err := h.deps.Registry.PushManifest(ctx, pkgRepo, relBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{Tags: []string{tag}}); err != nil {
		return err
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	if err := h.updatePackageIndex(ctx, pkgRepo, dsc.Source, func(idx *PackageIndex) error {
		idx.Name = dsc.Source
		if idx.Latest == "" {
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
	return h.updateDistIndex(ctx, dist, func(idx *DistIndex) error {
		for _, k := range consumedStageKeys {
			delete(idx.StagedSourceFiles, k)
		}
		entry := DistSourceEntry{
			Component: comp,
			Source:    dsc.Source,
			Version:   dsc.Version,
			Directory: dir,
			Files:     allFiles,
			Fields:    dsc.Fields,
		}
		replaced := false
		for i, existing := range idx.Sources {
			if existing.Component == comp && existing.Source == dsc.Source && existing.Version == dsc.Version {
				idx.Sources[i] = entry
				replaced = true
				break
			}
		}
		if !replaced {
			idx.Sources = append(idx.Sources, entry)
		}
		return nil
	})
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
	err = h.updateDistIndex(r.Context(), dist, func(idx *DistIndex) error {
		next := make([]DistSourceEntry, 0, len(idx.Sources))
		removed := false
		for _, s := range idx.Sources {
			if s.Component == comp && s.Source == sourceName && s.Version == version {
				removed = true
				continue
			}
			next = append(next, s)
		}
		if !removed {
			return errNotFound
		}
		idx.Sources = next
		return nil
	})
	if errors.Is(err, errNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "failed to update dist index: "+err.Error(), http.StatusInternalServerError)
		return
	}

	_ = h.updatePackageIndex(r.Context(), pkgRepo, sourceName, func(idx *PackageIndex) error {
		next := make([]PackageSourceEntry, 0, len(idx.Sources))
		for _, s := range idx.Sources {
			if s.Dist == dist && s.Component == comp && s.Version == version {
				continue
			}
			next = append(next, s)
		}
		idx.Sources = next
		return nil
	})
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) loadPackageIndex(ctx context.Context, repo string) (*PackageIndex, oci.Digest, error) {
	mr, err := h.deps.Registry.GetTag(ctx, repo, indexTag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return nil, "", nil
		}
		return nil, "", err
	}
	manifestDigest := mr.Descriptor().Digest
	manifestBytes, readErr := io.ReadAll(mr)
	_ = mr.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var manifest oci.IndexOrManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil || manifest.Config == nil {
		return nil, "", errors.New("corrupt apt package _index manifest")
	}
	br, err := h.deps.Registry.GetBlob(ctx, repo, manifest.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	raw, readErr := io.ReadAll(br)
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var idx PackageIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return nil, "", err
	}
	return &idx, manifestDigest, nil
}

func (h *handler) updatePackageIndex(ctx context.Context, repo, pkgName string, mutate func(*PackageIndex) error) error {
	for range maxCASRetries {
		idx, curDigest, err := h.loadPackageIndex(ctx, repo)
		if err != nil {
			return err
		}
		if idx == nil {
			idx = &PackageIndex{Name: pkgName}
		}
		if err := mutate(idx); err != nil {
			return err
		}
		raw, err := json.Marshal(idx)
		if err != nil {
			return err
		}
		cfgDesc, err := packages.PushBytesBlob(ctx, h.deps.Registry, repo, MediaTypeIndex, raw)
		if err != nil {
			return err
		}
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
		manifest := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ArtifactType,
			Config:        &cfgDesc,
			Layers:        []oci.Descriptor{},
			Annotations:   ann,
		}
		manifestBytes, err := json.Marshal(manifest)
		if err != nil {
			return err
		}
		params := &oci.PushManifestParameters{Tags: []string{indexTag}}
		if curDigest != "" {
			params.IfMatch = strconv.Quote(curDigest.String())
		}
		_, err = h.deps.Registry.PushManifest(ctx, repo, manifestBytes, oci.MediaTypeImageManifest, params)
		if err == nil {
			return nil
		}
		if curDigest != "" && errors.Is(err, oci.ErrManifestInvalid) {
			continue
		}
		return err
	}
	return errors.New("too many concurrent updates to apt package index")
}

func (h *handler) loadDistIndex(ctx context.Context, distRepo string) (*DistIndex, oci.Digest, error) {
	mr, err := h.deps.Registry.GetTag(ctx, distRepo, indexTag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return nil, "", nil
		}
		return nil, "", err
	}
	manifestDigest := mr.Descriptor().Digest
	manifestBytes, readErr := io.ReadAll(mr)
	_ = mr.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var manifest oci.IndexOrManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil || manifest.Config == nil {
		return nil, "", errors.New("corrupt apt dist _index manifest")
	}
	br, err := h.deps.Registry.GetBlob(ctx, distRepo, manifest.Config.Digest)
	if err != nil {
		return nil, "", err
	}
	raw, readErr := io.ReadAll(br)
	_ = br.Close()
	if readErr != nil {
		return nil, "", readErr
	}
	var idx DistIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return nil, "", err
	}
	return &idx, manifestDigest, nil
}

func (h *handler) updateDistIndex(ctx context.Context, dist string, mutate func(*DistIndex) error) error {
	return h.updateDistIndexInternal(ctx, dist, true, mutate)
}

func (h *handler) updateDistIndexNoRebuild(ctx context.Context, dist string, mutate func(*DistIndex) error) error {
	return h.updateDistIndexInternal(ctx, dist, false, mutate)
}

func (h *handler) updateDistIndexInternal(ctx context.Context, dist string, rebuild bool, mutate func(*DistIndex) error) error {
	distRepo := RepoForDist(dist)
	for range maxCASRetries {
		idx, curDigest, err := h.loadDistIndex(ctx, distRepo)
		if err != nil {
			return err
		}
		if idx == nil {
			idx = &DistIndex{Dist: dist}
		}
		if err := mutate(idx); err != nil {
			return err
		}

		if rebuild {
			rendered, err := renderDistIndexes(idx, h.origin, h.label, h.signer)
			if err != nil {
				return err
			}
			filesMap := make(map[string]GeneratedIndexFile, len(rendered))
			for _, rf := range rendered {
				desc, err := packages.PushBytesBlob(ctx, h.deps.Registry, distRepo, MediaTypeIndexFile, rf.Data)
				if err != nil {
					return err
				}
				filesMap[rf.RelPath] = GeneratedIndexFile{
					Path:   rf.RelPath,
					Digest: desc.Digest,
					Size:   int64(len(rf.Data)),
					SHA256: rf.SHA256,
					SHA1:   rf.SHA1,
					MD5:    rf.MD5,
				}
			}
			idx.Files = filesMap
		}

		cfgBytes, err := json.Marshal(idx)
		if err != nil {
			return err
		}
		cfgDesc, err := packages.PushBytesBlob(ctx, h.deps.Registry, distRepo, MediaTypeIndex, cfgBytes)
		if err != nil {
			return err
		}

		seenLayer := make(map[oci.Digest]bool)
		layers := make([]oci.Descriptor, 0, len(idx.Files)+len(idx.StagedSourceFiles))
		for _, f := range idx.Files {
			if !seenLayer[f.Digest] {
				seenLayer[f.Digest] = true
				layers = append(layers, oci.Descriptor{
					MediaType: MediaTypeIndexFile,
					Digest:    f.Digest,
					Size:      f.Size,
					Annotations: map[string]string{
						"org.opencontainers.image.title": f.Path,
					},
				})
			}
		}
		for _, sf := range idx.StagedSourceFiles {
			if !seenLayer[sf.Digest] {
				seenLayer[sf.Digest] = true
				layers = append(layers, oci.Descriptor{
					MediaType: MediaTypeSourceFile,
					Digest:    sf.Digest,
					Size:      sf.Size,
				})
			}
		}

		manifest := oci.IndexOrManifest{
			SchemaVersion: 2,
			MediaType:     oci.MediaTypeImageManifest,
			ArtifactType:  ArtifactTypeDist,
			Config:        &cfgDesc,
			Layers:        layers,
			Annotations: map[string]string{
				"org.opencontainers.image.title": dist,
				AnnotationDist:                   dist,
			},
		}
		manifestBytes, err := json.Marshal(manifest)
		if err != nil {
			return err
		}
		params := &oci.PushManifestParameters{Tags: []string{indexTag}}
		if curDigest != "" {
			params.IfMatch = strconv.Quote(curDigest.String())
		}
		_, err = h.deps.Registry.PushManifest(ctx, distRepo, manifestBytes, oci.MediaTypeImageManifest, params)
		if err == nil {
			return nil
		}
		if curDigest != "" && errors.Is(err, oci.ErrManifestInvalid) {
			continue
		}
		return err
	}
	return errors.New("too many concurrent updates to apt distribution index")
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
