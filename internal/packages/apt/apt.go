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
	"fmt"
	"net/http"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/storage"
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
	Signer           *Signer
	NamespaceSigners *NamespaceSignerStore
	SharedKey        bool
	Origin           string
	Label            string
}

// Module implements [packages.Module] for Debian/Ubuntu APT repositories.
type Module struct {
	signer           *Signer
	namespaceSigners *NamespaceSignerStore
	sharedKey        bool
	origin           string
	label            string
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
		m.namespaceSigners = opts.NamespaceSigners
		m.sharedKey = opts.SharedKey
		if strings.TrimSpace(opts.Origin) != "" {
			m.origin = strings.TrimSpace(opts.Origin)
		}
		if strings.TrimSpace(opts.Label) != "" {
			m.label = strings.TrimSpace(opts.Label)
		}
	}
	return m
}

func (*Module) Name() string { return ModuleName }

func (*Module) ArtifactType() string { return ArtifactType }

func (m *Module) Handler(deps packages.Deps) http.Handler {
	return &handler{
		deps:             deps,
		signer:           m.signer,
		namespaceSigners: m.namespaceSigners,
		sharedKey:        m.sharedKey,
		origin:           m.origin,
		label:            m.label,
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
		return "", fmt.Errorf("debian package %q cannot be mapped to a valid OCI repository", pkgName)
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
	deps             packages.Deps
	signer           *Signer
	namespaceSigners *NamespaceSignerStore
	sharedKey        bool
	origin           string
	label            string
}

func (h *handler) signerForContext(ctx context.Context) (*Signer, error) {
	if ns := storage.NamespaceFromContext(ctx); ns != "" && !h.sharedKey && h.namespaceSigners != nil {
		return h.namespaceSigners.SignerForNamespace(ctx, ns)
	}
	return h.signer, nil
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
	signer, err := h.signerForContext(r.Context())
	if err != nil {
		h.deps.Logger.Error("apt resolve signing key failed", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if signer == nil {
		http.Error(w, "APT signing key is not configured", http.StatusNotFound)
		return
	}
	cacheControl := "public, max-age=3600"
	if storage.NamespaceFromContext(r.Context()) != "" {
		cacheControl = "private, max-age=3600"
	}
	packages.WriteBytes(w, r, "application/pgp-keys", cacheControl, signer.PublicKeyArmor())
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

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(line)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
