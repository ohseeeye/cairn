// Package packages provides Cairn's composable multi-ecosystem package
// registry router and shared helpers backed by OCI storage.
package packages

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ocidigest"
	"github.com/ohseeeye/oci/pkg/ociref"
	"golang.org/x/mod/semver"
)

// MountRoot is the URL path prefix under which composable package modules are
// mounted (for example /pkg/go, /pkg/pypi, /pkg/npm).
const MountRoot = "/pkg"

// Deps supplies shared dependencies to each composable package [Module].
type Deps struct {
	Registry    oci.Registry
	Catalog     storage.CatalogSearch
	Manifests   storage.ManifestSearch
	Labels      *storage.CachedLabelStore
	Auth        *auth.BasicAuthenticator
	MountPrefix string // e.g. "/pkg/go"
	ExternalURL string // optional explicit base URL (e.g. "https://cairn.example.com")
	Logger      *slog.Logger
}

// Module represents a composable package ecosystem (such as go, pypi, npm,
// cargo, or nuget) mounted under [MountRoot].
type Module interface {
	// Name returns the URL mount segment and OCI repository suffix (e.g. "go").
	Name() string
	// ArtifactType returns the primary OCI artifactType stored by this module.
	ArtifactType() string
	// Handler returns an http.Handler serving requests rooted at deps.MountPrefix.
	Handler(deps Deps) http.Handler
}

// Router dispatches /pkg/<module>/... requests to registered package modules
// without mangling raw URL paths (preserving encoded slashes such as @scope%2Fpkg).
type Router struct {
	modules  map[string]Module
	handlers map[string]http.Handler
}

// NewRouter constructs a package router registering each module under
// /pkg/<module.Name()>. Duplicate or empty module names return an error.
func NewRouter(base Deps, modules ...Module) (*Router, error) {
	if base.Registry == nil {
		return nil, fmt.Errorf("packages: registry must not be nil")
	}
	if base.Logger == nil {
		base.Logger = slog.Default()
	}
	if base.Catalog == nil {
		if cs, ok := base.Registry.(storage.CatalogSearch); ok {
			base.Catalog = cs
		}
	}
	if base.Manifests == nil {
		if ms, ok := base.Registry.(storage.ManifestSearch); ok {
			base.Manifests = ms
		}
	}
	r := &Router{
		modules:  make(map[string]Module, len(modules)),
		handlers: make(map[string]http.Handler, len(modules)),
	}
	for _, mod := range modules {
		if mod == nil {
			return nil, fmt.Errorf("packages: module must not be nil")
		}
		name := mod.Name()
		if name == "" || strings.Contains(name, "/") {
			return nil, fmt.Errorf("packages: invalid module name %q", name)
		}
		if _, exists := r.modules[name]; exists {
			return nil, fmt.Errorf("packages: duplicate module %q", name)
		}
		deps := base
		deps.MountPrefix = MountRoot + "/" + name
		r.modules[name] = mod
		r.handlers[name] = mod.Handler(deps)
	}
	return r, nil
}

// ServeHTTP dispatches /pkg/<module>/... to the registered module handler.
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	rest, ok := strings.CutPrefix(req.URL.Path, MountRoot+"/")
	if !ok || rest == "" {
		http.NotFound(w, req)
		return
	}
	name, _, _ := strings.Cut(rest, "/")
	h, ok := r.handlers[name]
	if !ok {
		http.NotFound(w, req)
		return
	}
	h.ServeHTTP(w, req)
}

// EncodeTag reversibly escapes a package version string into a valid OCI tag
// using prefix-free _x<2-lowercase-hex>_ escaping. Normal SemVer strings
// (e.g. "v1.2.3", "1.0.0-alpha.1") are preserved verbatim; any byte outside
// [A-Za-z0-9.-] (including '_', '+', '!', '~') or a leading '.' / '-' is
// escaped as "_x<hh>_".
func EncodeTag(version string) string {
	needsEscape := false
	for i := range len(version) {
		if shouldEscapeTagByte(version[i], i == 0) {
			needsEscape = true
			break
		}
	}
	if !needsEscape {
		return version
	}
	var b strings.Builder
	b.Grow(len(version) + 16)
	const hexDigits = "0123456789abcdef"
	for i := range len(version) {
		c := version[i]
		if shouldEscapeTagByte(c, i == 0) {
			b.WriteString("_x")
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
			b.WriteByte('_')
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func shouldEscapeTagByte(c byte, first bool) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return false
	}
	if !first && (c == '.' || c == '-') {
		return false
	}
	return true
}

func fromLowerHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	default:
		return 0, false
	}
}

// DecodeTag reverses [EncodeTag].
func DecodeTag(tag string) string {
	if !strings.Contains(tag, "_x") {
		return tag
	}
	var b strings.Builder
	b.Grow(len(tag))
	for i := 0; i < len(tag); {
		if i+4 < len(tag) && tag[i] == '_' && tag[i+1] == 'x' && tag[i+4] == '_' {
			if hi, ok1 := fromLowerHex(tag[i+2]); ok1 {
				if lo, ok2 := fromLowerHex(tag[i+3]); ok2 {
					b.WriteByte((hi << 4) | lo)
					i += 5
					continue
				}
			}
		}
		b.WriteByte(tag[i])
		i++
	}
	return b.String()
}

// EncodeCacheTag encodes raw into a valid OCI tag, falling back to a stable
// SHA-256 hash prefixed with prefix+"-" when the encoded value is invalid or
// exceeds OCI's 128-character tag limit.
func EncodeCacheTag(prefix, raw string) string {
	encoded := EncodeTag(raw)
	if ociref.IsValidTag(encoded) && len(encoded) <= 128 {
		return encoded
	}
	sum := sha256.Sum256([]byte(raw))
	return prefix + "-" + hex.EncodeToString(sum[:16])
}

// SanitizeOCISegment converts an arbitrary lowercase package identifier segment
// into a valid OCI repository path component by keeping ASCII alphanumerics and
// collapsing any separator run ('.', '-', '_') into a single '-'.
func SanitizeOCISegment(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSep := true
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			lastSep = false
			continue
		}
		if (c == '.' || c == '-' || c == '_') && !lastSep {
			b.WriteByte('-')
			lastSep = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}

// PushBytesBlob uploads data to repo as a content-addressed OCI blob and returns
// its descriptor with mediaType populated.
func PushBytesBlob(ctx context.Context, reg oci.Registry, repo, mediaType string, data []byte) (oci.Descriptor, error) {
	desc := oci.Descriptor{
		MediaType: mediaType,
		Digest:    ocidigest.FromBytes(data),
		Size:      int64(len(data)),
	}
	pushed, err := reg.PushBlob(ctx, repo, desc, bytes.NewReader(data))
	if err != nil {
		return oci.Descriptor{}, err
	}
	pushed.MediaType = mediaType
	return pushed, nil
}

// RequireBasicAuth enforces authentication when authenticator is non-nil.
// On success it returns the enriched request and true; on failure it writes
// a 401 challenge and returns false.
func RequireBasicAuth(w http.ResponseWriter, r *http.Request, authenticator *auth.BasicAuthenticator) (*http.Request, bool) {
	if authenticator == nil {
		return r, true
	}
	p, ok := authenticator.AuthenticateRequest(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", authenticator.Challenge())
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return r, false
	}
	return r.WithContext(auth.WithPrincipal(r.Context(), p)), true
}

func defaultWriteAuthError(w http.ResponseWriter, status int, msg string) {
	http.Error(w, msg, status)
}

// Authorize enforces authentication and repository-scoped authorization for a
// known OCI repository and action. When authenticator is nil, it returns a
// full-access principal and true.
func Authorize(
	w http.ResponseWriter,
	r *http.Request,
	authenticator *auth.BasicAuthenticator,
	repo string,
	action auth.Action,
	writeErr func(http.ResponseWriter, int, string),
) (auth.Principal, bool) {
	if authenticator == nil {
		return auth.Principal{FullAccess: true}, true
	}
	if writeErr == nil {
		writeErr = defaultWriteAuthError
	}
	p, status := authenticator.AuthorizeAction(r, repo, action)
	switch status {
	case http.StatusOK:
		return p, true
	case http.StatusForbidden:
		writeErr(w, http.StatusForbidden, "forbidden")
		return auth.Principal{}, false
	default:
		w.Header().Set("WWW-Authenticate", authenticator.Challenge())
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return auth.Principal{}, false
	}
}

// AuthorizeAny authenticates r and checks that the caller holds at least one
// permission granting action (used for search/listing endpoints and before
// reading request bodies on body-routed uploads).
func AuthorizeAny(
	w http.ResponseWriter,
	r *http.Request,
	authenticator *auth.BasicAuthenticator,
	action auth.Action,
	writeErr func(http.ResponseWriter, int, string),
) (auth.Principal, bool) {
	if authenticator == nil {
		return auth.Principal{FullAccess: true}, true
	}
	if writeErr == nil {
		writeErr = defaultWriteAuthError
	}
	p, ok := authenticator.AuthenticateRequest(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", authenticator.Challenge())
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return auth.Principal{}, false
	}
	if p.HasAnyAction(action) {
		return p, true
	}
	if p.Anonymous {
		w.Header().Set("WWW-Authenticate", authenticator.Challenge())
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return auth.Principal{}, false
	}
	writeErr(w, http.StatusForbidden, "forbidden")
	return auth.Principal{}, false
}

// AuthorizeRepo checks whether an already-authenticated principal may perform
// action on repo, writing 401 (for anonymous) or 403 (for authenticated) on
// denial.
func AuthorizeRepo(
	w http.ResponseWriter,
	authenticator *auth.BasicAuthenticator,
	p auth.Principal,
	repo string,
	action auth.Action,
	writeErr func(http.ResponseWriter, int, string),
) bool {
	if authenticator == nil || p.Can(repo, action) {
		return true
	}
	if writeErr == nil {
		writeErr = defaultWriteAuthError
	}
	if p.Anonymous {
		w.Header().Set("WWW-Authenticate", authenticator.Challenge())
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	writeErr(w, http.StatusForbidden, "forbidden")
	return false
}

// ScopedCacheKey prefixes key with "<namespace>\x00" when ctx carries a tenant
// namespace so in-memory package caches and singleflight groups never collide
// across tenants. In single-tenant mode (empty namespace) key is returned verbatim.
func ScopedCacheKey(ctx context.Context, key string) string {
	if ns := storage.NamespaceFromContext(ctx); ns != "" {
		return ns + "\x00" + key
	}
	return key
}

// ExternalBaseURL resolves the externally visible scheme://host for generating
// self-referential package URLs behind a reverse proxy. X-Forwarded-Proto and
// X-Forwarded-Host are honored when r originates from a loopback peer or carries
// a verified gateway/proxy context.
func ExternalBaseURL(r *http.Request, configured string) string {
	return ExternalBaseURLForProxy(r, configured, nil)
}

// ExternalBaseURLForProxy behaves like [ExternalBaseURL] and additionally
// honors X-Forwarded-Proto and X-Forwarded-Host when trustProxy(r) returns true.
func ExternalBaseURLForProxy(r *http.Request, configured string, trustProxy func(*http.Request) bool) string {
	if configured != "" {
		return strings.TrimRight(configured, "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	trusted := storage.IsTrustedProxyContext(r.Context()) || isLoopbackRemoteAddr(r.RemoteAddr) || (trustProxy != nil && trustProxy(r))
	if trusted {
		if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
			first, _, _ := strings.Cut(proto, ",")
			first = strings.ToLower(strings.TrimSpace(first))
			if first == "http" || first == "https" {
				scheme = first
			}
		}
	}
	host := ""
	if trusted {
		if fwdHost := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); fwdHost != "" {
			first, _, _ := strings.Cut(fwdHost, ",")
			first = strings.TrimSpace(first)
			if isValidForwardedHost(first) {
				host = first
			}
		}
	}
	if host == "" && isValidForwardedHost(r.Host) {
		host = r.Host
	}
	return scheme + "://" + host
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return false
	}
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return ap.Addr().Unmap().IsLoopback()
	}
	trimmed := strings.TrimPrefix(strings.TrimSuffix(remoteAddr, "]"), "[")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

func isValidForwardedHost(host string) bool {
	if host == "" {
		return false
	}
	for i := range len(host) {
		c := host[i]
		if c <= 0x20 || c == 0x7f || c == '/' || c == '\\' || c == '@' {
			return false
		}
	}
	return true
}

// CompareVersions compares two package version strings using semantic version
// ordering when both parse as SemVer (with optional leading "v"), falling back
// to natural numeric/prerelease segmented comparison for ecosystem-specific
// versions (such as 4-part NuGet versions, RubyGems, or Debian versions).
func CompareVersions(a, b string) int {
	if a == b {
		return 0
	}
	va := "v" + strings.TrimPrefix(a, "v")
	vb := "v" + strings.TrimPrefix(b, "v")
	if semver.IsValid(va) && semver.IsValid(vb) {
		return semver.Compare(va, vb)
	}
	return compareNaturalVersion(a, b)
}

func compareNaturalVersion(a, b string) int {
	aBase, aPre, aHasPre := strings.Cut(a, "-")
	bBase, bPre, bHasPre := strings.Cut(b, "-")
	if c := compareDotSegments(aBase, bBase); c != 0 {
		return c
	}
	// Release > prerelease (e.g. 1.0.0 > 1.0.0-rc1).
	if aHasPre != bHasPre {
		if aHasPre {
			return -1
		}
		return 1
	}
	if aHasPre {
		return compareDotSegments(aPre, bPre)
	}
	return strings.Compare(a, b)
}

func compareDotSegments(a, b string) int {
	as := strings.FieldsFunc(a, func(r rune) bool { return r == '.' || r == '_' || r == '+' })
	bs := strings.FieldsFunc(b, func(r rune) bool { return r == '.' || r == '_' || r == '+' })
	n := max(len(as), len(bs))
	for i := range n {
		var sa, sb string
		if i < len(as) {
			sa = as[i]
		}
		if i < len(bs) {
			sb = bs[i]
		}
		if sa == sb {
			continue
		}
		na, errA := strconv.ParseInt(sa, 10, 64)
		nb, errB := strconv.ParseInt(sb, 10, 64)
		if errA == nil && errB == nil {
			if na < nb {
				return -1
			}
			if na > nb {
				return 1
			}
			continue
		}
		if sa == "" {
			return -1
		}
		if sb == "" {
			return 1
		}
		if c := strings.Compare(sa, sb); c != 0 {
			return c
		}
	}
	return 0
}
