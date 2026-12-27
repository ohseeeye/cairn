package pypi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/pkg/ocidigest"
	"github.com/ohseeeye/oci/pkg/ociref"
)

const upstreamAcceptHeader = simpleJSONMediaType + ", " + simpleHTMLMediaType + ";q=0.9, text/html;q=0.8"

func fileCacheMapKey(upstreamName, norm, filename string) string {
	return upstreamName + "\x00" + norm + "\x00" + filename
}

func fileCacheTag(filename string) string {
	encoded := packages.EncodeTag(filename)
	if ociref.IsValidTag(encoded) && len(encoded) <= 128 {
		return encoded
	}
	sum := sha256.Sum256([]byte(filename))
	return "pkg-" + hex.EncodeToString(sum[:16])
}

func (h *handler) fetchUpstreamSimpleProject(ctx context.Context, u *packages.Upstream, norm string) (*simpleProject, error) {
	key := u.Name + "\x00simple\x00" + norm
	proj, err := h.indexCache.GetOrFetch(ctx, key, u.IndexTTL, u.FallbackOnError, func(fetchCtx context.Context) (*simpleProject, error) {
		targetURL := fmt.Sprintf("%s/%s/", u.URL, url.PathEscape(norm))
		return fetchAndParseUpstreamSimple(fetchCtx, u, targetURL, norm)
	})
	if err != nil {
		return nil, err
	}
	h.recordUpstreamFileRefs(u.Name, norm, proj)
	return proj, nil
}

func (h *handler) recordUpstreamFileRefs(upstreamName, norm string, proj *simpleProject) {
	if proj == nil || len(proj.Files) == 0 {
		return
	}
	h.fileMu.Lock()
	defer h.fileMu.Unlock()
	for _, f := range proj.Files {
		if f.Filename == "" || f.URL == "" {
			continue
		}
		h.fileRefs[fileCacheMapKey(upstreamName, norm, f.Filename)] = upstreamFileRef{
			URL:    f.URL,
			SHA256: strings.ToLower(f.Hashes["sha256"]),
		}
	}
}

func (h *handler) handleUpstreamSimpleProject(w http.ResponseWriter, r *http.Request, u *packages.Upstream, norm string) {
	upstreamProj, err := h.fetchUpstreamSimpleProject(r.Context(), u, norm)
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "simple", norm, err)
		return
	}

	baseURL := packages.ExternalBaseURL(r, h.deps.ExternalURL)
	rewritten := simpleProject{
		Name:  norm,
		Files: make([]simpleFile, 0, len(upstreamProj.Files)),
	}
	for _, f := range upstreamProj.Files {
		if !isValidFilename(f.Filename) {
			continue
		}
		hashes := make(map[string]string, len(f.Hashes))
		for k, v := range f.Hashes {
			hashes[k] = v
		}
		rewritten.Files = append(rewritten.Files, simpleFile{
			Filename:       f.Filename,
			URL:            filePublicURL(baseURL, h.deps.MountPrefix, norm, f.Filename),
			Hashes:         hashes,
			RequiresPython: f.RequiresPython,
			Size:           f.Size,
			UploadTime:     f.UploadTime,
			Yanked:         f.Yanked,
		})
	}
	h.writeSimpleProject(w, r, rewritten)
}

func (h *handler) handleUpstreamDownload(w http.ResponseWriter, r *http.Request, u *packages.Upstream, norm, repo, filename string) {
	tag := fileCacheTag(filename)

	// 1. Check dedicated upstream OCI cache first.
	if desc, shaHex, ok, err := loadCachedFileDesc(r.Context(), u.Cache, repo, tag); err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "pypi: read upstream file cache", "upstream", u.Name, "repo", repo, "file", filename, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	} else if ok {
		h.serveFileBlob(w, r, u.Cache, repo, desc, shaHex)
		return
	}

	// 2. Cache miss: singleflight download and persist into u.Cache.
	key := fileCacheMapKey(u.Name, norm, filename)
	_, err := h.fillFlight.Do(r.Context(), key, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, h.fillFileFromUpstream(ctx, u, norm, repo, filename, tag)
	})
	if err != nil {
		h.writeUpstreamError(w, r, u.Name, "download", norm+"/"+filename, err)
		return
	}

	desc, shaHex, ok, err := loadCachedFileDesc(r.Context(), u.Cache, repo, tag)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "pypi: serve filled file cache", "upstream", u.Name, "repo", repo, "file", filename, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	h.serveFileBlob(w, r, u.Cache, repo, desc, shaHex)
}

func loadCachedFileDesc(ctx context.Context, reg oci.Registry, repo, tag string) (oci.Descriptor, string, bool, error) {
	mr, err := reg.GetTag(ctx, repo, tag)
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			return oci.Descriptor{}, "", false, nil
		}
		return oci.Descriptor{}, "", false, err
	}
	data, readErr := io.ReadAll(mr)
	_ = mr.Close()
	if readErr != nil {
		return oci.Descriptor{}, "", false, readErr
	}
	var m oci.IndexOrManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return oci.Descriptor{}, "", false, nil
	}
	for _, layer := range m.Layers {
		if (layer.MediaType == MediaTypeWheel || layer.MediaType == MediaTypeSDist) && layer.Digest != "" {
			shaHex := layer.Annotations[AnnotationSHA256]
			if shaHex == "" {
				shaHex = m.Annotations[AnnotationSHA256]
			}
			return layer, shaHex, true, nil
		}
	}
	return oci.Descriptor{}, "", false, nil
}

func (h *handler) fillFileFromUpstream(ctx context.Context, u *packages.Upstream, norm, repo, filename, tag string) error {
	if _, err := u.Cache.ResolveTag(ctx, repo, tag); err == nil {
		return nil
	}

	key := fileCacheMapKey(u.Name, norm, filename)
	h.fileMu.RLock()
	ref, ok := h.fileRefs[key]
	h.fileMu.RUnlock()

	if !ok || ref.URL == "" {
		// Discover the upstream distribution URL via the upstream simple index
		// (for example after a Cairn restart when in-memory URL hints are cold).
		if _, err := h.fetchUpstreamSimpleProject(ctx, u, norm); err != nil {
			return err
		}
		h.fileMu.RLock()
		ref, ok = h.fileRefs[key]
		h.fileMu.RUnlock()
		if !ok || ref.URL == "" {
			return packages.ErrUpstreamNotFound
		}
	}

	tmp, err := os.CreateTemp("", "cairn-pypi-cache-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	fileDigest, fileSize, err := fetchUpstreamToFile(ctx, u, ref.URL, tmp, maxFileBytes)
	if err != nil {
		return err
	}
	shaHex := strings.TrimPrefix(fileDigest.String(), "sha256:")
	if ref.SHA256 != "" && !strings.EqualFold(ref.SHA256, shaHex) {
		return fmt.Errorf("upstream file %s sha256 mismatch: got %s, want %s", filename, shaHex, ref.SHA256)
	}

	cfgDesc, err := packages.PushBytesBlob(ctx, u.Cache, repo, "application/vnd.oci.empty.v1+json", []byte("{}"))
	if err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	mediaType := mediaTypeForFilename(filename)
	layerDesc, err := u.Cache.PushBlob(ctx, repo, oci.Descriptor{
		MediaType: mediaType,
		Digest:    fileDigest,
		Size:      fileSize,
	}, tmp)
	if err != nil {
		return err
	}
	layerDesc.MediaType = mediaType
	layerDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": filename,
		AnnotationFilename:               filename,
		AnnotationSHA256:                 shaHex,
	}

	manifest := oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  ArtifactType,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{layerDesc},
		Annotations: map[string]string{
			"org.opencontainers.image.title":   norm,
			"org.opencontainers.image.created": time.Now().UTC().Format(time.RFC3339),
			AnnotationProject:                  norm,
			AnnotationFilename:                 filename,
			AnnotationSHA256:                   shaHex,
		},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	_, err = u.Cache.PushManifest(ctx, repo, manifestBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{
		Tags: []string{tag},
	})
	return err
}

func fetchAndParseUpstreamSimple(ctx context.Context, u *packages.Upstream, targetURL, norm string) (*simpleProject, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", upstreamAcceptHeader)
	resp, err := u.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return nil, packages.ErrUpstreamNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &packages.UpstreamStatusError{StatusCode: resp.StatusCode, URL: targetURL}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIndexBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxIndexBytes {
		return nil, fmt.Errorf("upstream simple index %s exceeds %d bytes", targetURL, maxIndexBytes)
	}

	baseURL := resp.Request.URL
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "json") {
		return parseSimpleJSON(body, baseURL, norm)
	}
	return parseSimpleHTML(body, baseURL, norm)
}

func parseSimpleJSON(body []byte, baseURL *url.URL, norm string) (*simpleProject, error) {
	var raw struct {
		Name  string       `json:"name"`
		Files []simpleFile `json:"files"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("parse upstream simple JSON: %w", err)
	}
	proj := &simpleProject{
		Name:  norm,
		Files: make([]simpleFile, 0, len(raw.Files)),
	}
	for _, f := range raw.Files {
		resolved, fragHashes, err := resolveUpstreamFileURL(baseURL, f.URL)
		if err != nil || resolved == "" {
			continue
		}
		filename := f.Filename
		if filename == "" {
			if u, err := url.Parse(resolved); err == nil {
				filename = path.Base(u.Path)
			}
		}
		if filename == "" {
			continue
		}
		hashes := make(map[string]string, len(f.Hashes)+len(fragHashes))
		for k, v := range fragHashes {
			hashes[k] = v
		}
		for k, v := range f.Hashes {
			hashes[strings.ToLower(k)] = strings.ToLower(v)
		}
		proj.Files = append(proj.Files, simpleFile{
			Filename:       filename,
			URL:            resolved,
			Hashes:         hashes,
			RequiresPython: f.RequiresPython,
			Size:           f.Size,
			UploadTime:     f.UploadTime,
			Yanked:         f.Yanked,
		})
	}
	return proj, nil
}

var (
	anchorTagRe = regexp.MustCompile(`(?is)<a\b([^>]*)>(.*?)</a>`)
	attrRe      = regexp.MustCompile(`(?is)([a-zA-Z0-9_:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+)))?`)
)

func parseSimpleHTML(body []byte, baseURL *url.URL, norm string) (*simpleProject, error) {
	proj := &simpleProject{Name: norm}
	matches := anchorTagRe.FindAllSubmatch(body, -1)
	for _, m := range matches {
		attrStr := string(m[1])
		text := strings.TrimSpace(html.UnescapeString(string(m[2])))

		var (
			href           string
			requiresPython string
			hasYanked      bool
			yankedVal      string
		)
		for _, am := range attrRe.FindAllStringSubmatch(attrStr, -1) {
			key := strings.ToLower(am[1])
			val := html.UnescapeString(am[2] + am[3] + am[4])
			switch key {
			case "href":
				href = strings.TrimSpace(val)
			case "data-requires-python":
				requiresPython = val
			case "data-yanked":
				hasYanked = true
				yankedVal = val
			}
		}
		if href == "" {
			continue
		}
		resolved, hashes, err := resolveUpstreamFileURL(baseURL, href)
		if err != nil || resolved == "" {
			continue
		}
		filename := text
		if filename == "" {
			if u, err := url.Parse(resolved); err == nil {
				filename = path.Base(u.Path)
			}
		}
		if filename == "" {
			continue
		}
		var yanked any
		if hasYanked {
			if yankedVal != "" {
				yanked = yankedVal
			} else {
				yanked = true
			}
		}
		proj.Files = append(proj.Files, simpleFile{
			Filename:       filename,
			URL:            resolved,
			Hashes:         hashes,
			RequiresPython: requiresPython,
			Yanked:         yanked,
		})
	}
	return proj, nil
}

func resolveUpstreamFileURL(baseURL *url.URL, rawHref string) (string, map[string]string, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawHref))
	if err != nil {
		return "", nil, err
	}
	if baseURL != nil {
		parsed = baseURL.ResolveReference(parsed)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", nil, fmt.Errorf("unsupported scheme %q", parsed.Scheme)
	}
	var hashes map[string]string
	if parsed.Fragment != "" {
		if algo, val, ok := strings.Cut(parsed.Fragment, "="); ok && algo != "" && val != "" {
			hashes = map[string]string{strings.ToLower(algo): strings.ToLower(val)}
		}
		parsed.Fragment = ""
	}
	return parsed.String(), hashes, nil
}

func fetchUpstreamToFile(ctx context.Context, u *packages.Upstream, targetURL string, dst *os.File, maxBytes int64) (oci.Digest, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", 0, err
	}
	resp, err := u.Client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return "", 0, packages.ErrUpstreamNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return "", 0, &packages.UpstreamStatusError{StatusCode: resp.StatusCode, URL: targetURL}
	}
	dw, err := ocidigest.NewWriter(dst, ocidigest.SHA256)
	if err != nil {
		return "", 0, err
	}
	n, err := io.Copy(dw, io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", 0, err
	}
	if n > maxBytes {
		return "", 0, fmt.Errorf("upstream file from %s exceeds %d bytes", targetURL, maxBytes)
	}
	digest, err := dw.Digest()
	if err != nil {
		return "", 0, err
	}
	return digest, n, nil
}

func (h *handler) writeUpstreamError(w http.ResponseWriter, r *http.Request, upstreamName, op, target string, err error) {
	if errors.Is(err, packages.ErrUpstreamNotFound) {
		http.NotFound(w, r)
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	h.deps.Logger.WarnContext(r.Context(), "pypi: upstream request failed", "upstream", upstreamName, "op", op, "target", target, "error", err)
	http.Error(w, "bad gateway", http.StatusBadGateway)
}
