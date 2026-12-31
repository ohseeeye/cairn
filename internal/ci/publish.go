package ci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ohseeeye/cairn/internal/storage"
)

// CollectArtifactFiles resolves relative artifact paths (files, directories, or
// glob patterns) inside workDir, ensuring no resolved file escapes workDir.
func CollectArtifactFiles(workDir string, patterns []string) ([]string, error) {
	absRoot, err := filepath.Abs(workDir)
	if err != nil {
		return nil, err
	}
	absRoot, err = filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]bool)
	var files []string

	addFile := func(p string) error {
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(absRoot, resolved)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("artifact %q escapes workspace root", p)
		}
		if !seen[resolved] {
			seen[resolved] = true
			files = append(files, resolved)
		}
		return nil
	}

	for _, pat := range patterns {
		if err := validateRelWorkspacePath(pat); err != nil {
			return nil, err
		}
		fullPat := filepath.Join(absRoot, filepath.FromSlash(pat))
		matches, err := filepath.Glob(fullPat)
		if err != nil {
			return nil, fmt.Errorf("artifact glob %q: %w", pat, err)
		}
		if len(matches) == 0 {
			// Check exact path in case glob characters weren't used.
			if _, statErr := os.Stat(fullPat); statErr == nil {
				matches = []string{fullPat}
			}
		}
		for _, m := range matches {
			info, err := os.Stat(m)
			if err != nil {
				continue
			}
			if !info.IsDir() {
				if err := addFile(m); err != nil {
					return nil, err
				}
				continue
			}
			walkErr := filepath.WalkDir(m, func(p string, d os.DirEntry, wErr error) error {
				if wErr != nil {
					return wErr
				}
				if d.IsDir() {
					return nil
				}
				return addFile(p)
			})
			if walkErr != nil {
				return nil, walkErr
			}
		}
	}
	slices.Sort(files)
	return files, nil
}

// PublishArtifacts uploads collected build artifacts to Cairn's /pkg/<type>
// endpoints using an ephemeral scoped push token.
func PublishArtifacts(
	ctx context.Context,
	client *http.Client,
	cairnURL string,
	token string,
	repoDisplayName string,
	rawVersion string,
	files []string,
	pub PublishConfig,
) ([]storage.PublishedArtifact, error) {
	if len(files) == 0 {
		return nil, errors.New("no artifact files matched x-cairn.artifacts")
	}
	if client == nil {
		client = http.DefaultClient
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cairnURL), "/")
	if baseURL == "" {
		return nil, errors.New("ci.cairn_url is required for declarative publishing")
	}

	version := NormalizePackageVersion(pub.Type, rawVersion)
	var published []storage.PublishedArtifact

	switch pub.Type {
	case "generic":
		pkgName := strings.Trim(strings.TrimSpace(pub.Package), "/")
		if pkgName == "" {
			pkgName = strings.Trim(strings.TrimSpace(repoDisplayName), "/")
		}
		if version == "" {
			return nil, errors.New("generic publish requires a release version or tag")
		}
		for _, file := range files {
			base := filepath.Base(file)
			var endpoint string
			if strings.EqualFold(base, "RELEASE_NOTES.md") {
				endpoint = fmt.Sprintf("%s/pkg/generic/%s/%s/_notes", baseURL, escapePathSegments(pkgName), url.PathEscape(version))
			} else {
				endpoint = fmt.Sprintf("%s/pkg/generic/%s/%s/%s", baseURL, escapePathSegments(pkgName), url.PathEscape(version), url.PathEscape(base))
			}
			if err := uploadFileStream(ctx, client, http.MethodPut, endpoint, token, "application/octet-stream", file, nil); err != nil {
				return published, fmt.Errorf("upload generic %s: %w", base, err)
			}
			if !strings.EqualFold(base, "RELEASE_NOTES.md") {
				published = append(published, storage.PublishedArtifact{
					Type:    "generic",
					Name:    pkgName + "/" + base,
					Version: version,
					URL:     fmt.Sprintf("/pkg/generic/%s/%s/%s", escapePathSegments(pkgName), url.PathEscape(version), url.PathEscape(base)),
				})
			}
		}

	case "pypi":
		for _, file := range files {
			base := filepath.Base(file)
			if !strings.HasSuffix(base, ".whl") && !strings.HasSuffix(base, ".tar.gz") && !strings.HasSuffix(base, ".zip") {
				continue
			}
			art, err := uploadPyPIFile(ctx, client, baseURL, token, repoDisplayName, version, file)
			if err != nil {
				return published, fmt.Errorf("upload pypi %s: %w", base, err)
			}
			published = append(published, art)
		}

	case "nuget":
		for _, file := range files {
			if !strings.HasSuffix(strings.ToLower(file), ".nupkg") {
				continue
			}
			endpoint := baseURL + "/pkg/nuget/api/v2/package"
			extra := map[string]string{"X-NuGet-ApiKey": token}
			if err := uploadFileStream(ctx, client, http.MethodPut, endpoint, token, "application/octet-stream", file, extra); err != nil {
				return published, fmt.Errorf("upload nuget %s: %w", filepath.Base(file), err)
			}
			published = append(published, storage.PublishedArtifact{
				Type:    "nuget",
				Name:    filepath.Base(file),
				Version: version,
				URL:     "/ui/pkg/nuget",
			})
		}

	case "rubygems":
		for _, file := range files {
			if !strings.HasSuffix(strings.ToLower(file), ".gem") {
				continue
			}
			endpoint := baseURL + "/pkg/rubygems/api/v1/gems"
			if err := uploadFileStream(ctx, client, http.MethodPost, endpoint, token, "application/octet-stream", file, nil); err != nil {
				return published, fmt.Errorf("upload rubygems %s: %w", filepath.Base(file), err)
			}
			published = append(published, storage.PublishedArtifact{
				Type:    "rubygems",
				Name:    filepath.Base(file),
				Version: version,
				URL:     "/ui/pkg/rubygems",
			})
		}

	case "apt":
		if pub.Dist == "" || pub.Component == "" {
			return nil, errors.New("apt publish requires dist and component")
		}
		for _, file := range files {
			if !strings.HasSuffix(strings.ToLower(file), ".deb") {
				continue
			}
			base := filepath.Base(file)
			endpoint := fmt.Sprintf("%s/pkg/apt/pool/%s/%s/%s", baseURL, url.PathEscape(pub.Dist), url.PathEscape(pub.Component), url.PathEscape(base))
			if err := uploadFileStream(ctx, client, http.MethodPut, endpoint, token, "application/vnd.debian.binary-package", file, nil); err != nil {
				return published, fmt.Errorf("upload apt %s: %w", base, err)
			}
			published = append(published, storage.PublishedArtifact{
				Type:    "apt",
				Name:    base,
				Version: version,
				URL:     "/ui/pkg/apt",
			})
		}

	case "composer":
		for _, file := range files {
			if !strings.HasSuffix(strings.ToLower(file), ".zip") {
				continue
			}
			endpoint := baseURL + "/pkg/composer/upload"
			if version != "" {
				endpoint += "?version=" + url.QueryEscape(version)
			}
			if err := uploadFileStream(ctx, client, http.MethodPut, endpoint, token, "application/zip", file, nil); err != nil {
				return published, fmt.Errorf("upload composer %s: %w", filepath.Base(file), err)
			}
			published = append(published, storage.PublishedArtifact{
				Type:    "composer",
				Name:    filepath.Base(file),
				Version: version,
				URL:     "/ui/pkg/composer",
			})
		}

	case "go":
		for _, file := range files {
			if !strings.HasSuffix(strings.ToLower(file), ".zip") {
				continue
			}
			endpoint := baseURL + "/pkg/go/upload"
			if err := uploadFileStream(ctx, client, http.MethodPut, endpoint, token, "application/zip", file, nil); err != nil {
				return published, fmt.Errorf("upload go module %s: %w", filepath.Base(file), err)
			}
			published = append(published, storage.PublishedArtifact{
				Type:    "go",
				Name:    filepath.Base(file),
				Version: version,
				URL:     "/ui/pkg/go",
			})
		}

	case "npm":
		for _, file := range files {
			if !strings.HasSuffix(strings.ToLower(file), ".tgz") {
				continue
			}
			art, err := uploadNPMTarball(ctx, client, baseURL, token, file)
			if err != nil {
				return published, fmt.Errorf("upload npm %s: %w", filepath.Base(file), err)
			}
			published = append(published, art)
		}

	default:
		return nil, fmt.Errorf("unsupported declarative publish type %q", pub.Type)
	}

	if len(published) == 0 {
		return nil, fmt.Errorf("no matching files found for %s publish", pub.Type)
	}
	return published, nil
}

func uploadFileStream(ctx context.Context, client *http.Client, method, endpoint, token, contentType, filePath string, extraHeaders map[string]string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, f)
	if err != nil {
		return err
	}
	req.ContentLength = info.Size()
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func uploadPyPIFile(ctx context.Context, client *http.Client, baseURL, token, fallbackPkg, fallbackVer, filePath string) (storage.PublishedArtifact, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return storage.PublishedArtifact{}, err
	}
	base := filepath.Base(filePath)
	sum := sha256.Sum256(raw)

	pkgName, pkgVer, fileType, pyVer := parsePyPIDistFilename(base, fallbackPkg, fallbackVer)

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField(":action", "file_upload")
	_ = mw.WriteField("protocol_version", "1")
	_ = mw.WriteField("name", pkgName)
	_ = mw.WriteField("version", pkgVer)
	_ = mw.WriteField("filetype", fileType)
	_ = mw.WriteField("pyversion", pyVer)
	_ = mw.WriteField("sha256_digest", hex.EncodeToString(sum[:]))
	fw, err := mw.CreateFormFile("content", base)
	if err != nil {
		return storage.PublishedArtifact{}, err
	}
	if _, err := fw.Write(raw); err != nil {
		return storage.PublishedArtifact{}, err
	}
	if err := mw.Close(); err != nil {
		return storage.PublishedArtifact{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/pkg/pypi/", &body)
	if err != nil {
		return storage.PublishedArtifact{}, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return storage.PublishedArtifact{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return storage.PublishedArtifact{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return storage.PublishedArtifact{
		Type:    "pypi",
		Name:    pkgName,
		Version: pkgVer,
		URL:     "/ui/pkg/pypi",
	}, nil
}

func parsePyPIDistFilename(filename, fallbackPkg, fallbackVer string) (name, version, fileType, pyVer string) {
	if strings.HasSuffix(filename, ".whl") {
		fileType = "bdist_wheel"
		stem := strings.TrimSuffix(filename, ".whl")
		parts := strings.Split(stem, "-")
		if len(parts) >= 5 {
			name = parts[0]
			version = parts[1]
			pyVer = parts[len(parts)-3]
			return
		}
	} else {
		fileType = "sdist"
		pyVer = "source"
		stem := strings.TrimSuffix(strings.TrimSuffix(filename, ".tar.gz"), ".zip")
		if idx := strings.LastIndex(stem, "-"); idx > 0 {
			name = stem[:idx]
			version = stem[idx+1:]
			return
		}
	}
	name = filepath.Base(fallbackPkg)
	version = fallbackVer
	if pyVer == "" {
		pyVer = "py3"
	}
	return
}

func uploadNPMTarball(ctx context.Context, client *http.Client, baseURL, token, tgzPath string) (storage.PublishedArtifact, error) {
	raw, err := os.ReadFile(tgzPath)
	if err != nil {
		return storage.PublishedArtifact{}, err
	}
	pkgJSON, err := extractNPMPackageJSON(raw)
	if err != nil {
		return storage.PublishedArtifact{}, err
	}
	name, _ := pkgJSON["name"].(string)
	version, _ := pkgJSON["version"].(string)
	if name == "" || version == "" {
		return storage.PublishedArtifact{}, errors.New("npm tarball package.json missing name or version")
	}

	s1 := sha1.Sum(raw)
	s512 := sha512.Sum512(raw)
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(s512[:])
	tarName := filepath.Base(tgzPath)

	pkgJSON["dist"] = map[string]any{
		"shasum":    hex.EncodeToString(s1[:]),
		"integrity": integrity,
	}

	distTag := "latest"
	if strings.Contains(version, "-") {
		distTag = "next"
	}

	payload := map[string]any{
		"name":      name,
		"dist-tags": map[string]string{distTag: version},
		"versions":  map[string]any{version: pkgJSON},
		"_attachments": map[string]any{
			tarName: map[string]any{
				"content_type": "application/octet-stream",
				"data":         base64.StdEncoding.EncodeToString(raw),
				"length":       len(raw),
			},
		},
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return storage.PublishedArtifact{}, err
	}

	endpoint := baseURL + "/pkg/npm/" + url.PathEscape(name)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return storage.PublishedArtifact{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return storage.PublishedArtifact{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return storage.PublishedArtifact{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return storage.PublishedArtifact{
		Type:    "npm",
		Name:    name,
		Version: version,
		URL:     "/ui/pkg/npm",
	}, nil
}

func extractNPMPackageJSON(tgzBytes []byte) (map[string]any, error) {
	gr, err := gzip.NewReader(bytes.NewReader(tgzBytes))
	if err != nil {
		return nil, fmt.Errorf("open npm tarball gzip: %w", err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read npm tarball: %w", err)
		}
		cleaned := strings.TrimPrefix(filepath.ToSlash(hdr.Name), "./")
		if cleaned == "package/package.json" || cleaned == "package.json" {
			data, err := io.ReadAll(io.LimitReader(tr, 4<<20))
			if err != nil {
				return nil, err
			}
			var out map[string]any
			if err := json.Unmarshal(data, &out); err != nil {
				return nil, fmt.Errorf("decode package.json: %w", err)
			}
			return out, nil
		}
	}
	return nil, errors.New("package.json not found in npm tarball")
}

func escapePathSegments(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}
