package pypi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

func (h *handler) handleSimpleRoot(w http.ResponseWriter, r *http.Request) {
	principal, ok := packages.AuthorizeAny(w, r, h.deps.Auth, auth.ActionPull, nil)
	if !ok {
		return
	}
	projects, err := h.listHostedProjects(r.Context(), principal)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "pypi: list hosted projects", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	format := negotiateSimpleFormat(r.Header.Get("Accept"))
	w.Header().Set("Vary", "Accept")
	w.Header().Set("Cache-Control", "no-cache")

	var body []byte
	var contentType string
	switch format {
	case simpleFormatJSON:
		type projectEntry struct {
			Name string `json:"name"`
		}
		entries := make([]projectEntry, 0, len(projects))
		for _, p := range projects {
			entries = append(entries, projectEntry{Name: p})
		}
		body, err = json.Marshal(map[string]any{
			"meta":     map[string]string{"api-version": simpleAPIVersion},
			"projects": entries,
		})
		if err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		contentType = simpleJSONMediaType
	default:
		var buf bytes.Buffer
		buf.WriteString("<!DOCTYPE html>\n<html>\n<head>\n")
		buf.WriteString(`<meta name="pypi:repository-version" content="` + simpleAPIVersion + `">` + "\n")
		buf.WriteString("<title>Simple Index</title>\n</head>\n<body>\n")
		for _, p := range projects {
			esc := html.EscapeString(p)
			fmt.Fprintf(&buf, "<a href=\"%s/\">%s</a><br/>\n", url.PathEscape(p), esc)
		}
		buf.WriteString("</body>\n</html>\n")
		body = buf.Bytes()
		if format == simpleFormatV1HTML {
			contentType = simpleHTMLMediaType + "; charset=utf-8"
		} else {
			contentType = "text/html; charset=utf-8"
		}
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

func (h *handler) listHostedProjects(ctx context.Context, principal auth.Principal) ([]string, error) {
	repos, err := packages.ListRepos(ctx, h.deps, principal, ModuleName, ArtifactType, "", false)
	if err != nil {
		return nil, err
	}
	projects := make([]string, 0, len(repos))
	for _, repo := range repos {
		if proj, ok := ProjectFromRepo(repo); ok {
			projects = append(projects, proj)
		}
	}
	slices.Sort(projects)
	return projects, nil
}

func (h *handler) handleSimpleProject(w http.ResponseWriter, r *http.Request, norm string) {
	_, repo, err := RepoForProject(norm)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}

	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "pypi: load local index", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	baseURL := packages.ExternalBaseURL(r, h.deps.ExternalURL)
	if idx != nil && len(idx.Files) > 0 {
		proj := simpleProject{
			Name:  norm,
			Files: make([]simpleFile, 0, len(idx.Files)),
		}
		for _, f := range idx.Files {
			hashes := map[string]string{}
			if f.SHA256 != "" {
				hashes["sha256"] = f.SHA256
			}
			var yanked any
			if f.Yanked {
				if f.YankedReason != "" {
					yanked = f.YankedReason
				} else {
					yanked = true
				}
			}
			proj.Files = append(proj.Files, simpleFile{
				Filename:       f.Filename,
				URL:            filePublicURL(baseURL, h.deps.MountPrefix, norm, f.Filename),
				Hashes:         hashes,
				RequiresPython: f.RequiresPython,
				Size:           f.Size,
				UploadTime:     f.UploadTime,
				Yanked:         yanked,
			})
		}
		h.writeSimpleProject(w, r, proj)
		return
	}

	if u := packages.MatchUpstream(h.upstreams, norm); u != nil {
		h.handleUpstreamSimpleProject(w, r, u, norm)
		return
	}
	http.NotFound(w, r)
}

func (h *handler) writeSimpleProject(w http.ResponseWriter, r *http.Request, proj simpleProject) {
	format := negotiateSimpleFormat(r.Header.Get("Accept"))
	w.Header().Set("Vary", "Accept")
	w.Header().Set("Cache-Control", "no-cache")

	var (
		body        []byte
		contentType string
		err         error
	)
	switch format {
	case simpleFormatJSON:
		files := make([]simpleFile, len(proj.Files))
		for i, f := range proj.Files {
			if f.Hashes == nil {
				f.Hashes = map[string]string{}
			}
			files[i] = f
		}
		body, err = json.Marshal(map[string]any{
			"meta":  map[string]string{"api-version": simpleAPIVersion},
			"name":  proj.Name,
			"files": files,
		})
		if err != nil {
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		contentType = simpleJSONMediaType
	default:
		var buf bytes.Buffer
		buf.WriteString("<!DOCTYPE html>\n<html>\n<head>\n")
		buf.WriteString(`<meta name="pypi:repository-version" content="` + simpleAPIVersion + `">` + "\n")
		fmt.Fprintf(&buf, "<title>Links for %s</title>\n</head>\n<body>\n", html.EscapeString(proj.Name))
		fmt.Fprintf(&buf, "<h1>Links for %s</h1>\n", html.EscapeString(proj.Name))
		for _, f := range proj.Files {
			href := f.URL
			if sha := f.Hashes["sha256"]; sha != "" {
				href += "#sha256=" + sha
			}
			fmt.Fprintf(&buf, `<a href="%s"`, html.EscapeString(href))
			if f.RequiresPython != "" {
				fmt.Fprintf(&buf, ` data-requires-python="%s"`, html.EscapeString(f.RequiresPython))
			}
			switch y := f.Yanked.(type) {
			case bool:
				if y {
					buf.WriteString(` data-yanked=""`)
				}
			case string:
				fmt.Fprintf(&buf, ` data-yanked="%s"`, html.EscapeString(y))
			}
			fmt.Fprintf(&buf, ">%s</a><br/>\n", html.EscapeString(f.Filename))
		}
		buf.WriteString("</body>\n</html>\n")
		body = buf.Bytes()
		if format == simpleFormatV1HTML {
			contentType = simpleHTMLMediaType + "; charset=utf-8"
		} else {
			contentType = "text/html; charset=utf-8"
		}
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

type simpleFormat int

const (
	simpleFormatHTML simpleFormat = iota
	simpleFormatV1HTML
	simpleFormatJSON
)

// negotiateSimpleFormat parses the HTTP Accept header per PEP 691, choosing
// between PEP 691 JSON, PEP 691 v1 HTML, and standard text/html.
func negotiateSimpleFormat(accept string) simpleFormat {
	if strings.TrimSpace(accept) == "" {
		return simpleFormatHTML
	}
	bestFmt := simpleFormatHTML
	bestQ := -1.0
	bestPrec := -1

	for _, rawPart := range strings.Split(accept, ",") {
		part := strings.TrimSpace(rawPart)
		if part == "" {
			continue
		}
		media, rest, _ := strings.Cut(part, ";")
		media = strings.ToLower(strings.TrimSpace(media))
		q := 1.0
		for _, param := range strings.Split(rest, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && parsed >= 0 && parsed <= 1 {
					q = parsed
				}
			}
		}
		if q <= 0 {
			continue
		}

		var fmtCandidate simpleFormat
		var prec int
		switch media {
		case simpleJSONMediaType:
			fmtCandidate, prec = simpleFormatJSON, 4
		case "application/json":
			fmtCandidate, prec = simpleFormatJSON, 3
		case simpleHTMLMediaType:
			fmtCandidate, prec = simpleFormatV1HTML, 2
		case "text/html":
			fmtCandidate, prec = simpleFormatHTML, 1
		case "*/*", "text/*":
			fmtCandidate, prec = simpleFormatHTML, 0
		default:
			continue
		}
		if q > bestQ || (q == bestQ && prec > bestPrec) {
			bestQ = q
			bestPrec = prec
			bestFmt = fmtCandidate
		}
	}
	return bestFmt
}

func filePublicURL(baseURL, mountPrefix, norm, filename string) string {
	return fmt.Sprintf("%s%s/packages/%s/%s", baseURL, mountPrefix, url.PathEscape(norm), url.PathEscape(filename))
}

func (h *handler) handleDownload(w http.ResponseWriter, r *http.Request, projName, filename string) {
	norm, repo, err := RepoForProject(projName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, ok := packages.Authorize(w, r, h.deps.Auth, repo, auth.ActionPull, nil); !ok {
		return
	}

	isCached := h.deps.Labels != nil && h.deps.Labels.IsCachedContext(r.Context(), repo)

	// 1. Check local hosted index first.
	idx, _, err := h.loadIndex(r.Context(), h.deps.Registry, repo)
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "pypi: load local index for download", "repo", repo, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if idx != nil && !isCached {
		for _, f := range idx.Files {
			if f.Filename == filename && f.Digest != "" {
				h.serveFileBlob(w, r, h.deps.Registry, repo, oci.Descriptor{
					MediaType: f.MediaType,
					Digest:    f.Digest,
					Size:      f.Size,
				}, f.SHA256)
				return
			}
		}
		// Never fall through to public upstreams for a hosted package (prevents dependency confusion).
		http.NotFound(w, r)
		return
	}

	// 2. Fall through to first matching upstream pull-through cache.
	if u := packages.MatchUpstream(h.upstreams, norm); u != nil {
		h.handleUpstreamDownload(w, r, u, norm, repo, filename)
		return
	}
	http.NotFound(w, r)
}

func (h *handler) serveFileBlob(w http.ResponseWriter, r *http.Request, reg oci.Registry, repo string, desc oci.Descriptor, shaHex string) {
	served, err := packages.ServeBlob(w, r, reg, repo, desc, packages.ServeBlobOptions{
		ContentType:  "application/octet-stream",
		CacheControl: "public, immutable, max-age=31536000",
		ETag:         shaHex,
	})
	if err != nil {
		h.deps.Logger.ErrorContext(r.Context(), "pypi: get distribution blob", "repo", repo, "digest", desc.Digest, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if !served {
		http.NotFound(w, r)
	}
}
