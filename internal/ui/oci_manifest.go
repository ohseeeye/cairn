package ui

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

type ociChildManifestRow struct {
	Platform    string
	Digest      string
	ShortDigest string
	MediaType   string
	Size        string
	URL         string
	Extra       string
}

type ociLayerRow struct {
	Index      int
	Digest     string
	Short      string
	MediaType  string
	Title      string
	Size       string
	CanBrowse  bool
	BrowseURL  string
	BlobURL    string
	IsArtifact bool
}

type ociAnnotationRow struct {
	Key   string
	Value string
}

type ociReferrerRow struct {
	Digest       string
	ShortDigest  string
	ArtifactType string
	MediaType    string
	Size         string
	URL          string
}

type ociImageConfigSummary struct {
	OS           string
	Architecture string
	Created      string
	Entrypoint   string
	Cmd          string
	WorkDir      string
	User         string
	EnvCount     int
	Ports        []string
}

type ociManifestPageData struct {
	basePageData
	Repo          string
	Ref           string
	Tag           string
	Digest        string
	ShortDigest   string
	MediaType     string
	ArtifactType  string
	Ecosystem     string
	EcoLabel      string
	ForgeURL      string
	TagsURL       string
	TotalSize     string
	IsIndex       bool
	PullSnippet   string
	Manifests     []ociChildManifestRow
	Layers        []ociLayerRow
	Annotations   []ociAnnotationRow
	Referrers     []ociReferrerRow
	ImageConfig   *ociImageConfigSummary
	ConfigDigest  string
	ConfigSize    string
	ConfigBlobURL string
	ConfigJSON    template.HTML
	RawManifest   template.HTML
	RawManifestTx string
	CanPush       bool
	CanDelete     bool
	FlashMsg      string
	FlashErr      string
}

func (h *handler) handleOCIManifest(w http.ResponseWriter, r *http.Request, p auth.Principal, repo, tag string, dig oci.Digest) {
	ctx := r.Context()
	var (
		mr  oci.BlobReader
		err error
	)
	if tag != "" {
		mr, err = h.scopedReg.GetTag(ctx, repo, tag)
	} else {
		mr, err = h.scopedReg.GetManifest(ctx, repo, dig)
	}
	if err != nil {
		if errors.Is(err, oci.ErrNameUnknown) || errors.Is(err, oci.ErrManifestUnknown) {
			http.NotFound(w, r)
			return
		}
		if errors.Is(err, oci.ErrDenied) {
			http.Error(w, "access denied", http.StatusForbidden)
			return
		}
		http.Error(w, "failed to load manifest", http.StatusInternalServerError)
		return
	}
	desc := mr.Descriptor()
	raw, readErr := io.ReadAll(io.LimitReader(mr, 4<<20))
	_ = mr.Close()
	if readErr != nil {
		http.Error(w, "failed to read manifest", http.StatusInternalServerError)
		return
	}

	var m oci.IndexOrManifest
	_ = json.Unmarshal(raw, &m)

	var prettyManifest bytes.Buffer
	if json.Indent(&prettyManifest, raw, "", "  ") != nil {
		prettyManifest.Write(raw)
	}
	manifestHTML, _, _ := highlightFile("manifest.json", prettyManifest.Bytes())

	ecoKey, ecoLabel, displayName := classifyRepository(repo, []string{m.ArtifactType}, m.Annotations, true)
	forgeURL := ""
	if ecoKey == "git" {
		forgeURL = "/git/" + displayName
	} else if ecoKey != "oci" && !isInternalAPTDistRepo(repo, []string{m.ArtifactType}) {
		forgeURL = "/packages/" + ecoKey + "/" + repo
	}

	refLabel := tag
	if refLabel == "" {
		refLabel = shortDigest(desc.Digest)
	}
	pullSnippet := ""
	if ecoKey == "oci" {
		host := registryHostFromBase(packages.ExternalBaseURL(r, h.opts.ExternalURL))
		if tag != "" {
			pullSnippet = fmt.Sprintf("docker pull %s/%s:%s", host, repo, tag)
		} else {
			pullSnippet = fmt.Sprintf("docker pull %s/%s@%s", host, repo, desc.Digest)
		}
	}

	var totalSize int64
	var childRows []ociChildManifestRow
	for _, child := range m.Manifests {
		totalSize += child.Size
		plat := "—"
		if child.Platform != nil && child.Platform.OS != "" {
			plat = child.Platform.OS + "/" + child.Platform.Architecture
			if child.Platform.Variant != "" {
				plat += "/" + child.Platform.Variant
			}
		}
		extra := ""
		if child.Annotations["vnd.docker.reference.type"] != "" {
			extra = child.Annotations["vnd.docker.reference.type"]
		}
		childRows = append(childRows, ociChildManifestRow{
			Platform:    plat,
			Digest:      string(child.Digest),
			ShortDigest: shortDigest(child.Digest),
			MediaType:   shortMediaType(child.MediaType),
			Size:        formatBytes(child.Size),
			URL:         "/_oci/" + repo + "@" + string(child.Digest),
			Extra:       extra,
		})
	}

	var layerRows []ociLayerRow
	for i, l := range m.Layers {
		totalSize += l.Size
		title := l.Annotations["org.opencontainers.image.title"]
		canBrowse := isBrowsableTarLayer(l.MediaType, title)
		layerRows = append(layerRows, ociLayerRow{
			Index:     i + 1,
			Digest:    string(l.Digest),
			Short:     shortDigest(l.Digest),
			MediaType: l.MediaType,
			Title:     title,
			Size:      formatBytes(l.Size),
			CanBrowse: canBrowse,
			BrowseURL: "/_oci/" + repo + "/-/layer/" + string(l.Digest),
			BlobURL:   "/_oci/" + repo + "/-/blob/" + string(l.Digest),
		})
	}

	var (
		imgCfg        *ociImageConfigSummary
		cfgDigest     string
		cfgSize       string
		cfgBlobURL    string
		cfgHTML       template.HTML
		hasConfigJSON bool
	)
	if m.Config != nil && m.Config.Digest != "" {
		totalSize += m.Config.Size
		cfgDigest = string(m.Config.Digest)
		cfgSize = formatBytes(m.Config.Size)
		cfgBlobURL = "/_oci/" + repo + "/-/blob/" + cfgDigest
		if m.Config.Size > 0 && m.Config.Size <= maxOCIConfigViewBytes {
			if br, err := h.scopedReg.GetBlob(ctx, repo, m.Config.Digest); err == nil {
				cfgBytes, err := io.ReadAll(io.LimitReader(br, maxOCIConfigViewBytes+1))
				_ = br.Close()
				if err == nil && len(cfgBytes) > 0 && len(cfgBytes) <= maxOCIConfigViewBytes && json.Valid(cfgBytes) {
					hasConfigJSON = true
					imgCfg = parseImageConfigSummary(m.Config.MediaType, cfgBytes)
					var prettyCfg bytes.Buffer
					if json.Indent(&prettyCfg, cfgBytes, "", "  ") != nil {
						prettyCfg.Write(cfgBytes)
					}
					cfgHTML, _, _ = highlightFile("config.json", prettyCfg.Bytes())
				}
			}
		}
	}
	if totalSize == 0 {
		totalSize = int64(len(raw))
	}

	var annRows []ociAnnotationRow
	for k, v := range m.Annotations {
		annRows = append(annRows, ociAnnotationRow{Key: k, Value: v})
	}
	slices.SortFunc(annRows, func(a, b ociAnnotationRow) int {
		return strings.Compare(a.Key, b.Key)
	})

	var refRows []ociReferrerRow
	if desc.Digest != "" {
		for refDesc, err := range h.scopedReg.Referrers(ctx, repo, desc.Digest, nil) {
			if err != nil {
				break
			}
			refRows = append(refRows, ociReferrerRow{
				Digest:       string(refDesc.Digest),
				ShortDigest:  shortDigest(refDesc.Digest),
				ArtifactType: refDesc.ArtifactType,
				MediaType:    shortMediaType(refDesc.MediaType),
				Size:         formatBytes(refDesc.Size),
				URL:          "/_oci/" + repo + "@" + string(refDesc.Digest),
			})
		}
	}

	mediaType := m.MediaType
	if mediaType == "" {
		mediaType = desc.MediaType
	}

	isCached := h.opts.Labels != nil && h.opts.Labels.IsCachedContext(r.Context(), repo)
	isMirrored := h.isMirrored(r.Context(), repo)
	isInternalTag := tag == "_index" || tag == "_refs"
	data := ociManifestPageData{
		basePageData:  h.baseData(r, p, repo+":"+refLabel+" · OCI", "oci"),
		Repo:          repo,
		Ref:           refLabel,
		Tag:           tag,
		Digest:        string(desc.Digest),
		ShortDigest:   shortDigest(desc.Digest),
		MediaType:     mediaType,
		ArtifactType:  m.ArtifactType,
		Ecosystem:     ecoKey,
		EcoLabel:      ecoLabel,
		ForgeURL:      forgeURL,
		TagsURL:       "/_oci/" + repo + "/tags/list",
		TotalSize:     formatBytes(totalSize),
		IsIndex:       len(m.Manifests) > 0,
		PullSnippet:   pullSnippet,
		Manifests:     childRows,
		Layers:        layerRows,
		Annotations:   annRows,
		Referrers:     refRows,
		ImageConfig:   imgCfg,
		ConfigDigest:  cfgDigest,
		ConfigSize:    cfgSize,
		ConfigBlobURL: cfgBlobURL,
		ConfigJSON:    cfgHTML,
		RawManifest:   manifestHTML,
		RawManifestTx: prettyManifest.String(),
		CanPush:       h.opts.AllowManage && !isCached && !isMirrored && p.Can(repo, auth.ActionPush),
		CanDelete:     h.opts.AllowManage && !isCached && !isMirrored && !isInternalTag && p.Can(repo, auth.ActionDelete),
		FlashMsg:      r.URL.Query().Get("msg"),
		FlashErr:      r.URL.Query().Get("err"),
	}
	if hasConfigJSON || len(raw) > 0 {
		data.ChromaCSS = chromaThemeCSS()
	}
	renderTemplate(w, r, ociManifestTmpl, data)
}

func parseImageConfigSummary(mediaType string, raw []byte) *ociImageConfigSummary {
	mt := strings.ToLower(mediaType)
	if !strings.Contains(mt, "image.config") && !strings.Contains(mt, "container.image") {
		return nil
	}
	var cfg struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Created      string `json:"created"`
		Config       struct {
			Entrypoint   []string            `json:"Entrypoint"`
			Cmd          []string            `json:"Cmd"`
			WorkingDir   string              `json:"WorkingDir"`
			User         string              `json:"User"`
			Env          []string            `json:"Env"`
			ExposedPorts map[string]struct{} `json:"ExposedPorts"`
		} `json:"config"`
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return nil
	}
	if cfg.OS == "" && cfg.Architecture == "" && len(cfg.Config.Entrypoint) == 0 && len(cfg.Config.Cmd) == 0 {
		return nil
	}
	created := cfg.Created
	if t, err := time.Parse(time.RFC3339Nano, cfg.Created); err == nil {
		created = t.UTC().Format("2006-01-02 15:04 UTC")
	}
	var ports []string
	for port := range cfg.Config.ExposedPorts {
		ports = append(ports, port)
	}
	slices.Sort(ports)
	return &ociImageConfigSummary{
		OS:           cfg.OS,
		Architecture: cfg.Architecture,
		Created:      created,
		Entrypoint:   strings.Join(cfg.Config.Entrypoint, " "),
		Cmd:          strings.Join(cfg.Config.Cmd, " "),
		WorkDir:      cfg.Config.WorkingDir,
		User:         cfg.Config.User,
		EnvCount:     len(cfg.Config.Env),
		Ports:        ports,
	}
}
