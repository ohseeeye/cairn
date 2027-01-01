package ui

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/oci"
)

func (h *handler) handleOCIManage(w http.ResponseWriter, r *http.Request, p auth.Principal, rest string) {
	if !h.opts.AllowManage {
		http.Error(w, "management actions are disabled", http.StatusForbidden)
		return
	}
	idx := strings.LastIndex(rest, "/")
	if idx <= 0 || idx >= len(rest)-1 {
		http.NotFound(w, r)
		return
	}
	repo := rest[:idx]
	action := rest[idx+1:]
	if storage.IsInternalRepo(repo) || storage.IsStagingRepo(repo) {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUIFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	isCached := h.opts.Labels != nil && h.opts.Labels.IsCachedContext(r.Context(), repo)
	isMirrored := h.isMirrored(r.Context(), repo)
	if (isCached || isMirrored) && (action == "retag" || action == "delete-tag" || action == "delete-manifest") {
		http.Error(w, "cannot mutate cached or mirrored repository", http.StatusForbidden)
		return
	}

	tagsURL := "/_oci/" + repo + "/tags/list"
	redirectWith := func(target, key, val string) {
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		http.Redirect(w, r, target+sep+key+"="+url.QueryEscape(val), http.StatusSeeOther)
	}

	switch action {
	case "retag":
		if !p.Can(repo, auth.ActionPush) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		source := strings.TrimSpace(r.FormValue("source"))
		target := strings.TrimSpace(r.FormValue("target"))
		if target == "_index" || target == "_refs" {
			http.Error(w, "cannot modify reserved internal tag", http.StatusBadRequest)
			return
		}
		if !isValidOCITagName(target) {
			redirectWith(tagsURL, "err", fmt.Sprintf("invalid tag name %q", target))
			return
		}
		var (
			mr  oci.BlobReader
			err error
		)
		if strings.Contains(source, ":") {
			mr, err = h.scopedReg.GetManifest(r.Context(), repo, oci.Digest(source))
		} else {
			mr, err = h.scopedReg.GetTag(r.Context(), repo, source)
		}
		if err != nil {
			redirectWith(tagsURL, "err", "source manifest not found")
			return
		}
		desc := mr.Descriptor()
		raw, readErr := io.ReadAll(io.LimitReader(mr, 4<<20))
		_ = mr.Close()
		if readErr != nil {
			redirectWith(tagsURL, "err", "failed to read source manifest")
			return
		}
		if _, err := h.scopedReg.PushManifest(r.Context(), repo, raw, desc.MediaType, &oci.PushManifestParameters{
			Digest: desc.Digest,
			Tags:   []string{target},
		}); err != nil {
			redirectWith(tagsURL, "err", "failed to create tag: "+err.Error())
			return
		}
		redirectWith("/_oci/"+repo+":"+url.PathEscape(target), "msg", fmt.Sprintf("Tagged %s", target))

	case "delete-tag":
		if !p.Can(repo, auth.ActionDelete) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		tag := strings.TrimSpace(r.FormValue("tag"))
		if tag == "_index" || tag == "_refs" {
			http.Error(w, "cannot delete reserved internal tag", http.StatusBadRequest)
			return
		}
		if tag == "" {
			redirectWith(tagsURL, "err", "tag name is required")
			return
		}
		if err := h.scopedReg.DeleteTag(r.Context(), repo, tag); err != nil {
			redirectWith(tagsURL, "err", "failed to delete tag: "+err.Error())
			return
		}
		redirectWith(tagsURL, "msg", fmt.Sprintf("Deleted tag %s", tag))

	case "delete-manifest":
		if !p.Can(repo, auth.ActionDelete) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		dig := oci.Digest(strings.TrimSpace(r.FormValue("digest")))
		if dig == "" {
			redirectWith(tagsURL, "err", "manifest digest is required")
			return
		}
		if err := h.scopedReg.DeleteManifest(r.Context(), repo, dig); err != nil {
			redirectWith(tagsURL, "err", "failed to delete manifest: "+err.Error())
			return
		}
		redirectWith(tagsURL, "msg", fmt.Sprintf("Deleted manifest %s", shortDigest(dig)))

	case "delete-repo":
		if !p.Can(repo, auth.ActionDelete) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		settingsURL := safeNextURL(r.FormValue("settings_url"))
		if settingsURL == "/" {
			settingsURL = "/_oci/" + repo + "/-/settings"
		}
		if isMirrored {
			redirectWith(settingsURL, "err", "cannot delete a mirrored repository (remove it from mirrors.oci first)")
			return
		}
		confirm := strings.TrimSpace(r.FormValue("confirm"))
		okConfirm, canonDisplay := confirmMatchesRepo(confirm, repo)
		if !okConfirm {
			redirectWith(settingsURL, "err", fmt.Sprintf("Confirmation must match %q", canonDisplay))
			return
		}
		if err := storage.DeleteRepository(r.Context(), h.scopedReg, repo); err != nil {
			redirectWith(settingsURL, "err", "failed to delete repository: "+err.Error())
			return
		}
		cleanupCtx := context.WithoutCancel(r.Context())
		if h.opts.Labels != nil {
			_ = h.opts.Labels.DeleteRepoLabelsContext(cleanupCtx, repo)
		}
		if h.opts.PullRequests != nil {
			_ = h.opts.PullRequests.DeleteRepoPullRequests(cleanupCtx, repo)
		}
		if h.opts.CIStore != nil {
			_ = h.opts.CIStore.DeleteRepoCIRuns(cleanupCtx, repo)
		}
		next := safeNextURL(r.FormValue("next"))
		if isCached {
			redirectWith(next, "msg", fmt.Sprintf("Purged cached repository %s", canonDisplay))
			return
		}
		redirectWith(next, "msg", fmt.Sprintf("Deleted %s", canonDisplay))

	case "labels":
		if h.opts.Labels == nil || !p.FullAccess {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if storage.IsInternalRepo(repo) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next := safeNextURL(r.FormValue("next"))
		if next == "/" {
			next = tagsURL
		}
		op := strings.TrimSpace(r.FormValue("op"))
		switch op {
		case "toggle-public":
			cur := h.opts.Labels.LookupLabelsContext(r.Context(), repo)
			if cur[storage.LabelVisibility] == "public" {
				if err := h.opts.Labels.DeleteLabelContext(r.Context(), repo, storage.LabelVisibility); err != nil {
					redirectWith(next, "err", "failed to update visibility: "+err.Error())
					return
				}
				redirectWith(next, "msg", "Repository set to private")
			} else {
				if err := h.opts.Labels.SetLabelContext(r.Context(), repo, storage.LabelVisibility, "public"); err != nil {
					redirectWith(next, "err", "failed to update visibility: "+err.Error())
					return
				}
				redirectWith(next, "msg", "Repository set to public (visibility=public)")
			}
		case "set":
			key := strings.ToLower(strings.TrimSpace(r.FormValue("key")))
			val := strings.TrimSpace(r.FormValue("value"))
			if storage.IsSystemLabelKey(key) {
				redirectWith(next, "err", fmt.Sprintf("label key %q is reserved", key))
				return
			}
			if err := h.opts.Labels.SetLabelContext(r.Context(), repo, key, val); err != nil {
				redirectWith(next, "err", err.Error())
				return
			}
			redirectWith(next, "msg", fmt.Sprintf("Set label %s=%s", key, val))
		case "delete":
			key := strings.ToLower(strings.TrimSpace(r.FormValue("key")))
			if storage.IsSystemLabelKey(key) {
				redirectWith(next, "err", fmt.Sprintf("label key %q is reserved", key))
				return
			}
			if err := h.opts.Labels.DeleteLabelContext(r.Context(), repo, key); err != nil {
				redirectWith(next, "err", err.Error())
				return
			}
			redirectWith(next, "msg", fmt.Sprintf("Removed label %s", key))
		default:
			redirectWith(next, "err", "unknown label action")
		}

	default:
		http.NotFound(w, r)
	}
}

func isValidOCITagName(tag string) bool {
	if len(tag) == 0 || len(tag) > 128 {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		isWord := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
		if i == 0 {
			if !isWord {
				return false
			}
			continue
		}
		if !isWord && c != '.' && c != '-' {
			return false
		}
	}
	return true
}
