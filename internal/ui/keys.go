package ui

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/ohseeeye/cairn/internal/auth"
	"github.com/ohseeeye/cairn/internal/storage"
)

type keyRow struct {
	ID          string
	Name        string
	Username    string
	Fingerprint string
	ShortFP     string
	CreatedAt   string
}

type keysPageData struct {
	basePageData
	Owner          string
	OpenMode       bool
	SSHKeys        []keyRow
	GPGKeys        []keyRow
	SSHListen      string
	SSHExternalURL string
	CanManage      bool
	FlashMsg       string
	FlashErr       string
}

func (h *handler) handleKeys(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	if h.opts.UserKeys == nil {
		http.NotFound(w, r)
		return
	}
	if h.opts.Auth != nil && p.Anonymous {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			http.Redirect(w, r, "/_login?next="+url.QueryEscape("/keys"), http.StatusSeeOther)
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	switch r.URL.Path {
	case "/keys":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.renderKeysPage(w, r, p)
	case "/keys/add":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.csrf.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.handleAddKey(w, r, p)
		})).ServeHTTP(w, r)
	case "/keys/delete":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.csrf.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.handleDeleteKey(w, r, p)
		})).ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (h *handler) keyOwnerForPrincipal(p auth.Principal) (owner string, openMode bool) {
	if h.opts.Auth == nil {
		return "", true
	}
	return p.Username, false
}

func (h *handler) renderKeysPage(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	owner, openMode := h.keyOwnerForPrincipal(p)
	canManage := h.opts.AllowManage && (openMode || owner != "")

	var sshRows, gpgRows []keyRow
	if openMode || owner != "" {
		keys, err := h.opts.UserKeys.ListKeys(r.Context(), owner)
		if err != nil {
			http.Error(w, "failed to load keys", http.StatusInternalServerError)
			return
		}
		for _, k := range keys {
			row := keyRow{
				ID:          k.ID,
				Name:        k.Name,
				Username:    k.Username,
				Fingerprint: k.Fingerprint,
				ShortFP:     k.Fingerprint,
				CreatedAt:   k.CreatedAt.UTC().Format("2006-01-02"),
			}
			if k.Kind == storage.UserKeyKindGPG && len(k.Fingerprint) > 16 {
				row.ShortFP = k.Fingerprint[len(k.Fingerprint)-16:]
			}
			switch k.Kind {
			case storage.UserKeyKindSSH:
				sshRows = append(sshRows, row)
			case storage.UserKeyKindGPG:
				gpgRows = append(gpgRows, row)
			}
		}
	}

	data := keysPageData{
		basePageData:   h.baseData(r, p, "SSH & GPG Keys", "keys"),
		Owner:          owner,
		OpenMode:       openMode,
		SSHKeys:        sshRows,
		GPGKeys:        gpgRows,
		SSHListen:      h.opts.SSHListen,
		SSHExternalURL: h.opts.SSHExternalURL,
		CanManage:      canManage,
		FlashMsg:       r.URL.Query().Get("msg"),
		FlashErr:       r.URL.Query().Get("err"),
	}
	renderTemplate(w, r, keysTmpl, data)
}

func (h *handler) handleAddKey(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	if !h.opts.AllowManage {
		http.Error(w, "management actions are disabled", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUIFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form submission", http.StatusBadRequest)
		return
	}
	owner, openMode := h.keyOwnerForPrincipal(p)
	if openMode {
		owner = strings.TrimSpace(r.FormValue("username"))
		if owner == "" {
			owner = "local"
		}
	}
	if owner == "" {
		redirectWithFlash(w, r, "/keys", "err", "SSH and GPG keys can only be added by user accounts (not API tokens)")
		return
	}

	kind := strings.TrimSpace(r.FormValue("kind"))
	name := strings.TrimSpace(r.FormValue("name"))
	pubKey := r.FormValue("public_key")

	var (
		added storage.UserKey
		err   error
	)
	switch kind {
	case storage.UserKeyKindSSH:
		added, err = h.opts.UserKeys.AddSSHKey(r.Context(), owner, name, pubKey)
	case storage.UserKeyKindGPG:
		added, err = h.opts.UserKeys.AddGPGKey(r.Context(), owner, name, pubKey)
	default:
		redirectWithFlash(w, r, "/keys", "err", "unknown key kind")
		return
	}
	if err != nil {
		if errors.Is(err, storage.ErrDuplicateUserKey) {
			redirectWithFlash(w, r, "/keys", "err", "That key is already registered")
			return
		}
		redirectWithFlash(w, r, "/keys", "err", err.Error())
		return
	}
	redirectWithFlash(w, r, "/keys", "msg", fmt.Sprintf("Added %s key %q", strings.ToUpper(added.Kind), added.Name))
}

func (h *handler) handleDeleteKey(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	if !h.opts.AllowManage {
		http.Error(w, "management actions are disabled", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUIFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form submission", http.StatusBadRequest)
		return
	}
	owner, openMode := h.keyOwnerForPrincipal(p)
	if !openMode && owner == "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	if id == "" {
		redirectWithFlash(w, r, "/keys", "err", "key id is required")
		return
	}
	if err := h.opts.UserKeys.DeleteKey(r.Context(), owner, id); err != nil {
		redirectWithFlash(w, r, "/keys", "err", err.Error())
		return
	}
	redirectWithFlash(w, r, "/keys", "msg", "Removed key")
}
