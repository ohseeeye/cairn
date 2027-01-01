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

type profilePermRow struct {
	Match   string
	Labels  string
	Actions string
}

type profilePageData struct {
	basePageData
	AccountName    string
	AuthSource     string
	FullAccess     bool
	Permissions    []profilePermRow
	Owner          string
	OpenMode       bool
	HasKeyStore    bool
	SSHKeys        []keyRow
	GPGKeys        []keyRow
	SSHListen      string
	SSHExternalURL string
	CanManageKeys  bool
	FlashMsg       string
	FlashErr       string
}

func (h *handler) handleProfile(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	if h.opts.Auth != nil && p.Anonymous {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			http.Redirect(w, r, "/_login?next="+url.QueryEscape("/profile"), http.StatusSeeOther)
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	switch r.URL.Path {
	case "/profile":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.renderProfilePage(w, r, p)
	case "/profile/keys/add":
		if h.opts.UserKeys == nil {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.csrf.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.handleAddKey(w, r, p)
		})).ServeHTTP(w, r)
	case "/profile/keys/delete":
		if h.opts.UserKeys == nil {
			http.NotFound(w, r)
			return
		}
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
	return p.KeyOwner(), false
}

func (h *handler) renderProfilePage(w http.ResponseWriter, r *http.Request, p auth.Principal) {
	owner, openMode := h.keyOwnerForPrincipal(p)
	hasKeyStore := h.opts.UserKeys != nil
	canManageKeys := hasKeyStore && h.opts.AllowManage && (openMode || owner != "")

	var sshRows, gpgRows []keyRow
	if hasKeyStore && (openMode || owner != "") {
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

	accountName := p.DisplayName()
	authSource := "Open mode (no auth configured)"
	if h.opts.Auth != nil {
		switch {
		case p.ViaProxy:
			authSource = "Trusted reverse proxy"
		case p.TokenName != "":
			authSource = "API token"
		default:
			authSource = "Password login"
		}
	} else if accountName == "" {
		accountName = "local"
	}

	var permRows []profilePermRow
	for _, perm := range p.Permissions {
		acts := make([]string, len(perm.Actions))
		for i, a := range perm.Actions {
			acts[i] = string(a)
		}
		var lbls []string
		for k, v := range perm.Labels {
			lbls = append(lbls, k+"="+v)
		}
		matchStr := strings.Join(perm.Match, ", ")
		if matchStr == "" {
			matchStr = "*"
		}
		permRows = append(permRows, profilePermRow{
			Match:   matchStr,
			Labels:  strings.Join(lbls, ", "),
			Actions: strings.Join(acts, ", "),
		})
	}

	data := profilePageData{
		basePageData:   h.baseData(r, p, "Profile", "profile"),
		AccountName:    accountName,
		AuthSource:     authSource,
		FullAccess:     h.opts.Auth == nil || p.FullAccess,
		Permissions:    permRows,
		Owner:          owner,
		OpenMode:       openMode,
		HasKeyStore:    hasKeyStore,
		SSHKeys:        sshRows,
		GPGKeys:        gpgRows,
		SSHListen:      h.opts.SSHListen,
		SSHExternalURL: h.opts.SSHExternalURL,
		CanManageKeys:  canManageKeys,
		FlashMsg:       r.URL.Query().Get("msg"),
		FlashErr:       r.URL.Query().Get("err"),
	}
	renderTemplate(w, r, profileTmpl, data)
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
		redirectWithFlash(w, r, "/profile", "err", "SSH and GPG keys can only be added by user accounts (not API tokens)")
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
		redirectWithFlash(w, r, "/profile", "err", "unknown key kind")
		return
	}
	if err != nil {
		if errors.Is(err, storage.ErrDuplicateUserKey) {
			redirectWithFlash(w, r, "/profile", "err", "That key is already registered")
			return
		}
		redirectWithFlash(w, r, "/profile", "err", err.Error())
		return
	}
	redirectWithFlash(w, r, "/profile", "msg", fmt.Sprintf("Added %s key %q", strings.ToUpper(added.Kind), added.Name))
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
		redirectWithFlash(w, r, "/profile", "err", "key id is required")
		return
	}
	if err := h.opts.UserKeys.DeleteKey(r.Context(), owner, id); err != nil {
		redirectWithFlash(w, r, "/profile", "err", err.Error())
		return
	}
	redirectWithFlash(w, r, "/profile", "msg", "Removed key")
}
