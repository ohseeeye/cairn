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

var keysTmpl = mustParsePage("keys", keysContentHTML)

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

const keysContentHTML = `
<div style="margin-bottom:18px;">
  <h1 style="margin:0 0 6px;font-size:1.45rem;">SSH &amp; GPG Keys</h1>
  <p style="margin:0;color:var(--muted);font-size:0.92rem;">
    SSH keys authenticate <code class="mono">git clone</code> / <code class="mono">git push</code> over SSH and verify <code class="mono">SSHSIG</code> commit &amp; tag signatures.
    GPG keys verify OpenPGP commit &amp; tag signatures.
    {{if .Owner}}Managing keys for <code class="mono">{{.Owner}}</code>.{{end}}
  </p>
</div>

{{if .FlashMsg}}
  <div class="card" style="margin-bottom:16px;padding:12px 16px;border-color:var(--accent);background:var(--accent-soft);font-size:0.9rem;">{{.FlashMsg}}</div>
{{end}}
{{if .FlashErr}}
  <div class="alert">{{.FlashErr}}</div>
{{end}}

{{if and (not .OpenMode) (not .Owner)}}
  <div class="card empty">
    <h2>User account required</h2>
    <p>SSH and GPG keys belong to user accounts (Basic or reverse-proxy login), not machine API tokens.</p>
  </div>
{{else}}
  <div class="card" style="margin-bottom:20px;">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:14px;">
      <h2 style="margin:0;font-size:1.1rem;">SSH Keys ({{len .SSHKeys}})</h2>
      {{if .SSHListen}}
        <span class="badge badge-pub mono">SSH enabled{{if .SSHExternalURL}} &middot; {{.SSHExternalURL}}{{else}} &middot; {{.SSHListen}}{{end}}</span>
      {{else}}
        <span class="badge badge-tag">SSH listener disabled (signing verification still active)</span>
      {{end}}
    </div>

    {{if .SSHKeys}}
      <div style="overflow-x:auto;margin-bottom:18px;">
        <table>
          <thead>
            <tr>
              <th>Name</th>
              {{if .OpenMode}}<th>Owner</th>{{end}}
              <th>Fingerprint</th>
              <th>Added</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {{range .SSHKeys}}
              <tr>
                <td style="font-weight:600;">{{.Name}}</td>
                {{if $.OpenMode}}<td class="mono">{{.Username}}</td>{{end}}
                <td class="mono" style="font-size:0.8rem;color:var(--muted);">{{.Fingerprint}}</td>
                <td class="mono" style="font-size:0.8rem;color:var(--muted);white-space:nowrap;">{{.CreatedAt}}</td>
                <td style="text-align:right;">
                  {{if $.CanManage}}
                    <form method="POST" action="/keys/delete" style="display:inline;margin:0;" onsubmit="return confirm('Delete SSH key {{.Name}}?')">
                      <input type="hidden" name="id" value="{{.ID}}">
                      <button type="submit" class="btn" style="padding:4px 9px;font-size:0.78rem;color:var(--danger);">Delete</button>
                    </form>
                  {{end}}
                </td>
              </tr>
            {{end}}
          </tbody>
        </table>
      </div>
    {{else}}
      <p style="color:var(--muted);font-size:0.9rem;margin:0 0 16px;">No SSH keys registered yet.</p>
    {{end}}

    {{if .CanManage}}
      <form method="POST" action="/keys/add" style="border-top:1px solid var(--border);padding-top:16px;">
        <input type="hidden" name="kind" value="ssh">
        <div style="display:flex;gap:12px;flex-wrap:wrap;">
          <div class="field" style="flex:1;min-width:200px;">
            <label for="ssh-name">Title</label>
            <input id="ssh-name" name="name" type="text" placeholder="Framework laptop (optional — uses key comment)">
          </div>
          {{if .OpenMode}}
            <div class="field" style="width:200px;">
              <label for="ssh-owner">Username</label>
              <input id="ssh-owner" name="username" type="text" placeholder="local" value="local">
            </div>
          {{end}}
        </div>
        <div class="field">
          <label for="ssh-key">Public key (<code class="mono">~/.ssh/id_ed25519.pub</code>)</label>
          <textarea id="ssh-key" name="public_key" rows="3" placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... you@host" required style="width:100%;padding:9px 11px;border-radius:8px;border:1px solid var(--border);background:var(--bg);color:var(--text);font-family:ui-monospace,monospace;font-size:0.84rem;"></textarea>
        </div>
        <button type="submit" class="btn btn-primary">Add SSH Key</button>
      </form>
    {{end}}
  </div>

  <div class="card">
    <h2 style="margin:0 0 14px;font-size:1.1rem;">GPG Keys ({{len .GPGKeys}})</h2>

    {{if .GPGKeys}}
      <div style="overflow-x:auto;margin-bottom:18px;">
        <table>
          <thead>
            <tr>
              <th>Name</th>
              {{if .OpenMode}}<th>Owner</th>{{end}}
              <th>Key ID / Fingerprint</th>
              <th>Added</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {{range .GPGKeys}}
              <tr>
                <td style="font-weight:600;">{{.Name}}</td>
                {{if $.OpenMode}}<td class="mono">{{.Username}}</td>{{end}}
                <td class="mono" style="font-size:0.8rem;color:var(--muted);" title="{{.Fingerprint}}">{{.ShortFP}}</td>
                <td class="mono" style="font-size:0.8rem;color:var(--muted);white-space:nowrap;">{{.CreatedAt}}</td>
                <td style="text-align:right;">
                  {{if $.CanManage}}
                    <form method="POST" action="/keys/delete" style="display:inline;margin:0;" onsubmit="return confirm('Delete GPG key {{.Name}}?')">
                      <input type="hidden" name="id" value="{{.ID}}">
                      <button type="submit" class="btn" style="padding:4px 9px;font-size:0.78rem;color:var(--danger);">Delete</button>
                    </form>
                  {{end}}
                </td>
              </tr>
            {{end}}
          </tbody>
        </table>
      </div>
    {{else}}
      <p style="color:var(--muted);font-size:0.9rem;margin:0 0 16px;">No GPG keys registered yet.</p>
    {{end}}

    {{if .CanManage}}
      <form method="POST" action="/keys/add" style="border-top:1px solid var(--border);padding-top:16px;">
        <input type="hidden" name="kind" value="gpg">
        <div style="display:flex;gap:12px;flex-wrap:wrap;">
          <div class="field" style="flex:1;min-width:200px;">
            <label for="gpg-name">Title</label>
            <input id="gpg-name" name="name" type="text" placeholder="Optional — defaults to PGP identity">
          </div>
          {{if .OpenMode}}
            <div class="field" style="width:200px;">
              <label for="gpg-owner">Username</label>
              <input id="gpg-owner" name="username" type="text" placeholder="local" value="local">
            </div>
          {{end}}
        </div>
        <div class="field">
          <label for="gpg-key">ASCII-armored public key (<code class="mono">gpg --armor --export</code>)</label>
          <textarea id="gpg-key" name="public_key" rows="5" placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----" required style="width:100%;padding:9px 11px;border-radius:8px;border:1px solid var(--border);background:var(--bg);color:var(--text);font-family:ui-monospace,monospace;font-size:0.82rem;"></textarea>
        </div>
        <button type="submit" class="btn btn-primary">Add GPG Key</button>
      </form>
    {{end}}
  </div>
{{end}}
`
