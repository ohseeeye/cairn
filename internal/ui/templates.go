package ui

import (
	"bytes"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"github.com/ohseeeye/cairn/internal/mirror"
	"github.com/ohseeeye/cairn/internal/storage"
)

type basePageData struct {
	Title       string
	ActiveNav   string
	AuthEnabled bool
	SignedIn    bool
	CanSignOut  bool
	ShowKeysNav bool
	Principal   string
	BaseURL     string
	ChromaCSS   template.CSS
	HasMermaid  bool
	HasDiffs    bool
}

type loginPageData struct {
	basePageData
	Next      string
	Username  string
	Error     string
	HasUsers  bool
	HasTokens bool
	HasProxy  bool
}

type catalogPageData struct {
	basePageData
	Query          string
	SelectedType   string
	SelectedOrigin string
	SelectedSort   string
	LabelFilter    string
	ClearLabelURL  string
	ClearQueryURL  string
	OriginTabs     []filterTab
	SortTabs       []filterTab
	HasCached      bool
	Tabs           []filterTab
	Items          []catalogItem
	TotalCount     int
	FilteredCount  int
	Page           int
	TotalPages     int
	ShowingStart   int
	ShowingEnd     int
	PrevPageURL    string
	NextPageURL    string
	CanCreateGit   bool
	CanCreateRepo  bool
	NewRepoURL     string
	FlashMsg       string
	FlashErr       string
}

type statusPageData struct {
	basePageData
	Status       StatusInfo
	GC           storage.GCStatus
	GCBytesFreed string
	Mirrors      []mirror.TargetStatus
}

var (
	tmplFuncs = template.FuncMap{
		"join": strings.Join,
	}
	catalogTmpl       = mustParsePage("catalog", catalogContentHTML)
	packageDetailTmpl = mustParsePage("package_detail", packageDetailContentHTML)
	pkgFilesTmpl      = mustParsePage("pkg_files", pkgFilesContentHTML)
	statusTmpl        = mustParsePage("status", statusContentHTML)
	loginTmpl         = mustParsePage("login", loginContentHTML)
)

func mustParsePage(name, content string) *template.Template {
	t := template.Must(template.New("layout").Funcs(tmplFuncs).Parse(layoutHTML))
	return template.Must(t.New("content").Parse(content))
}

func renderTemplate(w http.ResponseWriter, r *http.Request, tmpl *template.Template, data any) {
	renderTemplateStatus(w, r, http.StatusOK, tmpl, data)
}

func renderTemplateStatus(w http.ResponseWriter, r *http.Request, status int, tmpl *template.Template, data any) {
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "layout", data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'; object-src 'none'; base-uri 'self'")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(buf.Bytes())
}

const layoutHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Title}} · Cairn</title>
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f8fafc;
      --surface: #ffffff;
      --surface-2: #f1f5f9;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #64748b;
      --accent: #0284c7;
      --accent-soft: rgba(14, 165, 233, 0.12);
      --gold: #d97706;
      --danger: #dc2626;
      --code-bg: #0f172a;
      --code-text: #e2e8f0;
      --radius: 10px;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0b1120;
        --surface: #111827;
        --surface-2: #1e293b;
        --border: #1f2937;
        --text: #f1f5f9;
        --muted: #94a3b8;
        --accent: #38bdf8;
        --accent-soft: rgba(56, 189, 248, 0.15);
        --gold: #fbbf24;
        --danger: #f87171;
        --code-bg: #020617;
        --code-text: #e2e8f0;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .topbar {
      position: sticky; top: 0; z-index: 10;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
    }
    .topbar-inner {
      max-width: 1120px; margin: 0 auto; padding: 0 20px;
      min-height: 58px; display: flex; align-items: center; gap: 16px;
    }
    .brand {
      display: flex; align-items: center; gap: 10px; flex: 0 0 auto;
      font-weight: 700; font-size: 1.08rem; color: var(--text); letter-spacing: -0.01em;
    }
    .brand:hover { text-decoration: none; }
    .brand img { width: 28px; height: 28px; }
    .nav {
      display: flex; align-items: center; gap: 4px;
      min-width: 0; overflow-x: auto; -webkit-overflow-scrolling: touch; scrollbar-width: none;
    }
    .nav::-webkit-scrollbar { display: none; }
    .nav a {
      color: var(--muted); padding: 6px 12px; border-radius: 7px; font-size: 0.9rem; font-weight: 500;
      white-space: nowrap; flex: 0 0 auto;
    }
    .nav a:hover { color: var(--text); background: var(--surface-2); text-decoration: none; }
    .nav a.active { color: var(--accent); background: var(--accent-soft); }
    .auth-box {
      display: flex; align-items: center; gap: 8px; font-size: 0.85rem;
      margin-left: auto; min-width: 0; flex: 0 1 auto;
    }
    .user-pill {
      padding: 4px 10px; border-radius: 999px; background: var(--surface-2);
      border: 1px solid var(--border); color: var(--text); font-family: ui-monospace, monospace; font-size: 0.8rem;
      max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    }
    @media (max-width: 720px) {
      .topbar-inner { padding: 10px 16px; gap: 8px 12px; flex-wrap: wrap; }
      .nav { order: 3; flex: 1 0 100%; border-top: 1px solid var(--border); padding-top: 6px; margin-top: 2px; }
      .nav a { padding: 5px 10px; font-size: 0.86rem; }
      .user-pill { max-width: 170px; font-size: 0.76rem; }
      .cd-toolbar { position: static; }
    }
    .btn {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 7px 13px; border-radius: 8px; border: 1px solid var(--border);
      background: var(--surface); color: var(--text); font-size: 0.86rem; font-weight: 500;
      cursor: pointer; text-decoration: none;
    }
    .btn:hover { background: var(--surface-2); text-decoration: none; }
    .btn-primary { background: var(--accent); border-color: var(--accent); color: #ffffff; }
    .btn-primary:hover { filter: brightness(1.06); background: var(--accent); }
    main { max-width: 1120px; margin: 0 auto; padding: 28px 20px 56px; }
    main.wide { max-width: 1520px; }
    .card {
      background: var(--surface); border: 1px solid var(--border);
      border-radius: var(--radius); padding: 20px;
    }
    .search-bar { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
    .search-bar input {
      flex: 1 1 220px; min-width: 0; padding: 9px 14px; border-radius: 8px; border: 1px solid var(--border);
      background: var(--surface); color: var(--text); font-size: 0.94rem;
    }
    .search-bar input:focus { outline: 2px solid var(--accent); border-color: transparent; }
    .catalog-toolbar {
      display: flex; align-items: center; justify-content: space-between;
      gap: 10px; flex-wrap: wrap; margin-bottom: 14px;
    }
    .catalog-toolbar-group {
      display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
    }
    .tabs { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 20px; }
    .tab-pill {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 6px 12px; border-radius: 999px; border: 1px solid var(--border);
      background: var(--surface); color: var(--muted); font-size: 0.84rem; font-weight: 500;
    }
    .tab-pill:hover { color: var(--text); border-color: var(--accent); text-decoration: none; }
    .tab-pill.active { background: var(--accent-soft); border-color: var(--accent); color: var(--accent); }
    .tab-count {
      font-size: 0.75rem; padding: 1px 6px; border-radius: 999px; background: var(--surface-2); color: var(--muted);
    }
    .badge {
      display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 0.74rem;
      font-weight: 600; letter-spacing: 0.02em; text-transform: uppercase;
    }
    .badge-oci   { background: rgba(100,116,139,0.16); color: var(--text); }
    .badge-git   { background: rgba(234,88,12,0.16);   color: #ea580c; }
    .badge-go    { background: rgba(0,173,216,0.16);   color: #0284c7; }
    .badge-npm   { background: rgba(203,56,55,0.16);   color: #dc2626; }
    .badge-pypi  { background: rgba(55,118,171,0.18);  color: #2563eb; }
    .badge-cargo { background: rgba(217,119,6,0.18);   color: #d97706; }
    .badge-nuget    { background: rgba(99,102,241,0.18);  color: #4f46e5; }
    .badge-composer { background: rgba(139,92,246,0.18);  color: #7c3aed; }
    .badge-maven    { background: rgba(13,148,136,0.16);  color: #0f766e; }
    .badge-rubygems { background: rgba(190,24,93,0.16);   color: #be185d; }
    .badge-generic  { background: rgba(5,150,105,0.16);   color: #047857; }
    .badge-apt      { background: rgba(190,18,60,0.16);   color: #be123c; }
    .badge-tag   { background: var(--surface-2); color: var(--muted); text-transform: none; font-family: ui-monospace, monospace; }
    .badge-warn  { background: rgba(220,38,38,0.16); color: var(--danger); text-transform: none; }
    .badge-pub    { background: rgba(22,163,74,0.16); color: #15803d; text-transform: none; }
    .badge-cache  { background: rgba(14,165,233,0.14); color: var(--accent); text-transform: none; font-family: ui-monospace, monospace; }
    .badge-mirror { background: rgba(124,58,237,0.14); color: #6d28d9; text-transform: none; font-family: ui-monospace, monospace; }
    @media (prefers-color-scheme: dark) {
      .badge-pub    { color: #4ade80; }
      .badge-mirror { color: #c4b5fd; }
      .badge-git   { color: #fb923c; }
      .badge-go    { color: #38bdf8; }
      .badge-npm   { color: #f87171; }
      .badge-pypi  { color: #60a5fa; }
      .badge-cargo { color: #fbbf24; }
      .badge-nuget    { color: #818cf8; }
      .badge-composer { color: #a78bfa; }
      .badge-maven    { color: #2dd4bf; }
      .badge-rubygems { color: #f472b6; }
      .badge-generic  { color: #34d399; }
      .badge-apt      { color: #fb7185; }
    }
    .repo-list { display: flex; flex-direction: column; gap: 10px; }
    .repo-row {
      display: flex; align-items: center; justify-content: space-between; gap: 12px 16px; flex-wrap: wrap;
      padding: 15px 18px; background: var(--surface); border: 1px solid var(--border);
      border-radius: var(--radius); transition: border-color 0.12s ease;
    }
    .repo-row:hover { border-color: var(--accent); }
    .repo-main { min-width: 0; flex: 1; }
    .repo-title { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .repo-name { font-weight: 600; font-size: 1rem; color: var(--text); word-break: break-word; }
    .repo-desc { margin: 4px 0 0; color: var(--muted); font-size: 0.88rem; }
    .repo-meta {
      display: flex; align-items: center; gap: 12px; color: var(--muted);
      font-size: 0.82rem; white-space: nowrap;
    }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    .detail-header {
      display: flex; align-items: flex-start; justify-content: space-between; gap: 16px;
      flex-wrap: wrap; margin-bottom: 22px;
    }
    .detail-header h1 { margin: 6px 0 4px; font-size: 1.55rem; letter-spacing: -0.02em; }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; margin-bottom: 22px; }
    .snippet-box { position: relative; }
    .snippet-label { font-size: 0.78rem; font-weight: 600; color: var(--muted); margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.04em; }
    pre.code {
      margin: 0; padding: 12px 64px 12px 14px; border-radius: 8px;
      background: var(--code-bg); color: var(--code-text);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.83rem; overflow-x: auto; white-space: pre-wrap; word-break: break-all;
    }
    .copy-btn {
      position: absolute; top: 30px; right: 8px; padding: 4px 9px; font-size: 0.75rem;
      border-radius: 6px; border: 1px solid rgba(255,255,255,0.18);
      background: rgba(255,255,255,0.08); color: #e2e8f0; cursor: pointer;
    }
    .copy-btn:hover { background: rgba(255,255,255,0.18); }
    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; font-weight: 600; }
    tr:last-child td { border-bottom: none; }
    .empty {
      text-align: center; padding: 42px 24px; color: var(--muted);
    }
    .empty h2 { color: var(--text); margin: 0 0 8px; font-size: 1.15rem; }
    .login-card { max-width: 400px; margin: 48px auto; }
    .field { display: flex; flex-direction: column; gap: 6px; margin-bottom: 14px; }
    .field label { font-size: 0.85rem; font-weight: 500; }
    .field input {
      padding: 9px 12px; border-radius: 8px; border: 1px solid var(--border);
      background: var(--bg); color: var(--text); font-size: 0.92rem;
    }
    .alert {
      padding: 10px 12px; border-radius: 8px; margin-bottom: 14px;
      background: rgba(220,38,38,0.12); color: var(--danger); font-size: 0.88rem;
    }
    .kv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 20px; }
    .kv { padding: 14px; border-radius: 8px; background: var(--surface-2); }
    .kv-k { font-size: 0.75rem; text-transform: uppercase; color: var(--muted); letter-spacing: 0.04em; }
    .kv-v { font-size: 1.05rem; font-weight: 600; margin-top: 2px; }
    .readme { white-space: pre-wrap; font-family: inherit; margin: 0; font-size: 0.9rem; color: var(--text); }

    /* Git code browser & Markdown */
    .git-tabbar {
      display: flex; align-items: center; gap: 2px;
      flex-wrap: nowrap; overflow-x: auto; -webkit-overflow-scrolling: touch;
      scrollbar-width: none; border-bottom: 1px solid var(--border);
      margin-bottom: 18px;
    }
    .git-tabbar::-webkit-scrollbar { display: none; }
    .git-tab {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 9px 12px; margin-bottom: -1px;
      border-bottom: 2px solid transparent;
      color: var(--muted); font-size: 0.88rem; font-weight: 500;
      white-space: nowrap; flex: 0 0 auto; text-decoration: none;
    }
    .git-tab:hover { color: var(--text); border-bottom-color: var(--border); text-decoration: none; }
    .git-tab.active { color: var(--text); font-weight: 600; border-bottom-color: var(--accent); }
    .git-code-bar {
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      flex-wrap: wrap; margin-bottom: 14px; max-width: 100%;
    }
    .ref-select {
      padding: 6px 10px; border-radius: 8px; border: 1px solid var(--border);
      background: var(--surface); color: var(--text); font-family: ui-monospace, monospace; font-size: 0.82rem;
      max-width: 100%;
    }
    .clone-menu { position: relative; }
    .clone-menu > summary { list-style: none; user-select: none; }
    .clone-menu > summary::-webkit-details-marker { display: none; }
    .clone-popover {
      position: absolute; right: 0; top: calc(100% + 6px);
      width: min(390px, calc(100vw - 40px)); z-index: 25;
      padding: 14px; box-shadow: 0 12px 28px rgba(0, 0, 0, 0.22);
    }
    .clone-popover-label {
      font-size: 0.74rem; font-weight: 600; text-transform: uppercase;
      letter-spacing: 0.04em; color: var(--muted); margin-bottom: 6px;
    }
    .clone-pill {
      display: flex; align-items: center; gap: 8px;
      padding: 4px 5px 4px 10px; border-radius: 8px;
      border: 1px solid var(--border); background: var(--bg); font-size: 0.8rem;
      max-width: 100%; min-width: 0; overflow: hidden;
    }
    .clone-pill code {
      flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    }
    .clone-pill .btn { flex: 0 0 auto; white-space: nowrap; }
    .collapsible-card > summary {
      cursor: pointer; list-style: none; border-bottom: 0; user-select: none;
    }
    .collapsible-card > summary::-webkit-details-marker { display: none; }
    .collapsible-card[open] > summary { border-bottom: 1px solid var(--border); }
    .collapsible-caret {
      display: inline-block; width: 1em; color: var(--muted); transition: transform 0.12s ease;
    }
    .collapsible-card[open] .collapsible-caret { transform: rotate(90deg); }
    .ci-checks-list {
      display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px;
    }
    .ci-check-pill {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 4px 10px; border-radius: 8px;
      border: 1px solid var(--border); background: var(--surface-2);
      color: var(--text); font-size: 0.8rem; text-decoration: none;
    }
    .ci-check-pill:hover { border-color: var(--accent); text-decoration: none; }
    .ci-check-icon { font-weight: 700; font-size: 0.82rem; }
    .ci-check-passed .ci-check-icon { color: #16a34a; }
    .ci-check-failed .ci-check-icon { color: var(--danger); }
    .ci-check-running .ci-check-icon, .ci-check-queued .ci-check-icon { color: var(--accent); }
    .ci-check-skipped .ci-check-icon, .ci-check-canceled .ci-check-icon { color: var(--muted); }
    .breadcrumbs {
      display: flex; align-items: center; gap: 6px; flex-wrap: wrap;
      margin-bottom: 12px; font-size: 0.88rem; color: var(--muted);
    }
    .commit-bar {
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      padding: 10px 14px; margin-bottom: 12px;
      background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius);
      font-size: 0.86rem;
    }
    .tree-table td { padding: 8px 14px; }
    .tree-icon { opacity: 0.8; margin-right: 4px; }
    .blob-header {
      display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
      padding: 10px 14px; background: var(--surface-2); border-bottom: 1px solid var(--border);
    }
    .code-wrap { overflow-x: auto; font-size: 13px; line-height: 1.5; }
    .code-wrap .chroma { margin: 0; padding: 8px 0; background: var(--surface) !important; }
    .code-wrap .chroma table { width: 100%; border-collapse: collapse; }
    .code-wrap .chroma td { border: 0; padding: 0; vertical-align: top; }
    .code-wrap .chroma .lntd:first-child {
      width: 1%; min-width: 48px; text-align: right; user-select: none;
      border-right: 1px solid var(--border); background: var(--surface-2);
    }
    .code-wrap .chroma pre { margin: 0; padding: 0 12px; background: transparent !important; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; line-height: 1.5; }
    .code-wrap .chroma .ln, .code-wrap .chroma .lnt { color: var(--muted); }
    .code-wrap .chroma .lnt a, .code-wrap .chroma .ln a { color: var(--muted); text-decoration: none; }
    .code-table, .diff-table {
      width: 100%; border-collapse: collapse;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; line-height: 1.5;
    }
    .code-table td, .diff-table td { border: 0; padding: 0 12px; vertical-align: top; }
    .code-table .ln {
      width: 1%; min-width: 48px; text-align: right; color: var(--muted); user-select: none;
      border-right: 1px solid var(--border); background: var(--surface-2);
    }
    .code-table .lc, .diff-table .lc { white-space: pre; }
    .diff-table tr.diff-add td { background: rgba(34, 197, 94, 0.14); }
    .diff-table tr.diff-del td { background: rgba(239, 68, 68, 0.14); }
    .image-stage { padding: 24px; text-align: center; background: var(--surface-2); }
    .image-stage img { max-width: 100%; max-height: 70vh; border-radius: 6px; }
    .markdown-body { line-height: 1.65; font-size: 0.94rem; }
    .markdown-body h1, .markdown-body h2, .markdown-body h3, .markdown-body h4 { margin: 1.3em 0 0.5em; line-height: 1.25; }
    .markdown-body h1:first-child, .markdown-body h2:first-child { margin-top: 0; }
    .markdown-body h1 { font-size: 1.65rem; padding-bottom: 0.3em; border-bottom: 1px solid var(--border); }
    .markdown-body h2 { font-size: 1.3rem; padding-bottom: 0.25em; border-bottom: 1px solid var(--border); }
    .markdown-body p { margin: 0 0 0.9em; }
    .markdown-body img { max-width: 100%; height: auto; border-radius: 6px; }
    .markdown-body code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.87em; background: var(--surface-2); padding: 0.15em 0.4em; border-radius: 4px;
    }
    .markdown-body pre {
      background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px;
      padding: 12px 14px; overflow-x: auto; line-height: 1.45;
    }
    .markdown-body pre code { background: transparent; padding: 0; }
    .markdown-body blockquote {
      margin: 0 0 1em; padding: 0 1em; color: var(--muted); border-left: 3px solid var(--border);
    }
    .markdown-body table { border-collapse: collapse; width: auto; max-width: 100%; margin-bottom: 1em; display: block; overflow-x: auto; }
    .markdown-body th, .markdown-body td { border: 1px solid var(--border); padding: 6px 12px; }
    .markdown-body th { background: var(--surface-2); }
    .mermaid-block {
      background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px;
      padding: 18px; margin: 14px 0; overflow-x: auto;
    }
    /* @pierre/diffs workspace */
    .cd-loading { color: var(--muted); font-size: 0.9rem; text-align: center; padding: 28px; }
    .cd-toolbar {
      display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
      padding: 10px 14px; margin-bottom: 14px;
      background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
      position: sticky; top: 58px; z-index: 15;
    }
    .cd-stats { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 0.88rem; }
    .cd-add { color: #16a34a; font-weight: 600; font-family: ui-monospace, monospace; font-size: 0.82rem; }
    .cd-del { color: var(--danger); font-weight: 600; font-family: ui-monospace, monospace; font-size: 0.82rem; }
    .cd-viewed-count { font-size: 0.8rem; color: var(--muted); padding: 2px 8px; border-radius: 999px; background: var(--surface-2); border: 1px solid var(--border); }
    .cd-controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .cd-filter {
      padding: 5px 10px; border-radius: 7px; border: 1px solid var(--border);
      background: var(--bg); color: var(--text); font-size: 0.82rem; width: 180px;
    }
    .cd-filter:focus { outline: 2px solid var(--accent); border-color: transparent; }
    .cd-seg {
      display: inline-flex; border: 1px solid var(--border); border-radius: 7px; overflow: hidden;
      background: var(--surface-2);
    }
    .cd-seg-btn {
      border: 0; background: transparent; color: var(--muted); padding: 5px 10px;
      font-size: 0.8rem; font-weight: 500; cursor: pointer;
    }
    .cd-seg-btn.active { background: var(--surface); color: var(--text); font-weight: 600; }
    .cd-btn { padding: 5px 10px; font-size: 0.8rem; }
    .cd-btn.active { background: var(--accent-soft); border-color: var(--accent); color: var(--accent); }
    .cd-workspace { display: grid; grid-template-columns: 270px minmax(0, 1fr); gap: 16px; align-items: start; }
    @media (max-width: 960px) {
      .cd-workspace { grid-template-columns: minmax(0, 1fr); }
      .cd-sidebar { position: static !important; max-height: 240px !important; }
    }
    .cd-sidebar {
      position: sticky; top: 118px; max-height: calc(100vh - 138px); overflow-y: auto;
      background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
      padding: 6px;
    }
    .cd-file-list { display: flex; flex-direction: column; gap: 2px; }
    .cd-file-row {
      display: flex; align-items: center; gap: 7px; width: 100%; text-align: left;
      border: 0; background: transparent; color: var(--text); padding: 6px 8px;
      border-radius: 7px; cursor: pointer; font-size: 0.8rem; line-height: 1.3;
    }
    .cd-file-row:hover { background: var(--surface-2); }
    .cd-file-row.viewed { opacity: 0.55; }
    .cd-st {
      flex: 0 0 auto; width: 17px; height: 17px; display: inline-flex; align-items: center; justify-content: center;
      border-radius: 4px; font-family: ui-monospace, monospace; font-size: 0.7rem; font-weight: 700;
    }
    .cd-st-add { background: rgba(22, 163, 74, 0.16); color: #16a34a; }
    .cd-st-del { background: rgba(220, 38, 38, 0.16); color: var(--danger); }
    .cd-st-mod { background: rgba(2, 132, 199, 0.16); color: var(--accent); }
    .cd-st-ren { background: rgba(217, 119, 6, 0.16); color: var(--gold); }
    .cd-sb-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: ui-monospace, monospace; font-size: 0.76rem; }
    .cd-sb-dir { color: var(--muted); }
    .cd-sb-base { font-weight: 600; }
    .cd-sb-stat { flex: 0 0 auto; display: inline-flex; gap: 4px; font-size: 0.72rem; }
    .cd-sb-badges { flex: 0 0 auto; display: inline-flex; gap: 3px; }
    .cd-dot-err, .cd-dot-cm {
      min-width: 16px; height: 16px; padding: 0 4px; border-radius: 999px;
      display: inline-flex; align-items: center; justify-content: center;
      font-size: 0.68rem; font-weight: 700; color: #fff;
    }
    .cd-dot-err { background: var(--danger); }
    .cd-dot-cm { background: var(--accent); }
    .cd-stream { min-width: 0; display: flex; flex-direction: column; gap: 14px; }
    .cd-file-card {
      border: 1px solid var(--border); border-radius: var(--radius);
      overflow: hidden; background: var(--surface); scroll-margin-top: 120px;
    }
    .cd-file-card.is-viewed { opacity: 0.78; }
    .cd-file-host { min-width: 0; }
  </style>
  {{if .ChromaCSS}}<style>{{.ChromaCSS}}</style>{{end}}
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <a class="brand" href="/">
        <img src="/favicon.svg" alt="Cairn logo">
        <span>cairn</span>
      </a>
      <nav class="nav">
        <a href="/" class="{{if eq .ActiveNav "catalog"}}active{{end}}">Catalog</a>
        <a href="/status" class="{{if eq .ActiveNav "status"}}active{{end}}">Status</a>
        <a href="/_oci" class="{{if eq .ActiveNav "oci"}}active{{end}}">OCI Explorer</a>
        {{if .ShowKeysNav}}<a href="/keys" class="{{if eq .ActiveNav "keys"}}active{{end}}">Keys</a>{{end}}
      </nav>
      <div class="auth-box">
        {{if .SignedIn}}
          <span class="user-pill" title="{{.Principal}}">{{.Principal}}</span>
          {{if .CanSignOut}}
            <form method="POST" action="/_logout" style="margin:0;">
              <button type="submit" class="btn">Sign out</button>
            </form>
          {{end}}
        {{else if .AuthEnabled}}
          <a class="btn" href="/_login">Sign in</a>
        {{end}}
      </div>
    </div>
  </header>
  <main{{if .HasDiffs}} class="wide"{{end}}>
    {{template "content" .}}
  </main>
  <script>
    document.addEventListener("click", function (e) {
      var btn = e.target.closest("[data-copy], [data-copy-target]");
      if (!btn) return;
      var text = btn.getAttribute("data-copy");
      if (!text) {
        var targetId = btn.getAttribute("data-copy-target");
        var el = targetId && document.getElementById(targetId);
        if (el) text = el.value || el.textContent;
      }
      if (navigator.clipboard && text) {
        navigator.clipboard.writeText(text).then(function () {
          var orig = btn.textContent;
          btn.textContent = "Copied";
          setTimeout(function () { btn.textContent = orig; }, 1200);
        });
      }
    });
  </script>
  {{if .HasDiffs}}
  <script type="module" src="/assets/cairn-diffs.js"></script>
  {{end}}
  {{if .HasMermaid}}
  <script type="module">
    import mermaid from 'https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs';
    const isDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    mermaid.initialize({ startOnLoad: true, theme: isDark ? 'dark' : 'default', securityLevel: 'strict' });
  </script>
  {{end}}
</body>
</html>
`

const catalogContentHTML = `
{{if .FlashMsg}}
  <div class="card" style="margin-bottom:16px;padding:12px 16px;border-color:var(--accent);background:var(--accent-soft);font-size:0.9rem;">{{.FlashMsg}}</div>
{{end}}
{{if .FlashErr}}
  <div class="alert">{{.FlashErr}}</div>
{{end}}

<form class="search-bar" method="GET" action="/">
  {{if .SelectedType}}<input type="hidden" name="type" value="{{.SelectedType}}">{{end}}
  {{if ne .SelectedOrigin "all"}}<input type="hidden" name="origin" value="{{.SelectedOrigin}}">{{end}}
  {{if .LabelFilter}}<input type="hidden" name="label" value="{{.LabelFilter}}">{{end}}
  {{if ne .SelectedSort "name"}}<input type="hidden" name="sort" value="{{.SelectedSort}}">{{end}}
  <input type="search" name="q" value="{{.Query}}" placeholder="Search containers, Git repos, and packages..." autofocus>
  <button type="submit" class="btn btn-primary">Search</button>
  {{if .Query}}<a class="btn" href="{{.ClearQueryURL}}">Clear</a>{{end}}
  {{if .CanCreateRepo}}<a class="btn" href="{{.NewRepoURL}}">+ New Repo</a>{{end}}
</form>

{{if gt (len .Tabs) 1}}
  <nav class="git-tabbar" aria-label="Filter by artifact type">
    {{range .Tabs}}
      <a class="git-tab {{if .Active}}active{{end}}" href="{{.URL}}">
        <span>{{.Label}}</span>
        <span class="tab-count">{{.Count}}</span>
      </a>
    {{end}}
  </nav>
{{end}}

{{if or .HasCached .LabelFilter (and .SortTabs (or .Items (ne .SelectedSort "name"))) .Items}}
  <div class="catalog-toolbar">
    <div class="catalog-toolbar-group">
      <span style="font-size:0.84rem;color:var(--muted);">{{.FilteredCount}} {{if eq .FilteredCount 1}}repository{{else}}repositories{{end}}</span>
      {{if .LabelFilter}}
        <a class="tab-pill active mono" href="{{.ClearLabelURL}}" title="Clear label filter" style="padding:3px 9px;font-size:0.78rem;">label: {{.LabelFilter}} &times;</a>
      {{end}}
    </div>
    <div class="catalog-toolbar-group">
      {{if .HasCached}}
        <select class="ref-select" aria-label="Filter by origin" onchange="if(this.value)location.href=this.value">
          {{range .OriginTabs}}
            <option value="{{.URL}}" {{if .Active}}selected{{end}}>Origin: {{.Label}} ({{.Count}})</option>
          {{end}}
        </select>
      {{end}}
      {{if and .SortTabs (or .Items (ne .SelectedSort "name"))}}
        <select class="ref-select" aria-label="Sort repositories" onchange="if(this.value)location.href=this.value">
          {{range .SortTabs}}
            <option value="{{.URL}}" {{if .Active}}selected{{end}}>Sort: {{.Label}}</option>
          {{end}}
        </select>
      {{end}}
    </div>
  </div>
{{end}}

{{if .Items}}
  <div class="repo-list">
    {{range .Items}}
      <div class="repo-row">
        <div class="repo-main">
          <div class="repo-title">
            <span class="badge badge-{{.Ecosystem}}">{{.EcoLabel}}</span>
            <a class="repo-name" href="{{.DetailURL}}">{{.DisplayName}}</a>
            {{if .LatestVersion}}<span class="badge badge-tag">{{.LatestVersion}}</span>{{end}}
            {{if .IsPublic}}<a class="badge badge-pub" href="/?label=visibility%3Apublic">Public</a>{{end}}
            {{if .IsMirrored}}<span class="badge badge-mirror">mirrored{{if .Upstream}} &middot; {{.Upstream}}{{end}}</span>{{end}}
            {{if .IsCached}}<span class="badge badge-cache">cached{{if .Upstream}} &middot; {{.Upstream}}{{end}}</span>{{end}}
            {{range .UserLabels}}<a class="badge badge-tag" href="{{.URL}}">{{.Key}}={{.Value}}</a>{{end}}
          </div>
          {{if .Description}}<p class="repo-desc">{{.Description}}</p>{{end}}
        </div>
        <div class="repo-meta">
          {{if gt .TagCount 0}}<span>{{.TagCount}} {{if eq .Ecosystem "oci"}}tags{{else}}versions{{end}}</span>{{end}}
          {{if .UpdatedLabel}}<span>{{.UpdatedLabel}}</span>{{end}}
          <a href="{{.OCIURL}}" title="Inspect raw OCI repository">OCI &rarr;</a>
        </div>
      </div>
    {{end}}
  </div>
  {{if gt .TotalPages 1}}
    <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;margin-top:16px;flex-wrap:wrap;font-size:0.86rem;color:var(--muted);">
      <span>Showing {{.ShowingStart}}&ndash;{{.ShowingEnd}} of {{.FilteredCount}}</span>
      <div style="display:flex;align-items:center;gap:8px;">
        {{if .PrevPageURL}}<a class="btn" href="{{.PrevPageURL}}">&larr; Previous</a>{{else}}<span class="btn" style="opacity:0.45;pointer-events:none;">&larr; Previous</span>{{end}}
        <span>Page {{.Page}} of {{.TotalPages}}</span>
        {{if .NextPageURL}}<a class="btn" href="{{.NextPageURL}}">Next &rarr;</a>{{else}}<span class="btn" style="opacity:0.45;pointer-events:none;">Next &rarr;</span>{{end}}
      </div>
    </div>
  {{end}}
{{else}}
  <div class="card empty">
    <h2>{{if .Query}}No matching repositories or packages{{else}}Registry is empty{{end}}</h2>
    <p>{{if .Query}}Try clearing your search query or switching ecosystem tabs.{{else}}Push a container image to <code class="mono">/v2/</code> or publish a package to <code class="mono">/pkg/go</code>, <code class="mono">/pkg/npm</code>, <code class="mono">/pkg/pypi</code>, <code class="mono">/pkg/cargo</code>, or <code class="mono">/pkg/nuget</code>.{{end}}</p>
    <p style="margin-top:16px;"><a class="btn" href="/status">View Registry Endpoints &amp; Status</a></p>
  </div>
{{end}}
`

const packageDetailContentHTML = `
<div style="margin-bottom:14px;font-size:0.86rem;color:var(--muted);">
  <a href="/">&larr; Back to catalog</a>
  &nbsp;/&nbsp;
  <a href="/?type={{.Ecosystem}}">{{.EcoLabel}}</a>
</div>

{{if .FlashMsg}}
  <div class="card" style="margin-bottom:16px;padding:12px 16px;border-color:var(--accent);background:var(--accent-soft);font-size:0.9rem;">{{.FlashMsg}}</div>
{{end}}
{{if .FlashErr}}
  <div class="alert">{{.FlashErr}}</div>
{{end}}

<div class="detail-header" style="margin-bottom:16px;">
  <div>
    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
      <span class="badge badge-{{.Ecosystem}}">{{.EcoLabel}}</span>
      {{if .LatestVersion}}<span class="badge badge-tag">{{.LatestVersion}}</span>{{end}}
      {{if .IsPublic}}<span class="badge badge-pub">Public</span>{{end}}
      {{if .IsMirrored}}<span class="badge badge-mirror">mirrored{{if .Upstream}} &middot; {{.Upstream}}{{end}}</span>{{end}}
      {{if .IsCached}}<span class="badge badge-cache">cached{{if .Upstream}} &middot; {{.Upstream}}{{end}}</span>{{end}}
      {{range .UserLabels}}<a class="badge badge-tag" href="{{.URL}}">{{.Key}}={{.Value}}</a>{{end}}
    </div>
    <h1>{{.DisplayName}}</h1>
    {{if .Description}}<p style="margin:0;color:var(--muted);">{{.Description}}</p>{{end}}
  </div>
  <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
    {{if .GitURL}}<a class="btn" href="{{.GitURL}}">Git Repo &rarr;</a>{{end}}
    <a class="btn" href="{{.OCIURL}}">Inspect OCI &rarr;</a>
  </div>
</div>

<nav class="git-tabbar" aria-label="Package sections">
  <a class="git-tab active" href="{{.CurrentURL}}">Overview</a>
  {{if .FilesURL}}<a class="git-tab" href="{{.FilesURL}}">Files</a>{{end}}
  {{if .ShowSettings}}<a class="git-tab" href="{{.SettingsURL}}">Settings</a>{{end}}
</nav>

{{if .Snippets}}
  <div class="grid-2">
    {{range .Snippets}}
      <div class="card snippet-box">
        <div class="snippet-label">{{.Label}}</div>
        <pre class="code">{{.Code}}</pre>
        <button type="button" class="copy-btn" data-copy="{{.Code}}">Copy</button>
      </div>
    {{end}}
  </div>
{{end}}

{{if .GoMod}}
  <div class="card" style="margin-bottom:20px;">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:10px;">
      <div class="snippet-label" style="margin:0;">Module Info (go.mod)</div>
      <div style="display:flex;gap:8px;align-items:center;">
        {{if .GoMod.GoVersion}}<span class="badge badge-go">go {{.GoMod.GoVersion}}</span>{{end}}
        <span class="badge badge-tag">{{len .GoMod.Deps}} {{if eq (len .GoMod.Deps) 1}}dependency{{else}}dependencies{{end}}</span>
      </div>
    </div>
    {{if .GoMod.Deps}}
      <table>
        <thead><tr><th>Dependency</th><th>Version</th><th>Type</th></tr></thead>
        <tbody>
          {{range .GoMod.Deps}}
            <tr>
              <td class="mono">{{.Path}}</td>
              <td class="mono">{{.Version}}</td>
              <td>{{if .Indirect}}<span class="badge badge-tag">indirect</span>{{else}}<span class="badge badge-go">direct</span>{{end}}</td>
            </tr>
          {{end}}
        </tbody>
      </table>
    {{else}}
      <p style="margin:0;color:var(--muted);font-size:0.88rem;">Zero external module dependencies.</p>
    {{end}}
  </div>
{{end}}

{{if or .POMDeps .POMLicense}}
  <div class="card" style="margin-bottom:20px;">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:10px;">
      <div class="snippet-label" style="margin:0;">Maven POM Info</div>
      <div style="display:flex;gap:8px;align-items:center;">
        {{if .POMLicense}}<span class="badge badge-maven">{{.POMLicense}}</span>{{end}}
        <span class="badge badge-tag">{{len .POMDeps}} {{if eq (len .POMDeps) 1}}dependency{{else}}dependencies{{end}}</span>
      </div>
    </div>
    {{if .POMDeps}}
      <table>
        <thead><tr><th>Coordinate</th><th>Version</th><th>Scope</th></tr></thead>
        <tbody>
          {{range .POMDeps}}
            <tr>
              <td class="mono">{{.GroupID}}:{{.ArtifactID}}</td>
              <td class="mono">{{if .Version}}{{.Version}}{{else}}&mdash;{{end}}</td>
              <td><span class="badge badge-tag">{{if .Scope}}{{.Scope}}{{else}}compile{{end}}</span></td>
            </tr>
          {{end}}
        </tbody>
      </table>
    {{end}}
  </div>
{{end}}

{{if or .GemDeps .GemLicense}}
  <div class="card" style="margin-bottom:20px;">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:10px;">
      <div class="snippet-label" style="margin:0;">Gem Metadata</div>
      <div style="display:flex;gap:8px;align-items:center;">
        {{if .GemLicense}}<span class="badge badge-rubygems">{{.GemLicense}}</span>{{end}}
        <span class="badge badge-tag">{{len .GemDeps}} runtime {{if eq (len .GemDeps) 1}}dependency{{else}}dependencies{{end}}</span>
      </div>
    </div>
    {{if .GemDeps}}
      <table>
        <thead><tr><th>Gem</th><th>Requirement</th></tr></thead>
        <tbody>
          {{range .GemDeps}}
            <tr>
              <td class="mono">{{.Name}}</td>
              <td class="mono">{{.Requirements}}</td>
            </tr>
          {{end}}
        </tbody>
      </table>
    {{end}}
  </div>
{{end}}

{{if .RootFiles}}
  <div class="card" style="margin-bottom:20px;padding:0;overflow:hidden;">
    <div class="blob-header">
      <div class="mono" style="font-size:0.85rem;font-weight:600;">Source Files ({{.LatestVersion}})</div>
      {{if .FilesURL}}<a class="btn" href="{{.FilesURL}}" style="padding:4px 10px;font-size:0.8rem;">Open File Browser &rarr;</a>{{end}}
    </div>
    <table class="tree-table">
      <tbody>
        {{range .RootFiles}}
          <tr>
            <td class="mono">
              <span class="tree-icon">{{if .IsDir}}&#x1F4C1;{{else}}&#x1F4C4;{{end}}</span>
              <a href="{{.URL}}">{{.Name}}{{if .IsDir}}/{{end}}</a>
            </td>
            <td class="mono" style="text-align:right;color:var(--muted);font-size:0.82rem;">{{if not .IsDir}}{{.Size}}{{end}}</td>
          </tr>
        {{end}}
      </tbody>
    </table>
  </div>
{{end}}

{{if .DistTags}}
  <div class="card" style="margin-bottom:20px;">
    <div class="snippet-label">Dist-Tags</div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      {{range $tag, $ver := .DistTags}}
        <span class="badge badge-tag">{{$tag}}: {{$ver}}</span>
      {{end}}
    </div>
  </div>
{{end}}

{{if .Versions}}
<div class="card" style="margin-bottom:20px;padding:0;overflow-x:auto;">
  <table>
    <thead>
      <tr>
        <th>Version</th>
        <th>Artifact</th>
        <th>Details</th>
        <th>Size</th>
        <th>Links</th>
      </tr>
    </thead>
    <tbody>
      {{range .Versions}}
        <tr>
          <td class="mono" style="font-weight:600;">
            {{.Version}}
            {{range .Badges}}
              <span class="badge {{if or (eq . "yanked") (eq . "unlisted")}}badge-warn{{else}}badge-tag{{end}}">{{.}}</span>
            {{end}}
          </td>
          <td class="mono">{{if .Filename}}{{.Filename}}{{else}}&mdash;{{end}}</td>
          <td class="mono" style="color:var(--muted);font-size:0.8rem;">{{if .Meta}}{{.Meta}}{{else}}&mdash;{{end}}</td>
          <td class="mono">{{if .Size}}{{.Size}}{{else}}&mdash;{{end}}</td>
          <td style="white-space:nowrap;">
            {{if .FilesURL}}<a href="{{.FilesURL}}">Files</a> &middot; {{end}}
            {{if .ModURL}}<a href="{{.ModURL}}">go.mod</a> &middot; {{end}}
            {{if .DownloadURL}}<a href="{{.DownloadURL}}">Download</a> &middot; {{end}}
            <a href="{{.OCIURL}}">OCI</a>
          </td>
        </tr>
      {{end}}
    </tbody>
  </table>
</div>
{{else}}
  <div class="card empty" style="margin-bottom:20px;">
    <h2>No versions published yet</h2>
    <p>Publish your first <code class="mono">{{.EcoLabel}}</code> artifact using the commands above{{if .ShowSettings}}, or configure visibility and labels in <a href="{{.SettingsURL}}">Settings</a>{{end}}.</p>
  </div>
{{end}}

{{if .ReadmeHTML}}
  <div class="card">
    <div class="snippet-label" style="margin-bottom:14px;">{{if eq .Ecosystem "generic"}}Release Notes{{else}}README{{end}}</div>
    <article class="markdown-body">{{.ReadmeHTML}}</article>
  </div>
{{else if .Readme}}
  <div class="card">
    <div class="snippet-label">{{if eq .Ecosystem "generic"}}Release Notes{{else}}README{{end}}</div>
    <pre class="readme">{{.Readme}}</pre>
  </div>
{{end}}
`

const pkgFilesContentHTML = `
<div style="margin-bottom:14px;font-size:0.86rem;color:var(--muted);">
  <a href="/">&larr; Catalog</a>
  &nbsp;/&nbsp;
  <a href="/?type={{.Ecosystem}}">{{.EcoLabel}}</a>
  &nbsp;/&nbsp;
  <a href="{{.PackageURL}}">{{.DisplayName}}</a>
</div>

<div class="detail-header" style="margin-bottom:16px;">
  <div>
    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
      <span class="badge badge-{{.Ecosystem}}">{{.EcoLabel}}</span>
      <span class="badge badge-tag">{{.Version}}</span>
      {{if .Filename}}<span class="mono" style="font-size:0.82rem;color:var(--muted);">{{.Filename}}</span>{{end}}
    </div>
    <h1><a href="{{.PackageURL}}" style="color:var(--text);">{{.DisplayName}}</a></h1>
  </div>
  <div style="display:flex;gap:8px;align-items:center;">
    <a class="btn" href="{{.OCIURL}}">Inspect OCI &rarr;</a>
  </div>
</div>

<nav class="git-tabbar" aria-label="Package sections">
  <a class="git-tab" href="{{.PackageURL}}">Overview</a>
  <a class="git-tab active" href="{{.FilesURL}}">Files</a>
  {{if .ShowSettings}}<a class="git-tab" href="{{.SettingsURL}}">Settings</a>{{end}}
</nav>

<div class="breadcrumbs mono">
  {{range $i, $c := .Breadcrumbs}}
    {{if $i}}<span>/</span>{{end}}
    <a href="{{$c.URL}}">{{$c.Name}}</a>
  {{end}}
</div>

{{if .ViewingFile}}
  <div class="card" style="padding:0;overflow:hidden;">
    <div class="blob-header">
      <div class="mono" style="font-size:0.86rem;">
        <strong>{{.ViewFilename}}</strong>
        <span style="color:var(--muted);margin-left:10px;">{{.SizeLabel}}{{if .LineCount}} &middot; {{.LineCount}} lines{{end}}{{if .LangName}} &middot; {{.LangName}}{{end}}</span>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        {{if .IsMarkdown}}
          <a class="btn" href="{{.ToggleURL}}" style="padding:4px 10px;font-size:0.8rem;">{{if .RenderAsMD}}Source{{else}}Rendered{{end}}</a>
        {{end}}
        <a class="btn" href="{{.RawURL}}" style="padding:4px 10px;font-size:0.8rem;">Raw</a>
      </div>
    </div>
    {{if .IsTooLarge}}
      <div class="empty">
        <p>File is too large ({{.SizeLabel}}) to render inline.</p>
        <a class="btn" href="{{.RawURL}}">Download Raw File</a>
      </div>
    {{else if .IsImage}}
      <div class="image-stage"><img src="{{.RawURL}}" alt="{{.ViewFilename}}"></div>
    {{else if .IsBinary}}
      <div class="empty">
        <p>Binary file ({{.SizeLabel}}).</p>
        <a class="btn" href="{{.RawURL}}">Download Raw File</a>
      </div>
    {{else if .RenderAsMD}}
      <div style="padding:22px;"><article class="markdown-body">{{.MarkdownHTML}}</article></div>
    {{else}}
      <div class="code-wrap">{{.CodeHTML}}</div>
    {{end}}
  </div>
{{else}}
  <div class="card" style="padding:0;overflow:hidden;margin-bottom:20px;">
    <table class="tree-table">
      <tbody>
        {{if .ParentURL}}
          <tr>
            <td class="mono" colspan="2"><a href="{{.ParentURL}}">..</a></td>
          </tr>
        {{end}}
        {{range .Entries}}
          <tr>
            <td class="mono">
              <span class="tree-icon">{{if .IsDir}}&#x1F4C1;{{else}}&#x1F4C4;{{end}}</span>
              <a href="{{.URL}}">{{.Name}}{{if .IsDir}}/{{end}}</a>
            </td>
            <td class="mono" style="text-align:right;color:var(--muted);font-size:0.82rem;">{{if not .IsDir}}{{.Size}}{{end}}</td>
          </tr>
        {{end}}
      </tbody>
    </table>
  </div>

  {{if .ReadmeHTML}}
    <div class="card">
      <div class="snippet-label" style="margin-bottom:14px;">{{.ReadmeName}}</div>
      <article class="markdown-body">{{.ReadmeHTML}}</article>
    </div>
  {{end}}
{{end}}
`

const statusContentHTML = `
<h1 style="margin:0 0 18px;font-size:1.45rem;">Registry Status</h1>

<div class="kv-grid">
  <div class="kv">
    <div class="kv-k">Storage Backend</div>
    <div class="kv-v mono">{{.Status.Storage}}</div>
  </div>
  <div class="kv">
    <div class="kv-k">Authentication</div>
    <div class="kv-v mono">{{.Status.AuthMode}}</div>
  </div>
  <div class="kv">
    <div class="kv-k">Anonymous Pull</div>
    <div class="kv-v">{{if .Status.AnonymousPull}}Enabled{{else}}Disabled{{end}}</div>
  </div>
  <div class="kv">
    <div class="kv-k">UI Management</div>
    <div class="kv-v">{{if .Status.AllowManage}}Enabled{{else}}Read-only{{end}}</div>
  </div>
  <div class="kv">
    <div class="kv-k">Git SSH</div>
    <div class="kv-v">
      {{if .Status.SSHListen}}
        <span class="mono">{{if .Status.SSHExternalURL}}{{.Status.SSHExternalURL}}{{else}}{{.Status.SSHListen}}{{end}}</span>
      {{else}}
        Disabled
      {{end}}
      {{if .Status.RequireSignedPushes}}
        <div style="font-size:0.78rem;font-weight:400;color:var(--muted);margin-top:2px;">Signed pushes required</div>
      {{end}}
    </div>
  </div>
  <div class="kv">
    <div class="kv-k">Compose CI Runner</div>
    <div class="kv-v">
      {{if .Status.CIEnabled}}
        Enabled <span style="font-size:0.82rem;font-weight:400;color:var(--muted);">({{.Status.CIRuntime}} &middot; concurrency {{.Status.CIConcurrency}})</span>
      {{else}}
        Disabled
      {{end}}
    </div>
  </div>
  <div class="kv">
    <div class="kv-k">Background GC</div>
    <div class="kv-v">
      {{if .GC.Enabled}}
        Every {{.GC.Interval}} <span style="font-size:0.8rem;font-weight:400;color:var(--muted);">(grace {{.GC.GracePeriod}})</span>
        {{if .GC.HasLast}}
          <div style="font-size:0.78rem;font-weight:400;color:var(--muted);margin-top:2px;">
            {{if .GC.Last.Err}}Last error: {{.GC.Last.Err}}{{else}}Last sweep: {{.GC.Last.ManifestsDeleted}}m / {{.GC.Last.BlobsDeleted}}b ({{.GCBytesFreed}} freed){{end}}
          </div>
        {{end}}
      {{else}}
        <span style="color:var(--muted);">Disabled</span>
      {{end}}
    </div>
  </div>
</div>

<div class="card" style="margin-bottom:20px;padding:0;overflow-x:auto;">
  <table>
    <thead>
      <tr>
        <th>Ecosystem</th>
        <th>Endpoint</th>
        <th>Status</th>
        <th>Pull-Through Upstreams</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><span class="badge badge-oci">OCI</span> Containers &amp; Artifacts</td>
        <td class="mono">{{.BaseURL}}/v2/</td>
        <td>Enabled</td>
        <td>
          {{if .Status.OCIUpstreams}}
            {{range .Status.OCIUpstreams}}
              <div class="mono" style="font-size:0.82rem;">{{.Name}} &rarr; {{.Target}} ({{join .Match ", "}})</div>
            {{end}}
          {{else}}<span style="color:var(--muted);">Hosted only</span>{{end}}
        </td>
      </tr>
      {{range .Status.Ecosystems}}
        <tr>
          <td><span class="badge badge-{{.Name}}">{{.DisplayName}}</span></td>
          <td class="mono">{{$.BaseURL}}{{.MountPath}}</td>
          <td>{{if .Enabled}}Enabled{{else}}<span style="color:var(--muted);">Disabled</span>{{end}}</td>
          <td>
            {{if .Upstreams}}
              {{range .Upstreams}}
                <div class="mono" style="font-size:0.82rem;">{{.Name}} &rarr; {{.Target}}{{if .IndexTTL}} (ttl {{.IndexTTL}}){{end}}{{if .Exclude}} [exclude: {{join .Exclude ", "}}]{{end}}</div>
              {{end}}
            {{else}}<span style="color:var(--muted);">Hosted only</span>{{end}}
          </td>
        </tr>
      {{end}}
    </tbody>
  </table>
</div>

{{if .Mirrors}}
  <div class="card" style="margin-bottom:20px;padding:0;overflow-x:auto;">
    <table>
      <thead>
        <tr>
          <th>OCI Mirror</th>
          <th>Source</th>
          <th>Repos</th>
          <th>Interval</th>
          <th>Last Sync</th>
        </tr>
      </thead>
      <tbody>
        {{range .Mirrors}}
          <tr>
            <td class="mono" style="font-weight:600;">{{.Name}}</td>
            <td class="mono">{{.Host}}</td>
            <td>{{.RepoCount}}</td>
            <td class="mono">{{.Interval}}</td>
            <td class="mono" style="font-size:0.82rem;">
              {{if .HasLast}}
                {{.TagsSynced}} synced, {{.TagsSkipped}} unchanged{{if .TagsPruned}}, {{.TagsPruned}} pruned{{end}}
                {{if .Errors}}<span class="badge badge-warn" style="margin-left:6px;">{{len .Errors}} err</span>{{end}}
              {{else}}
                <span style="color:var(--muted);">Scheduled</span>
              {{end}}
            </td>
          </tr>
        {{end}}
      </tbody>
    </table>
  </div>
{{end}}

<div class="card">
  <div class="snippet-label">Operational Probes</div>
  <div style="display:flex;gap:12px;flex-wrap:wrap;" class="mono">
    <a href="/healthz">/healthz</a>
    <a href="/readyz">/readyz</a>
    <a href="/v2/">/v2/</a>
    <a href="/_oci">Raw OCI Explorer</a>
  </div>
</div>
`

const loginContentHTML = `
<div class="card login-card">
  <h1 style="margin:0 0 6px;font-size:1.3rem;">Sign in to Cairn</h1>
  {{if or .HasUsers .HasTokens}}
    <p style="margin:0 0 18px;color:var(--muted);font-size:0.88rem;">
      {{if .HasUsers}}Enter your registry username and password, or leave username blank to sign in with an API token.{{else}}Enter your Cairn API token to sign in.{{end}}
    </p>
    {{if .Error}}<div class="alert">{{.Error}}</div>{{end}}
    <form method="POST" action="/_login">
      <input type="hidden" name="next" value="{{.Next}}">
      {{if .HasUsers}}
        <div class="field">
          <label for="username">Username</label>
          <input id="username" name="username" type="text" value="{{.Username}}" autocomplete="username" placeholder="alice (or blank for token)">
        </div>
      {{end}}
      <div class="field">
        <label for="password">{{if .HasUsers}}Password or API token{{else}}API token{{end}}</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
      </div>
      <button type="submit" class="btn btn-primary" style="width:100%;justify-content:center;">Sign in</button>
    </form>
  {{else if .HasProxy}}
    <p style="margin:0;color:var(--muted);font-size:0.9rem;">
      This registry authenticates users via its reverse proxy. Access is granted automatically when connecting through your identity proxy; contact an administrator if your account is not authorized.
    </p>
  {{end}}
</div>
`
