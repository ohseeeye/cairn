package ui_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/ohseeeye/cairn/internal/auth"
	gitpkg "github.com/ohseeeye/cairn/internal/git"
	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/cairn/internal/packages/npm"
	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/cairn/internal/ui"
	"github.com/ohseeeye/oci"
)

func TestUnifiedSettingsAndUniversalDelete(t *testing.T) {
	raw, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("sqlite.New: %v", err)
	}
	t.Cleanup(func() { _ = raw.Close() })

	labels, err := storage.NewCachedLabelStore(raw, 0)
	if err != nil {
		t.Fatalf("NewCachedLabelStore: %v", err)
	}
	hosted := storage.NewHostedRegistry(raw, labels)

	// 1. Seed an OCI image, a hosted npm package, a cached npm package, and a Git repo.
	pushOCIImage(t, hosted, "acme/web", "v1", "Web service")

	ctx := context.Background()
	npmRepo := "lodash/npm"
	if err := pushNPMPackageForSettingsTest(ctx, hosted, npmRepo, "lodash", "4.17.21"); err != nil {
		t.Fatalf("seed npm: %v", err)
	}
	if err := labels.SetLabel(ctx, npmRepo, "team", "platform"); err != nil {
		t.Fatalf("SetLabel npm: %v", err)
	}

	// Seed cached npm package "is-odd" -> OCI repo "is-odd/npm" with origin=cached.
	cachedRepo := "is-odd/npm"
	pushOCIImage(t, hosted, cachedRepo, "3.0.1", "Cached is-odd")
	if err := labels.SetLabels(ctx, cachedRepo, map[string]string{
		storage.LabelOrigin:   storage.OriginCached,
		storage.LabelUpstream: "npmjs",
	}); err != nil {
		t.Fatalf("SetLabels cached: %v", err)
	}

	// Seed Git repo "acme/forge" -> OCI repo "acme/forge/git".
	gitStore := gitpkg.NewStore(hosted)
	if _, err := gitStore.CreateRepo(ctx, "acme/forge/git", "acme/forge", "main"); err != nil {
		t.Fatalf("CreateRepo git: %v", err)
	}

	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Realm:       "test",
		LabelLookup: labels.LookupLabels,
		Proxy: &auth.ProxyAuthOptions{
			UserHeader:   "Tailscale-User-Login",
			TrustedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
			Users: []auth.ProxyUser{
				{Username: "alice@example.com"},
				{
					Username: "bob@example.com",
					Permissions: []auth.Permission{
						{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull}},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	h, err := ui.New(ui.Options{
		Registry:    hosted,
		Catalog:     raw,
		Manifests:   raw,
		Labels:      labels,
		Auth:        authenticator,
		AllowManage: true,
		GitEnabled:  true,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatalf("ui.New: %v", err)
	}

	asUser := func(user string, req *http.Request) *http.Request {
		req.RemoteAddr = "127.0.0.1:4242"
		req.Header.Set("Tailscale-User-Login", user)
		return req
	}
	get := func(user, target string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, asUser(user, httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+target, nil)))
		return rec
	}
	post := func(user, target string, form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://cairn.example.com"+target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, asUser(user, req))
		return rec
	}

	// Verify Settings tabs render across all 3 artifact families for admin (alice).
	for _, tc := range []struct {
		name      string
		path      string
		wantParts []string
	}{
		{
			name:      "git settings",
			path:      "/git/acme/forge/-/settings",
			wantParts: []string{"Default Branch", "Visibility", "Labels", "Danger Zone", "/_manage/acme/forge/git/delete-repo"},
		},
		{
			name:      "npm package settings",
			path:      "/packages/npm/lodash/npm/-/settings",
			wantParts: []string{"Visibility", "Labels", "team=platform", "Danger Zone", "/_manage/lodash/npm/delete-repo"},
		},
		{
			name:      "cached npm package settings",
			path:      "/packages/npm/is-odd/npm/-/settings",
			wantParts: []string{"Visibility", "Danger Zone", "Purge from cache", "/_manage/is-odd/npm/delete-repo"},
		},
		{
			name:      "oci image settings",
			path:      "/_oci/acme/web/-/settings",
			wantParts: []string{"Visibility", "Labels", "Danger Zone", "/_manage/acme/web/delete-repo"},
		},
	} {
		rec := get("alice@example.com", tc.path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s GET %s = %d; want 200", tc.name, tc.path, rec.Code)
		}
		body := rec.Body.String()
		for _, part := range tc.wantParts {
			if !strings.Contains(body, part) {
				t.Errorf("%s (%s) missing %q", tc.name, tc.path, part)
			}
		}
	}

	// Verify overview/tags pages link to Settings and no longer clutter header with + Label.
	for _, tc := range []struct {
		path        string
		settingsURL string
	}{
		{"/git/acme/forge", "/git/acme/forge/-/settings"},
		{"/packages/npm/lodash/npm", "/packages/npm/lodash/npm/-/settings"},
		{"/_oci/acme/web/tags/list", "/_oci/acme/web/-/settings"},
	} {
		rec := get("alice@example.com", tc.path)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d; want 200", tc.path, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, tc.settingsURL) {
			t.Errorf("GET %s missing Settings tab link %q", tc.path, tc.settingsURL)
		}
		if strings.Contains(body, "+ Label") {
			t.Errorf("GET %s still renders inline + Label popover in header", tc.path)
		}
	}

	// Pull-only user (bob) is forbidden from accessing Settings or deleting repos.
	for _, p := range []string{"/packages/npm/lodash/npm/-/settings", "/_oci/acme/web/-/settings"} {
		if rec := get("bob@example.com", p); rec.Code != http.StatusForbidden {
			t.Errorf("bob GET %s = %d; want 403", p, rec.Code)
		}
	}
	if rec := post("bob@example.com", "/_manage/lodash/npm/delete-repo", url.Values{"confirm": {"lodash"}}); rec.Code != http.StatusForbidden {
		t.Fatalf("bob POST delete-repo = %d; want 403", rec.Code)
	}

	// Wrong confirmation redirects back to settings with error and leaves package intact.
	rec := post("alice@example.com", "/_manage/lodash/npm/delete-repo", url.Values{
		"confirm":      {"wrong-name"},
		"next":         {"/?type=npm"},
		"settings_url": {"/packages/npm/lodash/npm/-/settings"},
	})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "err=") {
		t.Fatalf("wrong confirm = %d loc=%q; want 303 with err", rec.Code, rec.Header().Get("Location"))
	}
	if rec := get("alice@example.com", "/packages/npm/lodash/npm"); rec.Code != http.StatusOK {
		t.Fatalf("package should still exist after wrong confirm, got %d", rec.Code)
	}

	// Valid confirmation deletes the npm package and cleans up its labels.
	rec = post("alice@example.com", "/_manage/lodash/npm/delete-repo", url.Values{
		"confirm":      {"lodash"},
		"next":         {"/?type=npm"},
		"settings_url": {"/packages/npm/lodash/npm/-/settings"},
	})
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/?type=npm&msg=") {
		t.Fatalf("valid npm delete = %d loc=%q; want 303 to /?type=npm&msg=...", rec.Code, rec.Header().Get("Location"))
	}
	if rec := get("alice@example.com", "/packages/npm/lodash/npm"); rec.Code != http.StatusNotFound {
		t.Fatalf("deleted npm package still returned %d; want 404", rec.Code)
	}
	if lbls := labels.LookupLabels(npmRepo); len(lbls) != 0 {
		t.Fatalf("deleted npm package still has labels: %v", lbls)
	}

	// Valid confirmation purges the cached upstream package.
	rec = post("alice@example.com", "/_manage/is-odd/npm/delete-repo", url.Values{
		"confirm":      {"is-odd"},
		"next":         {"/?type=npm"},
		"settings_url": {"/packages/npm/is-odd/npm/-/settings"},
	})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "Purged+cached") {
		t.Fatalf("cached purge = %d loc=%q; want 303 with Purged cached msg", rec.Code, rec.Header().Get("Location"))
	}
	if rec := get("alice@example.com", "/packages/npm/is-odd/npm"); rec.Code != http.StatusNotFound {
		t.Fatalf("purged cached package still returned %d; want 404", rec.Code)
	}

	// Valid confirmation deletes the OCI image repository.
	rec = post("alice@example.com", "/_manage/acme/web/delete-repo", url.Values{
		"confirm":      {"acme/web"},
		"next":         {"/_oci"},
		"settings_url": {"/_oci/acme/web/-/settings"},
	})
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/_oci?msg=") {
		t.Fatalf("valid oci delete = %d loc=%q; want 303 to /_oci?msg=...", rec.Code, rec.Header().Get("Location"))
	}
	if rec := get("alice@example.com", "/_oci/acme/web/tags/list"); rec.Code != http.StatusNotFound {
		t.Fatalf("deleted oci repo still returned %d; want 404", rec.Code)
	}
}

func pushNPMPackageForSettingsTest(ctx context.Context, reg oci.Registry, ociRepo, pkgName, ver string) error {
	idxJSON := []byte(`{"name":"` + pkgName + `","description":"Utility library","dist-tags":{"latest":"` + ver + `"},"versions":{"` + ver + `":{"tarball":"` + pkgName + `-` + ver + `.tgz","size":12}}}`)
	cfgDesc, err := packages.PushBytesBlob(ctx, reg, ociRepo, npm.MediaTypeIndex, idxJSON)
	if err != nil {
		return err
	}
	manifestBytes, err := json.Marshal(oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		ArtifactType:  npm.ArtifactType,
		Config:        &cfgDesc,
	})
	if err != nil {
		return err
	}
	_, err = reg.PushManifest(ctx, ociRepo, manifestBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{
		Tags: []string{packages.DefaultIndexTag},
	})
	return err
}

func TestCatalogOption1AndUnifiedNewRepo(t *testing.T) {
	raw, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("sqlite.New: %v", err)
	}
	t.Cleanup(func() { _ = raw.Close() })

	labels, err := storage.NewCachedLabelStore(raw, 0)
	if err != nil {
		t.Fatalf("NewCachedLabelStore: %v", err)
	}
	hosted := storage.NewHostedRegistry(raw, labels)

	authenticator, err := auth.NewAuthenticator(auth.AuthenticatorOptions{
		Realm:       "test",
		LabelLookup: labels.LookupLabels,
		Proxy: &auth.ProxyAuthOptions{
			UserHeader:   "Tailscale-User-Login",
			TrustedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
			Users: []auth.ProxyUser{
				{Username: "alice@example.com"},
				{
					Username: "bob@example.com",
					Permissions: []auth.Permission{
						{Match: []string{"**"}, Actions: []auth.Action{auth.ActionPull}},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	h, err := ui.New(ui.Options{
		Registry:    hosted,
		Catalog:     raw,
		Manifests:   raw,
		Labels:      labels,
		Auth:        authenticator,
		AllowManage: true,
		GitEnabled:  true,
		ExternalURL: "https://cairn.example.com",
	})
	if err != nil {
		t.Fatalf("ui.New: %v", err)
	}

	asUser := func(user string, req *http.Request) *http.Request {
		req.RemoteAddr = "127.0.0.1:4242"
		req.Header.Set("Tailscale-User-Login", user)
		return req
	}
	get := func(user, target string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, asUser(user, httptest.NewRequest(http.MethodGet, "https://cairn.example.com"+target, nil)))
		return rec
	}
	post := func(user, target string, form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://cairn.example.com"+target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, asUser(user, req))
		return rec
	}

	// Pull-only user cannot access /new.
	if rec := get("bob@example.com", "/new"); rec.Code != http.StatusForbidden {
		t.Fatalf("bob GET /new = %d; want 403", rec.Code)
	}

	// Admin GET /new renders type selector and initial labels input.
	rec := get("alice@example.com", "/new")
	if rec.Code != http.StatusOK {
		t.Fatalf("alice GET /new = %d; want 200", rec.Code)
	}
	for _, want := range []string{"Create Repository", "Git Repository", "OCI Container / Artifact", "npm Package", `name="labels"`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("GET /new missing %q", want)
		}
	}

	// Invalid label rejects creation cleanly.
	rec = post("alice@example.com", "/new", url.Values{
		"type":   {"oci"},
		"name":   {"team/bad"},
		"labels": {"origin=cached"},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("reserved label POST /new = %d; want 400", rec.Code)
	}

	// Create pre-configured OCI repo with visibility=public and custom labels.
	rec = post("alice@example.com", "/new", url.Values{
		"type":       {"oci"},
		"name":       {"team/service"},
		"visibility": {"public"},
		"labels":     {"project=cairn, env=prod"},
	})
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/_oci/team/service/tags/list") {
		t.Fatalf("POST /new (oci) = %d loc=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}

	// Duplicate returns 409 Conflict.
	rec = post("alice@example.com", "/new", url.Values{"type": {"oci"}, "name": {"team/service"}})
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /new (oci) = %d; want 409", rec.Code)
	}

	// Empty OCI repo renders cleanly with push snippet, labels, Public badge, and Settings tab.
	rec = get("alice@example.com", "/_oci/team/service/tags/list")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET empty OCI repo = %d; want 200", rec.Code)
	}
	for _, want := range []string{"Empty OCI repository", "docker push", "Public", "project=cairn", "env=prod", "/_oci/team/service/-/settings"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("empty OCI page missing %q", want)
		}
	}

	// Create pre-configured scoped npm package with label.
	rec = post("alice@example.com", "/new", url.Values{
		"type":   {"npm"},
		"name":   {"@acme/ui"},
		"labels": {"project=web"},
	})
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/packages/npm/acme/ui/npm") {
		t.Fatalf("POST /new (npm) = %d loc=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	rec = get("alice@example.com", "/packages/npm/acme/ui/npm")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET empty npm package = %d; want 200", rec.Code)
	}
	for _, want := range []string{"@acme/ui", "No versions published yet", "npm publish", "project=web", "/packages/npm/acme/ui/npm/-/settings"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("empty npm package page missing %q", want)
		}
	}

	// Create Git repo via /new with initial label.
	rec = post("alice@example.com", "/new", url.Values{
		"type":           {"git"},
		"name":           {"team/app"},
		"default_branch": {"main"},
		"labels":         {"project=cairn"},
	})
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/git/team/app") {
		t.Fatalf("POST /new (git) = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// Catalog Option 1: shows only populated ecosystems (All, OCI, Git, npm) in .git-tabbar and hides 0-count ones (Cargo, Maven, etc.).
	rec = get("alice@example.com", "/")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d; want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"git-tabbar", "team/service", "@acme/ui", "team/app", `href="/new"`, "Sort: Name"} {
		if !strings.Contains(body, want) {
			t.Errorf("catalog missing %q", want)
		}
	}
	for _, absent := range []string{"?type=cargo", "?type=maven", "?type=composer", "?type=rubygems"} {
		if strings.Contains(body, absent) {
			t.Errorf("catalog should hide 0-count ecosystem tab %q", absent)
		}
	}
}
