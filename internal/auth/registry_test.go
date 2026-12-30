package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/pkg/ocidigest"
	"golang.org/x/crypto/bcrypt"
)

func seedRepo(t *testing.T, reg oci.Registry, repo, tag string) {
	t.Helper()
	cfg := []byte(`{}`)
	cfgDesc := oci.Descriptor{
		MediaType: "application/vnd.oci.empty.v1+json",
		Digest:    ocidigest.FromBytes(cfg),
		Size:      int64(len(cfg)),
	}
	if _, err := reg.PushBlob(t.Context(), repo, cfgDesc, bytes.NewReader(cfg)); err != nil {
		t.Fatal(err)
	}
	mBytes, err := json.Marshal(oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.PushManifest(t.Context(), repo, mBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{Tags: []string{tag}}); err != nil {
		t.Fatal(err)
	}
}

func TestScopeRegistryEnforcesPermissions(t *testing.T) {
	raw := ocimem.New()
	seedRepo(t, raw, "public/app", "v1")
	seedRepo(t, raw, "acme/app", "v1")
	seedRepo(t, raw, "secret/app", "v1")

	hash, err := HashBcrypt("pw", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAuthenticator(AuthenticatorOptions{
		Users: []User{
			{
				Username:     "reader",
				PasswordHash: hash,
				Permissions:  []Permission{{Match: []string{"acme/**", "public/**"}, Actions: []Action{ActionPull}}},
			},
			{
				Username:     "admin",
				PasswordHash: hash,
			},
		},
		AnonymousPermissions: []Permission{
			{Match: []string{"public/**"}, Actions: []Action{ActionPull}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	scoped := a.ScopeRegistry(raw)

	// 1. Anonymous sees only public/app and cannot delete or read acme/app.
	var anonRepos []string
	for r, err := range scoped.Repositories(t.Context(), "") {
		if err != nil {
			t.Fatal(err)
		}
		anonRepos = append(anonRepos, r)
	}
	if !slices.Equal(anonRepos, []string{"public/app"}) {
		t.Fatalf("anonymous repos = %v; want [public/app]", anonRepos)
	}
	if _, err := scoped.ResolveTag(t.Context(), "acme/app", "v1"); !errors.Is(err, oci.ErrUnauthorized) {
		t.Fatalf("anonymous ResolveTag(acme/app) = %v; want ErrUnauthorized", err)
	}
	if err := scoped.DeleteTag(t.Context(), "public/app", "v1"); !errors.Is(err, oci.ErrUnauthorized) {
		t.Fatalf("anonymous DeleteTag(public/app) = %v; want ErrUnauthorized", err)
	}

	// 2. Scoped reader sees acme/app + public/app (never secret/app), can read acme/app,
	// and gets ErrDenied on DeleteTag and secret/app reads.
	readerP, ok := a.PrincipalForUsername("reader")
	if !ok {
		t.Fatal("missing reader principal")
	}
	readerCtx := WithPrincipal(t.Context(), readerP)
	var readerRepos []string
	for r, err := range scoped.Repositories(readerCtx, "") {
		if err != nil {
			t.Fatal(err)
		}
		readerRepos = append(readerRepos, r)
	}
	if !slices.Equal(readerRepos, []string{"acme/app", "public/app"}) {
		t.Fatalf("reader repos = %v; want [acme/app public/app]", readerRepos)
	}
	if _, err := scoped.ResolveTag(readerCtx, "acme/app", "v1"); err != nil {
		t.Fatalf("reader ResolveTag(acme/app): %v", err)
	}
	if _, err := scoped.ResolveTag(readerCtx, "secret/app", "v1"); !errors.Is(err, oci.ErrDenied) {
		t.Fatalf("reader ResolveTag(secret/app) = %v; want ErrDenied", err)
	}
	if err := scoped.DeleteTag(readerCtx, "acme/app", "v1"); !errors.Is(err, oci.ErrDenied) {
		t.Fatalf("reader DeleteTag(acme/app) = %v; want ErrDenied", err)
	}

	// 3. Admin sees all repos and can DeleteTag.
	adminP, ok := a.PrincipalForUsername("admin")
	if !ok {
		t.Fatal("missing admin principal")
	}
	adminCtx := WithPrincipal(t.Context(), adminP)
	if err := scoped.DeleteTag(adminCtx, "secret/app", "v1"); err != nil {
		t.Fatalf("admin DeleteTag(secret/app): %v", err)
	}
}

func TestScopeRegistryAnonymousLabelABAC(t *testing.T) {
	raw := ocimem.New()
	seedRepo(t, raw, "team/app", "v1")
	seedRepo(t, raw, "private/app", "v1")

	hash, err := HashBcrypt("pw", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAuthenticator(AuthenticatorOptions{
		Users: []User{
			{Username: "admin", PasswordHash: hash},
		},
		AnonymousPermissions: []Permission{
			{
				Labels:  map[string]string{"visibility": "public"},
				Actions: []Action{ActionPull},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// SetLabelLookup is intentionally called AFTER NewAuthenticator to verify
	// scopedRegistry attaches the current label lookup dynamically to anonymous principals.
	a.SetLabelLookup(func(repo string) map[string]string {
		if repo == "team/app" {
			return map[string]string{"visibility": "public"}
		}
		return nil
	})

	scoped := a.ScopeRegistry(raw)

	// Anonymous call without a pre-attached context principal must read team/app
	// via label ABAC and be denied on private/app.
	br, err := scoped.GetTag(t.Context(), "team/app", "v1")
	if err != nil {
		t.Fatalf("anonymous GetTag(team/app, v1) = %v; want nil", err)
	}
	_ = br.Close()

	if _, err := scoped.GetTag(t.Context(), "private/app", "v1"); !errors.Is(err, oci.ErrUnauthorized) {
		t.Fatalf("anonymous GetTag(private/app, v1) = %v; want ErrUnauthorized", err)
	}

	var repos []string
	for repo, err := range scoped.Repositories(t.Context(), "") {
		if err != nil {
			t.Fatal(err)
		}
		repos = append(repos, repo)
	}
	if !slices.Equal(repos, []string{"team/app"}) {
		t.Fatalf("anonymous Repositories = %v; want [team/app]", repos)
	}
}
