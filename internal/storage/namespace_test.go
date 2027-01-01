package storage_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ocidigest"
)

func pushTestManifest(t *testing.T, ctx context.Context, reg oci.Registry, repo, tag, payload string) (oci.Descriptor, oci.TaggedDescriptor) {
	t.Helper()
	blobData := []byte(payload)
	blobDesc := oci.Descriptor{
		MediaType: "application/octet-stream",
		Digest:    ocidigest.FromBytes(blobData),
		Size:      int64(len(blobData)),
	}
	if _, err := reg.PushBlob(ctx, repo, blobDesc, bytes.NewReader(blobData)); err != nil {
		t.Fatalf("PushBlob(%s): %v", repo, err)
	}
	cfgBytes := []byte(`{}`)
	cfgDesc := oci.Descriptor{
		MediaType: "application/vnd.oci.empty.v1+json",
		Digest:    ocidigest.FromBytes(cfgBytes),
		Size:      int64(len(cfgBytes)),
	}
	if _, err := reg.PushBlob(ctx, repo, cfgDesc, bytes.NewReader(cfgBytes)); err != nil {
		t.Fatalf("PushBlob cfg(%s): %v", repo, err)
	}
	mBytes, err := json.Marshal(oci.IndexOrManifest{
		SchemaVersion: 2,
		MediaType:     oci.MediaTypeImageManifest,
		Config:        &cfgDesc,
		Layers:        []oci.Descriptor{blobDesc},
	})
	if err != nil {
		t.Fatal(err)
	}
	td, err := reg.PushManifest(ctx, repo, mBytes, oci.MediaTypeImageManifest, &oci.PushManifestParameters{Tags: []string{tag}})
	if err != nil {
		t.Fatalf("PushManifest(%s:%s): %v", repo, tag, err)
	}
	return blobDesc, td
}

func TestNamespaceGuards(t *testing.T) {
	if !storage.IsInternalRepo("cairn-internal/labels") {
		t.Error("expected bare cairn-internal/labels to be internal")
	}
	if !storage.IsInternalRepo("ns/acme/cairn-internal/labels") {
		t.Error("expected namespaced cairn-internal/labels to be internal")
	}
	if !storage.IsStagingRepo("cairn-staging/uploads") {
		t.Error("expected bare cairn-staging/uploads to be staging")
	}
	if !storage.IsStagingRepo("ns/acme/cairn-staging/uploads") {
		t.Error("expected namespaced cairn-staging/uploads to be staging")
	}
	if storage.IsInternalRepo("ns/acme/app") || storage.IsStagingRepo("ns/acme/app") {
		t.Error("expected normal namespaced repo not to be internal/staging")
	}
}

func TestNamespaceRegistry_IsolationAndBlobMountBlocking(t *testing.T) {
	raw, err := sqlite.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()

	labels, err := storage.NewCachedLabelStore(raw, 0)
	if err != nil {
		t.Fatal(err)
	}
	reg := storage.NewNamespaceRegistry(storage.NewHostedRegistry(raw, labels), true)
	cat := storage.NewNamespaceCatalogSearch(raw, true)
	ms := storage.NewNamespaceManifestSearch(raw, true)

	ctxAcme := storage.WithNamespace(context.Background(), "acme")
	ctxBeta := storage.WithNamespace(context.Background(), "beta")

	// Empty namespace must fail closed when requireNamespace=true.
	if _, err := reg.ResolveTag(context.Background(), "app", "v1"); !errors.Is(err, oci.ErrUnauthorized) {
		t.Fatalf("ResolveTag without namespace = %v, want ErrUnauthorized", err)
	}

	// Push identically named repos into acme and beta.
	acmeBlob, acmeTD := pushTestManifest(t, ctxAcme, reg, "app", "v1", "acme-secret-layer")
	betaBlob, betaTD := pushTestManifest(t, ctxBeta, reg, "app", "v1", "beta-other-layer")
	if acmeTD.Digest == betaTD.Digest {
		t.Fatal("expected distinct manifests")
	}

	// Verify each tenant sees only its own digest and catalog.
	gotAcme, err := reg.ResolveTag(ctxAcme, "app", "v1")
	if err != nil || gotAcme.Digest != acmeTD.Digest {
		t.Fatalf("acme ResolveTag = (%v, %v), want %s", gotAcme.Digest, err, acmeTD.Digest)
	}
	gotBeta, err := reg.ResolveTag(ctxBeta, "app", "v1")
	if err != nil || gotBeta.Digest != betaTD.Digest {
		t.Fatalf("beta ResolveTag = (%v, %v), want %s", gotBeta.Digest, err, betaTD.Digest)
	}

	// Cross-tenant blob-mount isolation: beta MUST NOT be able to mount acme's private blob!
	if _, err := reg.MountBlob(ctxBeta, "app", "stolen", acmeBlob.Digest); err == nil {
		t.Fatal("beta was able to mount acme's private blob!")
	}
	// Same-tenant blob mount succeeds.
	if _, err := reg.MountBlob(ctxBeta, "app", "copy", betaBlob.Digest); err != nil {
		t.Fatalf("same-tenant MountBlob failed: %v", err)
	}

	// Repositories listing is strictly isolated and stripped of ns/<ns>/.
	var acmeRepos []string
	for name, err := range reg.Repositories(ctxAcme, "") {
		if err != nil {
			t.Fatal(err)
		}
		acmeRepos = append(acmeRepos, name)
	}
	if !slices.Equal(acmeRepos, []string{"app"}) {
		t.Errorf("acme Repositories = %v, want [app]", acmeRepos)
	}

	// CatalogSearch isolates tenants and Query="acme" must NOT match stripped "app".
	var acmeQuery []string
	for s, err := range cat.Catalog(ctxAcme, &storage.CatalogParameters{Query: "acme"}) {
		if err != nil {
			t.Fatal(err)
		}
		acmeQuery = append(acmeQuery, s.Name)
	}
	if len(acmeQuery) != 0 {
		t.Errorf("Catalog(Query=acme) matched stripped repo names: %v", acmeQuery)
	}

	var betaCat []string
	for s, err := range cat.Catalog(ctxBeta, nil) {
		if err != nil {
			t.Fatal(err)
		}
		betaCat = append(betaCat, s.Name)
	}
	if !slices.Equal(betaCat, []string{"app", "copy"}) {
		t.Errorf("beta Catalog = %v, want [app copy]", betaCat)
	}

	// ManifestSearch is scoped to namespace.
	var acmeManifests []oci.Digest
	for desc, err := range ms.Manifests(ctxAcme, "app", nil) {
		if err != nil {
			t.Fatal(err)
		}
		acmeManifests = append(acmeManifests, desc.Digest)
	}
	if !slices.Equal(acmeManifests, []oci.Digest{acmeTD.Digest}) {
		t.Errorf("acme Manifests = %v, want [%s]", acmeManifests, acmeTD.Digest)
	}

	// TagHistory is preserved and scoped.
	th, ok := oci.As[oci.TagHistory](reg)
	if !ok {
		t.Fatal("NamespaceRegistry did not preserve oci.TagHistory")
	}
	var histDigests []oci.Digest
	for desc, err := range th.TagHistory(ctxAcme, "app", "v1", nil) {
		if err != nil {
			t.Fatal(err)
		}
		histDigests = append(histDigests, desc.Digest)
	}
	if !slices.Equal(histDigests, []oci.Digest{acmeTD.Digest}) {
		t.Errorf("acme TagHistory = %v, want [%s]", histDigests, acmeTD.Digest)
	}

	// DeleteRepository in acme does not affect beta's "app".
	if err := storage.DeleteRepository(ctxAcme, reg, "app"); err != nil {
		t.Fatalf("DeleteRepository(acme, app): %v", err)
	}
	if _, err := reg.ResolveTag(ctxAcme, "app", "v1"); !errors.Is(err, oci.ErrNameUnknown) {
		t.Fatalf("acme app still exists after delete: %v", err)
	}
	if _, err := reg.ResolveTag(ctxBeta, "app", "v1"); err != nil {
		t.Fatalf("beta app was affected by acme delete: %v", err)
	}
}

type nsRedirectRegistry struct {
	oci.Registry
	lastRepo string
}

func (f *nsRedirectRegistry) Redirect(_ *http.Request, _ oci.Descriptor, repo string) (bool, string, error) {
	f.lastRepo = repo
	return true, "https://r2.example/" + repo, nil
}

func TestNamespaceRegistry_PreservesRedirecter(t *testing.T) {
	inner := &nsRedirectRegistry{Registry: ocimem.New()}
	wrapped := storage.NewNamespaceRegistry(inner, true)
	rd, ok := oci.As[ociserver.Redirecter](wrapped)
	if !ok {
		t.Fatal("NamespaceRegistry did not preserve ociserver.Redirecter")
	}
	req := httptest.NewRequest(http.MethodGet, "/v2/app/blobs/sha256:abc", nil)
	req = req.WithContext(storage.WithNamespace(req.Context(), "acme"))
	okRedir, target, err := rd.Redirect(req, oci.Descriptor{}, "app")
	if err != nil || !okRedir || target != "https://r2.example/ns/acme/app" || inner.lastRepo != "ns/acme/app" {
		t.Fatalf("Redirect = (%v, %q, %v), lastRepo=%q", okRedir, target, err, inner.lastRepo)
	}
}

func TestNamespaceMetadataStores_PRsCIAndOCIUserKeys(t *testing.T) {
	raw := ocimem.New()
	prStore := storage.NewNamespacePullRequestStore(storage.NewOCIPullRequestStore(raw), true)
	ciStore := storage.NewNamespaceCIStore(storage.NewOCICIStore(raw), true)
	keyStore := storage.NewOCIUserKeyStore(raw)

	ctxAcme := storage.WithNamespace(context.Background(), "acme")
	ctxBeta := storage.WithNamespace(context.Background(), "beta")

	// Pull requests with identical repo name "app/git" are isolated and stripped.
	prAcme, err := prStore.CreatePullRequest(ctxAcme, storage.PullRequest{
		Repo: "app/git", Title: "Acme PR", Author: "alice", SourceBranch: "feat", TargetBranch: "main", State: storage.PRStateOpen,
	})
	if err != nil || prAcme.Repo != "app/git" {
		t.Fatalf("CreatePullRequest(acme): pr=%+v err=%v", prAcme, err)
	}
	if _, err := prStore.CreatePullRequest(ctxBeta, storage.PullRequest{
		Repo: "app/git", Title: "Beta PR", Author: "bob", SourceBranch: "fix", TargetBranch: "main", State: storage.PRStateOpen,
	}); err != nil {
		t.Fatalf("CreatePullRequest(beta): %v", err)
	}
	acmePRs, err := prStore.ListPullRequests(ctxAcme, "app/git", "")
	if err != nil || len(acmePRs) != 1 || acmePRs[0].Title != "Acme PR" || acmePRs[0].Repo != "app/git" {
		t.Fatalf("acme PRs = %+v, err=%v", acmePRs, err)
	}

	// CI runs with identical repo name "app/git" are isolated and stripped.
	if _, err := ciStore.CreateCIRun(ctxAcme, storage.CIRun{
		ID: "run-acme", Repo: "app/git", Event: storage.CIEventPush, Ref: "refs/heads/main", RefName: "main", CommitSHA: "aaa", Status: storage.CIStatusQueued, CreatedAt: time.Now().UTC(),
	}, nil); err != nil {
		t.Fatalf("CreateCIRun(acme): %v", err)
	}
	betaRuns, err := ciStore.ListCIRuns(ctxBeta, "app/git", 10)
	if err != nil || len(betaRuns) != 0 {
		t.Fatalf("beta CI runs = %+v, err=%v; want empty", betaRuns, err)
	}

	// OCIUserKeyStore isolates identical fingerprints across namespaces.
	key := storage.UserKey{
		ID: "k1", UserID: "ts:100", Username: "alice@acme.com", Kind: storage.UserKeyKindSSH,
		Name: "laptop", Fingerprint: "SHA256:sharedfp", PublicKey: "ssh-ed25519 AAAA",
	}
	if _, err := keyStore.AddUserKey(ctxAcme, key); err != nil {
		t.Fatalf("AddUserKey(acme): %v", err)
	}
	if _, err := keyStore.AddUserKey(ctxAcme, key); !errors.Is(err, storage.ErrDuplicateUserKey) {
		t.Fatalf("duplicate AddUserKey in same namespace = %v, want ErrDuplicateUserKey", err)
	}
	keyBeta := key
	keyBeta.ID = "k2"
	keyBeta.UserID = "ts:200"
	keyBeta.Username = "alice@beta.com"
	if _, err := keyStore.AddUserKey(ctxBeta, keyBeta); err != nil {
		t.Fatalf("AddUserKey(beta) with same fingerprint failed: %v", err)
	}
	acmeKeys, err := keyStore.ListUserKeys(ctxAcme, "ts:100")
	if err != nil || len(acmeKeys) != 1 || acmeKeys[0].ID != "k1" {
		t.Fatalf("acme keys = %+v, err=%v", acmeKeys, err)
	}
}
