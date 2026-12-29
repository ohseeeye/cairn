package packages

import (
	"archive/zip"
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"github.com/ohseeeye/cairn/internal/storage/sqlite"
	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
)

func TestStreamBlobHashesLimitsAndStaging(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		s, err := sqlite.New(t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		runStreamBlobChecks(t, s, true)
	})
	t.Run("memory", func(t *testing.T) {
		runStreamBlobChecks(t, ocimem.New(), false)
	})
}

func runStreamBlobChecks(t *testing.T, reg oci.Registry, expectPruned bool) {
	t.Helper()

	// Build a ZIP payload larger than tailCacheSize so BlobReaderAt exercises
	// both tail-cached reads and mid-file range reads.
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	bigData := bytes.Repeat([]byte("hello-stream-zip-"), 6000) // ~102 KiB
	w1, err := zw.Create("big.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w1.Write(bigData)
	w2, err := zw.Create("meta.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.Write([]byte("expected-meta-content"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	payload := zipBuf.Bytes()

	s256 := sha256.Sum256(payload)
	s1 := sha1.Sum(payload)
	s512 := sha512.Sum512(payload)
	m5 := md5.Sum(payload)

	// 1. Stream into StagingRepo computing all hashes in one pass.
	staged, err := StreamBlob(t.Context(), reg, StagingRepo, bytes.NewReader(payload), StreamOptions{
		MaxBytes:       int64(len(payload)),
		MediaType:      "application/zip",
		RejectEmpty:    true,
		ComputeSHA1:    true,
		ComputeSHA512:  true,
		ComputeMD5:     true,
		ExpectedSHA256: hex.EncodeToString(s256[:]),
		ExpectedMD5:    hex.EncodeToString(m5[:]),
	})
	if err != nil {
		t.Fatalf("StreamBlob: %v", err)
	}
	if staged.Size != int64(len(payload)) ||
		staged.SHA256 != hex.EncodeToString(s256[:]) ||
		staged.SHA1 != hex.EncodeToString(s1[:]) ||
		!bytes.Equal(staged.SHA512, s512[:]) ||
		staged.MD5 != hex.EncodeToString(m5[:]) {
		t.Fatalf("unexpected hashes/size: %+v", staged)
	}

	// 2. Inspect ZIP directly from blob store via BlobReaderAt (no /tmp file).
	ra := NewBlobReaderAt(t.Context(), reg, StagingRepo, staged.Descriptor.Digest, staged.Size)
	zr, err := zip.NewReader(ra, staged.Size)
	if err != nil {
		t.Fatalf("zip.NewReader(BlobReaderAt): %v", err)
	}
	var gotMeta string
	for _, f := range zr.File {
		if f.Name == "meta.txt" {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			gotMeta = string(b)
		}
	}
	if gotMeta != "expected-meta-content" {
		t.Fatalf("zip meta.txt = %q; want expected-meta-content", gotMeta)
	}

	// 3. Zero-copy promote into target repo and clean up staging.
	promoted, err := PromoteStagedBlob(t.Context(), reg, staged.Descriptor, "acme/test", "application/zip")
	if err != nil {
		t.Fatalf("PromoteStagedBlob: %v", err)
	}
	CleanupStagedBlob(t.Context(), reg, staged.Descriptor.Digest)

	br, err := reg.GetBlob(t.Context(), "acme/test", promoted.Digest)
	if err != nil {
		t.Fatalf("GetBlob after promote: %v", err)
	}
	gotBytes, _ := io.ReadAll(br)
	_ = br.Close()
	if !bytes.Equal(gotBytes, payload) {
		t.Fatal("promoted blob bytes mismatch")
	}

	if expectPruned {
		for repoName, err := range reg.Repositories(t.Context(), "") {
			if err != nil {
				t.Fatal(err)
			}
			if repoName == StagingRepo {
				t.Fatalf("expected %s to be pruned from repositories after cleanup", StagingRepo)
			}
		}
	}

	// 4. MaxBytes overflow and digest mismatch cancel upload cleanly.
	_, err = StreamBlob(t.Context(), reg, "acme/test", bytes.NewReader([]byte("123456")), StreamOptions{MaxBytes: 5})
	if !errors.Is(err, ErrStreamTooLarge) {
		t.Fatalf("overflow err = %v; want ErrStreamTooLarge", err)
	}
	_, err = StreamBlob(t.Context(), reg, "acme/test", bytes.NewReader([]byte("abc")), StreamOptions{ExpectedSHA256: "0000"})
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("mismatch err = %v; want ErrDigestMismatch", err)
	}
	_, err = StreamBlob(t.Context(), reg, "acme/test", bytes.NewReader(nil), StreamOptions{RejectEmpty: true})
	if !errors.Is(err, ErrStreamEmpty) {
		t.Fatalf("empty err = %v; want ErrStreamEmpty", err)
	}
}
