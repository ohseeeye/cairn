package storage_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
)

type stubCollector struct {
	calls atomic.Int32
}

func (s *stubCollector) GC(_ context.Context, opts storage.GCOptions) (storage.GCStats, error) {
	s.calls.Add(1)
	return storage.GCStats{
		ManifestsDeleted: 2,
		BlobsDeleted:     3,
		BytesFreed:       4096,
		DryRun:           opts.DryRun,
		RunAt:            time.Now().UTC(),
	}, nil
}

func TestGCRunnerRunsPeriodicallyAndCancelsCleanly(t *testing.T) {
	stub := &stubCollector{}
	runner := storage.NewGCRunner(stub, 20*time.Millisecond, storage.GCOptions{GracePeriod: 5 * time.Minute}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for stub.calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runner.Run returned error: %v", err)
	}
	if stub.calls.Load() < 2 {
		t.Fatalf("expected >= 2 GC runs, got %d", stub.calls.Load())
	}
	st := runner.Status()
	if !st.Enabled || !st.Supported || !st.HasLast || st.Runs < 2 || st.Last.BlobsDeleted != 3 || st.Last.BytesFreed != 4096 {
		t.Fatalf("unexpected GCStatus: %+v", st)
	}
}
