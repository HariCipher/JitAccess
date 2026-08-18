package store

import (
	"os"
	"testing"
	"time"

	"github.com/HariCipher/JitAccess/internal/domain"
)

func TestStoreSaveLoad(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "store_test_*.json")
	if err != nil {
		t.Fatalf("CreateTemp() error = %v, want nil", err)
	}
	tmpFile.Close()
	defer os.Remove(tmpFile.Name())

	store := New(tmpFile.Name())

	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	approved := domain.New(
		"req-3",
		"alice",
		"dba",
		"production incident",
		time.Hour,
		base,
	)

	if err := approved.Approve("bob", base); err != nil {
		t.Fatalf("Approve() error = %v, want nil", err)
	}

	requests := []domain.Request{
		*domain.New("req-1", "alice", "dba", "prod incident", time.Hour, base),
		*domain.New("req-2", "bob", "netadmin", "network issue", 30*time.Minute, base),
		*approved,
	}

	if err := store.Save(requests); err != nil {
		t.Fatalf("Save() error = %v, want nil", err)
	}

	loadedRequests, err := store.Load()
	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}

	if len(loadedRequests) != len(requests) {
		t.Fatalf("len(loadedRequests) = %d, want %d", len(loadedRequests), len(requests))
	}

	for i, r := range loadedRequests {
		want := requests[i]

		if r.ID != want.ID ||
			r.User != want.User ||
			r.Role != want.Role ||
			r.Reason != want.Reason ||
			r.Duration != want.Duration {
			t.Errorf("loadedRequests[%d] = %+v, want %+v", i, r, want)
		}

		if r.State != want.State {
			t.Errorf("State = %q, want %q", r.State, want.State)
		}

		if r.DecidedBy != want.DecidedBy {
			t.Errorf("DecidedBy = %q, want %q", r.DecidedBy, want.DecidedBy)
		}

		if r.DecidedAt == nil {
			t.Fatalf("DecidedAt = nil, want non-nil")
		}

		if want.DecidedAt == nil || !r.DecidedAt.Equal(*want.DecidedAt) {
			t.Errorf("DecidedAt = %v, want %v", r.DecidedAt, want.DecidedAt)
		}

		if r.ExpiresAt == nil {
			t.Fatalf("ExpiresAt = nil, want non-nil")
		}

		if want.ExpiresAt == nil || !r.ExpiresAt.Equal(*want.ExpiresAt) {
			t.Errorf("ExpiresAt = %v, want %v", r.ExpiresAt, want.ExpiresAt)
		}
	}
}

func TestStoreLoadMissing(t *testing.T) {
	store := New("/tmp/jitaccess-file-that-does-not-exist.json")

	requests, err := store.Load()

	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}

	if len(requests) != 0 {
		t.Errorf("len(requests) = %d, want 0", len(requests))
	}
}

func TestStoreLoadInvalidJSON(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "store_invalid_*.json")
	if err != nil {
		t.Fatalf("CreateTemp() error = %v", err)
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.WriteString("this is not json"); err != nil {
		t.Fatalf("WriteString() error = %v", err)
	}

	if err := tmpFile.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	store := New(tmpFile.Name())

	_, err = store.Load()

	if err == nil {
		t.Error("Load() error = nil, want error")
	}
}
