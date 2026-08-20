package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/HariCipher/JitAccess/internal/domain"
)

func TestStoreSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "requests.json")

	store := New(path)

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

		if !r.CreatedAt.Equal(want.CreatedAt) {
			t.Errorf("CreatedAt = %v, want %v", r.CreatedAt, want.CreatedAt)
		}

		if want.State == domain.StateApproved {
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
}

func TestStoreLoadMissing(t *testing.T) {
	store := New(filepath.Join(t.TempDir(), "does-not-exist.json"))

	requests, err := store.Load()

	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}

	if len(requests) != 0 {
		t.Errorf("len(requests) = %d, want 0", len(requests))
	}
}

func TestStoreLoadInvalidJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "requests.json")

	if err := os.WriteFile(path, []byte("this is not json"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	store := New(path)

	_, err := store.Load()

	if err == nil {
		t.Error("Load() error = nil, want error")
	}
}

// A second Save must replace the file, not append to it or leave the old
// records behind. A revoked grant that survives a Save is a live grant.
func TestStoreSaveOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "requests.json")

	store := New(path)

	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	first := []domain.Request{
		*domain.New("req-1", "alice", "dba", "prod incident", time.Hour, base),
		*domain.New("req-2", "bob", "netadmin", "network issue", time.Hour, base),
	}

	if err := store.Save(first); err != nil {
		t.Fatalf("Save() error = %v, want nil", err)
	}

	second := []domain.Request{
		*domain.New("req-3", "carol", "dba", "index rebuild", time.Hour, base),
	}

	if err := store.Save(second); err != nil {
		t.Fatalf("Save() error = %v, want nil", err)
	}

	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}

	if len(loaded) != 1 {
		t.Fatalf("len(loaded) = %d, want 1", len(loaded))
	}

	if loaded[0].ID != "req-3" {
		t.Errorf("loaded[0].ID = %q, want %q", loaded[0].ID, "req-3")
	}
}

// The temp file used for the atomic write must never be left behind. A stale
// .tmp full of grant records is an unnoticed copy of privileged state.
func TestStoreSaveLeavesNoTempFile(t *testing.T) {
	dir := t.TempDir()

	store := New(filepath.Join(dir, "requests.json"))

	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	requests := []domain.Request{
		*domain.New("req-1", "alice", "dba", "prod incident", time.Hour, base),
	}

	if err := store.Save(requests); err != nil {
		t.Fatalf("Save() error = %v, want nil", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir() error = %v, want nil", err)
	}

	if len(entries) != 1 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("dir contains %v, want only requests.json", names)
	}

	if entries[0].Name() != "requests.json" {
		t.Errorf("entries[0] = %q, want %q", entries[0].Name(), "requests.json")
	}
}

// Save must not fail on a store file that does not exist yet: the first run of
// the broker has no file, and a broker that cannot write its first grant is
// no broker at all.
func TestStoreSaveEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "requests.json")

	store := New(path)

	if err := store.Save([]domain.Request{}); err != nil {
		t.Fatalf("Save() error = %v, want nil", err)
	}

	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}

	if len(loaded) != 0 {
		t.Errorf("len(loaded) = %d, want 0", len(loaded))
	}
}
