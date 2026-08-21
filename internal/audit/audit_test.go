package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustAppend(t *testing.T, l *Log, action, actor, requestID string, now time.Time) {
	t.Helper()

	if err := l.Append(action, actor, requestID, now); err != nil {
		t.Fatalf("Append() error = %v, want nil", err)
	}
}

func TestHashAuditDeterministic(t *testing.T) {
	baseTime := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	audit := Audit{
		ID:        1,
		Time:      baseTime,
		RequestID: "req-1",
		Action:    "approve",
		Actor:     "admin",
		PrevHash:  "prevhash",
	}
	hash := hashAudit(audit)
	if hash == "" {
		t.Error("Expected non-empty hash")
	}
	hash2 := hashAudit(audit)
	if hash != hash2 {
		t.Errorf("Expected deterministic hash, got %s and %s", hash, hash2)
	}
}

func TestHashAuditFieldBoundaries(t *testing.T) {
	baseTime := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)
	audit1 := Audit{
		ID:        1,
		Time:      baseTime,
		RequestID: "req-1",
		Action:    "ab",
		Actor:     "c",
		PrevHash:  "prevhash",
	}

	audit2 := Audit{
		ID:        1,
		Time:      baseTime,
		RequestID: "req-1",
		Action:    "a",
		Actor:     "bc",
		PrevHash:  "prevhash",
	}
	hash1 := hashAudit(audit1)
	hash2 := hashAudit(audit2)

	if hash1 == "" {
		t.Error("Expected non-empty hash")
	}
	if hash1 == hash2 {
		t.Errorf("Expected different hashes for different field boundaries, got %s and %s", hash1, hash2)
	}
}

func TestHashAuditFields(t *testing.T) {
	baseTime := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)
	audit1 := Audit{
		ID:        1,
		Time:      baseTime,
		RequestID: "req-1",
		Action:    "approve",
		Actor:     "alice",
		PrevHash:  "prevhash",
	}
	audit2 := Audit{
		ID:        2,
		Time:      baseTime,
		RequestID: "req-1",
		Action:    "approve",
		Actor:     "alice",
		PrevHash:  "prevhash",
	}
	hash1 := hashAudit(audit1)
	hash2 := hashAudit(audit2)

	if hash1 == hash2 {
		t.Errorf("changing ID did not change hash, got %s and %s", hash1, hash2)
	}
	audit3 := audit1
	audit3.Time = baseTime.Add(time.Minute)

	hash3 := hashAudit(audit3)
	if hash1 == hash3 {
		t.Error("changing Time did not change hash")
	}

	audit4 := audit1
	audit4.RequestID = "req-2"
	hash4 := hashAudit(audit4)
	if hash1 == hash4 {
		t.Error("changing RequestID did not change hash")
	}

	audit5 := audit1
	audit5.Action = "deny"
	hash5 := hashAudit(audit5)
	if hash1 == hash5 {
		t.Error("changing Action did not change hash")
	}

	audit6 := audit1
	audit6.Actor = "bob"
	hash6 := hashAudit(audit6)
	if hash1 == hash6 {
		t.Error("changing Actor did not change hash")
	}

	audit7 := audit1
	audit7.PrevHash = "newprevhash"
	hash7 := hashAudit(audit7)
	if hash1 == hash7 {
		t.Error("changing PrevHash did not change hash")
	}
}

func TestLogChain(t *testing.T) {
	baseTime := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	var log Log

	mustAppend(t, &log, "request", "alice", "req-1", baseTime)
	mustAppend(t, &log, "approve", "bob", "req-1", baseTime.Add(time.Minute))

	entries := log.Entries()

	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}

	if entries[0].PrevHash != GenesisHash {
		t.Errorf("first PrevHash = %q, want %q", entries[0].PrevHash, GenesisHash)
	}

	if entries[1].PrevHash != entries[0].Hash {
		t.Errorf("second PrevHash does not match first Hash")
	}

	if err := log.Verify(); err != nil {
		t.Errorf("Verify() = %v, want nil", err)
	}

	log.entries[0].Action = "tampered"

	if err := log.Verify(); !errors.Is(err, ErrHashMismatch) {
		t.Errorf("Verify() = %v, want ErrHashMismatch", err)
	}
}

func TestVerifyDetectsRenumbering(t *testing.T) {
	baseTime := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	var log Log

	mustAppend(t, &log, "request", "alice", "req-1", baseTime)
	mustAppend(t, &log, "approve", "bob", "req-1", baseTime.Add(time.Minute))

	if err := log.Verify(); err != nil {
		t.Fatalf("Verify() = %v before tampering, want nil", err)
	}

	// Renumber the last entry and re-hash it so the digest stays self-consistent.
	log.entries[1].ID = 99
	log.entries[1].Hash = hashAudit(log.entries[1])

	if err := log.Verify(); !errors.Is(err, ErrBadSequence) {
		t.Errorf("Verify() = %v, want ErrBadSequence", err)
	}
}

// The file must only ever grow. After a third append, the bytes written by the
// first two must still be there, byte for byte, at the front of the file. A
// rewrite that happened to produce a valid chain would still fail this.
func TestAppendIsAppendOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	log := NewLog(path)

	mustAppend(t, log, "request", "alice", "req-1", base)
	mustAppend(t, log, "approve", "bob", "req-1", base.Add(time.Minute))

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v, want nil", err)
	}

	mustAppend(t, log, "revoke", "bob", "req-1", base.Add(2*time.Minute))

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v, want nil", err)
	}

	if len(after) <= len(before) {
		t.Fatalf("file did not grow: %d bytes then %d", len(before), len(after))
	}

	if string(after[:len(before)]) != string(before) {
		t.Error("earlier bytes changed: the log was rewritten, not appended to")
	}

	if got := strings.Count(string(after), "\n"); got != 3 {
		t.Errorf("got %d lines, want 3", got)
	}
}

func TestOpenRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	log := NewLog(path)

	mustAppend(t, log, "request", "alice", "req-1", base)
	mustAppend(t, log, "approve", "bob", "req-1", base.Add(time.Minute))

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("Open() error = %v, want nil", err)
	}

	if reopened.Len() != log.Len() {
		t.Fatalf("Len() = %d, want %d", reopened.Len(), log.Len())
	}

	// The head surviving the round trip is the real assertion: it proves the
	// timestamps rehash identically after passing through JSON.
	if reopened.Head() != log.Head() {
		t.Errorf("Head() = %q, want %q", reopened.Head(), log.Head())
	}
}

func TestOpenRejectsTamperedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	log := NewLog(path)

	mustAppend(t, log, "request", "alice", "req-1", base)
	mustAppend(t, log, "approve", "bob", "req-1", base.Add(time.Minute))

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v, want nil", err)
	}

	edited := strings.Replace(string(data), `"actor":"bob"`, `"actor":"eve"`, 1)
	if edited == string(data) {
		t.Fatal("test setup: nothing was replaced")
	}

	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v, want nil", err)
	}

	if _, err := Open(path); !errors.Is(err, ErrHashMismatch) {
		t.Errorf("Open() error = %v, want ErrHashMismatch", err)
	}
}

// Lopping entries off the end leaves a chain that verifies perfectly. Only the
// anchor notices.
func TestVerifyAgainstDetectsTruncation(t *testing.T) {
	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	var log Log

	mustAppend(t, &log, "request", "alice", "req-1", base)
	mustAppend(t, &log, "approve", "bob", "req-1", base.Add(time.Minute))
	mustAppend(t, &log, "approve", "alice", "req-666", base.Add(2*time.Minute))

	anchor := log.Anchor()

	log.entries = log.entries[:2]

	if err := log.Verify(); err != nil {
		t.Fatalf("Verify() = %v, want nil: a truncated chain is still self-consistent", err)
	}

	if err := log.VerifyAgainst(anchor); !errors.Is(err, ErrTruncated) {
		t.Errorf("VerifyAgainst() = %v, want ErrTruncated", err)
	}
}

// Rebuilding the whole log from scratch recomputes every hash, so Verify passes
// and the entry count matches. The head is the only thing that differs.
func TestVerifyAgainstDetectsWholesaleRewrite(t *testing.T) {
	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	var original Log

	mustAppend(t, &original, "request", "alice", "req-1", base)
	mustAppend(t, &original, "approve", "bob", "req-1", base.Add(time.Minute))

	anchor := original.Anchor()

	var forged Log

	mustAppend(t, &forged, "request", "alice", "req-1", base)
	mustAppend(t, &forged, "deny", "bob", "req-1", base.Add(time.Minute))

	if err := forged.Verify(); err != nil {
		t.Fatalf("Verify() = %v, want nil: a forged chain is internally consistent", err)
	}

	if forged.Len() != anchor.Count {
		t.Fatalf("test setup: forged length %d, anchor count %d", forged.Len(), anchor.Count)
	}

	if err := forged.VerifyAgainst(anchor); !errors.Is(err, ErrHeadMismatch) {
		t.Errorf("VerifyAgainst() = %v, want ErrHeadMismatch", err)
	}
}

// An append that cannot reach the disk must not land in memory either.
// Otherwise the next entry chains onto a predecessor that was never recorded.
func TestAppendLeavesLogUntouchedOnWriteFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no-such-dir", "audit.jsonl")

	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	log := NewLog(path)

	if err := log.Append("request", "alice", "req-1", base); err == nil {
		t.Fatal("Append() error = nil, want error")
	}

	if log.Len() != 0 {
		t.Errorf("Len() = %d, want 0", log.Len())
	}

	if log.Head() != GenesisHash {
		t.Errorf("Head() = %q, want %q", log.Head(), GenesisHash)
	}
}

func TestAnchorRoundTrip(t *testing.T) {
	dir := t.TempDir()

	path := filepath.Join(dir, "anchor.json")

	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	log := NewLog(filepath.Join(dir, "audit.jsonl"))

	mustAppend(t, log, "request", "alice", "req-1", base)

	if err := SaveAnchor(path, log.Anchor()); err != nil {
		t.Fatalf("SaveAnchor() error = %v, want nil", err)
	}

	loaded, err := LoadAnchor(path)
	if err != nil {
		t.Fatalf("LoadAnchor() error = %v, want nil", err)
	}

	if err := log.VerifyAgainst(loaded); err != nil {
		t.Errorf("VerifyAgainst() = %v, want nil", err)
	}
}

// A first run has no anchor file and no entries. That must verify clean, not
// look like a log that lost everything.
func TestLoadAnchorMissingIsGenesis(t *testing.T) {
	a, err := LoadAnchor(filepath.Join(t.TempDir(), "anchor.json"))
	if err != nil {
		t.Fatalf("LoadAnchor() error = %v, want nil", err)
	}

	var log Log

	if err := log.VerifyAgainst(a); err != nil {
		t.Errorf("VerifyAgainst() = %v, want nil", err)
	}
}

// Entries must hand back a copy. Mutating what it returns must not reach the log.
func TestEntriesReturnsCopy(t *testing.T) {
	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	var log Log

	mustAppend(t, &log, "request", "alice", "req-1", base)

	got := log.Entries()
	got[0].Actor = "eve"

	if err := log.Verify(); err != nil {
		t.Errorf("Verify() = %v after mutating the returned slice, want nil", err)
	}

	if log.Entries()[0].Actor != "alice" {
		t.Error("mutating the returned slice changed the log")
	}
}
