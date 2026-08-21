package audit

import (
	"testing"
	"time"
)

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

	log.Append("request", "alice", "req-1", baseTime)
	log.Append("approve", "bob", "req-1", baseTime.Add(time.Minute))

	if len(log.Entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(log.Entries))
	}

	if log.Entries[0].PrevHash != "" {
		t.Errorf("first PrevHash = %q, want empty", log.Entries[0].PrevHash)
	}

	if log.Entries[1].PrevHash != log.Entries[0].Hash {
		t.Errorf("second PrevHash does not match first Hash")
	}

	if !log.Verify() {
		t.Error("Verify() = false, want true")
	}

	log.Entries[0].Action = "tampered"

	if log.Verify() {
		t.Error("Verify() = true after tampering, want false")
	}
}

func TestVerifyDetectsRenumbering(t *testing.T) {
	baseTime := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	var log Log

	log.Append("request", "alice", "req-1", baseTime)
	log.Append("approve", "bob", "req-1", baseTime.Add(time.Minute))

	if !log.Verify() {
		t.Fatal("Verify() = false before tampering, want true")
	}

	// Renumber the last entry and re-hash it so the digest stays self-consistent.
	log.Entries[1].ID = 99
	log.Entries[1].Hash = hashAudit(log.Entries[1])

	if log.Verify() {
		t.Error("Verify() = true after renumbering, want false")
	}
}
