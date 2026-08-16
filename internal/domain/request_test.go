package domain

import (
	"errors"
	"testing"
	"time"
)

func TestNewStartsPending(t *testing.T) {
	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	r := New("req-1", "menace", "db-admin", "prod incident", time.Hour, base)

	if r.State != StatePending {
		t.Errorf("State = %q, want %q", r.State, StatePending)
	}
	if r.DecidedAt != nil {
		t.Errorf("DecidedAt = %v, want nil", r.DecidedAt)
	}
	if r.ExpiresAt != nil {
		t.Errorf("ExpiresAt = %v, want nil", r.ExpiresAt)
	}
}

func TestApproveSetsExpiry(t *testing.T) {
	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	r := New("req-1", "menace", "db-admin", "prod incident", time.Hour, base)

	if err := r.Approve("admin", base); err != nil {
		t.Fatalf("Approve() error = %v, want nil", err)
	}
	if r.State != StateApproved {
		t.Errorf("State = %q, want %q", r.State, StateApproved)
	}
	if r.DecidedAt == nil {
		t.Errorf("DecidedAt = nil, want non-nil")
	}
	if r.ExpiresAt == nil {
		t.Fatalf("ExpiresAt = nil, want non-nil")
	}
	expected := base.Add(time.Hour)
	if !r.ExpiresAt.Equal(expected) {
		t.Errorf("ExpiresAt = %v, want %v", *r.ExpiresAt, expected)
	}
}

func TestDoubleApprove(t *testing.T) {
	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	r := New("req-1", "menace", "db-admin", "prod incident", time.Hour, base)

	_ = r.Approve("alice", base)
	err := r.Approve("bob", base)
	if !errors.Is(err, ErrInvalidTransition) {
		t.Errorf("error = %v, want %v", err, ErrInvalidTransition)
	}
	if r.State != StateApproved {
		t.Errorf("State = %q, want %q", r.State, StateApproved)
	}
	if r.DecidedBy != "alice" {
		t.Errorf("DecidedBy = %q, want %q", r.DecidedBy, "alice")
	}
}

func TestDoubleDeny(t *testing.T) {
	base := time.Date(2026, 8, 6, 10, 0, 0, 0, time.UTC)

	r := New("req-1", "menace", "db-admin", "prod incident", time.Hour, base)

	_ = r.Deny("alice", base)
	err := r.Deny("bob", base)
	if !errors.Is(err, ErrInvalidTransition) {
		t.Errorf("error = %v, want %v", err, ErrInvalidTransition)
	}
	if r.State != StateDenied {
		t.Errorf("State = %q, want %q", r.State, StateDenied)
	}
	if r.DecidedBy != "alice" {
		t.Errorf("DecidedBy = %q, want %q", r.DecidedBy, "alice")
	}
}

func TestRevokePendingFails(t *testing.T) {
	created := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)

	r := New("req-1", "menace", "db-admin", "prod incident", time.Hour, created)

	err := r.Revoke("admin", created.Add(time.Minute))

	if !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("want ErrInvalidTransition, got %v", err)
	}
	if r.State != StatePending {
		t.Errorf("state changed on failed revoke: %v", r.State)
	}
}

func TestExpireFromApproved(t *testing.T) {
	base := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)

	r := New("req-1", "menace", "db-admin", "prod incident", time.Hour, base)
	if err := r.Approve("alice", base); err != nil {
		t.Fatalf("Approve() error = %v, want nil", err)
	}

	deadline := base.Add(time.Hour)
	if err := r.Expire(deadline); err != nil {
		t.Fatalf("Expire() error = %v, want nil", err)
	}

	if r.State != StateExpired {
		t.Errorf("State = %q, want %q", r.State, StateExpired)
	}
	if r.ClosedAt == nil {
		t.Fatalf("ClosedAt = nil, want non-nil")
	}
	if !r.ClosedAt.Equal(deadline) {
		t.Errorf("ClosedAt = %v, want %v", *r.ClosedAt, deadline)
	}
	// The clock closed this, not a person. Naming anyone here would be a
	// lie in the audit trail.
	if r.ClosedBy != "" {
		t.Errorf("ClosedBy = %q, want empty", r.ClosedBy)
	}
	// Approve recorded a real human decision; expiry must not erase it.
	if r.DecidedBy != "alice" {
		t.Errorf("DecidedBy = %q, want %q", r.DecidedBy, "alice")
	}
}

func TestExpireFromPending(t *testing.T) {
	base := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)

	r := New("req-1", "menace", "db-admin", "prod incident", time.Hour, base)

	if err := r.Expire(base.Add(24 * time.Hour)); err != nil {
		t.Fatalf("Expire() error = %v, want nil", err)
	}

	if r.State != StateExpired {
		t.Errorf("State = %q, want %q", r.State, StateExpired)
	}

	if r.DecidedBy != "" {
		t.Errorf("DecidedBy = %q, want empty", r.DecidedBy)
	}
	if r.DecidedAt != nil {
		t.Errorf("DecidedAt = %v, want nil", r.DecidedAt)
	}

	if r.ExpiresAt != nil {
		t.Errorf("ExpiresAt = %v, want nil", r.ExpiresAt)
	}
}

func TestExpireTerminalFails(t *testing.T) {
	base := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)

	r := New("req-1", "menace", "db-admin", "prod incident", time.Hour, base)
	if err := r.Deny("alice", base); err != nil {
		t.Fatalf("Deny() error = %v, want nil", err)
	}

	err := r.Expire(base.Add(time.Hour))

	if !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("Expire() error = %v, want %v", err, ErrInvalidTransition)
	}
	if r.State != StateDenied {
		t.Errorf("State = %q, want %q", r.State, StateDenied)
	}
	if r.ClosedAt != nil {
		t.Errorf("ClosedAt = %v, want nil after refused expire", r.ClosedAt)
	}
}

func TestDenyLeavesNoExpiry(t *testing.T) {
	base := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)

	r := New("req-1", "menace", "db-admin", "prod incident", time.Hour, base)

	if err := r.Deny("alice", base); err != nil {
		t.Fatalf("Deny() error = %v, want nil", err)
	}

	if r.State != StateDenied {
		t.Errorf("State = %q, want %q", r.State, StateDenied)
	}

	if r.ExpiresAt != nil {
		t.Errorf("ExpiresAt = %v, want nil on a denied request", r.ExpiresAt)
	}
	if r.IsActive(base) {
		t.Error("IsActive = true on a denied request, want false")
	}
}

func TestRevokeThenIsActive(t *testing.T) {
	base := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)

	r := New("req-1", "menace", "db-admin", "prod incident", time.Hour, base)
	if err := r.Approve("alice", base); err != nil {
		t.Fatalf("Approve() error = %v, want nil", err)
	}

	if !r.IsActive(base.Add(30 * time.Minute)) {
		t.Error("IsActive = false mid-window, want true")
	}

	cutoff := base.Add(45 * time.Minute)
	if err := r.Revoke("alice", cutoff); err != nil {
		t.Fatalf("Revoke() error = %v, want nil", err)
	}

	if r.State != StateRevoked {
		t.Errorf("State = %q, want %q", r.State, StateRevoked)
	}

	if r.IsActive(cutoff) {
		t.Error("IsActive = true after revoke, want false")
	}
	if r.ClosedBy != "alice" {
		t.Errorf("ClosedBy = %q, want %q", r.ClosedBy, "alice")
	}
}

func TestTerminalStates(t *testing.T) {
	testterminal := []struct {
		name  string
		state State
	}{
		{name: "denied", state: StateDenied},
		{name: "revoked", state: StateRevoked},
		{name: "expired", state: StateExpired},
	}
	for _, tt := range testterminal {
		t.Run(tt.name, func(t *testing.T) {
			if !tt.state.IsTerminal() {
				t.Errorf("IsTerminal() = false, want true for state %q", tt.state)
			}
		})
	}
}

func TestIsActiveAfterExpiry(t *testing.T) {
	base := time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)

	r := New("req-1", "menace", "db-admin", "prod incident", time.Hour, base)
	if err := r.Approve("alice", base); err != nil {
		t.Fatalf("Approve() error = %v, want nil", err)
	}

	expiry := base.Add(time.Hour)
	if r.IsActive(expiry) {
		t.Error("IsActive = true after expiry, want false")
	}
}
