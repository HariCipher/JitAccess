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
