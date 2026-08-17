package policy

import (
	"errors"
	"testing"
	"time"
)

func TestCheckRequest(t *testing.T) {
	p := New([]Role{
		{Name: "dba", MaxDuration: 4 * time.Hour},
		{Name: "netadmin", MaxDuration: 30 * time.Minute},
	})

	tests := []struct {
		name     string
		role     string
		reason   string
		duration time.Duration
		wantErr  error
	}{
		{
			name:     "unknown role checked before duration",
			role:     "unknown",
			reason:   "valid enough reason",
			duration: -time.Hour,
			wantErr:  ErrUnknownRole,
		},
		{
			name:     "zero duration",
			role:     "dba",
			reason:   "valid enough reason",
			duration: 0,
			wantErr:  ErrInvalidDuration,
		},
		{
			name:     "negative duration",
			role:     "dba",
			reason:   "valid enough reason",
			duration: -time.Hour,
			wantErr:  ErrInvalidDuration,
		},
		{
			name:     "duration exactly at max",
			role:     "dba",
			reason:   "valid enough reason",
			duration: 4 * time.Hour,
			wantErr:  nil,
		},
		{
			name:     "duration over max",
			role:     "dba",
			reason:   "valid enough reason",
			duration: 4*time.Hour + time.Nanosecond,
			wantErr:  ErrDurationTooLong,
		},
		{
			name:     "reason exactly 15",
			role:     "dba",
			reason:   "123456789012345",
			duration: time.Hour,
			wantErr:  nil,
		},
		{
			name:     "reason 14 characters",
			role:     "dba",
			reason:   "12345678901234",
			duration: time.Hour,
			wantErr:  ErrReasonTooShort,
		},
		{
			name:     "reason 15 characters, all whitespace",
			role:     "dba",
			reason:   "               ",
			duration: time.Hour,
			wantErr:  ErrReasonTooShort,
		},
		{
			// 16 runes, 48 bytes. Long enough either way.
			name:     "unicode reason long enough in runes",
			role:     "dba",
			reason:   "んにちは世界こんにちは界こんにち",
			duration: time.Hour,
			wantErr:  nil,
		},
		{
			// 5 runes but 15 bytes: a byte-counting length check would
			// wrongly accept this. Only counting runes rejects it.
			name:     "unicode reason too short in runes but 15 bytes",
			role:     "dba",
			reason:   "パスワード",
			duration: time.Hour,
			wantErr:  ErrReasonTooShort,
		},
		{
			name:     "second role has its own shorter maximum",
			role:     "netadmin",
			reason:   "rotating the core switch config",
			duration: 31 * time.Minute,
			wantErr:  ErrDurationTooLong,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := p.CheckRequest(tt.role, tt.reason, tt.duration)

			if !errors.Is(err, tt.wantErr) {
				t.Errorf("got %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestCheckApproval(t *testing.T) {
	p := New([]Role{
		{Name: "dba", MaxDuration: 4 * time.Hour, Approvers: []string{"alice", "bob"}},
	})

	tests := []struct {
		name      string
		role      string
		requester string
		approver  string
		wantErr   error
	}{
		{
			name:      "unknown role",
			role:      "unknown",
			requester: "alice",
			approver:  "bob",
			wantErr:   ErrUnknownRole,
		},
		{
			name:      "self approval",
			role:      "dba",
			requester: "alice",
			approver:  "alice",
			wantErr:   ErrSelfApproval,
		},
		{
			name:      "not an approver",
			role:      "dba",
			requester: "charlie",
			approver:  "david",
			wantErr:   ErrNotAnApprover,
		},
		{
			name:      "valid approval",
			role:      "dba",
			requester: "charlie",
			approver:  "alice",
			wantErr:   nil,
		},
		{
			name:      "invalid identity",
			role:      "dba",
			requester: "Alice",
			approver:  "alice",
			wantErr:   ErrInvalidIdentity,
		},
		{
			name:      "invalid identity",
			role:      "dba",
			requester: "alice",
			approver:  "ALICE",
			wantErr:   ErrInvalidIdentity,
		},
		{
			name:      "invalid identity",
			role:      "dba",
			requester: "alice ",
			approver:  "alice",
			wantErr:   ErrInvalidIdentity,
		},
		{
			name:      "invalid identity",
			role:      "dba",
			requester: "",
			approver:  "alice",
			wantErr:   ErrInvalidIdentity,
		},
		{
			name:      "invalid identity checked before role",
			role:      "unknown",
			requester: "Alice",
			approver:  "alice",
			wantErr:   ErrInvalidIdentity,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := p.CheckApproval(tt.role, tt.requester, tt.approver)

			if !errors.Is(err, tt.wantErr) {
				t.Errorf("got %v, want %v", err, tt.wantErr)
			}
		})
	}
}
