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
			name:     "unknown role",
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
			name:     "reason 14 charecters",
			role:     "dba",
			reason:   "12345678901234",
			duration: time.Hour,
			wantErr:  ErrReasonTooShort,
		},
		{
			name:     "reason 15 charecters with whitespace",
			role:     "dba",
			reason:   "               ",
			duration: time.Hour,
			wantErr:  ErrReasonTooShort,
		},
		{
			name:     "reason Unicode",
			role:     "dba",
			reason:   "んにちは世界こんにちは界こんにち",
			duration: time.Hour,
			wantErr:  nil,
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
