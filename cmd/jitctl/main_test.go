package main

import (
	"strings"
	"testing"
	"time"

	"github.com/HariCipher/JitAccess/internal/domain"
)

func TestEffectiveState(t *testing.T) {
	now := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)

	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)

	tests := []struct {
		name string
		req  domain.Request
		want domain.State
	}{
		{
			name: "approved and still inside the window",
			req:  domain.Request{State: domain.StateApproved, ExpiresAt: &future},
			want: domain.StateApproved,
		},
		{
			name: "approved but the window has passed",
			req:  domain.Request{State: domain.StateApproved, ExpiresAt: &past},
			want: domain.StateExpired,
		},
		{
			name: "approved exactly at expiry is over",
			req:  domain.Request{State: domain.StateApproved, ExpiresAt: &now},
			want: domain.StateExpired,
		},
		{
			name: "pending has no expiry to read",
			req:  domain.Request{State: domain.StatePending},
			want: domain.StatePending,
		},
		{
			// Revoked before the window closed. Reporting this as expired would
			// hide that a human ended it early.
			name: "revoked stays revoked inside the window",
			req:  domain.Request{State: domain.StateRevoked, ExpiresAt: &future},
			want: domain.StateRevoked,
		},
		{
			name: "revoked stays revoked past the window",
			req:  domain.Request{State: domain.StateRevoked, ExpiresAt: &past},
			want: domain.StateRevoked,
		},
		{
			name: "denied has no expiry",
			req:  domain.Request{State: domain.StateDenied},
			want: domain.StateDenied,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := effectiveState(tt.req, now); got != tt.want {
				t.Errorf("effectiveState() = %q, want %q", got, tt.want)
			}
		})
	}
}

// grantFor must survive a request with no expiry. Dereferencing ExpiresAt here
// unconditionally is what crashed revoke on a pending request.
func TestGrantForHandlesMissingExpiry(t *testing.T) {
	req := domain.Request{ID: "req-1", User: "alice", Role: "dba"}

	g := grantFor(&req)

	if g.RequestID != "req-1" || g.User != "alice" || g.Role != "dba" {
		t.Errorf("grantFor() = %+v", g)
	}

	if !g.ExpiresAt.IsZero() {
		t.Errorf("ExpiresAt = %v, want zero", g.ExpiresAt)
	}
}

func TestGrantForCopiesExpiry(t *testing.T) {
	expires := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)

	req := domain.Request{ID: "req-1", User: "alice", Role: "dba", ExpiresAt: &expires}

	if got := grantFor(&req); !got.ExpiresAt.Equal(expires) {
		t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, expires)
	}
}

func TestFindRequest(t *testing.T) {
	requests := []domain.Request{
		{ID: "req-1", User: "alice"},
		{ID: "req-2", User: "bob"},
	}

	got, err := findRequest(requests, "req-2")
	if err != nil {
		t.Fatalf("findRequest() error = %v, want nil", err)
	}

	if got.User != "bob" {
		t.Errorf("User = %q, want %q", got.User, "bob")
	}

	// The returned pointer must alias the slice, or transitions applied to it
	// are silently dropped when the caller saves the slice.
	got.User = "carol"

	if requests[1].User != "carol" {
		t.Error("findRequest returned a copy: mutations would not be saved")
	}

	if _, err := findRequest(requests, "req-99"); err == nil {
		t.Error("findRequest() error = nil for a missing ID, want error")
	}
}

func TestStateDirRespectsEnv(t *testing.T) {
	t.Setenv("JIT_ACCESS_STATE_DIR", "/somewhere/else")

	if got := stateDir(); got != "/somewhere/else" {
		t.Errorf("stateDir() = %q, want %q", got, "/somewhere/else")
	}

	t.Setenv("JIT_ACCESS_STATE_DIR", "")

	if got := stateDir(); got != defaultStateDir {
		t.Errorf("stateDir() = %q, want %q", got, defaultStateDir)
	}
}

// A subcommand that main dispatches but the manual never mentions is a
// subcommand nobody can discover. This fails the moment the two lists drift.
func TestEveryDispatchedCommandIsDocumented(t *testing.T) {
	dispatched := []string{"request", "approve", "deny", "revoke", "list", "verify", "reap", "help"}

	documented := make(map[string]bool, len(commands))
	for _, c := range commands {
		documented[c.name] = true
	}

	for _, name := range dispatched {
		if !documented[name] {
			t.Errorf("command %q is dispatched in main but has no manual entry", name)
		}
	}

	if len(commands) != len(dispatched) {
		t.Errorf("manual documents %d commands, main dispatches %d", len(commands), len(dispatched))
	}
}

func TestEveryManualEntryIsComplete(t *testing.T) {
	for _, c := range commands {
		if c.summary == "" || c.usage == "" || c.detail == "" {
			t.Errorf("manual entry %q is missing a summary, usage or detail", c.name)
		}

		if !strings.HasPrefix(c.usage, "jitctl "+c.name) {
			t.Errorf("manual entry %q usage line = %q, want it to start with %q", c.name, c.usage, "jitctl "+c.name)
		}
	}
}

func TestHelpRefusesUnknownTopic(t *testing.T) {
	if err := printCommand("frobnicate"); err == nil {
		t.Error("printCommand() error = nil for an unknown topic, want error")
	}
}
