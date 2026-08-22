package executor

import (
	"errors"
	"testing"
)

func TestUnixGrantRefusesUnknownRole(t *testing.T) {
	u := NewUnix(map[string]string{"dba": "jit-dba"})

	err := u.Grant(Grant{RequestID: "req-1", User: "alice", Role: "wheel"})

	if !errors.Is(err, ErrUnknownRole) {
		t.Errorf("Grant() error = %v, want ErrUnknownRole", err)
	}
}

func TestUnixRevokeRefusesUnknownRole(t *testing.T) {
	u := NewUnix(map[string]string{"dba": "jit-dba"})

	err := u.Revoke(Grant{RequestID: "req-1", User: "alice", Role: "wheel"})

	if !errors.Is(err, ErrUnknownRole) {
		t.Errorf("Revoke() error = %v, want ErrUnknownRole", err)
	}
}

// The executor is the last line. policy already constrains identities, but this
// must not depend on someone else having checked. A username reaching gpasswd
// unvalidated is the difference between an argument and an injection.
func TestUnixRejectsUnsafeUsername(t *testing.T) {
	u := NewUnix(map[string]string{"dba": "jit-dba"})

	unsafe := []string{
		"alice; rm -rf /",
		"alice$(id)",
		"alice`id`",
		"alice bob",
		"../../etc/passwd",
		"-a",
		"root\nalice",
		"",
		"Alice",
		"alice\x00bob",
	}

	for _, name := range unsafe {
		t.Run(name, func(t *testing.T) {
			if err := u.Grant(Grant{RequestID: "req-1", User: name, Role: "dba"}); !errors.Is(err, ErrGrantFailed) {
				t.Errorf("Grant(%q) error = %v, want ErrGrantFailed", name, err)
			}

			if err := u.Revoke(Grant{RequestID: "req-1", User: name, Role: "dba"}); !errors.Is(err, ErrRevokeFailed) {
				t.Errorf("Revoke(%q) error = %v, want ErrRevokeFailed", name, err)
			}
		})
	}
}

// The username check must run before the role lookup. If an unknown role short
// circuits first, a bad username on a known role is the case left untested.
func TestUnixChecksUsernameBeforeRole(t *testing.T) {
	u := NewUnix(map[string]string{"dba": "jit-dba"})

	err := u.Grant(Grant{RequestID: "req-1", User: "alice; rm -rf /", Role: "wheel"})

	if !errors.Is(err, ErrGrantFailed) {
		t.Errorf("Grant() error = %v, want ErrGrantFailed", err)
	}
}

func TestNewUnixCopiesRoleGroups(t *testing.T) {
	roles := map[string]string{"dba": "jit-dba"}

	u := NewUnix(roles)

	roles["admin"] = "root"

	if _, err := u.group("admin"); !errors.Is(err, ErrUnknownRole) {
		t.Error("caller mutated the role map after construction")
	}
}

func TestUnixGrantIsIdempotent(t *testing.T) {
	t.Skip("needs root and a real group: grant twice, expect nil both times and one membership")
}

func TestUnixRevokeAbsentGrantSucceeds(t *testing.T) {
	t.Skip("needs root and a real group: revoke a non-member, expect nil")
}

func TestFakeRecordsAndApplies(t *testing.T) {
	f := NewFake()

	g := Grant{RequestID: "req-1", User: "alice", Role: "dba"}

	if err := f.Grant(g); err != nil {
		t.Fatalf("Grant() error = %v, want nil", err)
	}

	if !f.Has("req-1") {
		t.Error("Has() = false after Grant, want true")
	}

	if err := f.Revoke(g); err != nil {
		t.Fatalf("Revoke() error = %v, want nil", err)
	}

	if f.Has("req-1") {
		t.Error("Has() = true after Revoke, want false")
	}

	want := []string{"grant:req-1", "revoke:req-1"}

	if len(f.Calls) != len(want) {
		t.Fatalf("Calls = %v, want %v", f.Calls, want)
	}

	for i := range want {
		if f.Calls[i] != want[i] {
			t.Errorf("Calls[%d] = %q, want %q", i, f.Calls[i], want[i])
		}
	}
}
