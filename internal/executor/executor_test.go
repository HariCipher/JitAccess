package executor

import (
	"errors"
	"os"
	"os/exec"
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

// testGroup is the group these tests move a real account in and out of. It must
// already exist on the host; the tests refuse to create it, because a test that
// creates groups is a test that can leave them behind.
const testGroup = "jit-dba"

// rootOnly skips unless this process can actually change group membership and
// the fixtures it needs are present. Skipping is honest here: the alternative
// is a test that fails for everyone who is not root and teaches them nothing.
func rootOnly(t *testing.T) string {
	t.Helper()

	if os.Geteuid() != 0 {
		t.Skip("needs root: gpasswd cannot change group membership otherwise")
	}

	if _, exists, err := groupMembers(testGroup); err != nil || !exists {
		t.Skipf("needs the %s group to exist on this host", testGroup)
	}

	// The account to move. Under sudo this is the human who invoked it, which
	// is a real unprivileged account and exactly what a grant targets.
	user := os.Getenv("SUDO_USER")
	if user == "" {
		user = "root"
	}

	if err := exec.Command("id", user).Run(); err != nil {
		t.Skipf("test user %q does not exist on this host", user)
	}

	return user
}

func TestUnixGrantIsIdempotent(t *testing.T) {
	user := rootOnly(t)

	u := NewUnix(map[string]string{"dba": testGroup})
	g := Grant{RequestID: "req-idempotent", User: user, Role: "dba"}

	// Leave the host as we found it even if an assertion below fails.
	t.Cleanup(func() { u.Revoke(g) })

	if err := u.Grant(g); err != nil {
		t.Fatalf("first Grant() error = %v, want nil", err)
	}

	// The second grant is the point. A crash between the executor and the store
	// leaves a request that looks unapplied, so the next run retries; if that
	// retry errored, the request could never move forward.
	if err := u.Grant(g); err != nil {
		t.Fatalf("second Grant() error = %v, want nil (grant must be idempotent)", err)
	}

	member, err := isMember(user, testGroup)
	if err != nil {
		t.Fatalf("isMember() error = %v, want nil", err)
	}

	if !member {
		t.Fatalf("%s is not a member of %s after Grant()", user, testGroup)
	}

	members, _, err := groupMembers(testGroup)
	if err != nil {
		t.Fatalf("groupMembers() error = %v, want nil", err)
	}

	count := 0
	for _, m := range members {
		if m == user {
			count++
		}
	}

	if count != 1 {
		t.Errorf("%s appears %d times in %s, want exactly 1", user, count, testGroup)
	}

	grants, err := u.List()
	if err != nil {
		t.Fatalf("List() error = %v, want nil", err)
	}

	found := false
	for _, held := range grants {
		if held.User == user && held.Role == "dba" {
			found = true
		}
	}

	if !found {
		t.Errorf("List() does not report %s holding dba, want it reported", user)
	}
}

func TestUnixRevokeAbsentGrantSucceeds(t *testing.T) {
	user := rootOnly(t)

	u := NewUnix(map[string]string{"dba": testGroup})
	g := Grant{RequestID: "req-absent", User: user, Role: "dba"}

	// Start from a known-absent state, whatever the host looked like before.
	if err := u.Revoke(g); err != nil {
		t.Fatalf("Revoke() of a non-member error = %v, want nil", err)
	}

	member, err := isMember(user, testGroup)
	if err != nil {
		t.Fatalf("isMember() error = %v, want nil", err)
	}

	if member {
		t.Fatalf("%s is still a member of %s after Revoke()", user, testGroup)
	}

	// gpasswd -d fails on a non-member. Revoke has to swallow that, or a grant
	// that was never fully applied could never be cleaned up and reap would jam
	// on it forever.
	if err := u.Revoke(g); err != nil {
		t.Errorf("second Revoke() error = %v, want nil (revoke must be idempotent)", err)
	}
}

// The round trip in one test: granted, visible, revoked, gone.
func TestUnixGrantThenRevokeRoundTrip(t *testing.T) {
	user := rootOnly(t)

	u := NewUnix(map[string]string{"dba": testGroup})
	g := Grant{RequestID: "req-roundtrip", User: user, Role: "dba"}

	t.Cleanup(func() { u.Revoke(g) })

	if err := u.Grant(g); err != nil {
		t.Fatalf("Grant() error = %v, want nil", err)
	}

	member, err := isMember(user, testGroup)
	if err != nil || !member {
		t.Fatalf("isMember() = %v, %v after Grant(), want true, nil", member, err)
	}

	if err := u.Revoke(g); err != nil {
		t.Fatalf("Revoke() error = %v, want nil", err)
	}

	member, err = isMember(user, testGroup)
	if err != nil {
		t.Fatalf("isMember() error = %v, want nil", err)
	}

	if member {
		t.Errorf("%s is still in %s after Revoke(), want removed", user, testGroup)
	}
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
