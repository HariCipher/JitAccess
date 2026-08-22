package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func write(t *testing.T, body string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.json")

	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v, want nil", err)
	}

	return path
}

const validConfig = `{"roles":[
  {"name":"dba","group":"jit-dba","max_duration":"4h","approvers":["alice","bob"]},
  {"name":"netadmin","group":"jit-net","max_duration":"30m","approvers":["alice"]}
]}`

func TestLoadValid(t *testing.T) {
	c, err := Load(write(t, validConfig))
	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}

	roles := c.PolicyRoles()

	if len(roles) != 2 {
		t.Fatalf("len(PolicyRoles()) = %d, want 2", len(roles))
	}

	if roles[0].MaxDuration != 4*time.Hour {
		t.Errorf("MaxDuration = %v, want 4h", roles[0].MaxDuration)
	}

	groups := c.RoleGroups()

	if groups["dba"] != "jit-dba" {
		t.Errorf("RoleGroups()[dba] = %q, want %q", groups["dba"], "jit-dba")
	}

	if len(groups) != 2 {
		t.Errorf("len(RoleGroups()) = %d, want 2", len(groups))
	}
}

// Every case here is a config that must be refused at load time. A config that
// loads with a quiet default is one nobody can audit later.
func TestLoadRefuses(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr error
	}{
		{
			name:    "no roles at all",
			body:    `{"roles":[]}`,
			wantErr: ErrNoRoles,
		},
		{
			name:    "role name empty",
			body:    `{"roles":[{"name":"","group":"g","max_duration":"1h","approvers":["alice"]}]}`,
			wantErr: ErrInvalidRole,
		},
		{
			name:    "role name with shell metacharacters",
			body:    `{"roles":[{"name":"dba; rm -rf /","group":"g","max_duration":"1h","approvers":["alice"]}]}`,
			wantErr: ErrInvalidRole,
		},
		{
			// The second definition would silently win and the first role's
			// approver list would vanish without a word.
			name: "duplicate role names",
			body: `{"roles":[
			  {"name":"dba","group":"jit-dba","max_duration":"1h","approvers":["alice"]},
			  {"name":"dba","group":"wheel","max_duration":"9h","approvers":["eve"]}]}`,
			wantErr: ErrDuplicateRole,
		},
		{
			name:    "group empty",
			body:    `{"roles":[{"name":"dba","group":"","max_duration":"1h","approvers":["alice"]}]}`,
			wantErr: ErrInvalidGroup,
		},
		{
			name:    "group with a space",
			body:    `{"roles":[{"name":"dba","group":"jit dba","max_duration":"1h","approvers":["alice"]}]}`,
			wantErr: ErrInvalidGroup,
		},
		{
			name:    "max_duration missing",
			body:    `{"roles":[{"name":"dba","group":"g","approvers":["alice"]}]}`,
			wantErr: ErrBadMaxDuration,
		},
		{
			name:    "max_duration unparseable",
			body:    `{"roles":[{"name":"dba","group":"g","max_duration":"four hours","approvers":["alice"]}]}`,
			wantErr: ErrBadMaxDuration,
		},
		{
			name:    "max_duration zero",
			body:    `{"roles":[{"name":"dba","group":"g","max_duration":"0s","approvers":["alice"]}]}`,
			wantErr: ErrBadMaxDuration,
		},
		{
			name:    "max_duration negative",
			body:    `{"roles":[{"name":"dba","group":"g","max_duration":"-1h","approvers":["alice"]}]}`,
			wantErr: ErrBadMaxDuration,
		},
		{
			// Not a locked-down role: every approval fails with "not an
			// approver" and nothing says why.
			name:    "no approvers",
			body:    `{"roles":[{"name":"dba","group":"g","max_duration":"1h","approvers":[]}]}`,
			wantErr: ErrNoApprovers,
		},
		{
			name:    "approver with uppercase",
			body:    `{"roles":[{"name":"dba","group":"g","max_duration":"1h","approvers":["Alice"]}]}`,
			wantErr: ErrInvalidActor,
		},
		{
			name:    "approver with trailing space",
			body:    `{"roles":[{"name":"dba","group":"g","max_duration":"1h","approvers":["alice "]}]}`,
			wantErr: ErrInvalidActor,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Load(write(t, tt.body)); !errors.Is(err, tt.wantErr) {
				t.Errorf("Load() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestLoadMissingFileIsAnError(t *testing.T) {
	// Refusing to start beats starting with no roles: an empty policy would
	// make every request fail with "unknown role" and look like a policy
	// decision rather than a missing file.
	if _, err := Load(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Error("Load() error = nil for a missing file, want error")
	}
}

func TestLoadMalformedJSON(t *testing.T) {
	if _, err := Load(write(t, "this is not json")); err == nil {
		t.Error("Load() error = nil for malformed JSON, want error")
	}
}

func TestPolicyRolesCopiesApprovers(t *testing.T) {
	c, err := Load(write(t, validConfig))
	if err != nil {
		t.Fatalf("Load() error = %v, want nil", err)
	}

	roles := c.PolicyRoles()
	roles[0].Approvers[0] = "eve"

	if c.Roles[0].Approvers[0] != "alice" {
		t.Error("PolicyRoles aliases the config's approver slice")
	}
}
