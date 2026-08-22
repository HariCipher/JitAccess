package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"time"

	"github.com/HariCipher/JitAccess/internal/policy"
)

var (
	ErrNoRoles        = errors.New("config defines no roles")
	ErrInvalidRole    = errors.New("invalid role")
	ErrDuplicateRole  = errors.New("duplicate role name")
	ErrInvalidGroup   = errors.New("invalid group")
	ErrInvalidActor   = errors.New("invalid approver")
	ErrNoApprovers    = errors.New("role has no approvers")
	ErrBadMaxDuration = errors.New("invalid max_duration")
)

// Same shape policy enforces for identities. A role or group name that does not
// match this cannot be safely handed to gpasswd.
var nameRegex = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Role is one privilege this host will broker. Group and Approvers live in the
// same record on purpose: when the role-to-group mapping and the approver list
// are separate structures they drift, and a drifted mapping grants the wrong
// group to the right-looking approval.
type Role struct {
	Name        string   `json:"name"`
	Group       string   `json:"group"`
	MaxDuration string   `json:"max_duration"`
	Approvers   []string `json:"approvers"`
}

type Config struct {
	Roles []Role `json:"roles"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var c Config

	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}

	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}

	return &c, nil
}

// validate refuses anything ambiguous rather than picking a default. A config
// this tool had to guess about is a config nobody can reason about later.
func (c *Config) validate() error {
	if len(c.Roles) == 0 {
		return ErrNoRoles
	}

	seen := make(map[string]bool, len(c.Roles))

	for _, r := range c.Roles {
		if !nameRegex.MatchString(r.Name) {
			return fmt.Errorf("%w: %q", ErrInvalidRole, r.Name)
		}

		// Two roles with one name means the last one silently wins and the
		// other's approver list is discarded without a word.
		if seen[r.Name] {
			return fmt.Errorf("%w: %q", ErrDuplicateRole, r.Name)
		}

		seen[r.Name] = true

		if !nameRegex.MatchString(r.Group) {
			return fmt.Errorf("%w: role %q: %q", ErrInvalidGroup, r.Name, r.Group)
		}

		d, err := time.ParseDuration(r.MaxDuration)
		if err != nil {
			return fmt.Errorf("%w: role %q: %v", ErrBadMaxDuration, r.Name, err)
		}

		if d <= 0 {
			return fmt.Errorf("%w: role %q: must be positive", ErrBadMaxDuration, r.Name)
		}

		// A role with no approvers is not a locked-down role, it is a role
		// where every approval fails with "not an approver" and nobody can
		// tell why. Refuse it at load time where the message is useful.
		if len(r.Approvers) == 0 {
			return fmt.Errorf("%w: %q", ErrNoApprovers, r.Name)
		}

		for _, a := range r.Approvers {
			if !nameRegex.MatchString(a) {
				return fmt.Errorf("%w: role %q: %q", ErrInvalidActor, r.Name, a)
			}
		}
	}

	return nil
}

func (c *Config) PolicyRoles() []policy.Role {
	roles := make([]policy.Role, 0, len(c.Roles))

	for _, r := range c.Roles {
		// Already validated at load, so the error cannot fire here.
		d, _ := time.ParseDuration(r.MaxDuration)

		approvers := make([]string, len(r.Approvers))
		copy(approvers, r.Approvers)

		roles = append(roles, policy.Role{
			Name:        r.Name,
			MaxDuration: d,
			Approvers:   approvers,
		})
	}

	return roles
}

func (c *Config) RoleGroups() map[string]string {
	m := make(map[string]string, len(c.Roles))

	for _, r := range c.Roles {
		m[r.Name] = r.Group
	}

	return m
}
