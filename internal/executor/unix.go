package executor

import (
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

var usernameRegex = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

func validUsername(username string) bool {
	return usernameRegex.MatchString(username)
}

type Unix struct {
	roleGroups map[string]string
}

func NewUnix(roleGroups map[string]string) *Unix {
	// Copied, not aliased. Holding the caller's map lets them add
	// "admin" -> "root" after construction, from outside this package.
	m := make(map[string]string, len(roleGroups))

	for role, group := range roleGroups {
		m[role] = group
	}

	return &Unix{roleGroups: m}
}

var _ Executor = (*Unix)(nil)

func (u *Unix) group(role string) (string, error) {
	group, ok := u.roleGroups[role]
	if !ok {
		return "", ErrUnknownRole
	}
	return group, nil
}

// groupMembers reads a group's supplementary members. A group that does not
// exist is reported as absent rather than as an error, so Revoke can treat it
// as nothing to undo.
func groupMembers(group string) (members []string, exists bool, err error) {
	output, err := exec.Command("getent", "group", group).Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 2 {
			return nil, false, nil
		}
		return nil, false, err
	}

	parts := strings.Split(strings.TrimSpace(string(output)), ":")
	if len(parts) < 4 {
		return nil, true, nil
	}

	for _, user := range strings.Split(parts[3], ",") {
		if user != "" {
			members = append(members, user)
		}
	}

	return members, true, nil
}

func isMember(user, group string) (bool, error) {
	members, exists, err := groupMembers(group)
	if err != nil || !exists {
		return false, err
	}

	for _, m := range members {
		if m == user {
			return true, nil
		}
	}

	return false, nil
}

func (u *Unix) Grant(g Grant) error {
	if !validUsername(g.User) {
		return fmt.Errorf("%w: invalid username %q", ErrGrantFailed, g.User)
	}

	group, err := u.group(g.Role)
	if err != nil {
		return err
	}

	cmd := exec.Command("gpasswd", "-a", g.User, group)

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %v", ErrGrantFailed, err)
	}

	return nil
}

func (u *Unix) Revoke(g Grant) error {
	if !validUsername(g.User) {
		return fmt.Errorf("%w: invalid username %q", ErrRevokeFailed, g.User)
	}

	group, err := u.group(g.Role)
	if err != nil {
		return err
	}

	// gpasswd -d fails when the user is not a member. The contract says Revoke
	// is idempotent, so check first: without this, a grant that was never fully
	// applied can never be cleaned up and reap jams on it forever.
	member, err := isMember(g.User, group)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRevokeFailed, err)
	}

	if !member {
		return nil
	}

	cmd := exec.Command("gpasswd", "-d", g.User, group)

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %v", ErrRevokeFailed, err)
	}

	return nil
}

func (u *Unix) List() ([]Grant, error) {
	var grants []Grant

	for role, group := range u.roleGroups {
		members, exists, err := groupMembers(group)
		if err != nil {
			return nil, fmt.Errorf("failed to read group %s: %w", group, err)
		}

		if !exists {
			continue
		}

		for _, user := range members {
			grants = append(grants, Grant{
				User: user,
				Role: role,
			})
		}
	}

	return grants, nil
}
