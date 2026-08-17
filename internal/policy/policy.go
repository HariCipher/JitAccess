package policy

import (
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	ErrUnknownRole     = errors.New("unknown role")
	ErrDurationTooLong = errors.New("duration exceeds role maximum")
	ErrInvalidDuration = errors.New("duration must be positive")
	ErrReasonTooShort  = errors.New("reason too short")
	ErrSelfApproval    = errors.New("self-approval is not allowed")
	ErrNotAnApprover   = errors.New("not an approver for this role")
	ErrInvalidIdentity = errors.New("invalid identity")
)

const minReasonLen = 15

var identityRegex = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

type Role struct {
	Name        string
	MaxDuration time.Duration
	Approvers   []string
}

type Policy struct {
	roles map[string]Role
}

func New(roles []Role) *Policy {
	m := make(map[string]Role, len(roles))

	for _, r := range roles {
		m[r.Name] = r
	}

	return &Policy{roles: m}
}

func (p *Policy) CheckRequest(role, reason string, d time.Duration) error {
	r, exists := p.roles[role]
	if !exists {
		return ErrUnknownRole
	}

	if d <= 0 {
		return ErrInvalidDuration
	}

	if d > r.MaxDuration {
		return ErrDurationTooLong
	}

	if utf8.RuneCountInString(strings.TrimSpace(reason)) < minReasonLen {
		return ErrReasonTooShort
	}

	return nil
}

func (p *Policy) CheckApproval(role, requester, approver string) error {
	r, exists := p.roles[role]
	if !isValidIdentity(requester) {
		return ErrInvalidIdentity
	}

	if !isValidIdentity(approver) {
		return ErrInvalidIdentity
	}
	if !exists {
		return ErrUnknownRole
	}

	if requester == approver {
		return ErrSelfApproval
	}

	for _, a := range r.Approvers {
		if a == approver {
			return nil
		}
	}

	return ErrNotAnApprover
}

func isValidIdentity(identity string) bool {
	return identityRegex.MatchString(identity)
}
