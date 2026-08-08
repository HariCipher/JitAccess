package domain

import (
	"errors"
	"time"
)

var ErrInvalidTransition = errors.New("invalid state transition")

// State is the lifecycle stage of an access request.
type State string

const (
	StatePending  State = "pending"
	StateApproved State = "approved"
	StateDenied   State = "denied"
	StateExpired  State = "expired"
	StateRevoked  State = "revoked"
)

type Request struct {
	ID        string
	User      string
	Role      string
	Reason    string
	Duration  time.Duration
	State     State
	CreatedAt time.Time
	DecidedAt *time.Time
	DecidedBy string
	ExpiresAt *time.Time
	ClosedAt  *time.Time
	ClosedBy  string
}

func (s State) IsTerminal() bool {
	switch s {
	case StateDenied,
		StateExpired,
		StateRevoked:
		return true
	default:
		return false
	}
}

func New(id, user, role, reason string, duration time.Duration, now time.Time) *Request {
	return &Request{
		ID:        id,
		State:     StatePending,
		CreatedAt: now,
		User:      user,
		Role:      role,
		Reason:    reason,
		Duration:  duration,
	}
}

func (r *Request) Approve(by string, now time.Time) error {
	if r.State != StatePending {
		return ErrInvalidTransition
	}
	r.State = StateApproved
	r.DecidedBy = by
	r.DecidedAt = &now
	expiry := now.Add(r.Duration)
	r.ExpiresAt = &expiry
	return nil
}

func (r *Request) Deny(by string, now time.Time) error {
	if r.State != StatePending {
		return ErrInvalidTransition
	}
	r.State = StateDenied
	r.DecidedBy = by
	r.DecidedAt = &now
	return nil
}

func (r *Request) Revoke(by string, now time.Time) error {
	if r.State != StateApproved {
		return ErrInvalidTransition
	}
	r.State = StateRevoked
	r.ClosedAt = &now
	r.ClosedBy = by
	return nil
}

func (r *Request) Expire(now time.Time) error {
	if r.State != StatePending && r.State != StateApproved {
		return ErrInvalidTransition
	}
	r.State = StateExpired
	r.ClosedAt = &now
	return nil
}

func (r *Request) IsActive(now time.Time) bool {
	if r.ExpiresAt == nil {
		return false
	}
	return r.State == StateApproved && now.Before(*r.ExpiresAt)
}
