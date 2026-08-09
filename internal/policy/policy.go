package policy

import (
	"errors"
	"time"
)

var (
	ErrUnknownRole     = errors.New("unknown role")
	ErrDurationTooLong = errors.New("duration exceeds role maximum")
	ErrInvalidDuration = errors.New("duration must be positive")
	ErrReasonTooShort  = errors.New("reason too short")
)

const minReasonLen = 15

type Role struct {
	Name        string
	MaxDuration time.Duration
	Approvers   []string
}

type Policy struct {
	roles map[string]Role
}

func New(roles []Role) *Policy {

}

func (p *Policy) CheckRequest(role, reason string, d time.Duration) error {
	// TODO
}
