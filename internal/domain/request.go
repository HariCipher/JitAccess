package domain

import "time"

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
	ExpiresBy *time.Time
}

func (s State) IsTerminal() bool {
	// s is the value it was called on
	switch s {
	case StateDenied,
		StateExpired,
		StateRevoked:

		return true
	default:
		return false
	}
}
