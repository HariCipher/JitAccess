package executor

import (
	"errors"
	"time"
)

var (
	ErrGrantFailed  = errors.New("grant failed")
	ErrRevokeFailed = errors.New("revoke failed")
	ErrUnknownRole  = errors.New("role has no mapping on this host")
)

type Grant struct {
	RequestID string
	User      string
	Role      string
	ExpiresAt time.Time
}

type Executor interface {
	Grant(g Grant) error
	Revoke(g Grant) error
	List() ([]Grant, error)
}
