// Package lockfile serializes access to the state directory.
//
// Every mutating command is a read-modify-write across three files: the request
// store, the audit log and the anchor. Two processes interleaving those steps
// lose an approval, or worse, write an audit entry whose PrevHash chains onto a
// state the other process already replaced. The kernel gives us the cheapest
// correct answer to that: an advisory lock on a file every process opens by the
// same path.
package lockfile

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// ErrTimeout means another process held the lock for longer than the caller was
// willing to wait. It is deliberately distinct from an I/O failure: a caller
// under cron should treat contention as "try again next minute", not as damage.
var ErrTimeout = errors.New("timed out waiting for the state lock")

// retryInterval is how often we re-attempt a non-blocking lock. Short enough
// that an interactive command feels immediate, long enough not to spin a CPU.
const retryInterval = 50 * time.Millisecond

// Lock is a held advisory lock. The zero value is not usable; get one from
// Acquire.
type Lock struct {
	f *os.File
}

// Acquire takes the lock at path, waiting up to timeout for it.
//
// exclusive selects LOCK_EX for anything that writes and LOCK_SH for read-only
// commands, so several list or verify runs can proceed together while a single
// approve run still excludes them all.
//
// We loop on LOCK_NB rather than making one blocking LOCK_EX call: a blocking
// call has no deadline, so a process that wedges while holding the lock would
// stall every later command, including the reaper that expires access. Access
// that cannot expire is the failure this whole program exists to prevent.
func Acquire(path string, exclusive bool, timeout time.Duration) (*Lock, error) {
	// 0600: the lock file lives in the state directory, and anyone who can open
	// it can stall every command by holding it.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}

	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}

	deadline := time.Now().Add(timeout)

	for {
		err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB)
		if err == nil {
			return &Lock{f: f}, nil
		}

		// EWOULDBLOCK is the only error that means "someone else has it".
		// Anything else is a real failure and retrying will not fix it.
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			f.Close()
			return nil, fmt.Errorf("lockfile: %s: %w", path, err)
		}

		if time.Now().After(deadline) {
			f.Close()
			return nil, fmt.Errorf("lockfile: %s: %w", path, ErrTimeout)
		}

		time.Sleep(retryInterval)
	}
}

// Release drops the lock. Closing the descriptor would release it too, but the
// unlock is explicit so the intent survives a later refactor that keeps the
// file open for something else.
//
// The lock file is never removed. Unlinking it while another process is waiting
// on that same inode would let a third process create a fresh file at the path
// and lock it at the same time: two holders, one path.
func (l *Lock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}

	err := syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)

	if cerr := l.f.Close(); err == nil {
		err = cerr
	}

	l.f = nil

	return err
}
