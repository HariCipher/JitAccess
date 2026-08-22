package lockfile

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func path(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), ".lock")
}

func TestAcquireAndRelease(t *testing.T) {
	p := path(t)

	l, err := Acquire(p, true, time.Second)
	if err != nil {
		t.Fatalf("Acquire() error = %v, want nil", err)
	}

	if err := l.Release(); err != nil {
		t.Fatalf("Release() error = %v, want nil", err)
	}

	// The lock must be reusable after release, or the second command of any
	// session would fail.
	l2, err := Acquire(p, true, time.Second)
	if err != nil {
		t.Fatalf("Acquire() after release error = %v, want nil", err)
	}

	l2.Release()
}

// The refusal that matters: while one holder has the exclusive lock, a second
// exclusive attempt must fail rather than proceed into a racing read-modify-write.
func TestExclusiveLockRefusesSecondHolder(t *testing.T) {
	p := path(t)

	held, err := Acquire(p, true, time.Second)
	if err != nil {
		t.Fatalf("Acquire() error = %v, want nil", err)
	}
	defer held.Release()

	start := time.Now()

	second, err := Acquire(p, true, 150*time.Millisecond)
	if err == nil {
		second.Release()
		t.Fatal("Acquire() error = nil while the lock was held, want ErrTimeout")
	}

	if !errors.Is(err, ErrTimeout) {
		t.Errorf("Acquire() error = %v, want ErrTimeout", err)
	}

	// It must actually wait, not fail instantly: a busy neighbour is normal and
	// should be ridden out, not reported as an error on first contact.
	if elapsed := time.Since(start); elapsed < 150*time.Millisecond {
		t.Errorf("Acquire() gave up after %v, want at least the 150ms timeout", elapsed)
	}
}

func TestSharedLockRefusesExclusive(t *testing.T) {
	p := path(t)

	reader, err := Acquire(p, false, time.Second)
	if err != nil {
		t.Fatalf("Acquire(shared) error = %v, want nil", err)
	}
	defer reader.Release()

	writer, err := Acquire(p, true, 50*time.Millisecond)
	if err == nil {
		writer.Release()
		t.Fatal("Acquire(exclusive) succeeded while a shared lock was held, want ErrTimeout")
	}

	if !errors.Is(err, ErrTimeout) {
		t.Errorf("Acquire() error = %v, want ErrTimeout", err)
	}
}

func TestSharedLocksCoexist(t *testing.T) {
	p := path(t)

	a, err := Acquire(p, false, time.Second)
	if err != nil {
		t.Fatalf("first Acquire(shared) error = %v, want nil", err)
	}
	defer a.Release()

	b, err := Acquire(p, false, 200*time.Millisecond)
	if err != nil {
		t.Fatalf("second Acquire(shared) error = %v, want nil (readers must not block readers)", err)
	}

	b.Release()
}

func TestWaiterProceedsAfterRelease(t *testing.T) {
	p := path(t)

	held, err := Acquire(p, true, time.Second)
	if err != nil {
		t.Fatalf("Acquire() error = %v, want nil", err)
	}

	go func() {
		time.Sleep(100 * time.Millisecond)
		held.Release()
	}()

	l, err := Acquire(p, true, 3*time.Second)
	if err != nil {
		t.Fatalf("Acquire() error = %v, want nil once the holder released", err)
	}

	l.Release()
}

func TestReleaseIsSafeTwice(t *testing.T) {
	l, err := Acquire(path(t), true, time.Second)
	if err != nil {
		t.Fatalf("Acquire() error = %v, want nil", err)
	}

	if err := l.Release(); err != nil {
		t.Fatalf("first Release() error = %v, want nil", err)
	}

	// Commands release on a defer and again on the success path; a double
	// release must not close an unrelated descriptor that reused the fd number.
	if err := l.Release(); err != nil {
		t.Errorf("second Release() error = %v, want nil", err)
	}
}

func TestAcquireFailsOnUnwritableDirectory(t *testing.T) {
	if _, err := Acquire(filepath.Join(t.TempDir(), "missing-dir", ".lock"), true, time.Second); err == nil {
		t.Error("Acquire() error = nil for an unopenable path, want error")
	}
}
