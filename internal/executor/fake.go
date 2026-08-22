package executor

import "sync"

type Fake struct {
	mu sync.Mutex

	grants map[string]Grant

	GrantErr  error
	RevokeErr error

	Calls []string
}

var _ Executor = (*Fake)(nil)

func NewFake() *Fake {
	return &Fake{grants: make(map[string]Grant)}
}

func (f *Fake) Grant(g Grant) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.Calls = append(f.Calls, "grant:"+g.RequestID)

	if f.GrantErr != nil {
		return f.GrantErr
	}

	f.grants[g.RequestID] = g

	return nil
}

func (f *Fake) Revoke(g Grant) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.Calls = append(f.Calls, "revoke:"+g.RequestID)

	if f.RevokeErr != nil {
		return f.RevokeErr
	}

	delete(f.grants, g.RequestID)

	return nil
}

func (f *Fake) List() ([]Grant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := make([]Grant, 0, len(f.grants))
	for _, g := range f.grants {
		out = append(out, g)
	}

	return out, nil
}

func (f *Fake) Has(requestID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	_, ok := f.grants[requestID]

	return ok
}
