package store

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/HariCipher/JitAccess/internal/domain"
)

type Store struct {
	path string
}

func New(path string) *Store {
	return &Store{path: path}
}

func (s *Store) Save(requests []domain.Request) error {
	data, err := json.Marshal(requests)
	if err != nil {
		return err
	}

	dir := filepath.Dir(s.path)

	tmp, err := os.CreateTemp(dir, ".jitaccess-*.tmp")
	if err != nil {
		return err
	}

	tmpName := tmp.Name()

	defer os.Remove(tmpName)

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}

	// Force the contents to disk before the rename. os.Rename is atomic in the
	// namespace, not in the data: without this the rename can land while the
	// bytes are still in page cache, and a crash leaves a file that exists but
	// is empty. Every live grant would vanish.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}

	if err := tmp.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpName, s.path); err != nil {
		return err
	}

	// Fsync the directory so the rename entry itself survives a crash.
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()

	return d.Sync()
}

func (s *Store) Load() ([]domain.Request, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return []domain.Request{}, nil
		}
		return nil, err
	}

	var requests []domain.Request

	if err := json.Unmarshal(data, &requests); err != nil {
		return nil, err
	}

	return requests, nil
}
