package main

import (
	"os"
	"path/filepath"
)

const (
	defaultStateDir  = "/var/lib/jit-access"
	requestsFileName = "requests.json"
	auditFileName    = "audit.jsonl"
	anchorFileName   = "anchor.json"
	lockFileName     = ".lock"

	defaultConfigPath = "/etc/jit-access/config.json"
)

func requestsPath() string {
	return filepath.Join(stateDir(), requestsFileName)
}

func auditPath() string {
	return filepath.Join(stateDir(), auditFileName)
}

func anchorPath() string {
	return filepath.Join(stateDir(), anchorFileName)
}

// The lock file lives in the state directory because that is what it protects:
// every process that touches these three files resolves the same path.
func lockPath() string {
	return filepath.Join(stateDir(), lockFileName)
}

// The config is not in the state directory. State is written by jitctl; the
// config is written by whoever administers the host, and keeping them apart
// means the state directory can stay writable without that granting the power
// to add yourself as an approver.
func configPath() string {
	if path := os.Getenv("JIT_ACCESS_CONFIG"); path != "" {
		return path
	}

	return defaultConfigPath
}

func stateDir() string {
	if dir := os.Getenv("JIT_ACCESS_STATE_DIR"); dir != "" {
		return dir
	}

	return defaultStateDir
}

// 0700 because a user who can read requests.json learns who holds what, and a
// user who can write it approves their own request.
func ensureStateDir() error {
	return os.MkdirAll(stateDir(), 0o700)
}
