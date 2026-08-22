package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"
	"text/tabwriter"
	"time"

	"github.com/HariCipher/JitAccess/internal/audit"
	"github.com/HariCipher/JitAccess/internal/config"
	"github.com/HariCipher/JitAccess/internal/domain"
	"github.com/HariCipher/JitAccess/internal/executor"
	"github.com/HariCipher/JitAccess/internal/lockfile"
	"github.com/HariCipher/JitAccess/internal/policy"
	"github.com/HariCipher/JitAccess/internal/store"
)

const usage = `jitctl - just-in-time privileged access

usage: jitctl <command> [flags]

commands:
  request   ask for a role for a bounded time
  approve   approve a pending request
  deny      refuse a pending request
  revoke    end an active grant early
  list      show requests and their state
  verify    check the audit log against its anchor
  reap      expire and revoke grants whose time is up
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	args := os.Args[2:]

	var err error

	switch os.Args[1] {
	case "request":
		err = runRequest(args)
	case "approve":
		err = runApprove(args)
	case "deny":
		err = runDeny(args)
	case "revoke":
		err = runRevoke(args)
	case "list":
		err = runList(args)
	case "verify":
		err = runVerify(args)
	case "reap":
		err = runReap(args)
	default:
		fmt.Fprintf(os.Stderr, "jitctl: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "jitctl:", err)
		os.Exit(1)
	}
}

func runRequest(args []string) error {
	fs := flag.NewFlagSet("request", flag.ContinueOnError)

	role := fs.String("role", "", "role to request")
	duration := fs.Duration("duration", 0, "how long access is needed")
	reason := fs.String("reason", "", "reason for the request")

	if err := fs.Parse(args); err != nil {
		return err
	}

	unlock, err := lockState(true)
	if err != nil {
		return err
	}
	defer unlock()

	requester, err := whoami()
	if err != nil {
		return err
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	if err := newPolicy(cfg).CheckRequest(*role, *reason, *duration); err != nil {
		return err
	}

	now := time.Now()

	req := domain.New(
		fmt.Sprintf("req-%d", now.UnixNano()),
		requester,
		*role,
		*reason,
		*duration,
		now,
	)

	requests, err := store.New(requestsPath()).Load()
	if err != nil {
		return err
	}

	if err := appendAudit("request", requester, req.ID, now); err != nil {
		return err
	}

	requests = append(requests, *req)

	if err := store.New(requestsPath()).Save(requests); err != nil {
		return err
	}

	fmt.Println("request created:", req.ID)

	return nil
}

func runApprove(args []string) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)

	if err := fs.Parse(args); err != nil {
		return err
	}

	if fs.NArg() != 1 {
		return errors.New("usage: jitctl approve <request-id>")
	}

	unlock, err := lockState(true)
	if err != nil {
		return err
	}
	defer unlock()

	requests, err := store.New(requestsPath()).Load()
	if err != nil {
		return err
	}

	req, err := findRequest(requests, fs.Arg(0))
	if err != nil {
		return err
	}

	approver, err := whoami()
	if err != nil {
		return err
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	if err := newPolicy(cfg).CheckApproval(req.Role, req.User, approver); err != nil {
		return err
	}

	now := time.Now()

	if err := req.Approve(approver, now); err != nil {
		return err
	}

	// Audit before the privilege exists. The reverse order can leave a grant on
	// the host that nothing recorded, which is the one outcome this tool exists
	// to prevent. A logged approve that then fails to apply is the safe way to
	// be wrong: it over-reports, and the next run retries.
	if err := appendAudit("approve", approver, req.ID, now); err != nil {
		return err
	}

	if err := newExecutor(cfg).Grant(grantFor(req)); err != nil {
		return err
	}

	if err := store.New(requestsPath()).Save(requests); err != nil {
		return err
	}

	fmt.Println("request approved:", req.ID)

	return nil
}

func runDeny(args []string) error {
	fs := flag.NewFlagSet("deny", flag.ContinueOnError)

	if err := fs.Parse(args); err != nil {
		return err
	}

	if fs.NArg() != 1 {
		return errors.New("usage: jitctl deny <request-id>")
	}

	unlock, err := lockState(true)
	if err != nil {
		return err
	}
	defer unlock()

	requests, err := store.New(requestsPath()).Load()
	if err != nil {
		return err
	}

	req, err := findRequest(requests, fs.Arg(0))
	if err != nil {
		return err
	}

	actor, err := whoami()
	if err != nil {
		return err
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	if err := newPolicy(cfg).CheckApproval(req.Role, req.User, actor); err != nil {
		return err
	}

	now := time.Now()

	if err := req.Deny(actor, now); err != nil {
		return err
	}

	if err := appendAudit("deny", actor, req.ID, now); err != nil {
		return err
	}

	if err := store.New(requestsPath()).Save(requests); err != nil {
		return err
	}

	fmt.Println("request denied:", req.ID)

	return nil
}

func runRevoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)

	if err := fs.Parse(args); err != nil {
		return err
	}

	if fs.NArg() != 1 {
		return errors.New("usage: jitctl revoke <request-id>")
	}

	unlock, err := lockState(true)
	if err != nil {
		return err
	}
	defer unlock()

	requests, err := store.New(requestsPath()).Load()
	if err != nil {
		return err
	}

	req, err := findRequest(requests, fs.Arg(0))
	if err != nil {
		return err
	}

	actor, err := whoami()
	if err != nil {
		return err
	}

	// Revoking is not a free action: stripping someone's access mid-incident is
	// a denial of service. It needs the same standing as approving.
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	if err := newPolicy(cfg).CheckApproval(req.Role, req.User, actor); err != nil {
		return err
	}

	now := time.Now()

	// The state transition runs first. It rejects anything that is not approved,
	// which is also what guarantees ExpiresAt is set by the time grantFor reads
	// it: a pending request has no expiry, and dereferencing it panicked.
	if err := req.Revoke(actor, now); err != nil {
		return err
	}

	if err := appendAudit("revoke", actor, req.ID, now); err != nil {
		return err
	}

	if err := newExecutor(cfg).Revoke(grantFor(req)); err != nil {
		return err
	}

	if err := store.New(requestsPath()).Save(requests); err != nil {
		return err
	}

	fmt.Println("request revoked:", req.ID)

	return nil
}

func runList(args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)

	if err := fs.Parse(args); err != nil {
		return err
	}

	unlock, err := lockState(false)
	if err != nil {
		return err
	}
	defer unlock()

	requests, err := store.New(requestsPath()).Load()
	if err != nil {
		return err
	}

	now := time.Now()

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)

	fmt.Fprintln(w, "ID\tUSER\tROLE\tSTATE\tEXPIRES")

	for _, req := range requests {
		expires := "-"
		if req.ExpiresAt != nil {
			expires = req.ExpiresAt.Format(time.RFC3339)
		}

		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			req.ID,
			req.User,
			req.Role,
			effectiveState(req, now),
			expires,
		)
	}

	return w.Flush()
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)

	if err := fs.Parse(args); err != nil {
		return err
	}

	unlock, err := lockState(false)
	if err != nil {
		return err
	}
	defer unlock()

	log, err := audit.Open(auditPath())
	if err != nil {
		return err
	}

	anchor, err := audit.LoadAnchor(anchorPath())
	if err != nil {
		return err
	}

	if err := log.VerifyAgainst(anchor); err != nil {
		return err
	}

	fmt.Printf("audit log verified: %d entries\n", log.Len())

	return nil
}

func runReap(args []string) error {
	fs := flag.NewFlagSet("reap", flag.ContinueOnError)

	reconcile := fs.Bool("reconcile", false, "also revoke host grants that no request accounts for")

	if err := fs.Parse(args); err != nil {
		return err
	}

	unlock, err := lockState(true)
	if err != nil {
		return err
	}
	defer unlock()

	requests, err := store.New(requestsPath()).Load()
	if err != nil {
		return err
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	now := time.Now()
	exec := newExecutor(cfg)

	changed := false

	// Reap runs from cron and must not stop at the first stubborn grant: one
	// host that refuses a revoke would otherwise leave every later expiry in
	// place. Failures are collected and reported at the end.
	var failures []error

	for i := range requests {
		req := &requests[i]

		if req.State != domain.StateApproved || req.ExpiresAt == nil {
			continue
		}

		if now.Before(*req.ExpiresAt) {
			continue
		}

		if err := req.Expire(now); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", req.ID, err))
			continue
		}

		if err := appendAudit("expire", "jitctl", req.ID, now); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", req.ID, err))
			continue
		}

		changed = true

		if err := exec.Revoke(grantFor(req)); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", req.ID, err))
			continue
		}

		fmt.Println("expired:", req.ID)
	}

	if changed {
		if err := store.New(requestsPath()).Save(requests); err != nil {
			return err
		}
	}

	if *reconcile {
		if err := reconcileHost(exec, requests, now); err != nil {
			failures = append(failures, err)
		}
	}

	return errors.Join(failures...)
}

// reconcileHost revokes privilege the host is carrying that no active request
// accounts for. This is what catches a grant applied just before a crash, when
// the store write never landed.
//
// It matches on user and role because that is all the host can tell us: group
// membership carries no request ID. Anything in a managed group that this tool
// did not put there looks identical to an orphan and will be removed.
func reconcileHost(exec executor.Executor, requests []domain.Request, now time.Time) error {
	hostGrants, err := exec.List()
	if err != nil {
		return err
	}

	active := make(map[string]bool)

	for _, req := range requests {
		if req.IsActive(now) {
			active[req.User+"\x00"+req.Role] = true
		}
	}

	var failures []error

	for _, g := range hostGrants {
		if active[g.User+"\x00"+g.Role] {
			continue
		}

		if err := appendAudit("reconcile-revoke", "jitctl", g.User+"/"+g.Role, now); err != nil {
			failures = append(failures, err)
			continue
		}

		if err := exec.Revoke(g); err != nil {
			failures = append(failures, fmt.Errorf("reconcile %s/%s: %w", g.User, g.Role, err))
			continue
		}

		fmt.Printf("reconciled: removed %s from %s with no active request\n", g.User, g.Role)
	}

	return errors.Join(failures...)
}

// appendAudit records one entry and moves the anchor to match. The anchor must
// follow every successful append or verify reports the log as stale.
func appendAudit(action, actor, requestID string, now time.Time) error {
	log, err := audit.Open(auditPath())
	if err != nil {
		return err
	}

	if err := log.Append(action, actor, requestID, now); err != nil {
		return err
	}

	return audit.SaveAnchor(anchorPath(), log.Anchor())
}

func findRequest(requests []domain.Request, id string) (*domain.Request, error) {
	for i := range requests {
		if requests[i].ID == id {
			return &requests[i], nil
		}
	}

	return nil, fmt.Errorf("request not found: %s", id)
}

func grantFor(req *domain.Request) executor.Grant {
	g := executor.Grant{
		RequestID: req.ID,
		User:      req.User,
		Role:      req.Role,
	}

	if req.ExpiresAt != nil {
		g.ExpiresAt = *req.ExpiresAt
	}

	return g
}

// effectiveState is what is true now, not what was written last. An approved
// request past its expiry is expired whether or not reap has run yet, and an
// operator reading "approved" for access that ended hours ago is being misled.
func effectiveState(req domain.Request, now time.Time) domain.State {
	if req.State == domain.StateApproved && req.ExpiresAt != nil && !now.Before(*req.ExpiresAt) {
		return domain.StateExpired
	}

	return req.State
}

// whoami is the identity recorded as actor. Under sudo, user.Current is root,
// and "root approved this" records nothing worth having.
//
// SUDO_USER is only trusted when we are actually running as root, because
// anyone can set it in their own environment. Reaching euid 0 means we came
// through sudo, which is what makes the variable worth reading.
func whoami() (string, error) {
	if os.Geteuid() == 0 {
		if name := os.Getenv("SUDO_USER"); name != "" {
			return name, nil
		}
	}

	current, err := user.Current()
	if err != nil {
		return "", err
	}

	return current.Username, nil
}

func newExecutor(cfg *config.Config) executor.Executor {
	// The real executor is the default. Opting out has to be deliberate,
	// because an accidental fake reports success and grants nothing.
	if os.Getenv("JIT_ACCESS_FAKE_EXECUTOR") == "1" {
		return executor.NewFake()
	}

	return executor.NewUnix(cfg.RoleGroups())
}

// The role list and the group mapping come from the same records, so the
// approvers for a role and the group that role maps to cannot drift apart.
// They used to be two hardcoded maps in this file, and changing who could
// approve meant recompiling the binary.
func newPolicy(cfg *config.Config) *policy.Policy {
	return policy.New(cfg.PolicyRoles())
}

func loadConfig() (*config.Config, error) {
	return config.Load(configPath())
}

// lockTimeout is how long a command waits for a competing one. Long enough to
// ride out a normal overlapping run, short enough that cron's reap reports the
// contention and exits rather than piling up processes.
const lockTimeout = 10 * time.Second

// lockState serializes the read-modify-write across requests.json, the audit
// log and the anchor. Without it two approvals racing can both read the same
// request list and the second Save discards the first. Read-only commands take
// a shared lock so several can run at once but none can observe a half-applied
// write.
func lockState(exclusive bool) (func(), error) {
	if err := ensureStateDir(); err != nil {
		return nil, err
	}

	l, err := lockfile.Acquire(lockPath(), exclusive, lockTimeout)
	if err != nil {
		return nil, err
	}

	return func() { l.Release() }, nil
}
