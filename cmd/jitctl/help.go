package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
)

// errHelpRequested means the user asked for help and got it. It is not a
// failure, so main exits 0 on it: a person typing -h to find out how a command
// works should not be told they did something wrong.
var errHelpRequested = errors.New("help requested")

// command is one entry in the manual. Keeping the text beside the name means a
// new subcommand that forgets its documentation is visible in one place rather
// than hidden across seven functions.
type command struct {
	name    string
	summary string
	usage   string
	detail  string
}

var commands = []command{
	{
		name:    "request",
		summary: "ask for a role for a bounded time",
		usage:   "jitctl request -role <name> -duration <time> -reason <text>",
		detail: `Creates a pending request in your own name. Nothing is granted yet.

  -role      a role defined in the config file. Roles map to a Unix group.
  -duration  how long you need it, e.g. 30m, 2h, 90m. Must not exceed the
             role's max_duration.
  -reason    why. There is a minimum length, deliberately: "fix" tells an
             auditor nothing six months from now.

The clock does not start here. It starts at approval, because a request that
sat in a queue overnight should still give you the full window.`,
	},
	{
		name:    "approve",
		summary: "approve a pending request, which grants the access",
		usage:   "jitctl approve <request-id>",
		detail: `Approval is the grant. There is no separate "activate" step, so there
is never a window where access has been blessed but nothing is counting it.

Approving sets the expiry to now + the requested duration and adds the user to
the role's group. You must be listed as an approver for that role in the config,
and you can never approve your own request.

Needs root to actually change group membership: run it under sudo.`,
	},
	{
		name:    "deny",
		summary: "refuse a pending request",
		usage:   "jitctl deny <request-id>",
		detail: `Refuses the request and records who refused it. No expiry is set,
because nothing was granted.

A denial is written to the audit log exactly like an approval. A control that
said no is precisely the event an investigator goes looking for.`,
	},
	{
		name:    "revoke",
		summary: "end an active grant before its expiry",
		usage:   "jitctl revoke <request-id>",
		detail: `Removes the access now instead of waiting for the clock.

Revoking needs the same standing as approving: cutting someone's access off
mid-incident is a denial of service, not a free action.

Only an approved request can be revoked. A pending one has nothing to take
away, and a request already revoked or expired stays as it is.

Caveat worth knowing: removing someone from a group does not close the shell
sessions they already have open. Group membership is read at login.`,
	},
	{
		name:    "list",
		summary: "show every request and its state",
		usage:   "jitctl list",
		detail: `Prints ID, user, role, state and expiry.

The state shown is what is true right now, not what was written last. An
approved request past its expiry reads "expired" even if reap has not run yet,
because showing "approved" for access that ended hours ago misleads the person
who is trying to answer "who has root?"`,
	},
	{
		name:    "verify",
		summary: "check the audit log against its anchor",
		usage:   "jitctl verify",
		detail: `Recomputes the whole hash chain and compares the result against the
anchor file.

Three different attacks, three different messages:

  entry hash does not match its contents   a field was edited in place
  log head does not match the anchor       the chain was rewritten wholesale
  log is shorter than the anchor           entries were deleted from the end

The chain alone catches the first. Only the anchor catches the other two, which
is why it is a separate file: recomputing every hash after an edit produces a
chain that verifies perfectly against itself.

Exits 0 if the log is intact, 1 if it is not.`,
	},
	{
		name:    "reap",
		summary: "expire and remove grants whose time is up",
		usage:   "jitctl reap [-reconcile]",
		detail: `Finds approved requests past their expiry, marks them expired and
removes the group membership. This is the part that makes the whole thing work:
expiry that depends on a person remembering is not expiry.

Run it from cron or a systemd timer, as root:

  */5 * * * * /usr/local/bin/jitctl reap

  -reconcile  also remove anyone in a managed group that no active request
              accounts for. This catches a grant applied just before a crash,
              when the state write never landed.

              Off by default, and the reason matters: group membership carries
              no request ID, so anyone who was already in that group before
              jitctl existed looks identical to an orphan and will be removed.
              Only turn it on once the managed groups are jitctl's alone.

One stubborn grant does not stop the rest. Failures are collected and reported
at the end, so a single host problem cannot leave every later expiry in place.`,
	},
	{
		name:    "help",
		summary: "show this manual, or detail for one command",
		usage:   "jitctl help [command]",
		detail:  `Run "jitctl help <command>" for the long form of any command above.`,
	},
}

const overview = `jitctl - just-in-time privileged access

Standing privilege is the problem. Someone needs root at 3am, gets it, and
nobody ever takes it away. jitctl replaces that with access that removes
itself: you request a role with a reason, someone else approves it, and it
expires on a clock rather than on someone remembering.

The model:

  request ---approve---> active ---(clock)---> expired
     |        (by someone      (in the group)   (removed, no
     |         other than                        human involved)
     |         you)
     |
     +--deny--> denied
     |
     +--(while active) revoke--> revoked

Four rules the code enforces rather than suggests:

  1. Approval is the grant. No blessed-but-uncounted window.
  2. Every grant has an expiry timestamp, not a reminder.
  3. You can never approve your own request.
  4. Refusals are logged too, not just successes.
`

const filesAndEnv = `Files

  /etc/jit-access/config.json   roles, groups, durations, approvers
  /var/lib/jit-access/          state, mode 0700
    requests.json               every request and its state
    audit.jsonl                 append-only hash-chained log
    anchor.json                 count + head hash, so truncation is detectable
    .lock                       serializes concurrent commands

Environment

  JIT_ACCESS_CONFIG             override the config path
  JIT_ACCESS_STATE_DIR          override the state directory
  JIT_ACCESS_FAKE_EXECUTOR=1    do everything except touch real groups.
                                For trying the workflow out. Never in anger:
                                it reports success and grants nothing.

Config format

  {
    "roles": [
      {
        "name": "dba",
        "group": "jit-dba",
        "max_duration": "4h",
        "approvers": ["alice", "bob"]
      }
    ]
  }

The group and the approver list live in one record so they cannot drift apart.
A config that is missing, malformed, or gives a role no approvers is refused at
startup rather than quietly defaulted to something permissive.

Exit codes

  0  it worked
  1  refused, or something failed
  2  you typed a command that does not exist
`

// runHelp prints the manual. With an argument it prints one command in full.
func runHelp(args []string) error {
	if len(args) > 0 {
		return printCommand(args[0])
	}

	fmt.Print(overview)
	fmt.Print("\nCommands\n\n")

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)

	names := make([]command, len(commands))
	copy(names, commands)

	sort.Slice(names, func(i, j int) bool { return names[i].name < names[j].name })

	for _, c := range names {
		fmt.Fprintf(w, "  %s\t%s\n", c.name, c.summary)
	}

	if err := w.Flush(); err != nil {
		return err
	}

	fmt.Print("\n", filesAndEnv)
	fmt.Println(`Run "jitctl help <command>" for the detail on any of these.`)

	return nil
}

func printCommand(name string) error {
	for _, c := range commands {
		if c.name != name {
			continue
		}

		fmt.Printf("jitctl %s - %s\n\n", c.name, c.summary)
		fmt.Printf("usage: %s\n\n", c.usage)
		fmt.Println(c.detail)

		return nil
	}

	return fmt.Errorf("no help for %q: run \"jitctl help\" for the list", name)
}

// commandHelp prints one command's manual page followed by its real flags, so
// -h on a subcommand explains the idea and not just the flag names.
func commandHelp(name string, fs *flag.FlagSet) {
	printCommand(name)

	var b strings.Builder

	fs.SetOutput(&b)
	fs.PrintDefaults()

	if b.Len() > 0 {
		fmt.Print("\nflags:\n", b.String())
	}

	fs.SetOutput(os.Stdout)
}

// parseFlags wires every subcommand's -h to the manual and turns the resulting
// flag.ErrHelp into a value main can exit 0 on.
func parseFlags(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(os.Stdout)
	fs.Usage = func() { commandHelp(fs.Name(), fs) }

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return errHelpRequested
		}

		return err
	}

	return nil
}
