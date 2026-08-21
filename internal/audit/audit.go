package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var (
	ErrBadSequence  = errors.New("entry ID is out of sequence")
	ErrChainBroken  = errors.New("entry does not link to the previous entry")
	ErrHashMismatch = errors.New("entry hash does not match its contents")
	ErrTruncated    = errors.New("log is shorter than the anchor: entries were removed")
	ErrAnchorStale  = errors.New("log is longer than the anchor")
	ErrHeadMismatch = errors.New("log head does not match the anchor")
)

// GenesisHash is the PrevHash of the first entry. It is a documented constant
// rather than an incidental zero value because Verify checks against it.
const GenesisHash = ""

type Audit struct {
	ID        int       `json:"id"`
	Time      time.Time `json:"time"`
	RequestID string    `json:"request_id"`
	Action    string    `json:"action"`
	Actor     string    `json:"actor"`
	PrevHash  string    `json:"prev_hash"`
	Hash      string    `json:"hash"`
}

func hashAudit(a Audit) string {
	idStr := strconv.Itoa(a.ID)
	timeStr := a.Time.UTC().Format(time.RFC3339Nano)
	requestIDStr := a.RequestID
	actionStr := a.Action
	actorStr := a.Actor
	prevHashStr := a.PrevHash

	encodedID := strconv.Itoa(len(idStr)) + ":" + idStr
	encodedTime := strconv.Itoa(len(timeStr)) + ":" + timeStr
	encodedRequestID := strconv.Itoa(len(requestIDStr)) + ":" + requestIDStr
	encodedAction := strconv.Itoa(len(actionStr)) + ":" + actionStr
	encodedActor := strconv.Itoa(len(actorStr)) + ":" + actorStr
	encodedPrevHash := strconv.Itoa(len(prevHashStr)) + ":" + prevHashStr

	hashinput := encodedID + encodedTime + encodedRequestID + encodedAction + encodedActor + encodedPrevHash

	hash := sha256.Sum256([]byte(hashinput))
	return hex.EncodeToString(hash[:])
}

// Log is an append-only hash chain. entries is unexported so no caller outside
// this package can reorder, truncate or rewrite it: Append is the only way in.
// A Log with an empty path is in-memory only, which is useful for tests.
type Log struct {
	path    string
	entries []Audit
}

func NewLog(path string) *Log {
	return &Log{path: path}
}

// Open reads an existing log and verifies it before returning. A log that does
// not verify is never handed back as usable.
func Open(path string) (*Log, error) {
	l := &Log{path: path}

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return l, nil
		}
		return nil, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}

		var a Audit
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			return nil, fmt.Errorf("audit: line %d: %w", len(l.entries)+1, err)
		}

		l.entries = append(l.entries, a)
	}

	if err := sc.Err(); err != nil {
		return nil, err
	}

	if err := l.Verify(); err != nil {
		return nil, err
	}

	return l, nil
}

// Append writes the entry to disk before adding it to memory. If the write
// fails the Log is left exactly as it was, so a caller can retry without
// creating a gap in the chain.
func (l *Log) Append(action, actor, requestID string, now time.Time) error {
	e := Audit{
		ID:        len(l.entries) + 1,
		Time:      now.UTC(),
		RequestID: requestID,
		Action:    action,
		Actor:     actor,
		PrevHash:  l.Head(),
	}

	e.Hash = hashAudit(e)

	if err := l.writeEntry(e); err != nil {
		return err
	}

	l.entries = append(l.entries, e)

	return nil
}

// writeEntry appends one JSON line. O_APPEND only, never a rewrite: the file is
// opened for append, the line is written in a single call, and fsynced before
// the entry is allowed to count as recorded.
func (l *Log) writeEntry(e Audit) error {
	if l.path == "" {
		return nil
	}

	data, err := json.Marshal(e)
	if err != nil {
		return err
	}

	data = append(data, '\n')

	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}

	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}

	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}

	return f.Close()
}

func (l *Log) Len() int {
	return len(l.entries)
}

// Head is the hash the next entry will link to.
func (l *Log) Head() string {
	if len(l.entries) == 0 {
		return GenesisHash
	}
	return l.entries[len(l.entries)-1].Hash
}

// Entries returns a copy. Handing out the backing slice would let a caller
// rewrite the log through the aliased array.
func (l *Log) Entries() []Audit {
	out := make([]Audit, len(l.entries))
	copy(out, l.entries)
	return out
}

// Verify checks the chain is internally consistent. It cannot detect entries
// removed from the end: that requires an Anchor.
func (l *Log) Verify() error {
	prev := GenesisHash

	for i, e := range l.entries {
		if e.ID != i+1 {
			return fmt.Errorf("audit: position %d: %w: got ID %d", i+1, ErrBadSequence, e.ID)
		}

		if e.PrevHash != prev {
			return fmt.Errorf("audit: entry %d: %w", e.ID, ErrChainBroken)
		}

		if e.Hash != hashAudit(e) {
			return fmt.Errorf("audit: entry %d: %w", e.ID, ErrHashMismatch)
		}

		prev = e.Hash
	}

	return nil
}

// Anchor is the out-of-band record of where the log ended. Without it, lopping
// entries off the end leaves a shorter chain that still verifies perfectly.
type Anchor struct {
	Count int    `json:"count"`
	Head  string `json:"head"`
}

func (l *Log) Anchor() Anchor {
	return Anchor{Count: len(l.entries), Head: l.Head()}
}

// VerifyAgainst checks the chain and then checks it still ends where the anchor
// says it ended. A wholesale rewrite recomputes every hash and passes Verify;
// only the head comparison catches it.
func (l *Log) VerifyAgainst(a Anchor) error {
	if err := l.Verify(); err != nil {
		return err
	}

	// A log longer than the anchor means the anchor write lagged behind a
	// successful append. A log shorter means entries are gone. They are not
	// the same event and must not report the same error.
	switch {
	case len(l.entries) < a.Count:
		return fmt.Errorf("audit: %w: have %d entries, anchor recorded %d", ErrTruncated, len(l.entries), a.Count)
	case len(l.entries) > a.Count:
		return fmt.Errorf("audit: %w: have %d entries, anchor recorded %d", ErrAnchorStale, len(l.entries), a.Count)
	}

	if l.Head() != a.Head {
		return fmt.Errorf("audit: %w", ErrHeadMismatch)
	}

	return nil
}

// SaveAnchor replaces the anchor file atomically. The anchor is a pointer, not
// a record, so unlike the log it is rewritten rather than appended.
func SaveAnchor(path string, a Anchor) error {
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)

	tmp, err := os.CreateTemp(dir, ".jitaccess-anchor-*.tmp")
	if err != nil {
		return err
	}

	tmpName := tmp.Name()

	defer os.Remove(tmpName)

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}

	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}

	if err := tmp.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpName, path); err != nil {
		return err
	}

	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()

	return d.Sync()
}

// LoadAnchor returns the genesis anchor if no anchor file exists yet, so a
// first run is not mistaken for a log that lost every entry.
func LoadAnchor(path string) (Anchor, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Anchor{Count: 0, Head: GenesisHash}, nil
		}
		return Anchor{}, err
	}

	var a Anchor
	if err := json.Unmarshal(data, &a); err != nil {
		return Anchor{}, err
	}

	return a, nil
}
