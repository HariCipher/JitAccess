package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"
)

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

type Log struct {
	Entries []Audit
}

func (l *Log) Append(action, actor, requestID string, now time.Time) {
	prevHash := ""

	if len(l.Entries) > 0 {
		prevHash = l.Entries[len(l.Entries)-1].Hash
	}

	auditEntry := Audit{
		ID:        len(l.Entries) + 1,
		Time:      now,
		RequestID: requestID,
		Action:    action,
		Actor:     actor,
		PrevHash:  prevHash,
	}

	auditEntry.Hash = hashAudit(auditEntry)

	l.Entries = append(l.Entries, auditEntry)
}

func (l *Log) Verify() bool {
	for i, entry := range l.Entries {
		if entry.ID != i+1 {
			return false
		}

		expectedPrevHash := ""
		if i > 0 {
			expectedPrevHash = l.Entries[i-1].Hash
		}

		if entry.PrevHash != expectedPrevHash {
			return false
		}

		if entry.Hash != hashAudit(entry) {
			return false
		}
	}

	return true
}
