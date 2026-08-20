package audit

import (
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

}
