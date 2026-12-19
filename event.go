package vitnum

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"
)

// Event is one AI event. EventID, AISystem, Kind and one of OccurredAt and
// OccurredAtText are required; empty optional fields are left out.
//
// Never put personal data in EventID, Kind, TraceID or ParentEventID: they
// are hashed into the chain in the clear.
type Event struct {
	// EventID must stay the same across retries of the same event.
	EventID  string
	AISystem string
	Kind     string
	// OccurredAt is sent in UTC with six fractional digits.
	OccurredAt time.Time
	// OccurredAtText is an RFC 3339 time sent as it is, in place of OccurredAt.
	OccurredAtText string
	TraceID        string
	ParentEventID  string
	// Payload is sent as it is. At most one of Payload and PayloadHash.
	Payload map[string]any
	// PayloadHash is 64 lowercase hex digits, see Commitment.
	PayloadHash string
}

// Receipt is the server's answer for a recorded event.
type Receipt struct {
	EventID     string
	SequenceNum int64
	EventHash   string
	Stream      string
	ContentMode string
}

type body struct {
	EventID       string          `json:"event_id"`
	AISystem      string          `json:"ai_system"`
	Kind          string          `json:"kind"`
	OccurredAt    string          `json:"occurred_at"`
	TraceID       string          `json:"trace_id,omitempty"`
	ParentEventID string          `json:"parent_event_id,omitempty"`
	Payload       json.RawMessage `json:"payload,omitempty"`
	PayloadHash   string          `json:"payload_hash,omitempty"`
}

func (e Event) encode() ([]byte, error) {
	if e.Payload != nil && e.PayloadHash != "" {
		return nil, errors.New("vitnum: event has both Payload and PayloadHash")
	}
	at := e.OccurredAtText
	switch {
	case at != "" && !e.OccurredAt.IsZero():
		return nil, errors.New("vitnum: event has both OccurredAt and OccurredAtText")
	case at == "" && e.OccurredAt.IsZero():
		return nil, errors.New("vitnum: event has no OccurredAt")
	case at == "":
		at = rfc3339(e.OccurredAt)
	}
	b := body{
		EventID:       e.EventID,
		AISystem:      e.AISystem,
		Kind:          e.Kind,
		OccurredAt:    at,
		TraceID:       e.TraceID,
		ParentEventID: e.ParentEventID,
		PayloadHash:   e.PayloadHash,
	}
	if e.Payload != nil {
		payload, err := marshal(e.Payload)
		if err != nil {
			return nil, err
		}
		b.Payload = payload
	}
	return marshal(b)
}

func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func rfc3339(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000Z")
}
