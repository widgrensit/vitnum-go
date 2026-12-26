package vitnum

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"time"
	"unicode/utf8"
)

// Event is one AI event. EventID, AISystem, Kind and one of OccurredAt and
// OccurredAtText are required; empty optional fields are left out. Every
// string, the payload's included, must be valid UTF-8.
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
	// HeartbeatInterval is the AI system's heartbeat interval in seconds
	// now, 0 for none.
	HeartbeatInterval int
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
	Source        string          `json:"source,omitempty"`
	SourceSeq     int64           `json:"source_seq,omitempty"`
}

func (e Event) encode() ([]byte, error) {
	b, err := e.fields()
	if err != nil {
		return nil, err
	}
	return b.encode()
}

func (e Event) fields() (body, error) {
	if e.Payload != nil && e.PayloadHash != "" {
		return body{}, errors.New("vitnum: event has both Payload and PayloadHash")
	}
	at := e.OccurredAtText
	switch {
	case at != "" && !e.OccurredAt.IsZero():
		return body{}, errors.New("vitnum: event has both OccurredAt and OccurredAtText")
	case at == "" && e.OccurredAt.IsZero():
		return body{}, errors.New("vitnum: event has no OccurredAt")
	case at == "":
		at = rfc3339(e.OccurredAt)
	}
	for _, field := range []string{e.EventID, e.AISystem, e.Kind, at, e.TraceID, e.ParentEventID, e.PayloadHash} {
		if !utf8.ValidString(field) {
			return body{}, errUTF8
		}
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
		if err := walk(reflect.ValueOf(e.Payload), 0); err != nil {
			return body{}, err
		}
		payload, err := marshal(e.Payload)
		if err != nil {
			return body{}, err
		}
		b.Payload = payload
	}
	return b, nil
}

func (b body) encode() ([]byte, error) {
	data, err := marshal(b)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(data) {
		return nil, errUTF8
	}
	return data, nil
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
