package vitnum

import "fmt"

// ErrorKind tells the cases of Error apart.
type ErrorKind int

// Kind is the former name of ErrorKind.
//
// Deprecated: use ErrorKind.
type Kind = ErrorKind

// The kinds of Error.
const (
	// Unauthorized: the server refused the key (401).
	Unauthorized ErrorKind = iota + 1
	// EventIDConflict: the server holds a different event with this id (409
	// event_id_conflict). Any other 409 is Refused with its code, such as
	// source_closed.
	EventIDConflict
	// InvalidEvent: the server refused a field of the event; see Field and Code.
	InvalidEvent
	// Refused: any other answer that a retry cannot change; see Status and Code.
	Refused
	// Unavailable: no answer could be had; see Reason, Status and Err.
	Unavailable
)

func (k ErrorKind) String() string {
	switch k {
	case Unauthorized:
		return "unauthorized"
	case EventIDConflict:
		return "event_id_conflict"
	case InvalidEvent:
		return "invalid_event"
	case Refused:
		return "refused"
	case Unavailable:
		return "unavailable"
	}
	return fmt.Sprintf("ErrorKind(%d)", int(k))
}

// Reasons an Error of kind Unavailable gives. They are the same in every
// Vitnum client.
const (
	// ReasonStatus429 to ReasonStatus504: the server stayed busy with that
	// status after the attempts or the deadline ran out, or asked for too
	// long a wait.
	ReasonStatus429 = "status_429"
	ReasonStatus502 = "status_502"
	ReasonStatus503 = "status_503"
	ReasonStatus504 = "status_504"
	// ReasonTimeout: an attempt timed out, TLS handshake included.
	ReasonTimeout = "timeout"
	// ReasonConnection: a refused, reset or lost connection, a DNS failure,
	// another network failure, or the caller's context ended (its error is
	// then in Err).
	ReasonConnection = "connection"
	// ReasonTLS: a certificate or TLS failure, not retried.
	ReasonTLS = "tls"
	// ReasonConfig: bad local configuration found at send time, such as no
	// system CA store; not retried.
	ReasonConfig = "config"
	// ReasonMalformedReceipt: a 200 or 201 whose body is not a receipt.
	ReasonMalformedReceipt = "malformed_receipt"
	// ReasonKeyUnavailable: the key's environment variable is unset or invalid.
	ReasonKeyUnavailable = "key_unavailable"
	// ReasonSourceClosed: the Source has been closed.
	ReasonSourceClosed = "source_closed"
)

var (
	// ErrUnauthorized matches every Error of kind Unauthorized with errors.Is.
	ErrUnauthorized = &Error{Kind: Unauthorized}
	// ErrEventIDConflict matches every Error of kind EventIDConflict.
	ErrEventIDConflict = &Error{Kind: EventIDConflict}
	// ErrInvalidEvent matches every Error of kind InvalidEvent.
	ErrInvalidEvent = &Error{Kind: InvalidEvent}
	// ErrRefused matches every Error of kind Refused.
	ErrRefused = &Error{Kind: Refused}
	// ErrUnavailable matches every Error of kind Unavailable.
	ErrUnavailable = &Error{Kind: Unavailable}
)

// Error is a send that failed. Use errors.As to read it, or errors.Is with
// one of the Err values to test its kind. Every failure is a new value; the
// Err values are only for errors.Is.
type Error struct {
	Kind   ErrorKind
	Field  string // InvalidEvent
	Code   string // InvalidEvent, Refused
	Status int    // Refused; Unavailable with a status reason
	Reason string // Unavailable
	Err    error  // Unavailable: the underlying error, when there is one
}

func unavailable(reason string, status int, err error) *Error {
	return &Error{Kind: Unavailable, Reason: reason, Status: status, Err: err}
}

func (e *Error) Error() string {
	switch e.Kind {
	case Unauthorized:
		return "vitnum: unauthorized"
	case EventIDConflict:
		return "vitnum: event id conflict"
	case InvalidEvent:
		return fmt.Sprintf("vitnum: invalid event: %s: %s", e.Field, e.Code)
	case Refused:
		return fmt.Sprintf("vitnum: refused: %d %s", e.Status, e.Code)
	}
	msg := "vitnum: unavailable: " + e.Reason
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *Error) Unwrap() error {
	return e.Err
}

// Is matches a target that holds only a Kind, such as ErrUnauthorized.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Kind == e.Kind && t.Field == "" && t.Code == "" &&
		t.Status == 0 && t.Reason == "" && t.Err == nil
}
