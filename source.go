package vitnum

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxPending = 10000
	maxUnsent  = 1000
	maxFlying  = 64

	kindHeartbeat = "vitnum.heartbeat"
	kindClosed    = "vitnum.source_closed"
	kindRefused   = "vitnum.refused"
)

var (
	sourceIDs       = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	errReservedKind = errors.New("vitnum: kinds starting vitnum. are reserved")
	errOtherSystem  = errors.New("vitnum: event is for another AI system")
)

// Source numbers every event it sends for one AI system, so the server can
// tell an event that never arrived from one that never happened. It is safe
// for concurrent use.
//
// Each event takes the next source_seq once it is known to be well formed.
// An event sent again with the same EventID after an Unavailable error keeps
// its number, so the server stores it once; at most 10,000 numbers are kept
// for a retry. A number the server refused the event for (any 4xx but
// source_seq_conflict) is sent as a vitnum.refused event, so the chain shows
// a refusal there, not a gap, and not what the event held.
//
// Receipts carry the AI system's heartbeat interval. While it is set, the
// source sends a vitnum.heartbeat whenever it has numbered nothing for that
// long. A heartbeat that does not arrive is sent again, with the same number
// and body, every five seconds and at the next interval, until it is stored;
// while one waits, no new number is taken for another. At most 64 are in
// flight and 1,000 wait.
//
// Close sends any heartbeat still waiting, then vitnum.source_closed. A
// source that is never closed is reported silent once it stops.
type Source struct {
	client *Client
	system string
	id     string
	bg     context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	unit   time.Duration
	resend time.Duration

	mu       sync.Mutex
	next     int64
	pending  map[string]int64
	interval time.Duration
	last     time.Time
	unsent   map[int64]own
	flying   map[int64]bool
	beat     *time.Timer
	retry    *time.Timer
	closed   bool
}

// own is one of the source's own events, kept with its body so that a
// resend is the same.
type own struct {
	id   string
	body []byte
}

type outcome struct {
	stored   bool
	refused  bool
	interval int
}

// NewSource starts a source for one AI system with a new random id: one
// sending process from start to Close, so a restarted program is a new
// source.
func (c *Client) NewSource(aiSystem string) (*Source, error) {
	if aiSystem == "" || !utf8.ValidString(aiSystem) {
		return nil, invalid("ai_system")
	}
	b := make([]byte, 17)
	_, _ = rand.Read(b)
	bg, cancel := context.WithCancel(context.Background())
	return &Source{
		client:  c,
		system:  aiSystem,
		id:      sourceIDs.EncodeToString(b)[:26],
		bg:      bg,
		cancel:  cancel,
		unit:    time.Second,
		resend:  5 * time.Second,
		next:    1,
		pending: map[string]int64{},
		unsent:  map[int64]own{},
		flying:  map[int64]bool{},
	}, nil
}

// ID is the source's random id, as the chain shows it.
func (s *Source) ID() string {
	return s.id
}

// Send numbers the event and sends it, as Client.Send does. The event must
// be for the source's AI system. After Close it gives an Unavailable error
// with ReasonSourceClosed.
func (s *Source) Send(ctx context.Context, e Event) (Receipt, error) {
	if reserved(e.Kind) {
		return Receipt{}, errReservedKind
	}
	if e.AISystem != s.system {
		return Receipt{}, errOtherSystem
	}
	b, err := e.fields()
	if err == nil {
		_, err = b.encode()
	}
	if err != nil {
		return Receipt{}, err
	}
	seq, err := s.number(e.EventID)
	if err != nil {
		return Receipt{}, err
	}
	b.Source, b.SourceSeq = s.id, seq
	var r Receipt
	data, err := b.encode()
	if err == nil {
		r, err = s.client.post(ctx, e.EventID, data)
	}
	out := judge(r, err)
	s.sent(e.EventID, seq, out)
	if out.refused {
		s.fill(seq)
	}
	return r, err
}

// Close sends any heartbeat still waiting, while the client's deadline
// allows, then vitnum.source_closed with the last number, and returns nil
// once the server has stored the close. ctx bounds the whole close.
func (s *Source) Close(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return unavailable(ReasonSourceClosed, 0, nil)
	}
	s.closed = true
	seq := s.take()
	stop(s.beat)
	stop(s.retry)
	s.mu.Unlock()

	halt := context.AfterFunc(ctx, s.cancel)
	s.wg.Wait()
	halt()
	s.cancel()

	s.mu.Lock()
	waiting := make([]own, 0, len(s.unsent))
	for _, n := range slices.Sorted(maps.Keys(s.unsent)) {
		waiting = append(waiting, s.unsent[n])
	}
	s.mu.Unlock()
	until := time.Now().Add(s.client.deadline)
	for _, e := range waiting {
		if ctx.Err() != nil || !time.Now().Before(until) {
			break
		}
		_, _ = s.client.post(ctx, e.id, e.body)
	}
	e := s.own(kindClosed, seq)
	_, err := s.client.post(ctx, e.id, e.body)
	return err
}

func (s *Source) number(id string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, unavailable(ReasonSourceClosed, 0, nil)
	}
	if seq, ok := s.pending[id]; ok {
		return seq, nil
	}
	seq := s.take()
	if len(s.pending) >= maxPending {
		oldest, low := "", seq
		for k, v := range s.pending {
			if v < low {
				oldest, low = k, v
			}
		}
		delete(s.pending, oldest)
	}
	s.pending[id] = seq
	return seq, nil
}

func (s *Source) take() int64 {
	seq := s.next
	s.next++
	s.last = time.Now()
	s.schedule()
	return seq
}

func (s *Source) sent(id string, seq int64, out outcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending[id] == seq && (out.stored || out.refused) {
		delete(s.pending, id)
	}
	s.learn(out)
}

// fill sends vitnum.refused with a refused event's number, from the
// sender's side so that a close in the meantime cannot lose it.
func (s *Source) fill(seq int64) {
	e := s.own(kindRefused, seq)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_, _ = s.client.post(context.Background(), e.id, e.body)
		return
	}
	s.wg.Go(func() {
		r, err := s.client.post(s.bg, e.id, e.body)
		s.filled(seq, e, judge(r, err))
	})
	s.mu.Unlock()
}

func (s *Source) filled(seq int64, e own, out outcome) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.flying, seq)
	if out.stored || out.refused {
		delete(s.unsent, seq)
	} else {
		s.keep(seq, e)
	}
	s.learn(out)
	s.retried()
}

func (s *Source) learn(out outcome) {
	if out.stored {
		s.interval = time.Duration(out.interval) * s.unit
		s.schedule()
	}
}

// keep holds an event until it is stored; past maxUnsent the lowest is
// given up.
func (s *Source) keep(seq int64, e own) {
	if _, ok := s.unsent[seq]; !ok && len(s.unsent) >= maxUnsent {
		delete(s.unsent, slices.Min(slices.Collect(maps.Keys(s.unsent))))
	}
	s.unsent[seq] = e
}

func (s *Source) schedule() {
	stop(s.beat)
	s.beat = nil
	if s.interval > 0 && !s.closed {
		s.beat = time.AfterFunc(time.Until(s.last.Add(s.interval)), s.onBeat)
	}
}

// onBeat fires once nothing has been numbered for one interval. A heartbeat
// still waiting is sent again instead of taking a new number.
func (s *Source) onBeat() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.interval == 0 {
		return
	}
	if time.Now().Before(s.last.Add(s.interval)) {
		s.schedule()
		return
	}
	if len(s.unsent) > 0 {
		s.last = time.Now()
	} else {
		seq := s.take()
		s.keep(seq, s.own(kindHeartbeat, seq))
	}
	s.pump()
	s.schedule()
}

func (s *Source) onRetry() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retry = nil
	if !s.closed {
		s.pump()
		s.retried()
	}
}

func (s *Source) retried() {
	if len(s.unsent) > 0 && s.retry == nil && !s.closed {
		s.retry = time.AfterFunc(s.resend, s.onRetry)
	}
}

// pump sends the waiting events not already in flight, lowest first, at
// most maxFlying at once.
func (s *Source) pump() {
	for _, seq := range slices.Sorted(maps.Keys(s.unsent)) {
		if len(s.flying) >= maxFlying {
			return
		}
		if s.flying[seq] {
			continue
		}
		s.flying[seq] = true
		e := s.unsent[seq]
		s.wg.Go(func() {
			r, err := s.client.post(s.bg, e.id, e.body)
			s.filled(seq, e, judge(r, err))
		})
	}
}

func (s *Source) own(kind string, seq int64) own {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	id := "vitnum-" + hex.EncodeToString(b)
	data, _ := body{
		EventID:    id,
		AISystem:   s.system,
		Kind:       kind,
		OccurredAt: rfc3339(time.Now()),
		Source:     s.id,
		SourceSeq:  seq,
	}.encode()
	return own{id: id, body: data}
}

// judge tells whether the server stored the event: a receipt says yes, a
// 4xx says no, and anything else may be either.
func judge(r Receipt, err error) outcome {
	var e *Error
	switch {
	case err == nil:
		return outcome{stored: true, interval: r.HeartbeatInterval}
	case !errors.As(err, &e):
		return outcome{refused: true}
	case e.Kind == Unauthorized, e.Kind == EventIDConflict, e.Kind == InvalidEvent:
		return outcome{refused: true}
	case e.Kind == Refused:
		return outcome{refused: e.Status < 500 && e.Code != "source_seq_conflict"}
	}
	return outcome{}
}

func reserved(kind string) bool {
	return strings.HasPrefix(kind, "vitnum.")
}

func stop(t *time.Timer) {
	if t != nil {
		t.Stop()
	}
}

// String describes the source without its client.
func (s *Source) String() string {
	return fmt.Sprintf("vitnum.Source{ai_system: %s, id: %s}", s.system, s.id)
}

// GoString is String.
func (s *Source) GoString() string {
	return s.String()
}

// Format writes String for every verb.
func (s *Source) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, s.String())
}
