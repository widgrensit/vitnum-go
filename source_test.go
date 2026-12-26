package vitnum

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const alphabet = "abcdefghijklmnopqrstuvwxyz234567"

type posted struct {
	ID     string `json:"event_id"`
	Kind   string `json:"kind"`
	Source string `json:"source"`
	Seq    int64  `json:"source_seq"`
	Body   string `json:"-"`
	Status int    `json:"-"`
	Extra  bool   `json:"-"`
}

type answerFunc func(p posted) (int, string)

// fake is a Vitnum server whose answer can be changed while it runs; its
// receipts answer the event that was sent.
type fake struct {
	*httptest.Server
	mu     sync.Mutex
	answer answerFunc
	log    []posted
}

func stored(interval string) answerFunc {
	return func(p posted) (int, string) {
		return 201, fmt.Sprintf(`{"event_id":%q,"sequence_num":1,"event_hash":%q,"heartbeat_interval":%s}`,
			p.ID, strings.Repeat("ab", 32), interval)
	}
}

func status(code int, body string) answerFunc {
	return func(posted) (int, string) { return code, body }
}

func byKind(kinds map[string]answerFunc, rest answerFunc) answerFunc {
	return func(p posted) (int, string) {
		if f, ok := kinds[p.Kind]; ok {
			return f(p)
		}
		return rest(p)
	}
}

func byID(ids map[string]answerFunc, rest answerFunc) answerFunc {
	return func(p posted) (int, string) {
		if f, ok := ids[p.ID]; ok {
			return f(p)
		}
		return rest(p)
	}
}

func newFake(t *testing.T, answer answerFunc) *fake {
	t.Helper()
	f := &fake{answer: answer}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		var p posted
		var raw map[string]json.RawMessage
		_ = json.Unmarshal(data, &p)
		_ = json.Unmarshal(data, &raw)
		p.Body = string(data)
		_, p.Extra = raw["payload"]
		f.mu.Lock()
		answer := f.answer
		f.mu.Unlock()
		code, body := answer(p)
		p.Status = code
		f.mu.Lock()
		f.log = append(f.log, p)
		f.mu.Unlock()
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fake) set(answer answerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answer = answer
}

func (f *fake) posts() []posted {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.log)
}

func (f *fake) has(kind string, seq int64) bool {
	return slices.ContainsFunc(f.posts(), func(p posted) bool { return p.Kind == kind && p.Seq == seq })
}

func (f *fake) seqs(kind string) []int64 {
	var out []int64
	for _, p := range f.posts() {
		if p.Kind == kind {
			out = append(out, p.Seq)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func source(t *testing.T, f *fake, opts ...Option) *Source {
	t.Helper()
	opts = append([]Option{WithAttempts(1), WithDeadline(2 * time.Second)}, opts...)
	s, err := client(t, f.URL, opts...).NewSource("claims-triage")
	if err != nil {
		t.Fatal(err)
	}
	s.unit = 100 * time.Millisecond
	s.resend = 50 * time.Millisecond
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s
}

func named(id string) Event {
	e := event()
	e.EventID = id
	return e
}

func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	for range 500 {
		if done() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// noneLeft waits until no goroutine runs a source's code. Tests that call
// it are not parallel, so no other test's source runs meanwhile.
func noneLeft(t *testing.T) {
	t.Helper()
	eventually(t, "the source's goroutines to end", func() bool {
		buf := make([]byte, 1<<20)
		return !strings.Contains(string(buf[:runtime.Stack(buf, true)]), "vitnum-go.(*Source)")
	})
}

func TestSourceNumbersFromOne(t *testing.T) {
	t.Parallel()
	f := newFake(t, stored("null"))
	s := source(t, f)
	for _, id := range []string{"a", "b", "c"} {
		if _, err := s.Send(t.Context(), named(id)); err != nil {
			t.Fatal(err)
		}
	}
	got := f.posts()
	for i, p := range got {
		if p.Seq != int64(i+1) || p.Source != s.ID() {
			t.Errorf("post %d: %+v", i, p)
		}
	}
	if !regexp.MustCompile(`^[a-z2-7]{26}$`).MatchString(s.ID()) || len(got) != 3 {
		t.Errorf("id %q, %d posts", s.ID(), len(got))
	}
}

func TestSourceIDsRandom(t *testing.T) {
	t.Parallel()
	c := client(t, "http://localhost:1")
	var ids []string
	for range 60 {
		s, err := c.NewSource("claims-triage")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, s.ID())
	}
	for i := range 26 {
		seen := map[byte]bool{}
		for _, id := range ids {
			seen[id[i]] = true
		}
		if len(seen) < 2 {
			t.Errorf("position %d never changes", i)
		}
	}
	all := strings.Join(ids, "")
	for _, ch := range alphabet {
		if !strings.ContainsRune(all, ch) {
			t.Errorf("%c never used", ch)
		}
	}
	if _, err := c.NewSource(""); !errors.Is(err, ErrInvalidOption) {
		t.Errorf("empty AI system: %v", err)
	}
}

func TestSourceRetryKeepsNumber(t *testing.T) {
	t.Parallel()
	f := newFake(t, status(502, ``))
	s := source(t, f)
	_, err := s.Send(t.Context(), named("a"))
	if e := vitnumError(t, err); e.Reason != ReasonStatus502 {
		t.Fatalf("got %v", err)
	}
	f.set(stored("null"))
	for _, id := range []string{"a", "b"} {
		if _, err := s.Send(t.Context(), named(id)); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, p := range f.posts() {
		got = append(got, fmt.Sprintf("%s%d", p.ID, p.Seq))
	}
	if strings.Join(got, " ") != "a1 a1 b2" {
		t.Errorf("got %v", got)
	}
}

func TestSourceRefusalRecorded(t *testing.T) {
	t.Parallel()
	f := newFake(t, byKind(map[string]answerFunc{
		"bad.kind": status(400, `{"error":"invalid_event","field":"kind","code":"invalid_kind"}`),
	}, stored("null")))
	s := source(t, f)
	bad := named("a")
	bad.Kind = "bad.kind"
	bad.Payload = map[string]any{"prompt": "secret"}
	if _, err := s.Send(t.Context(), bad); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("got %v", err)
	}
	eventually(t, "vitnum.refused 1", func() bool { return f.has(kindRefused, 1) })
	if _, err := s.Send(t.Context(), named("b")); err != nil {
		t.Fatal(err)
	}
	got := f.posts()
	if last := got[len(got)-1]; last.Kind != "model.call" || last.Seq != 2 {
		t.Errorf("last %+v", last)
	}
	for _, p := range got {
		if p.Kind == kindRefused && (p.Extra || strings.Contains(p.Body, "secret") || !strings.HasPrefix(p.ID, "vitnum-")) {
			t.Errorf("refused event %s", p.Body)
		}
	}
}

func TestSourceOnlyFourXXRefused(t *testing.T) {
	t.Parallel()
	f := newFake(t, byID(map[string]answerFunc{
		"seq":   status(409, `{"error":"source_seq_conflict"}`),
		"key":   status(401, `{"error":"unauthorized"}`),
		"taken": status(409, `{"error":"event_id_conflict"}`),
		"down":  status(500, `{}`),
		"edge":  status(499, `{}`),
	}, stored("null")))
	s := source(t, f)
	for _, id := range []string{"seq", "key", "taken", "down", "edge"} {
		_, _ = s.Send(t.Context(), named(id))
	}
	eventually(t, "three refusals", func() bool { return len(f.seqs(kindRefused)) >= 3 })
	time.Sleep(100 * time.Millisecond)
	if got := f.seqs(kindRefused); !slices.Equal(got, []int64{2, 3, 5}) {
		t.Errorf("refused %v", got)
	}
}

func TestSourceHeartbeats(t *testing.T) {
	f := newFake(t, stored("1"))
	s := source(t, f)
	r, err := s.Send(t.Context(), named("a"))
	if err != nil || r.HeartbeatInterval != 1 {
		t.Fatalf("got %+v %v", r, err)
	}
	time.Sleep(60 * time.Millisecond)
	if _, err := s.Send(t.Context(), named("b")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if f.has(kindHeartbeat, 3) {
		t.Error("a heartbeat less than an interval after a number")
	}
	eventually(t, "heartbeat 3", func() bool { return f.has(kindHeartbeat, 3) })
	eventually(t, "heartbeat 4", func() bool { return f.has(kindHeartbeat, 4) })
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	noneLeft(t)
}

func TestSourceFillTeachesInterval(t *testing.T) {
	t.Parallel()
	f := newFake(t, byKind(map[string]answerFunc{"bad.kind": status(400, `{"error":"invalid_event"}`)}, stored("1")))
	s := source(t, f)
	bad := named("a")
	bad.Kind = "bad.kind"
	_, _ = s.Send(t.Context(), bad)
	eventually(t, "heartbeat 2", func() bool { return f.has(kindHeartbeat, 2) })
}

// During an outage the waiting heartbeat is sent again with the same body,
// and no new number is taken for another.
func TestSourceOutage(t *testing.T) {
	f := newFake(t, stored("1"))
	s := source(t, f)
	if _, err := s.Send(t.Context(), named("a")); err != nil {
		t.Fatal(err)
	}
	f.set(status(502, ``))
	time.Sleep(600 * time.Millisecond)
	var bodies []string
	for _, p := range f.posts() {
		if p.Kind == kindHeartbeat {
			bodies = append(bodies, p.Body)
		}
	}
	if got := f.seqs(kindHeartbeat); !slices.Equal(got, []int64{2}) || len(bodies) < 3 || len(slices.Compact(bodies)) != 1 {
		t.Fatalf("heartbeats %v, %d bodies", got, len(slices.Compact(bodies)))
	}
	f.set(stored("1"))
	eventually(t, "the heartbeat to land", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.unsent) == 0
	})
	if _, err := s.Send(t.Context(), named("b")); err != nil {
		t.Fatal(err)
	}
	all := append(f.seqs("model.call"), f.seqs(kindHeartbeat)...)
	slices.Sort(all)
	all = slices.Compact(all)
	for i, n := range all {
		if n != int64(i+1) {
			t.Fatalf("numbers %v", all)
		}
	}
	posts := f.posts()
	if last := posts[len(posts)-1]; last.ID != "b" || last.Seq != all[len(all)-1] {
		t.Errorf("last %+v of %v", last, all)
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	noneLeft(t)
}

func TestSourceClose(t *testing.T) {
	f := newFake(t, stored("null"))
	s := source(t, f)
	for _, id := range []string{"a", "b"} {
		if _, err := s.Send(t.Context(), named(id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	posts := f.posts()
	last := posts[len(posts)-1]
	if last.Kind != kindClosed || last.Seq != 3 || !regexp.MustCompile(`^vitnum-[0-9a-f]{32}$`).MatchString(last.ID) || last.Extra {
		t.Errorf("close %+v", last)
	}
	_, err := s.Send(t.Context(), named("c"))
	if e := vitnumError(t, err); e.Reason != ReasonSourceClosed {
		t.Errorf("send after close: %v", err)
	}
	if e := vitnumError(t, s.Close(t.Context())); e.Reason != ReasonSourceClosed {
		t.Errorf("second close: %v", e)
	}
	if len(f.posts()) != 3 {
		t.Errorf("posts %d", len(f.posts()))
	}
	noneLeft(t)
}

func TestSourceCloseSendsWaitingFirst(t *testing.T) {
	f := newFake(t, stored("1"))
	s := source(t, f)
	s.resend = time.Hour
	if _, err := s.Send(t.Context(), named("a")); err != nil {
		t.Fatal(err)
	}
	f.set(byKind(map[string]answerFunc{kindHeartbeat: status(502, ``)}, stored("1")))
	eventually(t, "a failed heartbeat", func() bool { return f.has(kindHeartbeat, 2) })
	f.set(stored("1"))
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	posts := f.posts()
	last := posts[len(posts)-1]
	beat := slices.IndexFunc(posts, func(p posted) bool { return p.Kind == kindHeartbeat && p.Status == 201 })
	if last.Kind != kindClosed || last.Seq != 3 || beat < 0 || beat >= len(posts)-1 {
		t.Errorf("posts %+v", posts)
	}
	noneLeft(t)
}

func TestSourceRefusalBeforeCloseFilled(t *testing.T) {
	f := newFake(t, byKind(map[string]answerFunc{"bad.kind": status(400, `{"error":"invalid_event"}`)}, stored("null")))
	s := source(t, f)
	bad := named("a")
	bad.Kind = "bad.kind"
	_, _ = s.Send(t.Context(), bad)
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	posts := f.posts()
	refused := slices.IndexFunc(posts, func(p posted) bool { return p.Kind == kindRefused && p.Seq == 1 })
	closed := slices.IndexFunc(posts, func(p posted) bool { return p.Kind == kindClosed && p.Seq == 2 })
	if refused < 0 || closed != len(posts)-1 || refused > closed {
		t.Errorf("posts %+v", posts)
	}
	noneLeft(t)
}

func TestSourceRefusalAfterCloseFilled(t *testing.T) {
	t.Parallel()
	arrived, release := make(chan struct{}), make(chan struct{})
	f := newFake(t, byKind(map[string]answerFunc{"bad.kind": func(posted) (int, string) {
		close(arrived)
		<-release
		return 400, `{"error":"invalid_event"}`
	}}, stored("null")))
	s := source(t, f)
	bad := named("a")
	bad.Kind = "bad.kind"
	done := make(chan error)
	go func() {
		_, err := s.Send(t.Context(), bad)
		done <- err
	}()
	<-arrived
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; !errors.Is(err, ErrRefused) {
		t.Fatalf("got %v", err)
	}
	if !f.has(kindRefused, 1) || !f.has(kindClosed, 2) {
		t.Errorf("posts %+v", f.posts())
	}
}

func TestSourceFailedClose(t *testing.T) {
	t.Parallel()
	f := newFake(t, status(422, `{"error":"nope"}`))
	s := source(t, f)
	wantRefused(422, "nope")(t, Receipt{}, s.Close(t.Context()))
}

func TestSourceRejects(t *testing.T) {
	t.Parallel()
	f := newFake(t, stored("null"))
	s := source(t, f)
	other := named("a")
	other.AISystem = "other"
	own := named("b")
	own.Kind = kindHeartbeat
	noTime := named("c")
	noTime.OccurredAt = time.Time{}
	for _, e := range []Event{other, own, noTime} {
		if _, err := s.Send(t.Context(), e); err == nil || errors.As(err, new(*Error)) {
			t.Errorf("got %v", err)
		}
	}
	if _, err := s.client.Send(t.Context(), own); !errors.Is(err, errReservedKind) {
		t.Errorf("client send: %v", err)
	}
	if _, err := s.Send(t.Context(), named("d")); err != nil {
		t.Fatal(err)
	}
	if got := f.posts(); len(got) != 1 || got[0].Seq != 1 {
		t.Errorf("posts %+v", got)
	}
}

func TestSourceConcurrent(t *testing.T) {
	t.Parallel()
	f := newFake(t, stored("null"))
	s := source(t, f)
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() {
			if _, err := s.Send(t.Context(), named(fmt.Sprint(i))); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := f.seqs("model.call"); len(got) != 50 || got[49] != 50 {
		t.Errorf("numbers %v", got)
	}
}

func TestSourceCaps(t *testing.T) {
	release := make(chan struct{})
	f := newFake(t, stored("null"))
	f.set(func(p posted) (int, string) {
		<-release
		return stored("null")(p)
	})
	s := source(t, f)
	for i := range maxPending + 1 {
		if _, err := s.number(fmt.Sprint(i)); err != nil {
			t.Fatal(err)
		}
	}
	s.mu.Lock()
	_, first := s.pending["0"]
	if len(s.pending) != maxPending || first || s.pending[fmt.Sprint(maxPending)] != maxPending+1 {
		t.Errorf("pending %d, first %v", len(s.pending), first)
	}
	for n := range int64(maxUnsent + 1) {
		s.keep(n+1, s.own(kindHeartbeat, n+1))
	}
	_, lowest := s.unsent[1]
	if len(s.unsent) != maxUnsent || lowest {
		t.Errorf("unsent %d, lowest %v", len(s.unsent), lowest)
	}
	s.pump()
	s.pump()
	if len(s.flying) != maxFlying {
		t.Errorf("flying %d", len(s.flying))
	}
	s.mu.Unlock()
	close(release)
	eventually(t, "the sends in flight", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.flying) > 0 {
			return false
		}
		clear(s.unsent)
		return true
	})
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	noneLeft(t)
}

func TestSourceKeyNeverPrinted(t *testing.T) {
	t.Parallel()
	f := newFake(t, status(401, `{"error":"unauthorized"}`))
	s := source(t, f)
	_, sendErr := s.Send(t.Context(), named("a"))
	closeErr := s.Close(t.Context())
	if sendErr == nil || closeErr == nil {
		t.Fatal("want errors")
	}
	for _, v := range []any{s, sendErr, closeErr, []*Source{s}, map[string]any{"s": s}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			if out := fmt.Sprintf(verb, v); strings.Contains(out, testKey) || strings.Contains(out, "0123456789abcdef") {
				t.Errorf("%s printed the key: %s", verb, out)
			}
		}
		if out, _ := json.Marshal(v); strings.Contains(string(out), testKey) {
			t.Errorf("json printed the key: %s", out)
		}
	}
	if !strings.Contains(s.String(), s.ID()) || s.GoString() != s.String() {
		t.Errorf("got %s", s)
	}
}

func TestConflictCodes(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*testing.T, Receipt, error){
		``:                                func(t *testing.T, _ Receipt, err error) { wantKind(t, err, EventIDConflict) },
		`{"error":"event_id_conflict"}`:   func(t *testing.T, _ Receipt, err error) { wantKind(t, err, EventIDConflict) },
		`{"error":"source_closed"}`:       wantRefused(409, "source_closed"),
		`{"error":"source_seq_conflict"}`: wantRefused(409, "source_seq_conflict"),
	}
	for body, check := range cases {
		srv := serve(t, answerWith(409, body))
		r, err := client(t, srv.URL).Send(t.Context(), event())
		check(t, r, err)
	}
}

func wantKind(t *testing.T, err error, kind ErrorKind) {
	t.Helper()
	if e := vitnumError(t, err); e.Kind != kind {
		t.Errorf("got %#v", e)
	}
}

func TestReceiptHeartbeatInterval(t *testing.T) {
	t.Parallel()
	good := map[string]int{`null`: 0, `1`: 1, `86400`: 86400}
	for v, want := range good {
		if r, ok := receipt([]byte(receiptWith(v)), "e1"); !ok || r.HeartbeatInterval != want {
			t.Errorf("%s: %+v %v", v, r, ok)
		}
	}
	if r, ok := receipt([]byte(receiptBody), "e1"); !ok || r.HeartbeatInterval != 0 {
		t.Errorf("absent: %+v %v", r, ok)
	}
	for _, v := range []string{`0`, `-1`, `86401`, `1.5`, `1e2`, `"5"`, `true`} {
		if _, ok := receipt([]byte(receiptWith(v)), "e1"); ok {
			t.Errorf("%s accepted", v)
		}
	}
}

func receiptWith(interval string) string {
	return strings.TrimSuffix(receiptBody, "}") + `,"heartbeat_interval":` + interval + "}"
}
