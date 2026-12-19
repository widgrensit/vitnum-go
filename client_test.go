package vitnum

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testKey = "vtn_0123456789abcdef_secret"

var at = time.UnixMicro(1797689509123456)

func event() Event {
	return Event{EventID: "e1", AISystem: "claims-triage", Kind: "model.call", OccurredAt: at}
}

const receiptBody = `{"event_id":"e1","sequence_num":7,"event_hash":"abababababababababababababababababababababababababababababababab"}`

type step func(w http.ResponseWriter, r *http.Request)

func answerWith(status int, body string, header ...string) step {
	return func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i+1 < len(header); i += 2 {
			w.Header().Set(header[i], header[i+1])
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

var created = answerWith(201, receiptBody)

type recorder struct {
	*httptest.Server
	mu      sync.Mutex
	bodies  [][]byte
	headers []http.Header
	paths   []string
}

func (r *recorder) hits() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.bodies)
}

func (r *recorder) body(i int) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return string(r.bodies[i])
}

func (r *recorder) header(i int) http.Header {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.headers[i]
}

func (r *recorder) path(i int) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.paths[i]
}

func (r *recorder) record(req *http.Request) int {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bodies = append(r.bodies, body)
	r.headers = append(r.headers, req.Header.Clone())
	r.paths = append(r.paths, req.Method+" "+req.URL.Path)
	return len(r.bodies) - 1
}

func (r *recorder) handle(steps []step) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n := r.record(req)
		steps[min(n, len(steps)-1)](w, req)
	})
}

// serve answers the n-th request with steps[n], repeating the last step.
func serve(t *testing.T, steps ...step) *recorder {
	t.Helper()
	r := &recorder{}
	r.Server = httptest.NewServer(r.handle(steps))
	t.Cleanup(r.Close)
	return r
}

func client(t *testing.T, url string, opts ...Option) *Client {
	t.Helper()
	c, err := New(url, append([]Option{WithKey(testKey)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func vitnumError(t *testing.T, err error) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("want *Error, got %v", err)
	}
	return e
}

func wantUnavailable(reason string, status int) func(*testing.T, Receipt, error) {
	return func(t *testing.T, _ Receipt, err error) {
		e := vitnumError(t, err)
		if e.Kind != Unavailable || e.Reason != reason || e.Status != status {
			t.Errorf("got %#v", e)
		}
	}
}

func wantRefused(status int, code string) func(*testing.T, Receipt, error) {
	return func(t *testing.T, _ Receipt, err error) {
		e := vitnumError(t, err)
		if e.Kind != Refused || e.Status != status || e.Code != code || !errors.Is(err, ErrRefused) {
			t.Errorf("got %#v", e)
		}
	}
}

func wantReceipt(want Receipt) func(*testing.T, Receipt, error) {
	return func(t *testing.T, r Receipt, err error) {
		if err != nil || r != want {
			t.Errorf("got %+v %v", r, err)
		}
	}
}

var seven = Receipt{EventID: "e1", SequenceNum: 7, EventHash: "abababababababababababababababababababababababababababababababab"}

func TestAnswers(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		steps []step
		hits  int
		least time.Duration
		check func(*testing.T, Receipt, error)
	}{
		{"201", []step{created}, 1, 0, wantReceipt(seven)},
		{"200 retry of stored", []step{answerWith(200, receiptBody)}, 1, 0, wantReceipt(seven)},
		{"200 labels", []step{answerWith(200, `{"event_id":"e1","sequence_num":0,"event_hash":"abababababababababababababababababababababababababababababababab","stream":"s","content_mode":"hashed","x":1}`)}, 1, 0,
			wantReceipt(Receipt{EventID: "e1", EventHash: "abababababababababababababababababababababababababababababababab", Stream: "s", ContentMode: "hashed"})},
		{"200 null labels", []step{answerWith(200, `{"event_id":"e1","sequence_num":7,"event_hash":"abababababababababababababababababababababababababababababababab","stream":null,"content_mode":null}`)}, 1, 0, wantReceipt(seven)},
		{"200 stream not string", []step{answerWith(200, `{"event_id":"e1","sequence_num":7,"event_hash":"abababababababababababababababababababababababababababababababab","stream":1}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"200 stream control char", []step{answerWith(200, `{"event_id":"e1","sequence_num":7,"event_hash":"abababababababababababababababababababababababababababababababab","stream":"a\u0001b"}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"200 empty stream", []step{answerWith(200, `{"event_id":"e1","sequence_num":7,"event_hash":"abababababababababababababababababababababababababababababababab","stream":""}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"200 content_mode 65", []step{answerWith(200, `{"event_id":"e1","sequence_num":7,"event_hash":"abababababababababababababababababababababababababababababababab","content_mode":"mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm"}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"200 content_mode 64", []step{answerWith(200, `{"event_id":"e1","sequence_num":7,"event_hash":"abababababababababababababababababababababababababababababababab","content_mode":"mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm"}`)}, 1, 0,
			wantReceipt(Receipt{EventID: "e1", SequenceNum: 7, EventHash: "abababababababababababababababababababababababababababababababab", ContentMode: "mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm"})},
		{"201 other event_id", []step{answerWith(201, `{"event_id":"e2","sequence_num":7,"event_hash":"abababababababababababababababababababababababababababababababab"}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"201 uppercase hash", []step{answerWith(201, `{"event_id":"e1","sequence_num":7,"event_hash":"ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"201 63 hex hash", []step{answerWith(201, `{"event_id":"e1","sequence_num":7,"event_hash":"abababababababababababababababababababababababababababababababa"}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"201 hash not hex", []step{answerWith(201, `{"event_id":"e1","sequence_num":7,"event_hash":"gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg"}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"200 not json", []step{answerWith(200, `ok`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"200 array", []step{answerWith(200, `[]`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"200 trailing", []step{answerWith(200, receiptBody+`{}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"201 negative seq", []step{answerWith(201, `{"event_id":"e1","sequence_num":-1,"event_hash":"abababababababababababababababababababababababababababababababab"}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"201 float seq", []step{answerWith(201, `{"event_id":"e1","sequence_num":1.5,"event_hash":"abababababababababababababababababababababababababababababababab"}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"201 exponent seq", []step{answerWith(201, `{"event_id":"e1","sequence_num":1e2,"event_hash":"abababababababababababababababababababababababababababababababab"}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"201 string seq", []step{answerWith(201, `{"event_id":"e1","sequence_num":"7","event_hash":"abababababababababababababababababababababababababababababababab"}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"201 no hash", []step{answerWith(201, `{"event_id":"e1","sequence_num":7}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"201 id not string", []step{answerWith(201, `{"event_id":1,"sequence_num":7,"event_hash":"abababababababababababababababababababababababababababababababab"}`)}, 1, 0, wantUnavailable(ReasonMalformedReceipt, 0)},
		{"401", []step{answerWith(401, `{"error":"unauthorized"}`)}, 1, 0, func(t *testing.T, _ Receipt, err error) {
			if !errors.Is(err, ErrUnauthorized) || vitnumError(t, err).Kind != Unauthorized {
				t.Errorf("got %v", err)
			}
		}},
		{"409", []step{answerWith(409, ``)}, 1, 0, func(t *testing.T, _ Receipt, err error) {
			if !errors.Is(err, ErrEventIDConflict) || errors.Is(err, ErrUnauthorized) {
				t.Errorf("got %v", err)
			}
		}},
		{"400 invalid_event", []step{answerWith(400, `{"error":"invalid_event","field":"kind","code":"too_long"}`)}, 1, 0, func(t *testing.T, _ Receipt, err error) {
			e := vitnumError(t, err)
			if e.Kind != InvalidEvent || e.Field != "kind" || e.Code != "too_long" || !errors.Is(err, ErrInvalidEvent) {
				t.Errorf("got %#v", e)
			}
		}},
		{"400 invalid_event field not string", []step{answerWith(400, `{"error":"invalid_event","field":1,"code":"x"}`)}, 1, 0, wantRefused(400, "invalid_event")},
		{"400 invalid_event no code", []step{answerWith(400, `{"error":"invalid_event","field":"kind"}`)}, 1, 0, wantRefused(400, "invalid_event")},
		{"400 other code", []step{answerWith(400, `{"error":"bad_json"}`)}, 1, 0, wantRefused(400, "bad_json")},
		{"400 not json", []step{answerWith(400, `bad`)}, 1, 0, wantRefused(400, "unknown")},
		{"400 error not string", []step{answerWith(400, `{"error":1}`)}, 1, 0, wantRefused(400, "unknown")},
		{"429 retry-after 0", []step{answerWith(429, ``, "Retry-After", "0"), created}, 2, 0, wantReceipt(seven)},
		{"503 retry-after 1", []step{answerWith(503, ``, "Retry-After", "1"), created}, 2, time.Second, wantReceipt(seven)},
		{"503 retry-after 2", []step{answerWith(503, ``, "Retry-After", "2"), created}, 2, 2 * time.Second, wantReceipt(seven)},
		{"503 retry-after 3 with text", []step{answerWith(503, ``, "Retry-After", "3 seconds"), created}, 2, time.Second, wantReceipt(seven)},
		{"503 retry-after plus sign", []step{answerWith(503, ``, "Retry-After", "+0"), created}, 2, time.Second, wantReceipt(seven)},
		{"503 retry-after date", []step{answerWith(503, ``, "Retry-After", "Wed, 21 Oct 2026 07:28:00 GMT"), created}, 2, time.Second, wantReceipt(seven)},
		{"503 retry-after missing", []step{answerWith(503, ``), created}, 2, time.Second, wantReceipt(seven)},
		{"503 retry-after abc", []step{answerWith(503, ``, "Retry-After", "abc"), created}, 2, time.Second, wantReceipt(seven)},
		{"503 retry-after negative", []step{answerWith(503, ``, "Retry-After", "-5"), created}, 2, time.Second, wantReceipt(seven)},
		{"503 retry-after 3", []step{answerWith(503, ``, "Retry-After", "3")}, 1, 0, wantUnavailable(ReasonStatus503, 503)},
		{"429 retry-after huge", []step{answerWith(429, ``, "Retry-After", "99999999999999999999999")}, 1, 0, wantUnavailable(ReasonStatus429, 429)},
		{"503 always", []step{answerWith(503, ``, "Retry-After", "0")}, 3, 0, wantUnavailable(ReasonStatus503, 503)},
		{"502", []step{answerWith(502, ``), created}, 2, transportWait, wantReceipt(seven)},
		{"504", []step{answerWith(504, ``), created}, 2, transportWait, wantReceipt(seven)},
		{"502 always", []step{answerWith(502, ``)}, 3, 2 * transportWait, wantUnavailable(ReasonStatus502, 502)},
		{"504 always", []step{answerWith(504, ``)}, 3, 2 * transportWait, wantUnavailable(ReasonStatus504, 504)},
		{"301", []step{answerWith(301, `{"error":"moved"}`, "Location", "/v1/events")}, 1, 0, wantRefused(301, "moved")},
		{"302", []step{answerWith(302, ``, "Location", "/v1/events")}, 1, 0, wantRefused(302, "unknown")},
		{"303", []step{answerWith(303, ``, "Location", "/v1/events")}, 1, 0, wantRefused(303, "unknown")},
		{"307", []step{answerWith(307, ``, "Location", "/v1/events")}, 1, 0, wantRefused(307, "unknown")},
		{"308", []step{answerWith(308, ``, "Location", "/v1/events")}, 1, 0, wantRefused(308, "unknown")},
		{"403", []step{answerWith(403, `{"error":"forbidden"}`)}, 1, 0, wantRefused(403, "forbidden")},
		{"404", []step{answerWith(404, `not found`)}, 1, 0, wantRefused(404, "unknown")},
		{"408", []step{answerWith(408, ``)}, 1, 0, wantRefused(408, "unknown")},
		{"413", []step{answerWith(413, `{"error":"too_large"}`)}, 1, 0, wantRefused(413, "too_large")},
		{"500", []step{answerWith(500, `{"error":"internal"}`)}, 1, 0, wantRefused(500, "internal")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := serve(t, c.steps...)
			start := time.Now()
			r, err := client(t, srv.URL).Send(t.Context(), event())
			c.check(t, r, err)
			if got := srv.hits(); got != c.hits {
				t.Errorf("hits %d, want %d", got, c.hits)
			}
			if elapsed := time.Since(start); elapsed < c.least {
				t.Errorf("took %v, want at least %v", elapsed, c.least)
			}
		})
	}
}

func TestRequest(t *testing.T) {
	t.Parallel()
	srv := serve(t, created)
	c := client(t, srv.URL+"/base/")
	if _, err := c.Send(t.Context(), event()); err != nil {
		t.Fatal(err)
	}
	h := srv.header(0)
	if srv.path(0) != "POST /base/v1/events" ||
		h.Get("Authorization") != "Bearer "+testKey ||
		h.Get("Content-Type") != "application/json" ||
		h.Get("User-Agent") != "vitnum-go/"+Version {
		t.Errorf("got %s %v", srv.path(0), h)
	}
	want := `{"event_id":"e1","ai_system":"claims-triage","kind":"model.call","occurred_at":"2026-12-19T14:11:49.123456Z"}`
	if srv.body(0) != want {
		t.Errorf("body %s", srv.body(0))
	}
}

func TestBody(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		event Event
		want  string
	}{
		"full": {
			Event{EventID: "e1", AISystem: "s", Kind: "tool.call", OccurredAt: at, TraceID: "t", ParentEventID: "p",
				Payload: map[string]any{"b": "<&>", "a": []any{1, nil}}},
			`{"event_id":"e1","ai_system":"s","kind":"tool.call","occurred_at":"2026-12-19T14:11:49.123456Z","trace_id":"t","parent_event_id":"p","payload":{"a":[1,null],"b":"<&>"}}`,
		},
		"empty payload": {
			Event{EventID: "e1", AISystem: "s", Kind: "k", OccurredAtText: "2026-12-19T15:11:49+01:00", Payload: map[string]any{}},
			`{"event_id":"e1","ai_system":"s","kind":"k","occurred_at":"2026-12-19T15:11:49+01:00","payload":{}}`,
		},
		"hash": {
			Event{EventID: "e1", AISystem: "s", Kind: "k", OccurredAt: time.UnixMicro(0), PayloadHash: strings.Repeat("a", 64)},
			`{"event_id":"e1","ai_system":"s","kind":"k","occurred_at":"1970-01-01T00:00:00.000000Z","payload_hash":"` + strings.Repeat("a", 64) + `"}`,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := serve(t, created)
			if _, err := client(t, srv.URL).Send(t.Context(), c.event); err != nil {
				t.Fatal(err)
			}
			if srv.body(0) != c.want {
				t.Errorf("body %s", srv.body(0))
			}
		})
	}
}

func TestEventArgumentErrors(t *testing.T) {
	t.Parallel()
	srv := serve(t, created)
	c := client(t, srv.URL)
	both := event()
	both.Payload, both.PayloadHash = map[string]any{}, strings.Repeat("a", 64)
	twoTimes := event()
	twoTimes.OccurredAtText = "2026-12-19T14:11:49Z"
	noTime := event()
	noTime.OccurredAt = time.Time{}
	nan := event()
	nan.Payload = map[string]any{"x": math.NaN()}
	for _, e := range []Event{both, twoTimes, noTime, nan} {
		_, err := c.Send(t.Context(), e)
		var ve *Error
		if err == nil || errors.As(err, &ve) {
			t.Errorf("got %v", err)
		}
	}
	if srv.hits() != 0 {
		t.Error("an invalid event was sent")
	}
}

func TestSameBodyOnRetry(t *testing.T) {
	t.Parallel()
	busy := answerWith(503, ``, "Retry-After", "0")
	srv := serve(t, busy, answerWith(502, ``), created)
	e := event()
	e.Payload = map[string]any{"z": 1, "a": map[string]any{"y": 2.5, "x": "<"}}
	if _, err := client(t, srv.URL).Send(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	if srv.hits() != 3 {
		t.Fatalf("hits %d", srv.hits())
	}
	for i := 1; i < 3; i++ {
		if srv.body(i) != srv.body(0) {
			t.Errorf("body changed: %s vs %s", srv.body(i), srv.body(0))
		}
	}
}

func TestAttempts(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 2, 4} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			t.Parallel()
			srv := serve(t, answerWith(503, ``, "Retry-After", "0"))
			_, err := client(t, srv.URL, WithAttempts(n)).Send(t.Context(), event())
			wantUnavailable(ReasonStatus503, 503)(t, Receipt{}, err)
			if srv.hits() != n {
				t.Errorf("hits %d, want %d", srv.hits(), n)
			}
		})
	}
}

func TestDeadlineStopsRetries(t *testing.T) {
	t.Parallel()
	srv := serve(t, answerWith(503, ``, "Retry-After", "1"))
	c := client(t, srv.URL, WithAttempts(10), WithDeadline(1500*time.Millisecond))
	start := time.Now()
	_, err := c.Send(t.Context(), event())
	wantUnavailable(ReasonStatus503, 503)(t, Receipt{}, err)
	if srv.hits() != 2 {
		t.Errorf("hits %d, want 2", srv.hits())
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Errorf("took %v", elapsed)
	}
}

func hang(release <-chan struct{}) step {
	return func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}
}

func TestAttemptGetsTimeLeft(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	srv := serve(t, hang(release))
	defer close(release)
	c := client(t, srv.URL, WithTimeout(5*time.Second), WithDeadline(300*time.Millisecond))
	start := time.Now()
	_, err := c.Send(t.Context(), event())
	elapsed := time.Since(start)
	wantUnavailable(ReasonTimeout, 0)(t, Receipt{}, err)
	if !errors.Is(err, context.DeadlineExceeded) || elapsed > 2*time.Second || elapsed < 250*time.Millisecond {
		t.Errorf("got %v after %v", err, elapsed)
	}
	if srv.hits() != 1 {
		t.Errorf("hits %d", srv.hits())
	}
}

func TestTimeoutRetried(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	srv := serve(t, hang(release), created)
	defer close(release)
	r, err := client(t, srv.URL, WithTimeout(100*time.Millisecond)).Send(t.Context(), event())
	wantReceipt(seven)(t, r, err)
	if srv.hits() != 2 {
		t.Errorf("hits %d", srv.hits())
	}
}

func TestLostConnectionRetried(t *testing.T) {
	t.Parallel()
	drop := func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
	srv := serve(t, drop, created)
	r, err := client(t, srv.URL).Send(t.Context(), event())
	wantReceipt(seven)(t, r, err)
	if srv.hits() != 2 {
		t.Errorf("hits %d", srv.hits())
	}
}

func TestCutBodyRetried(t *testing.T) {
	t.Parallel()
	cut := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"event_id"`)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}
	srv := serve(t, cut, created)
	r, err := client(t, srv.URL).Send(t.Context(), event())
	wantReceipt(seven)(t, r, err)
	if srv.hits() != 2 {
		t.Errorf("hits %d", srv.hits())
	}
}

type counting struct {
	n  atomic.Int32
	rt http.RoundTripper
}

func (c *counting) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return c.rt.RoundTrip(r)
}

func TestConnectionRefusedRetried(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	rt := &counting{rt: http.DefaultTransport}
	c := client(t, url, WithAttempts(2), WithHTTPClient(&http.Client{Transport: rt}))
	_, err := c.Send(t.Context(), event())
	wantUnavailable(ReasonConnection, 0)(t, Receipt{}, err)
	if rt.n.Load() != 2 {
		t.Errorf("got %v after %d attempts", err, rt.n.Load())
	}
	_, err = client(t, url, WithAttempts(1)).Send(t.Context(), event())
	var op *net.OpError
	if !errors.As(err, &op) {
		t.Errorf("got %v", err)
	}
}

func TestDNSFailureRetried(t *testing.T) {
	t.Parallel()
	rt := &counting{rt: http.DefaultTransport}
	c := client(t, "https://vitnum.invalid", WithAttempts(2), WithHTTPClient(&http.Client{Transport: rt}))
	_, err := c.Send(t.Context(), event())
	wantUnavailable(ReasonConnection, 0)(t, Receipt{}, err)
	if rt.n.Load() != 2 {
		t.Errorf("got %v after %d attempts", err, rt.n.Load())
	}
	_, err = client(t, "https://vitnum.invalid", WithAttempts(1)).Send(t.Context(), event())
	var dns *net.DNSError
	if !errors.As(err, &dns) {
		t.Errorf("got %v", err)
	}
}

func TestContextCanceled(t *testing.T) {
	t.Parallel()
	srv := serve(t, answerWith(503, ``, "Retry-After", "1"))
	c := client(t, srv.URL)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := c.Send(ctx, event())
	if e := vitnumError(t, err); e.Reason != ReasonConnection || e.Err != context.Canceled {
		t.Errorf("got %#v", e)
	}

	ctx, cancel = context.WithCancel(t.Context())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	_, err = c.Send(ctx, event())
	if e := vitnumError(t, err); e.Reason != ReasonConnection || e.Err != context.Canceled || time.Since(start) > 900*time.Millisecond {
		t.Errorf("got %v after %v", err, time.Since(start))
	}
	if srv.hits() != 1 {
		t.Errorf("hits %d", srv.hits())
	}
}

func TestRedirectToOtherHostNotFollowed(t *testing.T) {
	t.Parallel()
	other := serve(t, created)
	target := strings.Replace(other.URL, "127.0.0.1", "localhost", 1) + "/v1/events"
	srv := serve(t, answerWith(307, ``, "Location", target))
	own := &http.Client{}
	for _, c := range []*Client{client(t, srv.URL), client(t, srv.URL, WithHTTPClient(own))} {
		_, err := c.Send(t.Context(), event())
		wantRefused(307, "unknown")(t, Receipt{}, err)
	}
	if other.hits() != 0 || srv.hits() != 2 {
		t.Errorf("other host saw %d requests, server %d", other.hits(), srv.hits())
	}
	if own.CheckRedirect != nil {
		t.Error("the given http.Client was changed")
	}
}

type tlsServer struct {
	*recorder
	conns atomic.Int32
}

func serveTLS(t *testing.T) *tlsServer {
	t.Helper()
	s := &tlsServer{recorder: &recorder{}}
	s.Server = httptest.NewUnstartedServer(s.handle([]step{created}))
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			s.conns.Add(1)
		}
	}
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func (s *tlsServer) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return pool
}

func TestTLSPrivateCA(t *testing.T) {
	t.Parallel()
	srv := serveTLS(t)
	pemCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	transport := http.DefaultTransport.(*http.Transport).Clone()
	for _, opt := range []Option{
		WithRootCAs(srv.pool()),
		WithRootCAsPEM(pemCA),
	} {
		r, err := client(t, srv.URL, opt).Send(t.Context(), event())
		wantReceipt(seven)(t, r, err)
	}
	c := client(t, srv.URL, WithHTTPClient(&http.Client{Transport: transport}), WithRootCAs(srv.pool()))
	r, err := c.Send(t.Context(), event())
	wantReceipt(seven)(t, r, err)
	if transport.TLSClientConfig != nil && transport.TLSClientConfig.RootCAs != nil {
		t.Error("the given transport was changed")
	}
}

func TestTLSSystemStoreRefused(t *testing.T) {
	t.Parallel()
	srv := serveTLS(t)
	_, err := client(t, srv.URL).Send(t.Context(), event())
	wantUnavailable(ReasonTLS, 0)(t, Receipt{}, err)
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) || srv.conns.Load() != 1 || srv.hits() != 0 {
		t.Errorf("got %v after %d connections", err, srv.conns.Load())
	}
}

func TestTLSHostnameMismatch(t *testing.T) {
	t.Parallel()
	srv := serveTLS(t)
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	_, err := client(t, url, WithRootCAs(srv.pool())).Send(t.Context(), event())
	wantUnavailable(ReasonTLS, 0)(t, Receipt{}, err)
	var host x509.HostnameError
	if !errors.As(err, &host) || srv.conns.Load() != 1 || srv.hits() != 0 {
		t.Errorf("got %v after %d connections", err, srv.conns.Load())
	}
}

func TestPlainServerOverTLS(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("\x00\x00\x00\x00\x00garbage"))
			_ = conn.Close()
		}
	}()
	_, err = client(t, "https://"+ln.Addr().String()).Send(t.Context(), event())
	wantUnavailable(ReasonTLS, 0)(t, Receipt{}, err)
}

func TestPlainHTTPOnHTTPSURL(t *testing.T) {
	t.Parallel()
	srv := &tlsServer{recorder: &recorder{}}
	srv.Server = httptest.NewUnstartedServer(srv.handle([]step{created}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			srv.conns.Add(1)
		}
	}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.Start()
	t.Cleanup(srv.Close)
	url := strings.Replace(srv.URL, "http://", "https://", 1)
	_, err := client(t, url).Send(t.Context(), event())
	wantUnavailable(ReasonTLS, 0)(t, Receipt{}, err)
	if !errors.Is(err, http.ErrSchemeMismatch) || srv.conns.Load() != 1 || srv.hits() != 0 {
		t.Errorf("got %v after %d connections", err, srv.conns.Load())
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "timed out" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

func TestFailureReasons(t *testing.T) {
	t.Parallel()
	ended, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	<-ended.Done()
	cases := []struct {
		caller context.Context
		err    error
		reason string
		retry  bool
	}{
		{t.Context(), x509.SystemRootsError{}, ReasonConfig, false},
		{t.Context(), fmt.Errorf("dial: %w", timeoutError{}), ReasonTimeout, true},
		{t.Context(), context.DeadlineExceeded, ReasonTimeout, true},
		{t.Context(), tls.AlertError(42), ReasonTLS, false},
		{t.Context(), io.ErrUnexpectedEOF, ReasonConnection, true},
		{ended, context.DeadlineExceeded, ReasonConnection, false},
	}
	for _, c := range cases {
		_, e, wait := (&Client{}).failure(c.caller, c.err)
		if e.Reason != c.reason || (wait > 0) != c.retry || e.Err == nil {
			t.Errorf("%v: got %s, wait %v", c.err, e.Reason, wait)
		}
	}
}

func TestURL(t *testing.T) {
	t.Parallel()
	accepted := map[string]string{
		"https://vitnum.example.eu":            "https://vitnum.example.eu/v1/events",
		"https://vitnum.example.eu/":           "https://vitnum.example.eu/v1/events",
		"https://vitnum.example.eu//":          "https://vitnum.example.eu/v1/events",
		"https://vitnum.example.eu:8443/base/": "https://vitnum.example.eu:8443/base/v1/events",
		"https://vitnum.example.eu/a/b":        "https://vitnum.example.eu/a/b/v1/events",
		"http://localhost:4000":                "http://localhost:4000/v1/events",
		"http://127.0.0.1":                     "http://127.0.0.1/v1/events",
		"http://[::1]:4000/":                   "http://[::1]:4000/v1/events",
		"https://10.0.0.1":                     "https://10.0.0.1/v1/events",
	}
	for raw, want := range accepted {
		c, err := New(raw, WithKey(testKey))
		if err != nil || c.endpoint != want {
			t.Errorf("%s: %v %v", raw, c, err)
		}
	}
	refused := []string{
		"", "vitnum.example.eu", "ftp://vitnum.example.eu", "http://vitnum.example.eu",
		"http://localhost.example.eu", "http://127.0.0.2", "http://10.0.0.1",
		"https://user@vitnum.example.eu", "https://user:pass@vitnum.example.eu",
		"https://vitnum.example.eu?x=1", "https://vitnum.example.eu/?", "https://vitnum.example.eu#f",
		"https://vitnum.example.eu#", "https://", "https:///v1", "https://:443", "mailto:a@b",
		"https://vitnum.example.eu/%zz", "https://vitnum example.eu",
	}
	for _, raw := range refused {
		if _, err := New(raw, WithKey(testKey)); !errors.Is(err, ErrInvalidOption) {
			t.Errorf("%q: %v", raw, err)
		}
	}
}

func TestLiteralKey(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"vtn_", "vtn_~!AZaz09", testKey} {
		if _, err := New("https://h", WithKey(key)); err != nil {
			t.Errorf("%q: %v", key, err)
		}
	}
	for _, key := range []string{"", "vtn", "VTN_abc", "key_abc", "vtn_a b", "vtn_a\n", "vtn_\x7f", "vtn_å", "vtn_\x00"} {
		if _, err := New("https://h", WithKey(key)); !errors.Is(err, ErrInvalidOption) {
			t.Errorf("%q: %v", key, err)
		}
	}
}

func TestEnvKey(t *testing.T) {
	const name = "VITNUM_GO_TEST_KEY"
	srv := serve(t, created)
	if _, err := New(srv.URL, WithKeyEnv(name)); !errors.Is(err, ErrInvalidOption) {
		t.Errorf("unset env: %v", err)
	}
	t.Setenv(name, "vtn_å")
	if _, err := New(srv.URL, WithKeyEnv(name)); !errors.Is(err, ErrInvalidOption) {
		t.Errorf("non-ASCII env: %v", err)
	}
	t.Setenv(name, "vtn_first")
	c, err := New(srv.URL, WithKeyEnv(name))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Send(t.Context(), event()); err != nil {
		t.Fatal(err)
	}
	t.Setenv(name, "vtn_second")
	if _, err := c.Send(t.Context(), event()); err != nil {
		t.Fatal(err)
	}
	if srv.header(0).Get("Authorization") != "Bearer vtn_first" || srv.header(1).Get("Authorization") != "Bearer vtn_second" {
		t.Error("the key was not read again for each send")
	}
	t.Setenv(name, "vtn_bad key")
	_, err = c.Send(t.Context(), event())
	wantUnavailable(ReasonKeyUnavailable, 0)(t, Receipt{}, err)
	_ = os.Unsetenv(name)
	_, err = c.Send(t.Context(), event())
	wantUnavailable(ReasonKeyUnavailable, 0)(t, Receipt{}, err)
	if srv.hits() != 2 {
		t.Errorf("hits %d", srv.hits())
	}
}

func TestDefaultKeyEnv(t *testing.T) {
	t.Setenv("VITNUM_KEY", testKey)
	srv := serve(t, created)
	c, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Send(t.Context(), event()); err != nil {
		t.Fatal(err)
	}
	if srv.header(0).Get("Authorization") != "Bearer "+testKey {
		t.Error("VITNUM_KEY not used")
	}
	_ = os.Unsetenv("VITNUM_KEY")
	if _, err := New(srv.URL); !errors.Is(err, ErrInvalidOption) {
		t.Errorf("got %v", err)
	}
	if _, err := New(srv.URL, WithKeyEnv("")); !errors.Is(err, ErrInvalidOption) {
		t.Errorf("got %v", err)
	}
}

func TestOptionsRefused(t *testing.T) {
	t.Parallel()
	custom := &http.Client{Transport: &counting{rt: http.DefaultTransport}}
	for name, opt := range map[string]Option{
		"timeout 0":        WithTimeout(0),
		"timeout negative": WithTimeout(-time.Second),
		"attempts 0":       WithAttempts(0),
		"attempts -1":      WithAttempts(-1),
		"deadline 0":       WithDeadline(0),
		"deadline -1":      WithDeadline(-1),
		"nil pool":         WithRootCAs(nil),
		"empty pool":       WithRootCAs(x509.NewCertPool()),
		"empty pem":        WithRootCAsPEM(nil),
		"blank pem":        WithRootCAsPEM([]byte(" \n")),
		"bad pem":          WithRootCAsPEM([]byte("not a certificate")),
		"nil http client":  WithHTTPClient(nil),
		"nil option":       nil,
	} {
		if _, err := New("https://h", WithKey(testKey), opt); !errors.Is(err, ErrInvalidOption) {
			t.Errorf("%s: %v", name, err)
		}
	}
	pool := serveTLS(t).pool()
	if _, err := New("https://h", WithKey(testKey), WithHTTPClient(custom), WithRootCAs(pool)); !errors.Is(err, ErrInvalidOption) {
		t.Errorf("roots with a custom round tripper: %v", err)
	}
	dialTLS := &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no") }}
	if _, err := New("https://h", WithKey(testKey), WithHTTPClient(&http.Client{Transport: dialTLS}), WithRootCAs(pool)); !errors.Is(err, ErrInvalidOption) {
		t.Errorf("roots with DialTLSContext: %v", err)
	}
}

func TestKeyNeverPrinted(t *testing.T) {
	t.Setenv("VITNUM_KEY", testKey)
	srv := serve(t, answerWith(401, `{"error":"unauthorized"}`))
	opts := []Option{WithKey(testKey), WithTimeout(time.Second)}
	literal, err := New(srv.URL, opts...)
	if err != nil {
		t.Fatal(err)
	}
	env, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, sendErr := literal.Send(t.Context(), event())
	_, newErr := New(srv.URL, WithKey(testKey+" "))
	type service struct {
		c    Client
		Name string
	}
	type exported struct{ C Client }
	values := []any{
		literal, *literal, env, *env, opts, sendErr, newErr, []*Client{literal}, map[string]any{"c": literal},
		service{c: *literal}, &service{c: *literal}, exported{*literal}, []Client{*literal}, map[string]Client{"a": *literal},
	}
	var text, js strings.Builder
	slog.New(slog.NewTextHandler(&text, nil)).Info("x", "svc", service{c: *literal}, "client", literal)
	slog.New(slog.NewJSONHandler(&js, nil)).Info("x", "svc", service{c: *literal}, "client", literal)
	if strings.Contains(text.String(), testKey) || strings.Contains(js.String(), testKey) {
		t.Errorf("slog printed the key: %s %s", text.String(), js.String())
	}
	for _, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			if out := fmt.Sprintf(verb, v); strings.Contains(out, testKey) || strings.Contains(out, "0123456789abcdef") {
				t.Errorf("%s printed the key: %s", verb, out)
			}
		}
		if out, _ := json.Marshal(v); strings.Contains(string(out), testKey) {
			t.Errorf("json printed the key: %s", out)
		}
	}
	if s := literal.String(); !strings.Contains(s, "redacted") || !strings.Contains(env.GoString(), "env VITNUM_KEY") {
		t.Errorf("got %s and %s", s, env.GoString())
	}
}

func TestErrorText(t *testing.T) {
	t.Parallel()
	cases := map[string]*Error{
		"vitnum: unauthorized":                   ErrUnauthorized,
		"vitnum: event id conflict":              ErrEventIDConflict,
		"vitnum: invalid event: kind: too_long":  {Kind: InvalidEvent, Field: "kind", Code: "too_long"},
		"vitnum: refused: 404 unknown":           {Kind: Refused, Status: 404, Code: "unknown"},
		"vitnum: unavailable: status_503":        busy(503),
		"vitnum: unavailable: malformed_receipt": unavailable(ReasonMalformedReceipt, 0, nil),
		"vitnum: unavailable: connection: lost":  unavailable(ReasonConnection, 0, errors.New("lost")),
	}
	for want, e := range cases {
		if e.Error() != want {
			t.Errorf("got %q, want %q", e.Error(), want)
		}
	}
	var old Kind = Refused
	if e := (&Error{Kind: old}); !errors.Is(e, ErrRefused) {
		t.Error("the deprecated Kind name no longer works")
	}
	kinds := fmt.Sprint(Unauthorized, EventIDConflict, InvalidEvent, Refused, Unavailable, ErrorKind(0))
	if kinds != "unauthorized event_id_conflict invalid_event refused unavailable ErrorKind(0)" {
		t.Errorf("kinds %s", kinds)
	}
	inner := errors.New("inner")
	e := unavailable(ReasonConnection, 0, inner)
	if !errors.Is(e, inner) || !errors.Is(e, ErrUnavailable) || errors.Is(e, ErrRefused) ||
		errors.Is(ErrUnavailable, e) || errors.Is(e, unavailable(ReasonConnection, 0, nil)) {
		t.Error("errors.Is")
	}
}

func TestConcurrentSends(t *testing.T) {
	t.Parallel()
	srv := serve(t, created)
	c := client(t, srv.URL)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := c.Send(t.Context(), event()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if srv.hits() != 20 {
		t.Errorf("hits %d", srv.hits())
	}
}
