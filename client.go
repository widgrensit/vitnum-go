// Package vitnum sends AI events to a Vitnum server and returns its receipts.
//
//	client, err := vitnum.New("https://vitnum.example.eu")
//	if err != nil {
//		return err
//	}
//	receipt, err := client.Send(ctx, vitnum.Event{
//		EventID:     vitnum.NewEventID(),
//		AISystem:    "claims-triage",
//		Kind:        "model.call",
//		OccurredAt:  time.Now(),
//		PayloadHash: hash,
//	})
//
// The key is read from the VITNUM_KEY environment variable for every send
// unless another option is given.
//
// A 503 or 429 that asks for a short wait, a 502, 504, timeout or lost
// connection is retried with the same body, so the same event id is sent each
// time and the server never records the event twice. Retries stop at the
// deadline. Redirects are never followed. Proxies for https URLs are taken
// from the environment as net/http does (HTTPS_PROXY, NO_PROXY); a plain http
// URL, allowed on loopback only, never goes through a proxy.
//
// To let the server tell a lost event from one that never happened, send
// through a numbered Source (see Client.NewSource). Kinds starting
// "vitnum." are the source's own and refused by Send.
//
// Never put personal data in EventID, Kind, TraceID or ParentEventID: they
// are hashed into the chain in the clear.
package vitnum

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Version is the client's version, sent in the user-agent header.
const Version = "0.1.0"

const (
	defaultTimeout  = 5 * time.Second
	defaultAttempts = 3
	defaultDeadline = 10 * time.Second
	defaultKeyEnv   = "VITNUM_KEY"
	maxWait         = 2 * time.Second
	transportWait   = 250 * time.Millisecond
	maxBody         = 64 << 10
)

// ErrInvalidOption is wrapped by every error New returns.
var ErrInvalidOption = errors.New("vitnum: invalid option")

// Client sends events. It is safe for concurrent use.
type Client struct {
	endpoint string
	key      *secret
	keyEnv   string
	injected bool
	timeout  time.Duration
	attempts int
	deadline time.Duration
	http     *http.Client
}

// secret holds a literal key in a closure: fmt and reflection based printers
// show a func only as an address, even where Client's Format is not called.
// The pointer keeps Client comparable.
type secret struct{ get func() string }

type config struct {
	key      string
	keyEnv   string
	timeout  time.Duration
	attempts int
	deadline time.Duration
	roots    *x509.CertPool
	http     *http.Client
}

// Option configures a Client.
type Option func(*config) error

// WithKey sets the key itself. Prefer WithKeyEnv, which keeps the key out of
// the client.
func WithKey(key string) Option {
	return func(c *config) error {
		if !validKey(key) {
			return invalid("key")
		}
		c.key, c.keyEnv = key, ""
		return nil
	}
}

// WithKeyEnv names the environment variable that holds the key, VITNUM_KEY
// by default. It must hold a valid key when the client is made, and is read
// again for every send.
func WithKeyEnv(name string) Option {
	return func(c *config) error {
		if name == "" {
			return invalid("key")
		}
		c.key, c.keyEnv = "", name
		return nil
	}
}

// WithTimeout sets the time one attempt may take, 5 s by default.
func WithTimeout(d time.Duration) Option {
	return func(c *config) error {
		if d <= 0 {
			return invalid("timeout")
		}
		c.timeout = d
		return nil
	}
}

// WithAttempts sets how many attempts a send may make, 3 by default.
func WithAttempts(n int) Option {
	return func(c *config) error {
		if n <= 0 {
			return invalid("attempts")
		}
		c.attempts = n
		return nil
	}
}

// WithDeadline sets the time a whole send may take, waits included, 10 s by
// default. No attempt starts after it.
func WithDeadline(d time.Duration) Option {
	return func(c *config) error {
		if d <= 0 {
			return invalid("deadline")
		}
		c.deadline = d
		return nil
	}
}

// WithRootCAs trusts the given certificates instead of the system store, for
// a server with a private CA. The pool is copied; an empty pool is refused.
func WithRootCAs(pool *x509.CertPool) Option {
	return func(c *config) error {
		if pool == nil || pool.Equal(x509.NewCertPool()) {
			return invalid("root_cas")
		}
		c.roots = pool.Clone()
		return nil
	}
}

// WithRootCAsPEM is WithRootCAs for PEM encoded certificates.
func WithRootCAsPEM(pem []byte) Option {
	return func(c *config) error {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return invalid("root_cas")
		}
		c.roots = pool
		return nil
	}
}

// WithHTTPClient sets the HTTP client to send with. The client is copied; the
// copy never follows redirects and has no cookie jar. An *http.Transport is
// copied too, with certificate verification forced on and no proxy for plain
// http. With WithRootCAs the transport must be an *http.Transport without
// DialTLS or DialTLSContext, or nil. Errors from this client are kept only as
// their type name, since they may carry the request and its headers.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *config) error {
		if hc == nil {
			return invalid("http_client")
		}
		c.http = hc
		return nil
	}
}

// New makes a client for the server at baseURL, which must be https except
// on a loopback host and carry no user info, query or fragment. Make one
// client and reuse it.
func New(baseURL string, opts ...Option) (*Client, error) {
	endpoint, err := endpoint(baseURL)
	if err != nil {
		return nil, err
	}
	cfg := config{
		keyEnv:   defaultKeyEnv,
		timeout:  defaultTimeout,
		attempts: defaultAttempts,
		deadline: defaultDeadline,
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, invalid("option")
		}
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}
	if cfg.keyEnv != "" {
		if _, ok := envKey(cfg.keyEnv); !ok {
			return nil, invalid("key")
		}
	}
	hc, err := httpClient(cfg.http, cfg.roots)
	if err != nil {
		return nil, err
	}
	var key *secret
	if cfg.keyEnv == "" {
		literal := cfg.key
		key = &secret{func() string { return literal }}
	}
	return &Client{
		endpoint: endpoint,
		key:      key,
		keyEnv:   cfg.keyEnv,
		injected: cfg.http != nil,
		timeout:  cfg.timeout,
		attempts: cfg.attempts,
		deadline: cfg.deadline,
		http:     hc,
	}, nil
}

// Send sends one event and returns its receipt, the same one for a retry of
// a stored event. Failures are *Error values; an Event that cannot be sent
// gives an ordinary error before anything is sent. ctx bounds the whole send.
func (c *Client) Send(ctx context.Context, e Event) (Receipt, error) {
	if reserved(e.Kind) {
		return Receipt{}, errReservedKind
	}
	body, err := e.encode()
	if err != nil {
		return Receipt{}, err
	}
	return c.post(ctx, e.EventID, body)
}

func (c *Client) post(ctx context.Context, id string, body []byte) (Receipt, error) {
	var key string
	if c.keyEnv == "" {
		key = c.key.get()
	} else {
		var ok bool
		if key, ok = envKey(c.keyEnv); !ok {
			return Receipt{}, unavailable(ReasonKeyUnavailable, 0, nil)
		}
	}
	until := time.Now().Add(c.deadline)
	for n := 1; ; n++ {
		left := time.Until(until)
		r, err, wait := c.attempt(ctx, key, id, body, max(time.Millisecond, min(c.timeout, left)))
		if wait == 0 {
			if err != nil {
				return Receipt{}, err
			}
			return r, nil
		}
		next := time.Now().Add(wait)
		if n >= c.attempts || !next.Before(until) {
			return Receipt{}, err
		}
		if end, ok := ctx.Deadline(); ok && !next.Before(end) {
			return Receipt{}, err
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return Receipt{}, unavailable(ReasonConnection, 0, ctx.Err())
		case <-timer.C:
		}
	}
}

// attempt returns a positive wait when the answer may be retried; err is
// then what the send returns if it is not.
func (c *Client) attempt(caller context.Context, key, id string, body []byte, timeout time.Duration) (Receipt, *Error, time.Duration) {
	ctx, cancel := context.WithTimeout(caller, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return Receipt{}, unavailable(ReasonConfig, 0, err), 0
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "vitnum-go/"+Version)
	resp, err := c.http.Do(req)
	if err != nil {
		return c.failure(caller, err)
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	var data []byte
	switch status {
	case http.StatusUnauthorized, http.StatusTooManyRequests,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
	default:
		data, err = read(resp)
		receipt := status == http.StatusOK || status == http.StatusCreated
		switch {
		case errors.Is(err, errTooLarge):
			data = nil
		case err != nil && receipt:
			return c.failure(caller, err)
		case err != nil:
			// The status is known; a body that stalls or breaks only loses
			// the code.
			data = nil
		}
	}
	return answer(status, resp.Header, data, id)
}

var errTooLarge = errors.New("vitnum: response body too large")

func read(resp *http.Response) ([]byte, error) {
	if resp.ContentLength > maxBody {
		return nil, errTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBody {
		return nil, errTooLarge
	}
	return data, nil
}

func answer(status int, header http.Header, body []byte, id string) (Receipt, *Error, time.Duration) {
	switch status {
	case http.StatusOK, http.StatusCreated:
		r, ok := receipt(body, id)
		if !ok {
			return Receipt{}, unavailable(ReasonMalformedReceipt, 0, nil), 0
		}
		return r, nil, 0
	case http.StatusUnauthorized:
		return Receipt{}, &Error{Kind: Unauthorized}, 0
	case http.StatusConflict:
		err := refused(status, decoded(body))
		if err.Code == "event_id_conflict" || err.Code == "unknown" {
			return Receipt{}, &Error{Kind: EventIDConflict}, 0
		}
		return Receipt{}, err, 0
	case http.StatusBadRequest:
		obj := decoded(body)
		field, fok := obj["field"].(string)
		code, cok := obj["code"].(string)
		if obj["error"] != "invalid_event" || !fok || !cok {
			return Receipt{}, refused(status, obj), 0
		}
		if !token(field) {
			return Receipt{}, &Error{Kind: Refused, Status: status, Code: "unknown"}, 0
		}
		if !token(code) {
			code = "unknown"
		}
		return Receipt{}, &Error{Kind: InvalidEvent, Field: field, Code: code}, 0
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		err := busy(status)
		wait, ok := retryAfter(header.Get("Retry-After"))
		if !ok {
			return Receipt{}, err, 0
		}
		return Receipt{}, err, wait + jitter()
	case http.StatusBadGateway, http.StatusGatewayTimeout:
		return Receipt{}, busy(status), transportWait + jitter()
	default:
		return Receipt{}, refused(status, decoded(body)), 0
	}
}

func busy(status int) *Error {
	return unavailable("status_"+strconv.Itoa(status), status, nil)
}

func refused(status int, obj map[string]any) *Error {
	code, ok := obj["error"].(string)
	if !ok || !token(code) {
		code = "unknown"
	}
	return &Error{Kind: Refused, Status: status, Code: code}
}

// token reports whether a code or field from a response is 1 to 64
// printable ASCII characters.
func token(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		if s[i] < 33 || s[i] > 126 {
			return false
		}
	}
	return true
}

// retryAfter reads one or more ASCII digits, optionally surrounded by
// spaces, as seconds; anything else means one second. ok is false when the
// wait is too long to retry.
func retryAfter(value string) (time.Duration, bool) {
	value = strings.Trim(value, " ")
	if value == "" || strings.Trim(value, "0123456789") != "" {
		return time.Second, true
	}
	secs, err := strconv.ParseInt(value, 10, 64)
	if err != nil || secs > int64(maxWait/time.Second) {
		return 0, false
	}
	return time.Duration(secs) * time.Second, true
}

func jitter() time.Duration {
	return time.Duration(1+rand.IntN(250)) * time.Millisecond
}

// receipt accepts a body only when it answers the event that was sent.
func receipt(body []byte, sent string) (Receipt, bool) {
	obj := decoded(body)
	id, iok := obj["event_id"].(string)
	hash, hok := obj["event_hash"].(string)
	num, nok := obj["sequence_num"].(json.Number)
	if !iok || id != sent || !hok || !lowerHex(hash) || !nok {
		return Receipt{}, false
	}
	seq, err := strconv.ParseInt(string(num), 10, 64)
	if err != nil || seq < 0 {
		return Receipt{}, false
	}
	stream, sok := label(obj["stream"])
	mode, mok := label(obj["content_mode"])
	beat, bok := interval(obj["heartbeat_interval"])
	if !sok || !mok || !bok {
		return Receipt{}, false
	}
	return Receipt{EventID: id, SequenceNum: seq, EventHash: hash, Stream: stream, ContentMode: mode, HeartbeatInterval: beat}, true
}

// interval reads an optional heartbeat interval: absent or null, or 1 to
// 86400 seconds.
func interval(v any) (int, bool) {
	if v == nil {
		return 0, true
	}
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(string(num), 10, 64)
	if err != nil || n < 1 || n > 86400 {
		return 0, false
	}
	return int(n), true
}

// label reads an optional receipt label: absent or null, or a token.
func label(v any) (string, bool) {
	if v == nil {
		return "", true
	}
	s, ok := v.(string)
	return s, ok && token(s)
}

func lowerHex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		if (s[i] < '0' || s[i] > '9') && (s[i] < 'a' || s[i] > 'f') {
			return false
		}
	}
	return true
}

func decoded(body []byte) map[string]any {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var obj map[string]any
	if dec.Decode(&obj) != nil || dec.Decode(new(any)) != io.EOF {
		return map[string]any{}
	}
	return obj
}

func endpoint(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.Hostname() == "" ||
		strings.ContainsAny(raw, "?#") {
		return "", invalid("url")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && loopback(u.Hostname()):
	default:
		return "", invalid("url")
	}
	return strings.TrimRight(raw, "/") + "/v1/events", nil
}

func loopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func validKey(key string) bool {
	if !strings.HasPrefix(key, "vtn_") {
		return false
	}
	for i := range len(key) {
		if key[i] < 33 || key[i] > 126 {
			return false
		}
	}
	return true
}

func envKey(name string) (string, bool) {
	key, ok := os.LookupEnv(name)
	return key, ok && validKey(key)
}

func invalid(name string) error {
	return fmt.Errorf("%w: %s", ErrInvalidOption, name)
}

// String describes the client without its key.
func (c Client) String() string {
	key := "env " + c.keyEnv
	if c.keyEnv == "" {
		key = "redacted"
	}
	return fmt.Sprintf("vitnum.Client{endpoint: %s, key: %s}", c.endpoint, key)
}

// GoString is String, so that %#v does not print the key.
func (c Client) GoString() string {
	return c.String()
}

// Format writes String for every verb, so that no verb prints the key.
func (c Client) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, c.String())
}
