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
// deadline. Redirects are never followed. Proxies are taken from the
// environment as net/http does (HTTPS_PROXY, HTTP_PROXY, NO_PROXY).
//
// Never put personal data in EventID, Kind, TraceID or ParentEventID: they
// are hashed into the chain in the clear.
package vitnum

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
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
	maxBody         = 1 << 20
)

// ErrInvalidOption is wrapped by every error New returns.
var ErrInvalidOption = errors.New("vitnum: invalid option")

// Client sends events. It is safe for concurrent use.
type Client struct {
	endpoint string
	key      string
	keyEnv   string
	timeout  time.Duration
	attempts int
	deadline time.Duration
	http     *http.Client
}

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
// a server with a private CA.
func WithRootCAs(pool *x509.CertPool) Option {
	return func(c *config) error {
		if pool == nil {
			return invalid("root_cas")
		}
		c.roots = pool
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

// WithHTTPClient sets the HTTP client to send with. The client is copied and
// the copy never follows redirects. With WithRootCAs its transport must be an
// *http.Transport or nil.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *config) error {
		if hc == nil {
			return invalid("http_client")
		}
		c.http = hc
		return nil
	}
}

// New makes a client for the server at url, which must be https except on
// a loopback host and carry no user info, query or fragment.
func New(url string, opts ...Option) (*Client, error) {
	endpoint, err := endpoint(url)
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
	return &Client{
		endpoint: endpoint,
		key:      cfg.key,
		keyEnv:   cfg.keyEnv,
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
	body, err := e.encode()
	if err != nil {
		return Receipt{}, err
	}
	key := c.key
	if c.keyEnv != "" {
		var ok bool
		if key, ok = envKey(c.keyEnv); !ok {
			return Receipt{}, unavailable(ReasonKeyUnavailable, 0, nil)
		}
	}
	until := time.Now().Add(c.deadline)
	for n := 1; ; n++ {
		left := time.Until(until)
		r, err, wait := c.attempt(ctx, key, body, max(time.Millisecond, min(c.timeout, left)))
		if wait == 0 {
			if err != nil {
				return Receipt{}, err
			}
			return r, nil
		}
		if n >= c.attempts || !time.Now().Add(wait).Before(until) {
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
func (c *Client) attempt(caller context.Context, key string, body []byte, timeout time.Duration) (Receipt, *Error, time.Duration) {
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
		return failure(caller, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return failure(caller, err)
	}
	return answer(resp.StatusCode, resp.Header, data)
}

func failure(caller context.Context, err error) (Receipt, *Error, time.Duration) {
	var roots x509.SystemRootsError
	var nerr net.Error
	switch {
	case caller.Err() != nil:
		return Receipt{}, unavailable(ReasonConnection, 0, caller.Err()), 0
	case errors.As(err, &roots):
		return Receipt{}, unavailable(ReasonConfig, 0, err), 0
	case badTLS(err):
		return Receipt{}, unavailable(ReasonTLS, 0, err), 0
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &nerr) && nerr.Timeout():
		return Receipt{}, unavailable(ReasonTimeout, 0, err), transportWait + jitter()
	}
	return Receipt{}, unavailable(ReasonConnection, 0, err), transportWait + jitter()
}

func answer(status int, header http.Header, body []byte) (Receipt, *Error, time.Duration) {
	switch status {
	case http.StatusOK, http.StatusCreated:
		r, ok := receipt(body)
		if !ok {
			return Receipt{}, unavailable(ReasonMalformedReceipt, 0, nil), 0
		}
		return r, nil, 0
	case http.StatusUnauthorized:
		return Receipt{}, ErrUnauthorized, 0
	case http.StatusConflict:
		return Receipt{}, ErrEventIDConflict, 0
	case http.StatusBadRequest:
		obj := decoded(body)
		field, fok := obj["field"].(string)
		code, cok := obj["code"].(string)
		if obj["error"] == "invalid_event" && fok && cok {
			return Receipt{}, &Error{Kind: InvalidEvent, Field: field, Code: code}, 0
		}
		return Receipt{}, refused(status, obj), 0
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
	if !ok {
		code = "unknown"
	}
	return &Error{Kind: Refused, Status: status, Code: code}
}

// retryAfter reads the leading non-negative integer as seconds; anything
// else means one second. ok is false when the wait is too long to retry.
func retryAfter(value string) (time.Duration, bool) {
	end := 0
	for end < len(value) && value[end] >= '0' && value[end] <= '9' {
		end++
	}
	if end == 0 {
		return time.Second, true
	}
	secs, err := strconv.ParseInt(value[:end], 10, 64)
	if err != nil || secs > int64(maxWait/time.Second) {
		return 0, false
	}
	return time.Duration(secs) * time.Second, true
}

func jitter() time.Duration {
	return time.Duration(1+rand.IntN(250)) * time.Millisecond
}

// badTLS reports TLS failures, which a retry cannot fix. A plain HTTP
// server on an https URL is one: net/http reports it as ErrSchemeMismatch.
func badTLS(err error) bool {
	var (
		verify    *tls.CertificateVerificationError
		authority x509.UnknownAuthorityError
		hostname  x509.HostnameError
		cert      x509.CertificateInvalidError
		alert     tls.AlertError
		record    tls.RecordHeaderError
	)
	return errors.As(err, &verify) || errors.As(err, &authority) ||
		errors.As(err, &hostname) || errors.As(err, &cert) ||
		errors.As(err, &alert) || errors.As(err, &record) ||
		errors.Is(err, http.ErrSchemeMismatch)
}

func receipt(body []byte) (Receipt, bool) {
	obj := decoded(body)
	id, iok := obj["event_id"].(string)
	hash, hok := obj["event_hash"].(string)
	num, nok := obj["sequence_num"].(json.Number)
	if !iok || !hok || !nok {
		return Receipt{}, false
	}
	seq, err := strconv.ParseInt(string(num), 10, 64)
	if err != nil || seq < 0 {
		return Receipt{}, false
	}
	stream, _ := obj["stream"].(string)
	mode, _ := obj["content_mode"].(string)
	return Receipt{EventID: id, SequenceNum: seq, EventHash: hash, Stream: stream, ContentMode: mode}, true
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

func httpClient(hc *http.Client, roots *x509.CertPool) (*http.Client, error) {
	var cp http.Client
	if hc != nil {
		cp = *hc
	}
	if hc == nil || roots != nil {
		var base *http.Transport
		switch t := cp.Transport.(type) {
		case nil:
			base = http.DefaultTransport.(*http.Transport)
		case *http.Transport:
			base = t
		default:
			return nil, invalid("root_cas")
		}
		tr := base.Clone()
		if roots != nil {
			if tr.TLSClientConfig == nil {
				tr.TLSClientConfig = &tls.Config{}
			}
			tr.TLSClientConfig.RootCAs = roots
		}
		cp.Transport = tr
	}
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp, nil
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
