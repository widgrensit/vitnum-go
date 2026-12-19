package vitnum

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

const maxHeaderBytes = 64 << 10

// httpClient copies hc, or makes a client, so that process-wide settings
// such as http.DefaultTransport can never weaken it.
func httpClient(hc *http.Client, roots *x509.CertPool) (*http.Client, error) {
	var cp http.Client
	if hc != nil {
		cp = *hc
	}
	cp.Jar = nil
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	switch t := cp.Transport.(type) {
	case nil:
		cp.Transport = harden(newTransport(), roots)
	case *http.Transport:
		//lint:ignore SA1019 a caller may still set the deprecated DialTLS, which would skip roots
		if roots != nil && (t.DialTLS != nil || t.DialTLSContext != nil) {
			return nil, invalid("root_cas")
		}
		cp.Transport = harden(t.Clone(), roots)
	default:
		if roots != nil {
			return nil, invalid("root_cas")
		}
	}
	return &cp, nil
}

func newTransport() *http.Transport {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

// harden turns certificate verification on whatever the transport was
// given, trusts roots when given, never proxies plain http and caps the
// response headers.
func harden(tr *http.Transport, roots *x509.CertPool) *http.Transport {
	cfg := tr.TLSClientConfig
	if cfg == nil {
		cfg = &tls.Config{}
	}
	cfg.InsecureSkipVerify = false
	cfg.ServerName = ""
	if roots != nil {
		cfg.RootCAs = roots
	}
	tr.TLSClientConfig = cfg
	if tr.MaxResponseHeaderBytes <= 0 || tr.MaxResponseHeaderBytes > maxHeaderBytes {
		tr.MaxResponseHeaderBytes = maxHeaderBytes
	}
	tr.Proxy = proxy(tr.Proxy)
	return tr
}

func proxy(next func(*http.Request) (*url.URL, error)) func(*http.Request) (*url.URL, error) {
	return func(r *http.Request) (*url.URL, error) {
		if next == nil || r.URL.Scheme != "https" {
			return nil, nil
		}
		return next(r)
	}
}

func (c *Client) failure(caller context.Context, err error) (Receipt, *Error, time.Duration) {
	var (
		roots  x509.SystemRootsError
		nerr   net.Error
		reason string
		wait   time.Duration
	)
	switch {
	case caller.Err() != nil:
		return Receipt{}, unavailable(ReasonConnection, 0, caller.Err()), 0
	case errors.As(err, &roots):
		reason = ReasonConfig
	case badTLS(err):
		reason = ReasonTLS
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &nerr) && nerr.Timeout():
		reason, wait = ReasonTimeout, transportWait+jitter()
	default:
		reason, wait = ReasonConnection, transportWait+jitter()
	}
	if c.injected {
		err = clean(err)
	}
	return Receipt{}, unavailable(reason, 0, err), wait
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

// cause stands for an error from a caller's HTTP stack: only its type is
// kept, never its fields or message, since it may hold the request and its
// headers. A well-known sentinel stays reachable for errors.Is.
type cause struct {
	kind string
	base error
}

func (e *cause) Error() string { return e.kind }
func (e *cause) Unwrap() error { return e.base }

func clean(err error) error {
	inner := err
	for next := errors.Unwrap(inner); next != nil; next = errors.Unwrap(inner) {
		inner = next
	}
	c := &cause{kind: fmt.Sprintf("%T", inner)}
	for _, base := range []error{context.DeadlineExceeded, context.Canceled, http.ErrSchemeMismatch, io.ErrUnexpectedEOF, io.EOF} {
		if errors.Is(err, base) {
			c.base = base
			break
		}
	}
	return c
}
