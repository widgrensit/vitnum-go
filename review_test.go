package vitnum

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestInheritedInsecureSkipVerifyIgnored(t *testing.T) {
	srv := serveTLS(t)
	def := http.DefaultTransport.(*http.Transport)
	saved := def.TLSClientConfig
	def.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	t.Cleanup(func() { def.TLSClientConfig = saved })

	_, err := client(t, srv.URL).Send(t.Context(), event())
	wantUnavailable(ReasonTLS, 0)(t, Receipt{}, err)

	_, err = client(t, srv.URL, WithRootCAs(otherCA(t))).Send(t.Context(), event())
	wantUnavailable(ReasonTLS, 0)(t, Receipt{}, err)

	insecure := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	_, err = client(t, srv.URL, WithHTTPClient(&http.Client{Transport: insecure})).Send(t.Context(), event())
	wantUnavailable(ReasonTLS, 0)(t, Receipt{}, err)
	if !insecure.TLSClientConfig.InsecureSkipVerify {
		t.Error("the given transport was changed")
	}
	if srv.hits() != 0 {
		t.Errorf("an unverified server got %d requests", srv.hits())
	}
}

// otherCA is a pool holding a fresh self-signed certificate; every
// httptest TLS server shares one certificate, so another server's pool
// would trust them all.
func otherCA(t *testing.T) *x509.CertPool {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "other test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

type wrapped struct{ rt http.RoundTripper }

func (w wrapped) RoundTrip(r *http.Request) (*http.Response, error) { return w.rt.RoundTrip(r) }

func TestReplacedDefaultTransport(t *testing.T) {
	srv := serve(t, created)
	saved := http.DefaultTransport
	http.DefaultTransport = wrapped{saved}
	t.Cleanup(func() { http.DefaultTransport = saved })
	r, err := client(t, srv.URL).Send(t.Context(), event())
	wantReceipt(seven)(t, r, err)
}

func TestCallerServerNameIgnored(t *testing.T) {
	t.Parallel()
	srv := serveTLS(t)
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: "example.com"}}
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	_, err := client(t, url, WithHTTPClient(&http.Client{Transport: tr}), WithRootCAs(srv.pool())).Send(t.Context(), event())
	wantUnavailable(ReasonTLS, 0)(t, Receipt{}, err)
}

func TestRootCAsCopied(t *testing.T) {
	t.Parallel()
	srv := serveTLS(t)
	pool := otherCA(t)
	c := client(t, srv.URL, WithRootCAs(pool))
	pool.AddCert(srv.Certificate())
	_, err := c.Send(t.Context(), event())
	wantUnavailable(ReasonTLS, 0)(t, Receipt{}, err)
}

func TestCallerTransportCopiedAndCapped(t *testing.T) {
	t.Parallel()
	tr := &http.Transport{MaxResponseHeaderBytes: 1 << 30}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := client(t, "https://h", WithHTTPClient(&http.Client{Transport: tr, Jar: jar}))
	own := client(t, "https://h")
	for _, cl := range []*Client{c, own} {
		got := cl.http.Transport.(*http.Transport)
		if got == tr || got.MaxResponseHeaderBytes != maxHeaderBytes || got.TLSClientConfig.InsecureSkipVerify || cl.http.Jar != nil {
			t.Errorf("transport not hardened: %+v", got)
		}
	}
	if tr.MaxResponseHeaderBytes != 1<<30 {
		t.Error("the given transport was changed")
	}
}

func TestNoCookiesKept(t *testing.T) {
	t.Parallel()
	setCookie := func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "track", Value: "1"})
		created(w, r)
	}
	srv := serve(t, setCookie)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := client(t, srv.URL, WithHTTPClient(&http.Client{Jar: jar}))
	for range 2 {
		if _, err := c.Send(t.Context(), event()); err != nil {
			t.Fatal(err)
		}
	}
	u, _ := url.Parse(srv.URL)
	if len(jar.Cookies(u)) != 0 || srv.header(1).Get("Cookie") != "" {
		t.Error("cookies were kept")
	}
}

func TestPlainHTTPNeverProxied(t *testing.T) {
	t.Parallel()
	proxySrv := serve(t, created)
	srv := serve(t, created)
	proxyURL, _ := url.Parse(proxySrv.URL)
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	r, err := client(t, srv.URL, WithHTTPClient(&http.Client{Transport: tr})).Send(t.Context(), event())
	wantReceipt(seven)(t, r, err)
	if proxySrv.hits() != 0 || srv.hits() != 1 {
		t.Errorf("proxy saw %d requests", proxySrv.hits())
	}
	own := client(t, srv.URL).http.Transport.(*http.Transport)
	req, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1/v1/events", nil)
	if p, err := own.Proxy(req); p != nil || err != nil {
		t.Errorf("proxy %v %v", p, err)
	}
	via, err := tr.Proxy(req)
	if via == nil || err != nil {
		t.Error("the given transport's proxy was changed")
	}
	secure, _ := http.NewRequest(http.MethodPost, "https://vitnum.example.eu/v1/events", nil)
	if p, err := harden(tr.Clone(), nil).Proxy(secure); p == nil || err != nil {
		t.Errorf("https proxy dropped: %v %v", p, err)
	}
}

func TestLargeResponses(t *testing.T) {
	t.Parallel()
	pad := strings.Repeat(" ", maxBody)
	cases := []struct {
		name  string
		step  step
		check func(*testing.T, Receipt, error)
	}{
		{"201 receipt then padding", answerWith(201, receiptBody+pad), wantUnavailable(ReasonMalformedReceipt, 0)},
		{"201 large content-length", answerWith(201, receiptBody, "Content-Length", fmt.Sprint(maxBody+1)), wantUnavailable(ReasonMalformedReceipt, 0)},
		{"200 exactly the limit", answerWith(200, receiptBody+pad[:maxBody-len(receiptBody)]), wantReceipt(seven)},
		{"400 large", answerWith(400, `{"error":"bad_json"}`+pad), wantRefused(400, "unknown")},
		{"500 large", answerWith(500, `{"error":"internal"}`+pad), wantRefused(500, "unknown")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := serve(t, c.step)
			r, err := client(t, srv.URL, WithTimeout(time.Second)).Send(t.Context(), event())
			c.check(t, r, err)
			if srv.hits() != 1 {
				t.Errorf("hits %d", srv.hits())
			}
		})
	}
}

func TestLargeResponseHeaders(t *testing.T) {
	t.Parallel()
	big := func(w http.ResponseWriter, r *http.Request) {
		for i := range 40 {
			w.Header().Set(fmt.Sprintf("X-%d", i), strings.Repeat("a", 4000))
		}
		created(w, r)
	}
	srv := serve(t, big)
	_, err := client(t, srv.URL, WithAttempts(1)).Send(t.Context(), event())
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("got %v", err)
	}
}

func TestCodesAndFields(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 65)
	cases := []struct {
		name  string
		step  step
		check func(*testing.T, Receipt, error)
	}{
		{"code with space", answerWith(403, `{"error":"no way"}`), wantRefused(403, "unknown")},
		{"code too long", answerWith(403, `{"error":"`+long+`"}`), wantRefused(403, "unknown")},
		{"code 64", answerWith(403, `{"error":"`+long[:64]+`"}`), wantRefused(403, long[:64])},
		{"empty code", answerWith(400, `{"error":""}`), wantRefused(400, "unknown")},
		{"field not printable", answerWith(400, `{"error":"invalid_event","field":"k\u00e9","code":"x"}`), wantRefused(400, "unknown")},
		{"field too long", answerWith(400, `{"error":"invalid_event","field":"`+long+`","code":"x"}`), wantRefused(400, "unknown")},
		{"code not printable", answerWith(400, `{"error":"invalid_event","field":"kind","code":"a\tb"}`), func(t *testing.T, _ Receipt, err error) {
			e := vitnumError(t, err)
			if e.Kind != InvalidEvent || e.Field != "kind" || e.Code != "unknown" {
				t.Errorf("got %#v", e)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := serve(t, c.step)
			r, err := client(t, srv.URL).Send(t.Context(), event())
			c.check(t, r, err)
		})
	}
}

func TestRetryAfterText(t *testing.T) {
	t.Parallel()
	cases := map[string]time.Duration{
		"0": 0, " 2 ": 2 * time.Second, "": time.Second, " ": time.Second, "+1": time.Second,
		"-1": time.Second, "1.5": time.Second, "\t1": time.Second, "1a": time.Second,
	}
	for value, want := range cases {
		if got, ok := retryAfter(value); !ok || got != want {
			t.Errorf("%q: %v %v", value, got, ok)
		}
	}
	for _, value := range []string{"3", " 30 ", "99999999999999999999"} {
		if _, ok := retryAfter(value); ok {
			t.Errorf("%q retried", value)
		}
	}
}

func stall(status int) step {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(status)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}
}

func TestStalledBodyKeepsStatus(t *testing.T) {
	t.Parallel()
	cases := []struct {
		status int
		check  func(*testing.T, Receipt, error)
	}{
		{401, func(t *testing.T, _ Receipt, err error) {
			if !errors.Is(err, ErrUnauthorized) {
				t.Errorf("got %v", err)
			}
		}},
		{409, func(t *testing.T, _ Receipt, err error) {
			if !errors.Is(err, ErrEventIDConflict) {
				t.Errorf("got %v", err)
			}
		}},
		{400, wantRefused(400, "unknown")},
		{404, wantRefused(404, "unknown")},
	}
	for _, c := range cases {
		t.Run(fmt.Sprint(c.status), func(t *testing.T) {
			t.Parallel()
			srv := serve(t, stall(c.status))
			start := time.Now()
			r, err := client(t, srv.URL, WithTimeout(200*time.Millisecond)).Send(t.Context(), event())
			c.check(t, r, err)
			if srv.hits() != 1 || time.Since(start) > time.Second {
				t.Errorf("hits %d after %v", srv.hits(), time.Since(start))
			}
		})
	}
}

func TestTrickledReceiptBoundedByDeadline(t *testing.T) {
	t.Parallel()
	trickle := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(201)
		for {
			if _, err := w.Write([]byte(" ")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	srv := serve(t, trickle)
	start := time.Now()
	_, err := client(t, srv.URL, WithDeadline(500*time.Millisecond)).Send(t.Context(), event())
	wantUnavailable(ReasonTimeout, 0)(t, Receipt{}, err)
	if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
		t.Errorf("took %v", elapsed)
	}
}

func TestCallerDeadlineBeforeWait(t *testing.T) {
	t.Parallel()
	srv := serve(t, answerWith(503, ``, "Retry-After", "1"))
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := client(t, srv.URL).Send(ctx, event())
	wantUnavailable(ReasonStatus503, 503)(t, Receipt{}, err)
	if time.Since(start) > 300*time.Millisecond || srv.hits() != 1 {
		t.Errorf("hits %d after %v", srv.hits(), time.Since(start))
	}
}

func TestFreshErrors(t *testing.T) {
	t.Parallel()
	srv := serve(t, answerWith(401, ``))
	c := client(t, srv.URL)
	_, a := c.Send(t.Context(), event())
	_, b := c.Send(t.Context(), event())
	if a == b || a == error(ErrUnauthorized) || !errors.Is(a, ErrUnauthorized) || !errors.Is(b, ErrUnauthorized) {
		t.Errorf("got %p %p", a, b)
	}
}

type leaky struct{ req *http.Request }

func (l *leaky) Error() string { return "failed with " + l.req.Header.Get("Authorization") }

type leakyTransport struct{ err func(*http.Request) error }

func (l leakyTransport) RoundTrip(r *http.Request) (*http.Response, error) { return nil, l.err(r) }

func TestInjectedCausesCleaned(t *testing.T) {
	t.Parallel()
	cases := []struct {
		err    func(*http.Request) error
		reason string
		is     error
		kind   string
	}{
		{func(r *http.Request) error { return &leaky{r} }, ReasonConnection, nil, "*vitnum.leaky"},
		{func(r *http.Request) error { return fmt.Errorf("%w: %w", &leaky{r}, context.DeadlineExceeded) }, ReasonTimeout, context.DeadlineExceeded, "*fmt.wrapErrors"},
	}
	for _, c := range cases {
		hc := &http.Client{Transport: leakyTransport{c.err}}
		_, err := client(t, "https://vitnum.example.eu", WithAttempts(1), WithHTTPClient(hc)).Send(t.Context(), event())
		e := vitnumError(t, err)
		var l *leaky
		if e.Reason != c.reason || errors.As(err, &l) || strings.Contains(err.Error(), testKey) ||
			strings.Contains(err.Error(), "failed with") || e.Err.Error() != c.kind {
			t.Errorf("got %v", err)
		}
		if c.is != nil && !errors.Is(err, c.is) {
			t.Errorf("lost %v", c.is)
		}
	}
}

func TestEventUTF8(t *testing.T) {
	t.Parallel()
	srv := serve(t, created)
	c := client(t, srv.URL)
	type inner struct {
		Text   string
		Hidden string `json:"-"`
	}
	bad := "\xff"
	events := []func(*Event){
		func(e *Event) { e.EventID = bad },
		func(e *Event) { e.AISystem = bad },
		func(e *Event) { e.Kind = bad },
		func(e *Event) { e.TraceID = bad },
		func(e *Event) { e.ParentEventID = bad },
		func(e *Event) { e.Payload = map[string]any{"a": []any{bad}} },
		func(e *Event) { e.Payload = map[string]any{bad: 1} },
		func(e *Event) { e.Payload = map[string]any{"s": inner{Text: bad}} },
		func(e *Event) { e.Payload = map[string]any{"s": &inner{Text: bad}} },
		func(e *Event) { e.Payload = map[string]any{"m": map[string]string{"k": bad}} },
		func(e *Event) { e.Payload = map[string]any{"r": json.RawMessage("\"\xff\"")} },
		func(e *Event) {
			m := map[string]any{}
			m["self"] = m
			e.Payload = m
		},
	}
	for i, change := range events {
		e := event()
		change(&e)
		if _, err := c.Send(t.Context(), e); err == nil || errors.Is(err, ErrUnavailable) {
			t.Errorf("%d: got %v", i, err)
		}
	}
	at := event()
	at.OccurredAt, at.OccurredAtText = time.Time{}, "2026-12-19T14:11:49Z"+bad
	if _, err := c.Send(t.Context(), at); err == nil {
		t.Error("invalid OccurredAtText sent")
	}
	if srv.hits() != 0 {
		t.Errorf("%d invalid events sent", srv.hits())
	}
	ok := event()
	ok.Payload = map[string]any{"s": inner{Text: "å", Hidden: bad}, "b": []byte{0xff}}
	if _, err := c.Send(t.Context(), ok); err != nil {
		t.Error(err)
	}
}

func TestClientsShareNoTransport(t *testing.T) {
	t.Parallel()
	a, b := client(t, "https://h"), client(t, "https://h")
	if a.http.Transport == b.http.Transport {
		t.Error("clients share a transport")
	}
}
