# vitnum-go

Go client for [Vitnum](https://vitnum.eu)'s evidence API: send AI events and
keep the receipts.

Pre-release. The API follows the Vitnum server and may change before 1.0.

## Install

```sh
go get github.com/widgrensit/vitnum-go
```

Standard library only. Go 1.25 or later.

## Send an event

```go
client, err := vitnum.New("https://vitnum.example.eu") // key from VITNUM_KEY
if err != nil {
	return err
}
receipt, err := client.Send(ctx, vitnum.Event{
	EventID:     vitnum.NewEventID(),
	AISystem:    "claims-triage",
	Kind:        "model.call",
	OccurredAt:  time.Now(),
	PayloadHash: hash,
})
```

The key is read from `VITNUM_KEY` for every send, so it can be rotated and is
not held in the client; `vitnum.WithKeyEnv` names another variable and
`vitnum.WithKey` takes the key itself. A failed send returns a `*vitnum.Error`:
test it with `errors.Is(err, vitnum.ErrUnauthorized)` and the other `Err`
values, or read it with `errors.As`. An unavailable server gives a `Reason`
(`status_429`, `status_502`, `status_503`, `status_504`, `timeout`,
`connection`, `tls`, `config`, `malformed_receipt` or `key_unavailable`) and
the underlying error through `Unwrap`; a cancelled context is `connection`.
Make one client and reuse it: it is safe for concurrent use and keeps its
connections open. Strings in an event, its payload included, must be valid
UTF-8.

## Content as a commitment

```go
hash, err := vitnum.CommitmentOf(commitmentKey, map[string]any{"prompt": prompt, "answer": answer})
```

`CommitmentOf` is the HMAC-SHA256, under a key of at least 32 bytes that you
keep, of the content's RFC 8785 canonical JSON, so it can be recomputed from
your own copy in any language. It takes `map[string]any` and `[]any` values
as well as structs and other types `encoding/json` encodes. Send it as
`PayloadHash`; `Payload` sends the content itself. Give at most one: an event with both is an error before
anything is sent.

## Retries, redirects, TLS

Busy answers, timeouts and lost connections are retried with the same body,
so an event is never recorded twice, until the deadline (10 s by default) runs
out. Redirects are not followed, the URL must be `https` except on loopback,
`vitnum.WithRootCAs` trusts a private CA, and the client builds its own
transport, so global TLS settings cannot turn verification off; proxies come
from the environment as in `net/http`, except that plain `http` is never
proxied.

`GODEBUG=http2debug=2` makes `net/http` log request headers, the key
included: do not set it where the client runs.

## Personal data

Never put personal data in `EventID`, `Kind`, `TraceID` or `ParentEventID`:
they are hashed into the chain in the clear.

## Licence

MIT. The Vitnum server is a separate product with its own licence.
