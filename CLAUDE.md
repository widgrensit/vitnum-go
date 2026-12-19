# vitnum-go

Public, MIT. The customer-side Go client for the Vitnum evidence API
(widgrensit/vitnum, private). It runs inside customers' own programs, so it
stays small and dependency-free.

## Rules

- Public repo: no secrets, no lab or personal details, nothing from the
  private vitnum repo except the documented HTTP contract.
- Follow the server's contract (`POST /v1/events`): event ids are stable
  across retries so a retry never records an event twice; content goes as a
  hash by default and never as plain personal data.
- The key never appears in any printed form of the client, its options or
  its errors. Keep the tests that check every fmt verb.
- `Canonical`, `CommitmentOf` and the RFC 3339 formatting must match
  `testdata/vectors.json`, which is shared with the other Vitnum clients.
  Do not edit it here.
- Standard library only: no third-party modules.
- `.github/workflows/release.yml` and `cliff.toml` are shared across the
  SDKs; do not edit them here.
- Before pushing: `gofmt -l .`, `go vet ./...`, staticcheck, govulncheck and
  `go test -race -cover ./...`.
- Every change goes through a PR.
