# maintainerd-kit

> The internal service framework + control plane for the maintainerd platform.
> Module: `github.com/maintainerd/kit`

**`kit` is how you _build and operate_ a maintainerd service.** It carries the
repeating plumbing every service would otherwise reimplement — configuration,
logging, the HTTP+gRPC server bootstrap, the authorization PEP (auth
middlewares), one-time setup mode, and the secret-provider abstraction — so a
service composes them instead of hand-rolling each one.

This is the counterpart to **[`maintainerd-sdk`](https://github.com/maintainerd/maintainerd-sdk)**:

| | Purpose | Who imports it |
|---|---|---|
| **`maintainerd-sdk`** | _Call_ maintainerd (client library — service clients, credentials, the `Auth` token verifier) | external apps **and** maintainerd services |
| **`maintainerd-kit`** (this repo) | _Build & operate_ maintainerd (service framework + control plane) | maintainerd's own services only |

> **maintainerd-auth uses neither.** Auth is the authority that _issues_
> identity and tokens; it has no need to call outward or to verify another
> service's tokens. The kit and sdk exist for everything downstream of auth.

## Packages

| Package | What it gives a service |
|---------|-------------------------|
| `config` | Typed environment configuration loading with defaults. |
| `log`    | Structured logging setup (one logger, consistent fields). |
| `server` | Shared HTTP + gRPC bootstrap (health, reflection, graceful shutdown, `Run` errgroup). |
| `authz`  | **The authorization PEP** — HTTP middleware + gRPC unary interceptor that verify a bearer token (via a `VerifyFunc`, e.g. the sdk's `auth.Verifier.Verify`) and inject the principal. This is the DRY home for auth middleware. |
| `setup`  | One-time setup mode: accept setup calls guarded by a bootstrap token until an orchestrator (core) completes setup and registers as controller, then lock. |
| `secret` | Secret-provider abstraction (`env`, external managers) shared across services. |

### The auth-middleware pattern (DRY)
Token **verification** lives in the sdk (`auth.Verifier` — external resource
servers need it too); the **middleware/PEP** lives here in `kit/authz`. A service
wires them once:

```go
verifier, _ := auth.NewVerifier(ctx, jwksURL, issuer, audience) // maintainerd-sdk
srv.Use(authz.HTTPMiddleware(verifier.Verify))                  // maintainerd-kit
// gRPC: grpc.NewServer(grpc.UnaryInterceptor(authz.UnaryInterceptor(verifier.Verify)))
```

No service reimplements token verification or the PEP.

## Local development
Consumers reference this module with a local `replace` while the ecosystem is
built from sibling checkouts:

```
require github.com/maintainerd/kit v0.0.0-…
replace github.com/maintainerd/kit => ../maintainerd-kit
```

License: same as the maintainerd platform.
