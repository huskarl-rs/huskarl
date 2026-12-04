# Integration Tests

This directory contains integration tests that run against external services,
each with its own Docker infrastructure:

- **Provider matrix** (`huskarl-integration`) — real OAuth2/OIDC flows against
  self-hosted servers (Keycloak on 8080 + 8446, Dex on 5556, node-oidc-provider
  on 3000, Authentik on 9000).
- **OpenID conformance suite** — the official certification test plans (8443).

Every backend binds a distinct port, so they can all run at once — no juggling.
The fast provider matrix and the slower conformance suite are separate commands
(`mise run providers:test` and `mise run conformance:test`), mirroring CI: PRs
run the matrix, conformance runs on a weekly schedule.

All commands run from the `integration/` directory.

## Quick Reference

| Task | Command |
|---|---|
| All provider matrix tests | `mise run providers:test` |
| Keycloak: test | `mise run keycloak:test` |
| Keycloak: stop | `mise run keycloak:down` |
| Dex: test | `mise run dex:test` |
| Dex: stop | `mise run dex:down` |
| node-oidc-provider: test | `mise run node-oidc:test` |
| node-oidc-provider: stop | `mise run node-oidc:down` |
| Authentik: test | `mise run authentik:test` |
| Authentik: stop | `mise run authentik:down` |
| Okta: test (hosted; needs `OKTA_*`) | `mise run okta:test` |
| Coverage report (all providers) | `mise run matrix` |
| Conformance: all tests | `mise run conformance:test` |
| Conformance: OIDC only | `mise run conformance:test:oidc` |
| Conformance: FAPI2 only | `mise run conformance:test:fapi2` |
| Conformance: stop | `mise run conformance:down` |

The test tasks automatically start the required infrastructure. The backends use
distinct ports, so they can all run at the same time.

## Provider Matrix Tests

Tests in the `huskarl-integration` crate exercise real OAuth2/OIDC flows against
self-hosted authorization servers. Flow bodies live in `huskarl-integration/src/suite.rs`
and are written generically against the `TestProvider` trait (in `huskarl-testkit`);
each `tests/<provider>.rs` file is a thin wrapper that runs the suite against one
provider. A flow checks the provider's advertised `Capabilities` and skips cleanly
when a server can't do it.

Wired providers and the flows each runs (others skip on the feature check). Each
provider is provisioned differently — Keycloak via its admin API, Dex via static
config, node-oidc-provider via RFC 7591 dynamic registration, Authentik via a blueprint — which is exactly
what the `TestProvider` seam abstracts.

| flow / variant | Keycloak | Dex | node-oidc | Authentik |
|---|---|---|---|---|
| client_credentials/plain | ✓ | ✓ | — | ✓ |
| client_credentials (dpop, private_key_jwt) | ✓ | — | — | — |
| client_credentials/ml_dsa | — | — | — | ✓ |
| refresh | ✓ | — | — | — |
| introspection | ✓ | — | — | ✓ |
| mtls | ✓ | — | — | — |
| token_exchange | ✓ | — | — | — |
| rejection (wrong_audience) | ✓ | ✓ | — | ✓ |
| auth_code/direct | ✓ | ✓ | ✓ | ✓ |
| auth_code/par | ✓ | — | ✓ | — |
| auth_code/jar | ✓ | — | ✓ | — |
| auth_code/ml_dsa | — | — | ✓ | ✓ |
| auth_code/jar_ml_dsa | — | — | ✓ | — |
| auth_code/bound_key_refresh | — | — | — | ✓ |
| auth_code/bound_key_ml_dsa | — | — | — | ✓ |
| device/bound_key_refresh | — | — | — | ✓ |

node-oidc-provider issues opaque access tokens, so the client-credentials/JWKS
flows are out of its feature set; it covers the authorization-code family
(including PAR and JAR) as a conformant reference.

Each `tests/<provider>.rs` is a `harness = false` `main` that turns the
canonical flow list (`huskarl_integration::FLOWS`) into one `libtest-mimic` test
per variant via `provider_trials`, named `flow::variant`. For the coverage
report — each provider and the variants it exercises — run `mise run matrix`
(or `cargo run -p huskarl-integration --example coverage`); it reads each
provider's `FEATURES` const, so no server is needed.

### Running them

`mise run <provider>:test` starts the server and runs that provider's tests in
one step — that's the path the per-provider sections below describe. These tasks
use [nextest](https://nexte.st) (each test in its own process), matching CI, so
you'll need it installed. To iterate, start the server once with
`mise run <provider>:up` and drive nextest directly; that's what lets you filter
to a single variant:

```sh
mise run keycloak:up    # start the server once
cargo nextest run -p huskarl-integration --test keycloak --features keycloak
cargo nextest run -p huskarl-integration --test keycloak --features keycloak auth_code::par   # one variant
```

The `--test` target and `--features` flag differ per provider (note the
`node_oidc` underscore in the target name):

| provider | mise task | `--test` | `--features` |
|---|---|---|---|
| Keycloak | `keycloak` | `keycloak` | `keycloak` |
| Dex | `dex` | `dex` | `dex` |
| node-oidc-provider | `node-oidc` | `node_oidc` | `node-oidc` |
| Authentik | `authentik` | `authentik` | `authentik` |
| Okta (hosted, no `up`) | `okta` | `okta` | `okta` |

### Keycloak

To inspect a provider flow through Huskarl's optional tracing, add the integration
crate's `tracing` feature and set `RUST_LOG`. The harness installs a subscriber
scoped to each trial, with a `provider_flow` span containing only the static flow
and variant names. No application-global subscriber is installed.

```sh
RUST_LOG='off,huskarl=debug,huskarl_core=debug,huskarl_resource_server=debug,huskarl_integration=debug' \
  cargo test -p huskarl-integration --test keycloak --features keycloak,tracing \
  -- auth_code::par --exact --test-threads=1 --nocapture
```

Remove `auth_code::par --exact` for the complete Keycloak suite. Use `info` for
short summaries or `trace` for execution detail. The example filters other
dependencies out; avoid a blanket `RUST_LOG=trace` when reviewing authentication
traffic, since third-party diagnostics have their own data policies. Use one test
thread to keep console output chronological. Invalid filters fail the trial.
Without `RUST_LOG`, the tracing harness defaults to INFO. Without the `tracing`
feature, provider tests retain their existing behavior.

```sh
mise run keycloak:test    # starts Keycloak, runs tests
mise run keycloak:down    # stop when done
```

Keycloak is available at `http://localhost:8080` (HTTP) and
`https://localhost:8446` (HTTPS/mTLS; host 8446 → container 8443). Admin
credentials: `admin`/`admin`. Each
test provisions an ephemeral realm (deleted on drop). `auth_code` creates a user
and drives Keycloak's login form headlessly.

### Dex

Dex serves OIDC on `http://127.0.0.1:5556/dex` with static clients
(`integration/dex/config.yaml`) and the mock connector (fixed identity, no login
form), so `auth_code` is driven as a pure redirect chain. The auth-code client's
redirect URI is pinned to port 5557, and Dex 2.46+ also serves
`client_credentials` (`client_credentials/plain` and `rejection/wrong_audience`)
via the `huskarl-rs` static client. Introspection, refresh, and mTLS flows skip.

```sh
mise run dex:test
mise run dex:down
```

### node-oidc-provider

A small Node app (`integration/node-oidc-provider/`) mounts
[`node-oidc-provider`](https://github.com/panva/node-oidc-provider) — the
reference OIDC implementation — as a conformant oracle on
`http://127.0.0.1:3000`. Clients are created at runtime via **RFC 7591 dynamic
client registration** (no static or admin-provisioned clients), and login is
driven headlessly through the built-in `devInteractions` UI (a fixed identity:
any username, any password). It serves the authorization-code family —
`auth_code/{direct,par,jar,ml_dsa,jar_ml_dsa}` — and skips the rest (opaque
access tokens). The ML-DSA variants use Node.js 24.7+ and `oidc-provider` 9.5+
to verify ML-DSA-65 ID tokens (`auth_code/ml_dsa`) and ML-DSA-65 JAR request
objects signed by Huskarl (`auth_code/jar_ml_dsa`).

```sh
mise run node-oidc:test    # builds + starts the container, runs tests
mise run node-oidc:down
```

### Authentik

```sh
mise run authentik:test    # starts Authentik and waits for its test blueprint
mise run authentik:down    # stops services and discards the test database
```

Authentik serves on `http://127.0.0.1:9000`. The stack runs PostgreSQL, a server,
and a worker, with no manual admin setup. Its blueprint registers the shared
confidential client `huskarl-rs` / `huskarl-authentik-secret` and selects an RSA
signing certificate so access tokens can be validated through JWKS. These are
local test credentials only. The first start may take several minutes while
images download and database migrations finish.

The matrix covers plain client credentials, introspection, wrong-audience
rejection, and authorization code with PKCE. Authentik uses the client ID as the
access-token audience. The static clients are shared safely by these tests; no per-test provisioning or teardown is
needed.

A separate client, `huskarl-authcode` / `huskarl-authcode-secret`, uses a strict
`http://127.0.0.1:9001/callback` redirect and the `openid` scope. The test logs in
as `huskarl-test-user` / `huskarl-test-password` through Authentik’s default
authentication flow using its flow executor API, then exchanges the code with
PKCE and validates the ID token. This exercises ordinary OIDC independently of
key binding; `bound_key` is not enabled on this client.

A third confidential client, `huskarl-bound-key` / `huskarl-bound-key-secret`,
uses `http://127.0.0.1:9002/callback` and enables `openid`, `bound_key`, and
`offline_access`. The `auth_code::bound_key_refresh` variant requests binding
with an ES256 key, completes PKCE login, and checks the signed ID token has
`typ: dpop+id_token` and the requested public key in `cnf.jwk`. It then restores
serialized refresh-token state and refreshes twice, validating the returned ID
tokens against the original authentication with `validate_refresh` and checking
the retained binding. Access tokens remain Bearer throughout, as specified
by [Authentik's key-binding implementation](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/key-binding/).
This is provider interoperability coverage; it adds no consumer proof-of-possession
validation to Huskarl.

The `device::bound_key_refresh` variant uses the same client with its device
authorization grant enabled. The blueprint configures the brand's device-code
flow. The test restores serialized pending state, polls before approval, logs in
and enters the user code through the flow executor API, then completes polling
and refreshes twice. It validates both refreshed ID tokens against the original
authentication with `validate_refresh` and checks
binding and Bearer access tokens; the library's device grant still exposes the
raw ID token without automatic validation.

To run either binding variant against the running stack:

```sh
cargo test -p huskarl-integration --test authentik --features authentik -- auth_code::bound_key_refresh
cargo test -p huskarl-integration --test authentik --features authentik -- device::bound_key_refresh
```

A fourth confidential client, `huskarl-mldsa` / `huskarl-mldsa-secret`, uses an
ML-DSA-65 signing certificate (`authentik_crypto.certificatekeypair`) with
`http://127.0.0.1:9003/callback` (`auth_code::ml_dsa`) and
`http://127.0.0.1:9004/callback` (`auth_code::bound_key_ml_dsa`). The
`client_credentials::ml_dsa` and `auth_code::ml_dsa` variants verify that the
issued access and ID tokens carry the `ML-DSA-65` JWS `alg` header and validate
them locally against Authentik's RFC 9964 `kty: "AKP"` JWKS endpoint. The
`auth_code::bound_key_ml_dsa` variant additionally binds the ID token and
refreshes with an ML-DSA-65 DPoP proof key.

The generic refresh test requires a refresh token from client credentials,
which Authentik does not issue, so it is skipped along with unsupported variants.

## OpenID Conformance Suite Tests

Tests in `huskarl-conformance/` that validate huskarl against the
[OpenID Foundation Conformance Suite](https://gitlab.com/openid/conformance-suite).
Runs the official test plans for OIDC Basic, Form Post, and Configuration RP certification, FAPI 2.0 Security
Profile Final, and FAPI 2.0 Message Signing Final with plain and JARM responses.
The FAPI plans run with both OIDC and plain-OAuth clients.

Huskarl 0.11.3 has published OpenID Connect and FAPI 2.0 client certifications;
see [certification details](../README.md#certification-and-interoperability).

```sh
mise run conformance:test         # starts suite, runs all tests
mise run conformance:test:oidc    # OIDC Basic + Form Post + Configuration RP
mise run conformance:test:fapi2   # FAPI 2.0 Security Profile + Message Signing (plain/JARM)
mise run conformance:down         # stop when done
```

The suite runs MongoDB, the conformance server, and an nginx reverse proxy on
port 8443, accessible at `https://localhost.emobix.co.uk:8443`
(this domain resolves to 127.0.0.1).

Or manually:

```sh
mise run conformance:up
CONFORMANCE_INSECURE_TLS=true cargo test -p huskarl-conformance --features conformance-suite-tests -- --nocapture
```

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `CONFORMANCE_SUITE_BASE` | `https://localhost.emobix.co.uk:8443` | Base URL of the conformance suite |
| `CONFORMANCE_CLIENT_ID` | `client` | Client ID for OIDC basic tests |
| `CONFORMANCE_CLIENT_SECRET` | `client-secret` | Client secret for OIDC basic tests |

For hosted-suite API tokens, TLS settings, timeouts, and per-plan evidence exports,
see [the conformance harness guide](huskarl-conformance/README.md). Local `mise`
tasks explicitly enable self-signed TLS; direct Cargo runs verify TLS by default.

## Check the first-token tutorial

With the local Keycloak service running on port 8080, run from the workspace
root:

```sh
python3 scripts/test-first-token.py
```

The check extracts the Rust program and realm JSON directly from the tutorial,
compiles against the workspace crates, creates the documented realm, and checks
that the program obtains a token. It removes the realm afterwards, and refuses
to overwrite an existing `huskarl-tutorial` realm. The local admin credentials
default to `admin` / `admin`; override with `KEYCLOAK_ADMIN` and
`KEYCLOAK_ADMIN_PASSWORD`. Use `--compile-only` to check the program without a
server. If port 8080 is occupied, use `--base-url http://127.0.0.1:18080` with
a Keycloak instance on that port; the check substitutes only the tutorial's
origin. CI runs the unchanged default origin in the provider integration job.
