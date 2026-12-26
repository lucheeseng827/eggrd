<div align="center">

<img src=".github/assets/banner.svg" alt="eggrd — a secure front door for an app you don't change" width="820">

[![crates.io](https://img.shields.io/crates/v/eggrd?logo=rust&color=%23f0796a)](https://crates.io/crates/eggrd)
[![docs](https://img.shields.io/badge/docs-eggrd.dev-8fb5d8)](https://eggrd.dev/docs/index.html)
[![CI](https://github.com/lucheeseng827/eggrd/actions/workflows/ci.yml/badge.svg)](https://github.com/lucheeseng827/eggrd/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/lucheeseng827/eggrd?sort=semver&label=release&color=%23f0796a)](https://github.com/lucheeseng827/eggrd/releases)
[![Docker](https://img.shields.io/docker/v/mancube/eggrd?logo=docker&label=image&color=%238fb5d8)](https://hub.docker.com/r/mancube/eggrd)
[![Docker pulls](https://img.shields.io/docker/pulls/mancube/eggrd?color=%238fb5d8)](https://hub.docker.com/r/mancube/eggrd)
[![Image size](https://img.shields.io/docker/image-size/mancube/eggrd?sort=semver&label=image%20size&color=%238fb5d8)](https://hub.docker.com/r/mancube/eggrd)
[![Downloads](https://img.shields.io/crates/d/eggrd?color=%23a9c6e0)](https://crates.io/crates/eggrd)
[![License](https://img.shields.io/badge/license-Apache--2.0-8fb5d8)](#license)
[![Platforms](https://img.shields.io/badge/platform-linux%2Famd64%20%7C%20arm64-informational)](https://hub.docker.com/r/mancube/eggrd)

**[Documentation](https://eggrd.dev/docs/index.html)** ·
[Configuration reference](https://eggrd.dev/docs/config.html) ·
[CLI](https://eggrd.dev/docs/cli.html) ·
[Operations](https://eggrd.dev/docs/operations.html) ·
[Changelog](CHANGELOG.md)

</div>

---

# eggrd

A drop-in Rust edge proxy that gives any HTTP app a secure front door — **authentication,
rate limiting, TLS, and hardened response headers** — with secure-by-default config and
**zero code changes** to the upstream app.

It is the missing front door for apps that were generated (vibe-coded) without one. eggrd owns
the request path (auth, rate-limit, validation) and the response path (CSP/HSTS/cookie
hardening) in a single static binary.

**Status: released.** The current release is **0.8.0**. Each tagged release publishes:
- the multi-arch image `mancube/eggrd` (`linux/amd64`, `linux/arm64`), tagged `X.Y.Z`, `X.Y` and
  `latest`;
- the `eggrd` crate on [crates.io](https://crates.io/crates/eggrd), with its `edgeguard-ner`
  companion crate.

What the [changelog](CHANGELOG.md) lists under *Unreleased* is not in any published image or
crate yet.

> The crate is **`eggrd`**; the binary it installs is **`edgeguard`**, an earlier working title
> kept so existing deployments keep working. Both names appear below and mean the same thing.

```bash
cargo install eggrd && edgeguard init && edgeguard doctor
# or
docker run -p 8080:8080 mancube/eggrd:0.8.0
```

From 0.8.0, each release also carries static Linux binaries (x86_64 and
aarch64, musl): the same file the image ships, each with a `.sha256` and a Sigstore bundle signed
by the release workflow.

```bash
v=0.8.0 t=x86_64-unknown-linux-musl   # or aarch64-unknown-linux-musl
f=eggrd-$v-$t.tar.gz
for x in "$f" "$f.sha256" "$f.sigstore.json"; do
  curl -fsSLO "https://github.com/lucheeseng827/eggrd/releases/download/v$v/$x"
done
sha256sum -c "$f.sha256"
cosign verify-blob --bundle "$f.sigstore.json" "$f" \
  --certificate-identity "https://github.com/lucheeseng827/eggrd/.github/workflows/release.yml@refs/tags/v$v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
tar -xzf "$f" && "./eggrd-$v-$t/edgeguard" --version
```

## Status

v0, v1, v2 and v2.5 have landed. What matters more than the phase numbers is which capabilities
have actually been **run** rather than merely compiled — that list used to be short, and this
section used to overstate it.

| Capability | State | How it was checked |
|---|---|---|
| Auth, rate limiting, WAF-lite, response hardening, validation | **proven** | Covered in-process; every gate is asserted to reject *before* the upstream is contacted, not merely to return the right status. |
| Access-log query redaction | **proven** | A request carrying `?token=…`, `?api_key=…` or a bare JWT in the query string logs as `<redacted>`, on by default — while the same request reaches the upstream, the WAF, rate limiting and DLP unredacted. Covered by integration tests, including one whose SQLi payload sits in a parameter named `code`, which is on the redaction list. |
| TLS termination | **proven** | TLS 1.3 negotiated, certificate verified, upstream response proxied back through it, plaintext refused on the TLS port, all six hardening headers present. |
| Self-signed certificates | **proven** | `self_signed = true` generated a certificate on first boot, rustls loaded it, `curl --cacert` got `200` through it, and an untrusting client was refused — so it is real TLS, not a bypass. Key file mode asserted `0600`. |
| HTTP→HTTPS redirect | **proven** | Plaintext `:8080` answered `308` to the TLS port with path and query intact; a `POST` followed the redirect and arrived upstream still a `POST` with its body; a forged `Host` outside `redirect_hosts` got `400` and no `Location`; `/.well-known/acme-challenge/` got `404`, not a redirect. |
| Shared-store rate limiting | **proven** | Two replicas against one Redis: 5 allowed against a single key, where the per-replica store allowed 10. |
| Certificate rotation | **proven** | A live TLS listener swapped certificates under concurrent traffic with zero failed requests, and new handshakes presented the new certificate. The file watcher picked up an atomic replace and a Kubernetes-style `..data` symlink flip; a certificate written without its key was refused while the old pair kept serving. The binary, started on an expired self-signed certificate, renewed it at boot with the same key. |
| ACME renewal | **proven against Pebble** | Issued against Pebble, then renewed while the redirect listener held `:80` and answered the challenge from the shared token map; the live listener swapped to the renewed certificate with no restart. Runs in CI on every change (`scripts/acme-pebble-test.sh`), which fails if a test skipped instead of running. Not yet run against Let's Encrypt itself. |
| ACME issuance | **proven, and it was broken** | Not "untested and probably fine" — a two-year-old client could no longer read the CA's replies. Found by running it, fixed, and it now issues in about five seconds against Let's Encrypt staging. |
| WASM edge worker | **deployed and run** | CI builds the bundle and runs it on **workerd** on every change to `worker/`. It was also deployed to a real Cloudflare account on 2026-11-14 (Free plan) behind both a custom domain and a zone route, with the credentials as Worker secrets: 401 without or with wrong credentials, 200 from the origin with all six hardening headers, `X-Powered-By` stripped and the origin's cookie hardened, POST bodies and the query passed through; then API-key mode from a secret, also as a Bearer token. Not load-tested against the plan's quotas. |

The [revision block on the site](https://eggrd.dev/#revisions) carries the same list with the
evidence attached. A row goes green there only after something has been run; nothing is marked
proven because it looks correct.

## Where it fits

EdgeGuard is a **reverse proxy you put directly in front of one app** — the secure front door
between the public internet (or your platform's load balancer) and your application process. It
terminates/authenticates the request, forwards it to your app *unchanged*, and hardens the
response on the way back.

<p align="center">
  <img src=".github/assets/where-it-fits.svg"
       alt="The public internet reaches eggrd on 443 or 8080, where TLS, auth, rate limiting, WAF and request validation are applied. eggrd forwards over plain HTTP on APP_PORT to your unchanged app, and hardens the response with CSP, HSTS, cookie hardening and leaky-header stripping on the way back. The app talks to its database and internal APIs."
       width="680">
</p>

In the larger picture it sits **between your edge (CDN / platform LB / DNS) and your app** — one
hop, one upstream:

<p align="center">
  <img src=".github/assets/request-path.svg"
       alt="DNS to an optional CDN or platform load balancer, to eggrd, to your unchanged app, to the database and internal APIs."
       width="820">
</p>

Run it as the container **entrypoint that wraps your app**, or as a **separate front service**
pointing at an upstream URL — see [Two deployment modes](#two-deployment-modes).

### What it does *not* replace

EdgeGuard is a focused security front door, not a platform. It does **not** replace:

- **Your CDN / DDoS edge** (Cloudflare, Fastly, CloudFront) — it hardens one origin; no global
  caching, anycast, or volumetric DDoS absorption. Run it *behind* the CDN.
- **A full WAF** (ModSecurity, Coraza, AWS WAF) — the built-in [WAF-lite](#waf-lite-input-rules)
  is heuristic and off by default: signatures, not a managed rule feed.
- **An identity provider** (Auth0, Keycloak, Cognito) — it *verifies* tokens (JWT/JWKS) and gates
  with Basic / API-key; it doesn't issue tokens, manage users, or run OAuth flows.
- **An API gateway / service mesh** (Kong, Istio, Envoy mesh) — one upstream, no service
  discovery, routing fabric, or request transformation beyond the security pipeline.
- **Your app's own authorization** — it's a coarse front-door gate (is this request allowed in at
  all); per-user / per-resource permissions still live in your app.
- **Platform-terminated TLS** — on most PaaS you leave TLS off and let the platform manage certs;
  TLS termination here is for the VPS / front-proxy path.

### Moving an existing app behind it

- **Exposed directly today, no proxy** (a Node/Python/Go server on a VPS or PaaS): make EdgeGuard
  the entrypoint and bind your app to `APP_PORT` (localhost). One Dockerfile change (see
  [`examples/`](examples/)) and the app gains auth + rate-limit + headers with **zero code
  changes** — your app stops listening on the public port, EdgeGuard does.
  ```bash
  # before:  node server.js                      # app listens on $PORT, public
  # after:   EdgeGuard binds $PORT, runs the app on APP_PORT
  PORT=8080 APP_PORT=3000 edgeguard --config edgeguard.toml --wrap "node server.js"
  ```
- **Behind plain nginx / Caddy** (TLS + reverse proxy only, no auth/limits): drop EdgeGuard
  between that proxy and the app, or replace the proxy — point `UPSTREAM` at your app and let
  EdgeGuard own TLS too.
  ```bash
  UPSTREAM=http://127.0.0.1:3000 edgeguard --config edgeguard.toml
  ```
- **Coming off a hosted gate** (oauth2-proxy + nginx, or Cloudflare Access in front): EdgeGuard
  folds the auth gate + rate-limit + header hardening into one static binary next to the app —
  fewer moving parts, no extra network hop, self-hostable and portable across providers.
- **Static / edge host** (Vercel, Netlify, Cloudflare Pages) where you can't run a long-lived
  proxy: use [`edgeguard generate`](#static--edge-hosts) to emit the hardening config, or the
  [Cloudflare Worker](worker/README.md) for auth + hardening at the edge.

## What it does

- **Reverse proxy** to one upstream (a wrapped child process, or an external URL).
- **Streaming / LLM-proxy passthrough** (`validation.stream_passthrough`, off by default):
  forward `text/event-stream` (SSE) responses **unbuffered, frame-by-frame** — so EdgeGuard fronts
  **streaming LLM backends** (OpenAI, Anthropic and OpenAI-compatible token streams) and any SSE app without collapsing
  time-to-first-byte. Egress bytes are still counted as frames flow.
- **Streamed responses of any type** (`validation.stream_responses`, off by default): downloads
  and large bodies are forwarded as they arrive instead of held in memory, whenever nothing on the
  request needs the whole body. LLM metering and response-side DLP still buffer. `max_response_body`
  is still enforced, as the bytes flow. `validation.stream_requests` does the same for uploads,
  unless a WAF body rule, inbound DLP or an LLM feature needs to read them; `max_body` still holds.
  A route listed under `[[validation.stream_inspect]]` streams past the WAF and DLP anyway: they
  inspect a bounded window, then each later frame. This is weaker than whole-body inspection and
  documented as such in `docs/CONFIG.md`.
- **WebSocket / `Upgrade` passthrough** (`validation.websocket_passthrough`, off by default):
  forward an authenticated, rate-limited upgrade request intact and splice the connections into a
  raw bidirectional tunnel on the upstream's `101` — so EdgeGuard fronts WebSocket apps (chat,
  live dashboards, dev HMR). Off by default because the normal path strips the hop-by-hop
  `Upgrade` header.
- **IP access control** (`[access]`, allow-all by default): coarse CIDR allow/deny lists evaluated
  by client IP before auth and rate limiting — lock the app to an office/VPN range, or drop an
  abusive subnet.
- **Request IDs** (`X-Request-Id`): reuse a well-formed inbound id or mint a UUID v4, forward it
  upstream, echo it on every response, and tag the access log with it — one id correlates the
  client, EdgeGuard, and the app.
- **Per-path upstreams** (`[[upstreams]]`, single upstream by default): a static path-prefix map
  so `/api` can go to a backend and everything else to a static frontend (longest prefix wins).
- **Response compression** (`validation.compress_responses`, off by default): gzip for clients
  that ask, skipping already-compressed types and (always) SSE streams.
- **Co-process supervisor**: launches your app, restarts it on crash, and forwards
  termination signals on shutdown (acts as a tiny container init). *Full process-group
  signaling on Unix; best-effort child kill on Windows.*
- **Authentication** — pick one gate via `auth.mode`:
  - **HTTP Basic** (plaintext for dev, or `$argon2` PHC hashes);
  - **static API key / bearer token** (constant-time compare, `Authorization: Bearer` or
    `X-API-Key`);
  - **JWT** (HS/RS/ES/PS/EdDSA) with a static key or a fetched, cached **JWKS** (keys
    selected by `kid`; the configured algorithm is pinned to block `alg` substitution).
- **Rate limiting** (GCRA), returns `429` with a `Retry-After` saying when the limit admits again: a global **per-IP** limit, optional **per-route**
  overrides (longest-prefix match), and an optional **per-key** limit keyed by the authenticated
  principal — backed by the in-process `governor` limiter or, for multi-replica deployments, a
  shared **Redis** store so N instances enforce one global limit.
- **WAF-lite input inspection** (`[waf]`, **off by default**): heuristic **SQLi / XSS /
  path-traversal** rulesets plus operator-defined **deny patterns**, with a **report-only**
  rollout mode. A match is logged and counted (`edgeguard_waf_hits_total`); in `block` mode it
  returns `403`. Screens the URL path/query by default (also percent-decoded); headers and body
  are opt-in.
- **Edge DLP — PII / secret redaction** (`[llm.dlp]`, **off by default**): an inline guardrail on the
  LLM proxy that scans the **prompt** sent to the model and the **completion** sent back for PII and
  secrets — emails, cards (Luhn-gated), SSN/phone/IBAN, API keys & private-key blocks, an
  Aho-Corasick **gazetteer** deny-list, an **entropy** catch-all, plus optional ONNX **NER** for
  names/addresses/orgs (`--features ner`). A **report / block / redact** ladder like the WAF;
  redaction is `full` / `mask` / process-keyed `hash` and also runs on streamed SSE frame-by-frame.
  See [Edge DLP](#edge-dlp-pii--secret-redaction).
- **CORS** (`[cors]`, **off by default**): answer browser **preflight** `OPTIONS` requests (before
  auth — preflights carry no credentials) and decorate responses with the matching
  `Access-Control-*` headers, so a separate-origin frontend can call the app. A credentialed
  wildcard is rejected at startup.
- **TLS termination** via `rustls`, HTTP/2 and HTTP/1.1 (negotiated by ALPN; `tls.http2 = false`
  for HTTP/1.1 only), with optional **ACME / Let's Encrypt** (HTTP-01) automatic certificates.
- **Prometheus metrics** at `/__edgeguard/metrics` (request rate by outcome, rate-limit
  hits, WAF hits, DLP findings by category + blocks, latency histogram, CSP reports).
- **Public/private split** (optional): serve the internal `/__edgeguard/*` ops endpoints
  (health, readiness, metrics) on a separate **private listener** so they aren't exposed on the
  public port.
- **Config hot-reload**: edit the config file and policy swaps in atomically — no dropped
  connections, and a broken edit is rejected without taking the proxy down.
- **Response hardening**: injects CSP (with **report-only** mode + a violation **report
  sink**), HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
  `Permissions-Policy`; forces `Secure; HttpOnly; SameSite` on `Set-Cookie`; strips leaky
  headers (`Server`, `X-Powered-By`).
- **Static & edge output** (`edgeguard generate`): emit the response-hardening policy as a
  `_headers` file / `vercel.json` / edge-middleware snippet for static hosts, or run the
  [Cloudflare Worker](worker/README.md) edge build (hardening **+** auth) where the proxy can't.
- **Body-size limit** (`413`), **header-size limit** (`431`), and **method allowlist**
  (`405`).
- **Env-first config** (`PORT` / `APP_PORT` / `UPSTREAM`) with an optional TOML overlay.
- **Structured JSON access logs**, with **credential-safe request lines by default**: query values
  that are sensitive by name (`api_key`, `token`, OAuth `code`, `email`, …) or by shape (a JWT, a
  long high-entropy token) are replaced with `<redacted>` before they reach a log line, while page
  numbers, slugs and search terms stay readable. Only the log is affected — the upstream, the WAF
  and per-route limits all see the request exactly as it arrived. Tune or disable with `[log]`.
- **Off-box log shipping** (`[log.ship]`, off by default): stream that same access log as NDJSON to
  any collector that accepts a POST — Vector, Loki, Splunk HEC, Datadog, an S3 writer, your own
  receiver. One wire shape rather than an integration per vendor, and the request line is sanitised
  before it leaves the box, so a proxy that advertises DLP is not the component that writes
  credentials into your SIEM.

  It is **best-effort and bounded**, deliberately. The request path does one non-blocking hand-off
  to a fixed-size queue and returns; a slow or absent collector costs dropped records, never request
  latency. Every drop is counted (`edgeguard_logship_dropped_total`), because a log pipeline that
  drops silently is worse than none — the gap is invisible at the destination, and missing records
  read as missing traffic.
- **ACME issuance budget** (`[acme] budget_enabled`, on by default): refuse to send an order the
  certificate authority's published rate limits would reject, instead of finding out by being
  refused. Let's Encrypt allows five certificates per exact set of names per week, so an edge that
  re-orders on every start — because its certificate cache is not on a durable volume — burns that
  in five restarts and then has no certificate for a week. Modelled as the token buckets the CA
  actually publishes, persisted alongside the ACME account key so it survives the restarts it exists
  to guard against.

  An exhausted budget is a **deferral, never a downgrade**: the existing certificate keeps serving
  and no self-signed certificate is ever substituted on a public name. Only recognised CAs are
  budgeted; an unknown directory URL gets no guard, because holding a private CA to somebody else's
  numbers would refuse orders it would have accepted.

  That ledger is **per-edge**, which covers the per-identifier-set limit above but cannot cover a
  limit the CA counts across everyone: 50 certificates per registered domain per week. Fifty edges
  under one domain each keep a private ledger, each correctly believe they hold the full allowance,
  and between them spend it. In **managed mode** the control plane holds those shared buckets and
  issues an issuance lease before each order, so the fleet is counted once. `budget_enabled = false`
  turns off this edge's own ledger; it does not opt the edge out of the fleet's, because that
  allowance is not one box's to spend. A control plane that cannot be reached falls back to the
  local ledger rather than blocking renewals.
- **Distributed request tracing** (`[tracing]`, off by default): one OpenTelemetry **SERVER** span
  per proxied request, and a **CLIENT** span for each upstream attempt, batched to any OTLP/HTTP
  `/v1/traces` receiver. Current stable HTTP semantic conventions, W3C trace context in **and out**
  — an inbound `traceparent` makes the edge's span a child of the caller's, and the edge rewrites it
  per attempt so the upstream app's spans nest under the attempt that reached it rather than
  starting a disconnected trace; the caller's `tracestate` goes on with it. The caller's sampled
  flag decides whether the edge records its trace, and a deterministic per-trace rate decides for
  the traces the edge starts, so a trace is wholly recorded or wholly not.

  No OpenTelemetry SDK and no protobuf: the OTLP-JSON is built by hand and posted with the client
  the crate already has, so it stays one static binary. The query string in `url.query` is redacted
  by the same policy as the access log — a span goes to the same class of destination, and shipping
  raw credentials there would reintroduce in traces the leak the access log exists to prevent.
- `/__edgeguard/health` + `/__edgeguard/ready` endpoints.

## Two deployment modes

1. **Co-process (default for PaaS/VPS)** — EdgeGuard is the container entrypoint, binds the
   platform's `$PORT`, and runs your app on `APP_PORT`:
   ```bash
   edgeguard --config edgeguard.toml --wrap "node server.js"
   ```
2. **Front proxy (separate service)** — point EdgeGuard at an external upstream:
   ```bash
   UPSTREAM=http://app.internal:3000 edgeguard --config edgeguard.toml
   ```

## Quickstart (local)

The fastest path is to let EdgeGuard scaffold itself in your app's repo, then validate the config
before you run it:

```bash
edgeguard init                       # writes edgeguard.toml + Dockerfile.edgeguard (detects Node/Python/Go/Rust)
echo -n 'your-password' | edgeguard --hash   # paste the $argon2id$… into edgeguard.toml
edgeguard doctor --config edgeguard.toml     # validate + warn on foot-guns (exits non-zero on errors)
```

Or build and wrap an app directly:

```bash
cargo build --release

# Wrap any app that reads PORT from the env. EdgeGuard sets PORT=$APP_PORT for it.
PORT=8080 APP_PORT=3000 ./target/release/edgeguard \
  --config edgeguard.toml \
  --wrap "node server.js"
```

On a successful start you get JSON log lines ending in (fields elided):

```json
{"level":"INFO","fields":{"message":"upstream is ready","port":3000},...}
{"level":"INFO","fields":{"message":"EdgeGuard listening","listen":"0.0.0.0:8080","upstream":"http://127.0.0.1:3000","auth":"basic","rate_limit":true},...}
```

Then hit it with the credential you configured (a request without one gets `401`):

```console
$ curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/
401
$ curl -u admin:your-password http://localhost:8080/
<your app's normal response, now with CSP/HSTS/X-Frame-Options headers injected>
```

> ⚠️ The shipped config requires you to set a credential before it will authenticate —
> the default `users` value is a non-working placeholder. **Before exposing anything**,
> replace it with an `$argon2` hash (see [Configuration](#configuration)).

## Onboard an app with `edgeguard init` and `edgeguard doctor`

These two commands take you from "an app with no front door" to "a validated, secure-by-default
config" without hand-writing TOML or reading this whole README. Run them from your app's repo root.

### 1. Scaffold the config — `edgeguard init`

`init` detects your app's runtime from the files in the directory (Node / Python / Go / Rust) and
writes two files:

```bash
$ edgeguard init
Detected runtime: Node.js
Wrote edgeguard.toml and Dockerfile.edgeguard.

Next steps:
1. Set a real credential — the shipped edgeguard.toml ships a non-working placeholder:
     echo -n 'your-password' | edgeguard --hash
     ...
```

- **OTLP metrics** (`[metrics.otlp]`, off by default): every metric `/__edgeguard/metrics` serves —
  requests, latency histogram, LLM, DLP, certificates — pushed to an OTLP/HTTP `/v1/metrics`
  collector on an interval, for pipelines that collect with OpenTelemetry instead of scraping.
  Converted from the Prometheus exposition itself, so the two always agree and a new metric needs
  no second change: counters become cumulative Sums, gauges Gauges, the histogram a Histogram.
  Like `[tracing]`, edge-local: a policy pushed by a control plane cannot repoint it.
- **`edgeguard.toml`** — the annotated, secure-by-default config reference (the *same* one
  documented below, embedded into the binary so it can't drift).
- **`Dockerfile.edgeguard`** — a wrap-your-app Dockerfile that copies the `edgeguard` binary from
  the published image and makes it your container entrypoint (binding `$PORT`, running your app on
  `APP_PORT`), tailored to the detected runtime.

`init` **never overwrites** an existing `edgeguard.toml` or `Dockerfile.edgeguard` — re-run with
`edgeguard init --force` if you actually want to regenerate them.

### 2. Set a real credential

The shipped config ships a deliberately **non-working** placeholder so nothing is exposed by
accident. Replace it with an Argon2id hash (the helper reads the password on stdin, so it never
lands in your shell history or the process list):

```bash
echo -n 'your-password' | edgeguard --hash
# → $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
```

Paste that string as the user's value in `edgeguard.toml`:

```toml
[auth]
mode = "basic"
users = { admin = "$argon2id$v=19$m=19456,t=2,p=1$..." }
```

### 3. Validate before you deploy — `edgeguard doctor`

`doctor` loads your config through the **exact same path the proxy uses** (so it can't drift from
real startup) and then lints for the foot-guns people actually ship. It exits non-zero on a hard
error, so you can gate a deploy with it in CI.

Run it against the freshly-scaffolded config and it will flag the still-placeholder credential:

```bash
$ edgeguard doctor --config edgeguard.toml
✗ [error] auth.users["admin"] is not a valid argon2 hash (the shipped placeholder?): no one can
  authenticate. Run `edgeguard --hash` and paste the result.
ℹ [info] tls.enabled = false: EdgeGuard serves plain HTTP. Fine when your platform terminates TLS
  in front of it; ...

1 error(s), 0 warning(s)
$ echo $?
1
```

Once you've pasted a real hash, it comes back clean:

```bash
$ edgeguard doctor --config edgeguard.toml
ℹ [info] tls.enabled = false: ...

0 error(s), 0 warning(s)
$ echo $?
0
```

`doctor` checks, among others: keys the parser ignores (a typo such as `[auth] mdoe`, reported with
the key it is closest to), the placeholder/plaintext credential, `auth.mode = "none"` on a
public port, secrets committed to the file (prefer the env vars / `*_FILE`), an over-permissive or
credentialed-wildcard CORS policy, a `redis` limiter store with no URL, and `enforce_quota` without
managed mode. Wire it into CI to fail the build on a misconfiguration:

```yaml
# .github/workflows — fail the pipeline on a bad EdgeGuard config
- run: edgeguard doctor --config edgeguard.toml
```

### 4. Run it

```bash
# Co-process (the generated Dockerfile does this for you):
PORT=8080 APP_PORT=3000 edgeguard --config edgeguard.toml --wrap "npm start"

# now hit it with the credential you set
curl -u admin:your-password http://localhost:8080/
```

That's the whole loop: **`init` → `--hash` → `doctor` → run**. Editing `edgeguard.toml` while
EdgeGuard is running hot-reloads the policy in place (see [Configuration](#configuration)).

### 5. Check it from outside — `edgeguard check`

`doctor` reads the config; `check` looks at what the running site actually serves, as a visitor
sees it. It works on any URL, behind eggrd or not, so it is also the first thing to run on a site
you have not put eggrd in front of yet.

```bash
$ edgeguard check https://app.example.com
  grade    A (100/100)
  ✓ EG-EXT-001  HTTPS answers
  ✓ EG-EXT-002  The certificate is publicly trusted and names this host
  ...
```

Each result has a stable ID (`EG-EXT-NNN`) and names the
[hardening item](docs/security/HARDENING-CHECKLIST.md) that fixes it. It is passive: the requests
one browser visit makes and nothing more, no path guessing, no payloads, and cookie values never
reach the report. `--json` prints a report a pipeline can read, and the exit code is `1` when a
failure reaches `--fail-on` (default `high`), so it can gate a deploy:

```yaml
- run: edgeguard check https://staging.example.com --fail-on medium
```

## Project layout

```text
.
├── Cargo.toml
├── edgeguard.toml        # annotated config reference (secure defaults)
├── README.md
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE               # Apache-2.0
├── src/
│   ├── main.rs           # CLI (serve / init / doctor / --hash / generate), bootstrap, shutdown
│   ├── config.rs         # env-first config + TOML overlay, size/rate parsing
│   ├── proxy.rs          # request/response pipeline (auth, limit, hardening, WS tunnel)
│   ├── access.rs         # IP allow/deny CIDR matching (`[access]`)
│   ├── cors.rs           # CORS preflight + response decoration (`[cors]`)
│   ├── doctor.rs         # config linter (`edgeguard doctor`)
│   ├── scaffold.rs       # project scaffolding (`edgeguard init`)
│   ├── generate.rs       # static-host / edge config generator (`edgeguard generate`)
│   └── supervisor.rs     # co-process supervisor (Unix signals / Windows fallback)
├── docs/
│   ├── CONFIG.md         # complete configuration reference (every flag/env/TOML key)
│   ├── API.md            # endpoints, proxy-added headers/status codes, metrics
│   ├── OPERATIONS.md     # ops runbook: deploy, state, monitoring, troubleshooting
│   ├── security/         # hardening checklist, logging & evidence, incident-response runbook
│   ├── REQUIREMENTS.md   # product requirements & scope
│   ├── DEPLOYMENT.md     # deployment & integration strategy
│   └── ROADMAP.md        # phased dev plan → OSS launch → product roadmap
├── examples/
│   ├── Dockerfile.node   # wrap-your-app template (Node)
│   ├── Dockerfile.python # wrap-your-app template (Python)
│   ├── docker-compose.yml # front EdgeGuard + app (file-mounted secrets)
│   ├── edgeguard.service # systemd unit (VPS / front-proxy path)
│   ├── render.yaml       # Render blueprint
│   └── fly.toml          # Fly.io config
└── worker/               # Rust→WASM Cloudflare Worker (edge build; detached crate)
```

## Configuration

All config is optional; EdgeGuard ships secure defaults. **The complete reference —
every CLI flag, env var, and TOML key (including the whole `[llm]` overlay), with types,
defaults, and hot-reload rules — is [docs/CONFIG.md](docs/CONFIG.md).** The shipped
[`edgeguard.toml`](./edgeguard.toml) is the annotated starter for the front-proxy
sections. Environment overrides:

| Env | Meaning | Default |
|---|---|---|
| `PORT` | public listen port | `8080` |
| `APP_PORT` | internal port for the wrapped app | `3000` |
| `ADMIN_PORT` | private listener for the ops endpoints (overrides `server.admin_port`) | `0` (off) |
| `UPSTREAM` | external upstream URL (separate-service mode) | derived from `APP_PORT` |
| `WRAP_CMD` | start command (alternative to `--wrap`) | — |
| `EDGEGUARD_CONFIG` | config path (alternative to `--config`) | — |
| `EDGEGUARD_JWT_SECRET` | HS* JWT secret (overrides `auth.jwt.secret`) | — |
| `EDGEGUARD_API_KEYS` | API keys, comma-separated (overrides `auth.api_keys`) | — |
| `EDGEGUARD_NAMED_API_KEYS` | named API keys, `name=key` comma-separated, each known as `apikey:<name>` (overrides `auth.api_keys`, with `EDGEGUARD_API_KEYS`) | — |
| `EDGEGUARD_REDIS_URL` | shared-store limiter URL (overrides `ratelimit.redis_url`) | — |
| `EDGEGUARD_CP_URL` | managed-mode control-plane URL (overrides `control_plane.url`) | — |
| `EDGEGUARD_CP_EDGE_TOKEN` | managed-mode per-tenant edge token (overrides `control_plane.edge_token`) | — |
| `EDGEGUARD_OPS_TOKEN` | bearer token for `/__edgeguard/metrics`, `/tls`, `/upstreams` (overrides `server.ops_token`) | — |
| `RUST_LOG` | log filter, e.g. `info`, `edgeguard=debug` | `info` |

**Secrets from files (`*_FILE`).** Every secret env var above also accepts a `*_FILE` variant
(`EDGEGUARD_JWT_SECRET_FILE`, `EDGEGUARD_API_KEYS_FILE`, `EDGEGUARD_NAMED_API_KEYS_FILE`, `EDGEGUARD_REDIS_URL_FILE`,
`EDGEGUARD_CP_EDGE_TOKEN_FILE`, `EDGEGUARD_OPS_TOKEN_FILE`) pointing at a file whose contents are the value — the convention
Docker / Kubernetes secret mounts and systemd `LoadCredential` use, so the secret never lands in
the config file or a `ps`-visible environment. The direct variable wins when both are set; a
`*_FILE` that can't be read is a hard startup error (a misconfigured mount fails loudly rather
than silently running with no secret). A trailing newline is trimmed.

Auth, rate limits, TLS/ACME, CSP reporting, the header/size limits, CORS, IP access, WAF, and
the LLM overlay are configured in the TOML file — see [docs/CONFIG.md](docs/CONFIG.md) (complete)
and the annotated [`edgeguard.toml`](./edgeguard.toml) (starter). Editing that file while
EdgeGuard is running **hot-reloads** the policy in place (auth, limits, validation except
`compress_responses`, headers, WAF, access, CORS, per-path upstreams, LLM policy); changing
compression, the listen/admin ports, or TLS settings still needs a restart.

**Hashing a password** (do this before any real deployment — the shipped placeholder will
not authenticate). EdgeGuard ships a built-in helper so you don't need an external tool:

```bash
# reads the password on stdin, prints an argon2id PHC hash
echo -n 'your-password' | edgeguard --hash
# paste the $argon2id$... string as the user's value in edgeguard.toml

# (alternatively, any argon2 PHC tool works, e.g. the `argon2` CLI:)
echo -n 'your-password' | argon2 "$(openssl rand -base64 16)" -id -e
```

> ⚠️ A plaintext `users` value is a **dev-only convenience** — it's compared in constant
> time but never stored hashed. Always use an `$argon2` hash for anything reachable.

## Deploy

Drop one of the wrap-your-app templates into your app repo as `Dockerfile`:

- [`examples/Dockerfile.node`](./examples/Dockerfile.node)
- [`examples/Dockerfile.python`](./examples/Dockerfile.python)

Then deploy to a container PaaS (the v0 target — where a long-running proxy can sit in
front of your app):

- **Railway** — deploy the repo; set `APP_PORT=3000`. Railway injects `$PORT`.
- **Render** — see [`examples/render.yaml`](./examples/render.yaml); health check
  `/__edgeguard/health`.
- **Fly.io** — see [`examples/fly.toml`](./examples/fly.toml).
- **VPS / Coolify** — run the binary under systemd with the hardened
  [`examples/edgeguard.service`](./examples/edgeguard.service) unit (sandboxed, binds 80/443 via
  `CAP_NET_BIND_SERVICE`, loads secrets via `LoadCredential` + `*_FILE`), or use
  [`examples/docker-compose.yml`](./examples/docker-compose.yml) with EdgeGuard as the front
  container and the app only reachable through it.
- **Kubernetes** — the Helm chart in [`deploy/helm/eggrd`](deploy/helm/eggrd/README.md) (from
  0.8), or the kustomize setups in [`deploy/reference/`](deploy/reference/README.md).
- **An app that takes no inbound connections** (experimental, 0.8) — run
  `edgeguard connect` next to it: it dials out to the edge over mTLS, and the edge serves the app
  through that connection as `connector://<name>`. See [docs/CONNECT.md](docs/CONNECT.md).

The hands-on runbook — upgrade/rollback, what state to back up, monitoring/alerting, and
symptom-first troubleshooting for every status code EdgeGuard can generate — is
[docs/OPERATIONS.md](docs/OPERATIONS.md). The full strategy (interface patterns, platform
matrix, rollout order) is in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

Securing what runs behind eggrd — a hardening checklist with stable IDs (`EG-HARD-001`…), what to
log and keep as evidence (with jq and LogQL queries run against a synthetic log, and CloudWatch
Logs Insights equivalents written but not run), and an incident-response runbook whose
containment levers are, most of them, timed against 0.7.0 — is in
[docs/security/](docs/security/README.md).

> Static/edge hosts (Vercel, Netlify, Cloudflare Pages) can't run a long-lived proxy
> process — see [Static & edge hosts](#static--edge-hosts) for the `edgeguard generate` config
> generator and the Rust→WASM Cloudflare Worker that cover that surface.

## Architecture

### High-level view

EdgeGuard is **one static binary** (`edgeguard`; crates.io package `eggrd`) with no
required external services. Every request reads a single hot-swapped **`Runtime`
policy snapshot** (`Arc<ArcSwap<Runtime>>` — one `load_full()` per request), rebuilt
from `edgeguard.toml` by the `notify` file watcher; a config that fails to parse or
validate keeps the previous policy. The only optional externals are **Redis** (only
when `ratelimit.store = "redis"`), a **control plane** (managed mode: the `cp.rs`
pull/report loops against the private `ee/` workspace), and the ACME CA at
certificate issuance.

[![EdgeGuard system context](docs/images/architecture-system-context.png)](docs/images/architecture-system-context.png)

<sub>Redrawn from the Mermaid source below. The drawing folds the listener into the
request pipeline it always precedes, drops the `--wrap` supervisor and the admin
router / Prometheus scrape as cross-cutting, and attaches the control plane to the
runtime snapshot it actually feeds. Source:
[`docs/images/architecture-system-context.html`](docs/images/architecture-system-context.html).
The same topology as Mermaid, for diffing and for editing the drawing from:</sub>

```mermaid
flowchart TD
    client["Clients — browsers · API callers · LLM apps"]

    subgraph bin["edgeguard — single static binary (package: eggrd)"]
      direction TB
      listener["listener :PORT<br/>optional rustls TLS + ACME HTTP-01 (binds port 80)"]
      pipeline["request pipeline — proxy.rs::handle_inner<br/>IP access → header cap → managed-quota stop → rate limit →<br/>CORS preflight → auth (basic / apikey / JWT+JWKS) → per-key limit →<br/>method allowlist → WS tunnel → body cap → WAF → DLP inbound"]
      llmov["LLM overlay — body has a top-level model field<br/>keyvault virtual→provider key + model allowlist ·<br/>unpriced-model policy 402 · budget reserve (tokens / USD)"]
      respp["response pipeline<br/>usage metering + budget commit → DLP outbound (buffered or SSE frames) →<br/>security headers → strip leaky headers → harden cookies →<br/>X-Request-Id → CORS → gzip (never SSE)"]
      rt["Runtime snapshot — arc-swap<br/>hot reload of edgeguard.toml (notify)<br/>bad reload keeps the old policy"]
      adminr["admin router — optional server.admin_port split<br/>/__edgeguard/health · /ready · /metrics"]
      cspr["/__edgeguard/csp-report — public sink, 64 KiB cap"]
      sup["supervisor — only with --wrap<br/>spawns the app on APP_PORT, restarts with backoff"]
    end

    upstream["upstream — wrapped child :APP_PORT or UPSTREAM URL<br/>per-path overrides via [[upstreams]]"]
    redis[("Redis — GCRA Lua script<br/>only when ratelimit.store = redis")]
    cp["control plane — private ee/ workspace (edgeguard-cp)<br/>policy pull (ETag) · usage report · quota state · CSP forward"]
    prom["Prometheus / Grafana — monitoring/"]

    client --> listener --> pipeline --> llmov -->|"forward, bounded by upstream_timeout"| upstream
    upstream --> respp --> client
    rt -.->|"per-request snapshot"| pipeline
    pipeline <-->|"distributed limiter"| redis
    bin <-.->|"managed mode only (cp.rs loops)"| cp
    prom -.->|"scrape"| adminr
    sup --- upstream
```

Two sibling crates cover surfaces the binary can't reach: **[`worker/`](worker/README.md)**
(Rust→WASM Cloudflare Worker — response hardening + Basic/API-key edge auth only; no rate
limit, WAF, DLP, or TLS) and **`edgeguard-ner/`** (optional ONNX NER detector family for
edge DLP, compiled in only with `--features ner`).

### Request / response pipeline

**Request:** client-IP resolution (the client a trusted balancer's PROXY protocol header names,
with `server.proxy_protocol`; `X-Forwarded-For` only when `server.trust_forwarded_for = true`,
disabled by default so clients cannot spoof their IP, and then only from `server.trusted_forwarders`:
the entry the trusted proxy appended, `server.forwarded_hops` from the right) → IP access control (`[access]`, allow-all by default) → header-size limit →
pooled-quota hard-stop (managed mode only, when `control_plane.enforce_quota` is on —
`429` + `Retry-After`) → rate-limit (per-IP / per-route) → CORS preflight
(answered before auth, when `[cors]` is on) → auth → per-key
rate-limit → method allowlist → WebSocket/`Upgrade` tunnel (when
`websocket_passthrough` is on) → body-size limit → WAF input inspection (off by default) →
**edge DLP inbound scan** (gateway L3, `[llm.dlp]`, off by default — scans the prompt body and,
per `mode`, `report`s / `block`s `403` / `redact`s it before it leaves) → LLM token metering →
forward to upstream (bounded by `validation.upstream_timeout`, default 30s — a stalled
upstream returns `504` instead of pinning the request).
**Response:** **edge DLP outbound scan** (when `scan_response` is on — a buffered completion is
`report`ed / `block`ed (`403`, body withheld) / `redact`-rewritten; a streamed
`text/event-stream` body is redacted frame-by-frame with a cross-frame carry buffer, and `block`
falls back to buffering the whole stream so it can still fail closed) → security-header injection
(CSP/CSP-Report-Only) → strip leaky headers → cookie hardening → `X-Request-Id` stamped on every
response → CORS response headers (when `[cors]` is on) →
optional gzip (when `compress_responses` is on, never for SSE).

See [Edge DLP](#edge-dlp-pii--secret-redaction) for the detector families and the detect →
merge → enforce call flow.

Built on `axum` + `hyper` (server), `hyper-util` (upstream client), `governor` + `redis` (rate
limit), `argon2` + `jsonwebtoken` (auth), `rustls` + `instant-acme` (TLS/ACME), `arc-swap`
+ `notify` (hot-reload), `regex` (WAF + DLP signatures), `aho-corasick` (DLP gazetteer), `tracing`
(logs); plus `tract-onnx` + `tokenizers` for the optional `ner` feature (build-time opt-in only).

### Event / call flow

One proxied request end to end, as `proxy.rs` implements it. Every stage reads the
same pinned `Runtime` snapshot, so a hot-reload mid-request can't mix policies. The
LLM stages only engage when the JSON body carries a top-level `"model"` field (and
`[llm]` / keyvault / budgets are configured) — everything else is plain front-proxy
traffic through the same pipeline:

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant EG as edgeguard :PORT
    participant RT as Runtime (arc-swap)
    participant U as Upstream (APP_PORT / UPSTREAM)

    C->>EG: request
    EG->>RT: load_full() — pin one policy snapshot
    EG->>EG: client IP (trust_forwarded_for) + resolve X-Request-Id
    EG->>EG: IP access (403) → header cap (431) → managed-quota stop (429) → per-IP/route rate limit (429)
    alt OPTIONS preflight, [cors] on
        EG-->>C: preflight response (answered before auth)
    else
        EG->>EG: auth basic/apikey/JWT (401) → per-key rate limit → method allowlist (405)
        EG->>EG: buffer body (413) → WAF report/block (403) → DLP inbound report/block (403)/redact
        opt body has top-level "model" (LLM traffic)
            EG->>EG: keyvault virtual→provider key + model allowlist (401/403/502)
            EG->>EG: unpriced-model policy (402) → budget reserve (402 cost / 429 tokens)
        end
        EG->>U: forward — strip hop-by-hop, add X-Forwarded-For/Proto + X-Request-Id, inject provider key
        Note over EG,U: bounded by validation.upstream_timeout (default 30s) — stall → 504
        U-->>EG: response (buffered, or SSE passthrough frame-by-frame)
        EG->>EG: LLM usage metering (upstream usage object) + budget commit
        EG->>EG: DLP outbound → security headers → strip leaky → harden cookies
        EG-->>C: stamp X-Request-Id → CORS headers → gzip (never SSE)
    end
```

Internal endpoints (dedicated routes, exempt from auth/limits — restrict access to
`/__edgeguard/*` at the network layer, or move them to a private listener with
`server.admin_port`; see [Public/private split](#publicprivate-split)). The `/__edgeguard/*`
namespace is reserved — it is never forwarded upstream:

| Endpoint | Purpose |
|---|---|
| `/__edgeguard/health` | **liveness** — is EdgeGuard up (always `200`) |
| `/__edgeguard/ready` | **readiness** — `200` only when the upstream accepts a connection, else `503` |
| `/__edgeguard/metrics` | Prometheus metrics (text exposition v0.0.4) |
| `/__edgeguard/csp-report` | CSP violation report sink (`POST`, logs + counts, returns `204`) |

The full API reference — these endpoints with examples, the headers the proxy adds in each
direction, every status code EdgeGuard itself can generate (with its access-log `outcome`
label), the metric/label catalogue, and the managed-mode wire calls — is
[docs/API.md](docs/API.md).

For a turnkey way to validate and visualize the `edgeguard_*` metrics, the
[`monitoring/`](monitoring/) directory ships a self-contained **Prometheus + Grafana** stack
(Podman/Docker Compose) plus a reusable **reference Grafana dashboard** you can import into your
own Grafana — `podman compose -f monitoring/compose.yaml up -d`, then open
http://localhost:3000. See [`monitoring/README.md`](monitoring/README.md). It also ships reusable
**Prometheus alert rules** ([`monitoring/prometheus/alerts.yml`](monitoring/prometheus/alerts.yml):
upstream-5xx ratio, p95 latency, auth-failure / WAF / rate-limit spikes, limiter-store errors) you
can drop into your own Prometheus.

## Platform support

**Unix (Linux/macOS) is the supported production path.** The co-process supervisor uses
POSIX process groups and signals (`setsid`, then `SIGTERM`/`SIGKILL` to the child's group)
to cleanly start, restart, and shut down the wrapped app together with any grandchildren.

**Windows is best-effort.** With no POSIX process groups or signals, the supervisor falls
back to a `cmd /C` launch with a plain child kill on shutdown (`kill_on_drop`); grandchild
processes the wrapped command spawns may not be reaped. The proxy itself — auth,
rate-limiting, validation, header hardening — works fine on Windows; only the `--wrap`
supervisor is degraded. On Windows, prefer **front-proxy mode** (point `UPSTREAM` at a
separately managed app) over `--wrap`.

## TLS & ACME

Set `tls.enabled = true` and point `tls.cert_path` / `tls.key_path` at a PEM certificate
chain and private key to serve HTTPS directly (rustls; HTTP/1.1 via ALPN).

There are three ways to get the certificate that goes there — pick by where the app runs:

| | `[tls] self_signed` | `[tls.acme]` | your own `cert_path`/`key_path` |
|---|---|---|---|
| Needs a public domain | no | **yes** | no |
| Needs inbound `:80` | no | **yes** | no |
| Publicly trusted | no — browsers warn | yes | depends on the issuer |
| Right for | localhost, private network, staging | a public site | corporate/internal CA |

### Self-signed, out of the box

`tls.self_signed = true` makes EdgeGuard write its own certificate to `cert_path`/`key_path`
when none is there yet, so turning TLS on no longer requires obtaining a certificate first:

```toml
[server]
port = 8443

[tls]
enabled     = true
cert_path   = "./tls/cert.pem"
key_path    = "./tls/key.pem"
self_signed = true
self_signed_hosts = ["localhost", "127.0.0.1"]   # SANs; empty = the loopback defaults
```

Or produce the files up front — in a Dockerfile stage, a compose init step, or by hand:

```bash
edgeguard cert --host app.internal --days 90 --cert-out ./tls/cert.pem --key-out ./tls/key.pem
```

The key is written `0600`; generation is skipped once a certificate exists, so restarts keep
serving the same one. Once two-thirds of its lifetime has passed, the running proxy regenerates
it — signed with the **same key**, so anything that trusted it by public key keeps working — and
serves the new one without a restart (`self_signed_renew`, on by default). **Be clear about what this buys.** It encrypts the connection — which is
what makes HSTS, `Secure` cookies and the hardening headers mean anything at all — but it
proves no identity, so browsers show an interstitial and strict clients refuse it outright
(`curl --cacert ./tls/cert.pem …` to trust it explicitly). `edgeguard doctor` says so out loud.
For a public domain, use `[tls.acme]`.

### HTTP → HTTPS redirect

Terminating TLS only protects traffic that *reaches* the TLS port, and a browser handed a bare
hostname tries `:80` first — so without a plaintext listener the first request of every visit is
either unencrypted or a connection error. `tls.redirect_port` runs a second, tiny listener that
upgrades it:

```toml
[server]
port = 443

[tls]
enabled         = true
redirect_port   = 80                      # 0 (default) = off; also settable via REDIRECT_PORT
redirect_status = 308                     # preserves method + body; 301 for the older convention
redirect_hosts  = ["app.example.com"]     # empty = reflect any syntactically valid Host
```

`308` rather than `301` is the default so a `POST` arriving on the plaintext port is replayed
over TLS instead of being silently downgraded to a `GET`.

The `Host` header is attacker-controlled, and a redirect listener that reflects it unchecked is
an open redirect wearing your domain's name. So a malformed host (spaces, CR/LF, userinfo, an
over-long name) always gets a `400` rather than a `Location`, and setting `redirect_hosts` pins
redirects to the names you actually serve. `/.well-known/acme-challenge/` is answered `404`, never
redirected, so ACME validation is not broken by it; ports below 1024 need privilege or
`CAP_NET_BIND_SERVICE`.

To get certificates automatically, enable `[tls.acme]` with your `domains`, contact `email`,
and `accept_tos = true`. EdgeGuard runs the ACME **HTTP-01** challenge (it binds **port 80**
for the validation, so that must be reachable from the internet), writes the issued chain and
key to `tls.cert_path` / `tls.key_path`, and serves them.

The running proxy **renews** the certificate once two-thirds of its lifetime has passed (day 60 of
90) and serves the renewed one to new connections — no restart, no dropped connections. With
`tls.redirect_port = 80` the redirect listener answers the renewal's HTTP-01 challenge itself, so
nothing else has to free the port. A failed renewal keeps serving the current certificate and
retries (5 minutes, doubling to 12 hours), leaving a month of attempts before anything expires.
If the CA publishes renewal windows (ACME Renewal Information, RFC 9773; Let's Encrypt does), the
proxy also asks it, so a CA that needs certificates replaced early, after an incident, gets them
replaced early. Its window can only bring renewal forward, never push it past two-thirds
(`tls.acme.ari`, on by default).

**DNS-01 and wildcards.** With `tls.acme.challenge = "dns-01"` the order proves control by
publishing a `_acme-challenge` TXT record instead of answering on port 80, which is the only way to
get a wildcard (`*.example.com`) and works for hosts the CA cannot reach. Records are published
through `[tls.acme.dns]` (**Cloudflare**: a zone id and an API token scoped to `Zone.DNS:Edit` on
that zone, read from `$CLOUDFLARE_API_TOKEN` and never from the config file; **Route 53**: a hosted
zone ID and AWS credentials from the `AWS_*` keys, an EKS service account's role (IRSA), or EKS
Pod Identity and ECS task roles, allowed `route53:ChangeResourceRecordSets` and
`route53:ListResourceRecordSets` on the zone and `route53:GetChange`), and removed after the
order whatever its outcome. `propagation_secs` (default 30) is the wait before the CA looks; with
Route 53 it comes after Route 53 reports the record `INSYNC`.
Renewal uses the same challenge. `edgeguard doctor` reports a wildcard over HTTP-01, a missing
provider or zone, and an unset token variable before any order is sent.

**Behind an egress proxy.** ACME requests go out like everything else the edge calls: through
`tls.acme.proxy`, the `[outbound]` default, or `HTTPS_PROXY`, as a `CONNECT` tunnel. The directory
is verified against the operating system's trust store, so a private ACME CA whose root is
installed on the host works as before. `tls.acme.ca_path` trusts only one bundle instead.

> ⚠️ ACME requires a real public domain and inbound port 80, so it can't be exercised by the
> default in-process test suite. Issuance and renewal are proven against **Pebble**, a real test
> CA, in CI on every change — `bash scripts/acme-pebble-test.sh` runs the same check locally. The default directory
> is **Let's Encrypt staging** (`tls.acme.directory_url`) so a first run can't burn the strict
> production rate limits — switch to production explicitly once it works against staging.

### Certificate rotation

Whatever produces the certificate, the listener serves it from a live store rather than a copy
taken at boot:

- **Replaced on disk → served.** `tls.watch` (on by default) reloads `cert_path`/`key_path` when
  they change — cert-manager, Vault Agent, certbot, or a mounted Kubernetes secret, whose `..data`
  symlink flip is followed. New handshakes get the new certificate; established connections are
  untouched. A pair that does not load (a certificate whose key is not there yet, or does not
  match) is refused and the current one keeps serving.
- **Renewed in-process.** ACME and self-signed certificates are renewed at two-thirds of their
  lifetime, as above. A file you provide is never overwritten by renewal.
- **Visible.** `GET /__edgeguard/tls` (on the admin port in split mode) reports the source, serial,
  validity, days left, the CA's suggested renewal point when it gives one (`ari_renew_at`), and the
  last renewal attempt with its error. `/__edgeguard/metrics` carries
  `edgeguard_tls_cert_not_after_seconds`, `…_reloads_total` and `…_renewals_total`, and
  `monitoring/` ships expiry alerts and dashboard panels for them. `edgeguard doctor` reports the
  days left on the certificate at `cert_path`. The same series, endpoint and lint cover the client
  certificates the edge presents (`cert="client:<path>"`) and the CAs it checks client
  certificates against (`cert="client-ca:<name>"`), with `edgeguard_tls_crl_next_update_seconds`
  for CRL staleness.

#### Several certificates on one listener (SNI)

Serve more than one certificate from the same port, chosen by the hostname the client asks for:

```toml
[[tls.certs]]
cert_path = "/etc/eggrd/api.crt"
key_path  = "/etc/eggrd/api.key"
hosts     = ["api.example.com"]

[[tls.certs]]
cert_path = "/etc/eggrd/wildcard.crt"
key_path  = "/etc/eggrd/wildcard.key"
hosts     = ["*.example.org", "example.org"]
```

An exact name wins over a wildcard; `*.example.org` covers one label (`a.example.org`, not the apex
or `a.b.example.org`). Any other name — and a client that sends none — gets the `[tls]` pair, which
can still be self-signed or ACME. Each extra pair is watched, reloaded and swapped on its own, warned
about as it nears expiry, and reported in `GET /__edgeguard/tls` (`sni`) and in the expiry metrics
with a `cert="<first host>"` label. Nothing here renews the extra pairs: provide them from
cert-manager, certbot or similar. `edgeguard doctor` checks their `hosts` and expiry.

For several replicas sharing one certificate, let **one** process renew (or an external tool) and
point the rest at the same files with `acme.renew = false` / `self_signed_renew = false`: they
pick up the renewed pair through the watcher. In managed mode the control plane's issuance lease
already stops replicas from spending the CA's shared rate limit between them.

For a managed-TLS platform (most PaaS) you typically leave TLS off and let the platform
terminate it; TLS termination here is for the VPS / front-proxy path.

### Client certificates (mutual TLS)

`[tls.client_auth]` makes clients prove who they are with a certificate from your CA, at the
handshake:

```toml
[tls.client_auth]
mode = "required"                       # or "optional"
ca_path = "/etc/eggrd/client-ca.pem"
crl_paths = ["/etc/eggrd/client-ca.crl"]
forward_client_cert = "xfcc"            # tell the app which certificate it was

[auth]
mode = "mtls"                           # the certificate is the credential
[auth.mtls]
allowed = ["spiffe://prod.example/ns/web/*"]
```

A client without an acceptable certificate never reaches the app, and the refusal is counted in
`edgeguard_tls_handshake_failures_total{reason="client_cert"}`. With `auth.mode = "mtls"` the
certificate's first allowed name — a SPIFFE ID, DNS or email name, or CN — is the principal that
per-key rate limits and budgets key on. A CRL or CA bundle replaced on disk applies to the next
connection without a restart, and TLS session resumption is off while this is on, so a revoked
certificate cannot ride an old session back in. The app never sees an `X-Forwarded-Client-Cert`
the client wrote. Combined with `[upstream_tls]`, both hops can be mutually authenticated. This
needs EdgeGuard to terminate TLS itself: behind a load balancer that terminates TLS, the
certificate never arrives. Use one that passes TCP through, or, if the balancer does the mTLS
itself and forwards the certificate in a header, read it from there:

```toml
[trusted_client_cert_header]
name = "X-Amzn-Mtls-Clientcert"         # what an ALB in mTLS verify mode writes
format = "pem"                          # pem | der | xfcc (Envoy, Istio)
trusted_proxies = ["10.0.0.0/20"]       # the balancer's addresses; anyone else's header is dropped
```

The forwarded certificate is then the request's client certificate for `auth.mode = "mtls"`,
`forward_client_cert`, the access log and the metrics. It is trusted only from `trusted_proxies`,
matched against the connection's own peer and never `X-Forwarded-For`, and the header itself never
reaches the app. `ca_path` re-verifies it for a balancer that forwards without checking. See
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#client-certificates--where-they-can-be-verified) for which
balancer writes what. On a shared edge network, where the address alone proves nothing, trust the
balancer by its own TLS client certificate instead: `trusted_proxy_names =
["spiffe://prod.example/ns/ingress/*"]`, with `[tls.client_auth]` on.

## WAF-lite (input rules)

EdgeGuard can screen requests for common attack signatures before they reach your app. It is
**off by default** and built to roll out safely. Configure it in `[waf]`:

```toml
[waf]
mode = "off"            # "off" (default) | "report" | "block"
sqli = true             # built-in SQL-injection heuristics
xss = true              # built-in cross-site-scripting heuristics
path_traversal = true   # built-in path-traversal heuristics
inspect_path = true     # screen the URL path + query (matched raw AND percent-decoded)
inspect_headers = false # screen header values (noisy — opt in)
inspect_body = false    # screen the (size-capped) request body (opt in)

# Operator-defined deny patterns, evaluated alongside the built-ins:
# [[waf.rules]]
# id = "block-wp-probes"
# pattern = "(?i)/wp-(admin|login)"
# target = "path"       # "path" | "headers" | "body" | "all"
```

- **Modes / report-first.** `report` evaluates every rule and **logs + counts** matches
  (`edgeguard_waf_hits_total`) but still forwards the request; `block` returns **`403
  Forbidden`** on a match (also counted under the `forbidden` request outcome). Start in
  `report`, watch the metric for false positives, then switch to `block`.
- **Heuristics, honestly.** The built-in rules are signature heuristics, not a full WAF — they
  will miss novel payloads and occasionally false-positive on benign input. That is exactly why
  they default off and ship a report-first workflow; tune them per category (`sqli` / `xss` /
  `path_traversal`) or lean on your own `[[waf.rules]]`.
- **Custom patterns are ReDoS-safe.** Patterns use the `regex` crate's RE2 syntax, which
  matches in linear time and rejects backreferences/lookaround, so an operator pattern can't
  cause catastrophic backtracking. A pattern that fails to compile (or an unknown `target`) is
  rejected at startup, and on a bad **hot-reload** the previous policy is kept — just like any
  other config error.
- **Scope.** Only locations whose `inspect_*` flag is on are examined; `inspect_headers` and
  `inspect_body` default off because header/body bytes (cookies, tokens, opaque blobs) are
  noisy. The path is matched both raw and percent-decoded, so `%2e%2e%2f` is caught as `../`.
- **Where it runs.** After auth and the size/method checks, just before the request is
  forwarded — so the internal `/__edgeguard/*` endpoints are never inspected.

## A workload's identity as the credential

A CI job, or an agent's step, that asks a model through eggrd need not hold a key of any kind. With
`auth.mode = "jwt"` against its CI system's issuer, the job presents the short-lived OIDC token its
run was given, and the `[[llm.keys]]` entry its verified claims match has its provider key
injected. The token never reaches the provider, and a `claim:run_id` budget caps what each run
may spend:

```toml
[auth]
mode = "jwt"

[auth.jwt]
algorithm = "RS256"
jwks_url = "https://dagron.example.com/.well-known/jwks"   # the CI system's issuer
issuer = "https://dagron.example.com"
audience = "eggrd"                                          # what the job asks its token for

[[llm.keys]]
claims = { trust = ["trusted", "agent"], repository = ["acme/*"] }
provider_key = "sk-real-..."
allowed_models = ["gpt-4o-mini"]
label = "ci-runs"

[[llm.budgets]]
name = "per-run"
scope = "claim:run_id"
unit = "tokens"
limit = 200000
window = "24h"
```

A hijacked job can spend its run's budget, for as long as its token lasts, and cannot take the
provider key. dagron's runs get such tokens from an `identity: { oidc: { audience: eggrd } }`;
GitHub Actions' from `permissions: id-token: write` (its `repository` claim is `owner/name` too).

## Edge DLP (PII / secret redaction)

Edge DLP is the **LLM-traffic guardrail**: it scans the prompt going **to** the model and the
completion coming **back**, and detects/redacts PII and secrets inline on the proxy hot path — the
fast, local, single-binary answer to "don't let card numbers / API keys / customer names leave the
VPC" without a Python + spaCy (Presidio) sidecar. It is **off by default** and configured in
`[llm.dlp]` (it rides the `[llm]` proxy):

```toml
[llm.dlp]
mode = "off"                  # "off" (default) | "report" | "block" | "redact"
redact_style = "full"         # "full" → [REDACTED:<cat>] | "mask" → keep last 4 | "hash" → stable token
scan_request = true           # scan the inbound prompt
scan_response = true          # scan the (buffered) completion, and stream frames
stream_redact = false         # also rewrite *streamed* SSE frames in redact mode (deterministic spans)

# Deterministic detectors (regex + dictionary + entropy) — the always-on, microsecond fast path:
detect_email = true
detect_credit_card = true
luhn_validate_credit_card = true   # require the Luhn checksum (cuts false positives)
detect_secrets = true              # AWS keys, provider sk-/pk- keys, PRIVATE KEY blocks
detect_ssn = true                  # US SSN (NNN-NN-NNNN)
detect_phone = false               # opt-in (false-positives on ordinary numeric runs)
detect_iban = false                # opt-in
national_ids = ["my_mykad", "sg_nric", "id_nik"]   # Malaysia, Singapore, Indonesia ID numbers (opt-in)
detect_high_entropy = false        # catch-all entropy sweep (opt-in)
gazetteer_terms = ["Project Apollo", "Acme Corp"]   # dictionary deny-list (Aho-Corasick, case-insensitive)
# custom_patterns = ["INTERNAL-\\d{4}"]             # extra ReDoS-safe regexes → `custom` category

# Optional ML NER family — requires a build with `--features ner` (see below):
# [llm.dlp.ner]
# enabled = false
# model_path = "/models/ner.onnx"
# tokenizer_path = "/models/tokenizer.json"
# labels = ["O", "B-PER", "I-PER", "B-LOC", "I-LOC", "B-ORG", "I-ORG"]
# threshold = 0.5
# max_seq_len = 256        # window size; longer text is read in overlapping windows
# max_windows = 8          # past it, the last windows are read (counted as truncated)
# timeout_ms = 1000        # off the request threads, at most max_concurrent at once
# on_unavailable = "skip"  # or "block": fail closed when the model does not finish
```

- **Three deterministic families, fastest-first.** Linear-time `regex` **signatures** (emails, cards,
  AWS/provider keys, private-key blocks, SSN, phone, IBAN; cards gated by a **Luhn** checksum), a
  many-term **gazetteer** (Aho-Corasick over your deny-list), and an **entropy** catch-all. All are
  ReDoS-safe (RE2, no backtracking) and run in microseconds, so they enforce on every request and on
  every streamed frame.
- **Report-first ladder, like the WAF.** `report` counts findings
  (`edgeguard_llm_dlp_findings_total{category=…}`) and passes through; `block` returns **`403`**
  inbound / withholds the response (`edgeguard_llm_dlp_blocked_total`); `redact` rewrites each span.
- **Redaction styles.** `full` removes the span (`[REDACTED:email]`); `mask` keeps the last four
  characters (`***********1111`); `hash` emits a **process-keyed**, non-reversible token over the
  canonicalized value (formatting like `123-45-6789` vs `123 45 6789` collapses to one token) so the
  same value redacts identically for the life of the process — correlatable without exposing it, and
  the SipHash key never leaves the box, so the token can't be brute-forced back to low-entropy PII.
- **Streaming.** Streamed completions are scanned as raw bytes with a 256-byte carry buffer, so a
  value cut by a network read is still caught. **Known limitation (0.8.0): a value split across two
  token deltas is not.** Each piece sits in its own `data: {…}` frame, and the scan does not join
  the deltas. Models stream a few characters per delta, so do not rely on DLP for a streamed
  answer in any mode (`report`, `redact`, `block`, or `reversible`, whose placeholders then reach
  the client unrestored). Where it matters, refuse or avoid `"stream": true`. With `stream_redact = true` (redact mode), the
  stream is also **rewritten** — deterministic spans only; the ML NER family never runs on the stream.
  In `block` mode a `text/event-stream` response can't fail closed frame-by-frame (a stream can't be
  un-sent), so it is **buffered and judged whole** like any other response — block trades streaming for
  the fail-closed guarantee, while `report`/`redact` keep streaming.
- **Bad config fails closed at startup / hot-reload.** A bad custom regex, an unknown `mode` /
  `redact_style`, or `[llm.dlp.ner].enabled` on a binary built without `--features ner` is rejected;
  on a bad hot-reload the previous policy is kept.

### Architecture & call flow

DLP is **gateway L3** — it runs on the proxy hot path inside `proxy.rs`, at two points in the
[request/response pipeline](#architecture):

- **Inbound** — after WAF input inspection and before the request is forwarded upstream. Gated by
  `scan_request`. The matched `mode` decides whether the prompt is reported, blocked (`403`, nothing
  leaves), or redacted before it reaches the model.
- **Outbound** — on the model's completion, gated by `scan_response`. A **buffered** body is scanned
  whole; a **streamed** `text/event-stream` body is scanned frame-by-frame as it flows (with `block`
  falling back to buffering so it can still fail closed).

The engine itself (`DlpEngine` in `src/dlp.rs`) is pure — no I/O on the deterministic path — so the
same `scan` / `redact` calls serve both directions. The proxy uses two entry points:
**`scan_buffered`** (buffered bodies; the deterministic families inline, then ML NER when built, on
the blocking pool within `timeout_ms`) and **`scan_stream`** (streaming; deterministic families
only — NER never runs on partial mid-token frames). Both return findings
**sorted by offset with overlaps merged** by `merge_findings`, which keeps the higher-confidence
finding's `category` and `score` as a unit. The optional NER family lives in the sibling
`edgeguard-ner` crate and is composed in behind `#[cfg(feature = "ner")]`.

**Buffered call flow** (inbound prompt, or buffered completion):

```mermaid
sequenceDiagram
    autonumber
    participant Proxy as Proxy hot path (proxy.rs)
    participant Engine as DlpEngine (dlp.rs)
    participant Det as Detector families
    participant NER as NerEngine (edgeguard-ner)

    Proxy->>Engine: scan_buffered(text)
    Engine->>Det: regex signatures · Luhn · Aho-Corasick gazetteer · entropy
    Det-->>Engine: raw findings (+ per-finding score)
    opt built with --features ner
        Engine->>Engine: JSON body → its string values, joined
        Engine->>NER: try_scan(text) on the blocking pool, windowed, within timeout_ms
        NER-->>Engine: person / address / org spans, mapped back to body offsets
    end
    Engine->>Engine: merge_findings() — sort, overlap-merge, strongest category+score
    Engine-->>Proxy: BufferedScan { findings, ner, ner_unavailable_blocks }
    alt NER did not finish and on_unavailable = "block" (whatever mode is)
        Proxy->>Proxy: 403 — drop prompt / withhold response, record_dlp_blocked()
    else mode = block
        Proxy->>Proxy: 403 — drop prompt / withhold response, record_dlp_blocked()
    else mode = redact
        Proxy->>Engine: redact(text, findings) → render_redaction() per span
        Engine-->>Proxy: rewritten body (full / mask / process-keyed hash)
    else mode = report
        Proxy->>Proxy: log + record_dlp_finding(category), forward unchanged
    end
```

**Streaming call flow** (outbound SSE, `redact` mode with `stream_redact = true`). `CountingBody::poll_frame`
drives a `DlpStreamScanner` per frame; a boundary tail is held in a 256-byte carry so a span cut
by a read boundary is rewritten whole (not one split across token deltas: see the limitation above), and `flush` empties that carry before trailers / end-of-stream:

```mermaid
sequenceDiagram
    autonumber
    participant Client
    participant Body as CountingBody::poll_frame
    participant Scan as DlpStreamScanner
    participant Engine as DlpEngine::scan_stream

    loop each SSE data frame
        Note right of Scan: report-only mode calls record_only(bytes) — counts, no rewrite
        Body->>Scan: redact_frame(bytes)
        Scan->>Engine: scan_stream(carry + frame) — deterministic only, no NER
        Engine-->>Scan: Vec<Finding>
        Scan->>Scan: rewrite spans, hold boundary tail in carry
        Scan-->>Body: emit redacted bytes
        Body-->>Client: forward frame
    end
    Body->>Scan: flush() — before any trailers / at end-of-stream
    Scan-->>Body: final redacted tail
    Body-->>Client: forward tail, then trailers
```

**Metrics** (Prometheus, via `/__edgeguard/metrics`): every finding increments
`edgeguard_llm_dlp_findings_total{category="…"}` (bounded label set) and every `block` decision
increments `edgeguard_llm_dlp_blocked_total`.

### Optional ML NER (`--features ner`)

The deterministic path can't catch free-form **names, addresses, and organizations**. Build with the
`ner` feature to add a small **ONNX token-classification (BIO) NER model** (DeBERTa / BERT / XLM-R
NER class; span-based GLiNER exports are not supported) run through the **pure-Rust
[`tract`](https://github.com/sonos/tract)** engine — **no `libonnxruntime`, no Python, no C++**, so the air-gap / static story holds:

```bash
cargo build -p eggrd --release --features ner
```

The model + `tokenizer.json` are loaded from the paths in `[llm.dlp.ner]`; spans below `threshold`
are dropped, and the NER engine **degrades to the deterministic path** on any model fault (it never
fails a request, unless `on_unavailable = "block"` asks it to). A JSON body is read as its string
values, so the model reads the messages rather than keys and punctuation; text longer than
`max_seq_len` tokens is read in overlapping windows, up to `max_windows`. The model runs on the
blocking pool, at most `max_concurrent` at once and within `timeout_ms`, never on a request
thread; `edgeguard_llm_dlp_ner_*` metrics count its runs, time, windows and truncated scans. The default build pulls **none** of the ONNX dependency graph — `--features ner`
is the only way to opt into it, so the standard `cargo install eggrd` and the distroless image stay
byte-for-byte the lean proxy. The NER layer lives in the sibling `edgeguard-ner` crate.

> **Compliance tier (paid).** The OSS data plane above does detection + report/block/redact. The
> paid `ee/` control plane is where a tamper-evident **redaction audit ledger** (entity, category,
> detector, confidence, action, timestamp), **GDPR/HIPAA rule packs**, and an **EU AI Act Art. 12**
> compliance export land — wired to the already-reserved `llm-dlp` / `audit-export` Enterprise
> feature flags (`ee/src/features.rs`). Detection stays OSS/in-path; only the ledger + export are
> license-gated, preserving the "OSS data plane, paid control plane" boundary.

## CORS

A drop-in front door is often deployed in front of an app whose browser frontend lives on a
**different origin** — a separate static host, a preview deployment, `http://localhost:5173`
during development. Browsers block those cross-origin `fetch`/`XHR` calls unless the server answers
with the right `Access-Control-*` headers. EdgeGuard adds a small, explicit CORS policy
(`[cors]`, **off by default** — opening cross-origin access is a deliberate choice):

```toml
[cors]
enabled = true
allow_origins = ["https://app.example.com", "http://localhost:5173"]  # or ["*"] for any
allow_methods = []          # [] = GET/POST/PUT/PATCH/DELETE/OPTIONS/HEAD
allow_headers = []          # [] = reflect the browser's Access-Control-Request-Headers
expose_headers = []         # response headers the page may read
allow_credentials = false   # send Access-Control-Allow-Credentials; requires explicit origins
max_age = "600s"            # how long the browser may cache the preflight ("0" omits it)
```

- **Preflight, before auth.** A browser preflight (`OPTIONS` + `Origin` +
  `Access-Control-Request-Method`) is answered by EdgeGuard directly with `204` + the allow
  headers. This runs *before* the auth gate, because a preflight carries no credentials — gating
  it would make every cross-origin call fail. A plain `OPTIONS` (no preflight headers) falls
  through to normal handling.
- **Decoration.** Actual responses get `Access-Control-Allow-Origin` (echoing the request `Origin`
  with `Vary: Origin` for an explicit allow-list, or the cacheable `*` for a wildcard), plus the
  credentials / expose-headers directives.
- **Credentialed wildcard is rejected.** `allow_credentials = true` with `allow_origins = ["*"]` is
  refused at startup/reload — the Fetch spec forbids it and browsers ignore the combination, so
  EdgeGuard fails fast rather than emitting a policy that silently doesn't work (`edgeguard doctor`
  flags it too).

## IP access control

A coarse network gate by client IP, evaluated **before auth and rate limiting** (`[access]`,
allow-all by default). Both lists accept plain IPs and CIDR ranges (IPv4 and IPv6):

```toml
[access]
allow = ["10.0.0.0/8", "203.0.113.7"]   # only these may connect (empty = allow all)
deny  = ["198.51.100.0/24"]             # always rejected — wins over allow
```

`deny` takes precedence over `allow`; a non-empty `allow` is a whitelist (anything outside it gets
`403`). A denied client is dropped before consuming a limiter token or any auth work. It keys on
the **resolved** client IP — the same one rate limiting uses — so behind a trusted proxy set
`server.trust_forwarded_for = true` for this to see the real client rather than the proxy. A bad
CIDR fails at startup/reload.

### Behind an L4 load balancer (PROXY protocol)

A balancer that passes TCP through without keeping the client's address cannot add
`X-Forwarded-For`, so every connection seems to come from the balancer. Examples are an AWS NLB
with IP targets, HAProxy `mode tcp`, nginx `stream` and a GCP TCP proxy. Such a balancer can
instead send a PROXY protocol header at the start of the connection:

```toml
[server]
proxy_protocol = true                    # read a v1 or v2 header on the public and redirect listeners
proxy_protocol_trusted = ["10.0.0.0/20"] # the balancer's subnets; required, and a /0 is refused
```

The client it names is the address rate limits, `[access]`, the access log and the app's
`X-Forwarded-For` see. On a TLS listener it is read before the handshake.

The header is believed only from `proxy_protocol_trusted`. From any other peer, a connection that
starts with one is closed, since its client would be choosing its own address. One that does not is
served as it is, so in-cluster callers and probes keep working. The admin listener reads the
header as optional, so an NLB's HTTP health check of `/__edgeguard/ready` there, which starts with
a v2 `LOCAL` header, is answered.

`edgeguard_proxy_protocol_total{listener,result}` counts what each connection sent.
`EdgeGuardProxyProtocolRefused` fires when the balancer's own connections are being closed. See
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#the-clients-address-behind-a-load-balancer) for each
balancer's setting, and for NLB client IP preservation.

## Streaming

By default EdgeGuard reads a whole request before forwarding it and a whole response before
returning it, so it can cap sizes, inspect bodies and count bytes exactly. Large uploads and
downloads then sit in memory, and a client sees nothing until the upstream has finished. Three
switches change that, each off by default:

```toml
[validation]
stream_passthrough = true   # text/event-stream (SSE, LLM token streams), frame by frame
stream_responses = true     # every other response type
stream_requests = true      # uploads
```

A body only streams when nothing on that request needs all of it. The WAF reading bodies, edge DLP
and the LLM features (metering, key vault, budgets) keep their bodies buffered, so turning
streaming on never silently weakens a check. `docs/CONFIG.md` has the full table of what streams
and what buffers.

The size caps still hold on a stream, enforced as the bytes flow. Because the status line has
already been sent, going over a cap looks different:

* **Upload over `max_body`.** A declared `Content-Length` over the cap is refused with `413`
  before anything is sent. A body that grows past it is cut and the client gets `413`, but the
  upstream has already seen the start of it.
* **Response over `max_response_body`.** The connection is cut and the client sees a short body.
  The upstream's `Content-Length` is kept, so a client can tell it was cut.

To stream uploads on routes where the WAF or DLP reads the body, list those routes under
`[[validation.stream_inspect]]`. The first `window` bytes are inspected before anything is
forwarded, and every later chunk is scanned as it passes. This is weaker than inspecting the whole
body, and `docs/CONFIG.md` says exactly how.

## WebSocket passthrough

By default EdgeGuard strips the hop-by-hop `Upgrade`/`Connection` headers (per RFC 7230), so a
WebSocket handshake forwarded through it would fail — fine for the request/response apps that are
the common case, but a blocker for chat, live dashboards, or dev HMR. Turn on
`validation.websocket_passthrough` to tunnel them:

```toml
[validation]
websocket_passthrough = true
```

An upgrade request (`Connection: upgrade` + `Upgrade:`) is still **authenticated and
rate-limited**, then forwarded to the upstream intact; on the upstream's `101 Switching Protocols`,
EdgeGuard splices the client and upstream connections into a raw bidirectional byte tunnel for the
life of the socket. Response hardening and WAF body inspection don't apply to a tunneled connection
(there's no buffered response to rewrite). A non-`101` upstream reply is passed back unchanged, so a
rejected handshake surfaces normally.

## Request IDs

For every request EdgeGuard resolves an `X-Request-Id`: it reuses a well-formed inbound one (a
short, printable-ASCII token a CDN/LB already set — validated so a hostile client can't inject
control characters into the log) or mints a UUID v4. That id is **forwarded upstream**, **echoed on
the response** (including error responses), and added to the JSON access-log line — so a single id
ties together the client, EdgeGuard, and the app's own logs. Always on; no configuration.

## Per-path upstreams

EdgeGuard fronts one app by default, but the one split many setups want is "static frontend + an
`/api` backend". `[[upstreams]]` is a minimal static prefix map for exactly that:

```toml
[[upstreams]]
path = "/api/"
target = "http://api.internal:4000"
```

Longest matching prefix wins; anything unmatched goes to the default `server.upstream`/`app_port`.
A target (or `server.upstream`) may be `https://`: the upstream is reached over TLS and its
certificate verified against the public roots, or against your own CA with `[upstream_tls]
ca_path`, which can also present a client certificate for upstreams that require mutual TLS — so
traffic stays encrypted on the hop from EdgeGuard to the app, not only on the way in. See
[`[upstream_tls]`](docs/CONFIG.md#upstream_tls--tls-to-https-upstreams).

### Balancing and failover across upstreams

Give a prefix `targets` instead of `target`, and it has a pool. Use one to spread load over
several servers, or for on-prem servers with a cloud standby, say, without a load balancer in
between:

```toml
[[upstreams]]
path = "/"                               # everything: replaces server.upstream
name = "app"
targets = [{ url = "http://10.0.1.5:8080", weight = 2 }, "http://10.0.1.6:8080"]
balance = "round_robin"                  # default "priority": the first takes everything
backup = ["https://standby.example.com"] # only when no target in `targets` will
[upstreams.health_check]
path = "/healthz"                        # GET every 5s; out after 2 failures, back after 2 passes
```

- **Routing:** with `balance = "round_robin"`, requests take the targets in rotation in turn, as
  many turns each as its `weight`: the bigger server above takes two requests for each one the
  other takes. With `"priority"`, each request goes to the first target in rotation.
- **Backup:** `backup` targets take requests only when none of `targets` will.
- **Failover:** a request that cannot connect (refused, unreachable, past
  `validation.upstream_connect_timeout`, a failed TLS handshake) is sent to the next target, the
  backups last. That target is ejected for `eject_for` (30 s), so the requests after it don't try
  it.
- **Up but broken:** with `eject_after_5xx = 5`, a target that answers `5xx` five times in a row
  is ejected too. It is never the last target in rotation, since when every target is broken,
  rotation can't help.
- **Repeat offenders:** a target ejected again soon after coming back stays out twice as long,
  then three times, up to `eject_for_max` (5 minutes).
- **Least connections:** `balance = "least_conn"` sends each request to the target with the
  fewest requests in flight for its weight. It suits requests of very different cost, and
  WebSockets.
- **Hashing:** `balance = "hash"` with `hash_on = "header:x-tenant"` (or `"client_ip"`,
  `"path"`, `"cookie:<name>"`, `"query:<name>"`) sends the same key to the same target, on every
  edge. When a target leaves rotation, only its keys move.
- **Sticky sessions:** `sticky_cookie = "eg_upstream"` sets a cookie naming the target that
  answered, and keeps the client there while it is in rotation. `sticky_cookie_max_age` makes it
  outlast the browser session, and `sticky_cookie_strip` keeps it from the upstream.
- **Beyond a status:** `health_check.expect_body = '"status":"ok"'` (or `expect_body_regex`)
  fails a target whose health endpoint answers `200` while saying it is degraded.
  `health_check.method` and `headers` shape the request (`HEAD`, a `Host` the target routes by),
  and `health_check.port` (with `scheme`, and a target's own `check_host`) sends it to a separate
  management port or address.
  `health_check.type = "tcp"` only connects, for a target with no health endpoint.
- **Expected status:** `health_check.expect_status = "200,204"` says which answers pass
  (default `"200-399"`).
- **Health checks:** they take a target out before any request finds it gone, and bring it back.
- **Nothing in rotation:** requests try every target anyway, and `/__edgeguard/ready` fails for a
  `"/"` pool.
- **Reload:** what is known about each target survives a reload.
- **TLS:** each `https://` target takes its own `[[upstream_tls.targets]]` settings.
- **Visibility:** `edgeguard_upstream_in_rotation{route,upstream}` says which targets take requests,
  and `EdgeGuardUpstreamTargetOut` and `EdgeGuardUpstreamPoolDown` alert.
  `GET /__edgeguard/upstreams` shows each route's targets, and for each one out of rotation, why:
  its last health check, or the connection error that ejected it.

This is still **not** a gateway: no service discovery, and no
request rewriting (the path is forwarded unchanged). A request that reached a target and got an
answer, even a `5xx`, is never retried, because the app may have acted on it. Neither is one whose
body was streamed (`validation.stream_requests`). For more, keep EdgeGuard in front and put a real
gateway or mesh behind it. Without a `"/"` pool, the readiness probe still tracks the default
upstream.

## Response compression

`validation.compress_responses = true` gzip-compresses responses for clients that send
`Accept-Encoding: gzip`. It skips small and already-compressed responses (the standard predicate)
and **always** skips `text/event-stream`, so SSE streaming is never held back by the compressor.
It's a listener-level setting (applied when the server starts), so toggling it needs a restart
rather than a hot-reload.

## Distributed rate limiting

By default the limiter is in-process (`governor`), so each replica counts independently — three
instances behind a load balancer allow 3× the configured rate. For multi-replica deployments,
point the limiter at a shared store so all instances enforce **one global limit**:

```toml
[ratelimit]
enabled = true
rate = "60/min"
burst = 20
store = "redis"                     # "local" (default) | "redis" | "memory"
redis_url = "redis://10.0.0.5:6379" # or rediss:// for TLS; prefer EDGEGUARD_REDIS_URL
redis_prefix = "edgeguard"          # key namespace, so deployments can share one Redis
fail_open = false                   # store error -> 503 (closed). true -> allow (open).
```

The same `rate` / `burst`, `[[ratelimit.routes]]`, and `[ratelimit.per_key]` settings apply —
only the *storage* of the GCRA state changes. EdgeGuard runs the GCRA check-and-update
atomically as a Redis Lua script, so concurrent replicas can't race it. Replica clocks should be
roughly in sync (NTP).

- **`store = "local"`** (default): in-process `governor`. Fast, no dependency, per-replica.
- **`store = "redis"`**: shared across replicas via Redis (`redis://`, or TLS `rediss://`). The
  connection is established lazily and auto-reconnects.
- **`store = "memory"`**: the shared-store code path backed by an in-process map — equivalent to
  `local` for a single replica; mainly a reference/testing backend.
- **`fail_open`**: when the store is unreachable, fail **closed** (`503`, default — an outage
  can't silently disable limiting) or **open** (allow the request — availability over strict
  limiting).

### Why a shared store

A rate limit is only a real protection if it holds *in total*. The in-process limiter counts
per replica, so horizontal scaling silently multiplies your effective rate by the replica count —
scale a `"60/min"` policy to 10 pods and you've actually allowed `600/min`. That undermines the
exact things a limit is for:

- **Abuse / DoS throttling** — a brute-force or scraping cap that 10×'s under autoscale isn't a cap.
- **Protecting a fragile upstream** — keep total load on the origin under a known ceiling regardless
  of how many edges front it.
- **Staying inside an upstream API quota** — one global budget, not one-per-replica.

`store = "redis"` keeps the cap fixed no matter how many replicas run, by holding the GCRA state in
Redis and running the check-and-update atomically (Lua script). The cost is one shared dependency
and a Redis round-trip per limited request; `store = "local"` stays the right default for a single
instance.

### Run it

**Local — one Redis, one proxy:**

```sh
docker run --rm -d -p 6379:6379 redis:7-alpine
# edgeguard.toml has [ratelimit] store = "redis"
EDGEGUARD_REDIS_URL=redis://127.0.0.1:6379 edgeguard --config edgeguard.toml
```

**Multi-replica — three proxies share one Redis and enforce one global limit** (compose):

```yaml
services:
  redis:
    image: redis:7-alpine
  edge:
    image: mancube/eggrd:latest
    deploy: { replicas: 3 }          # three edges, one shared limit
    command: ["--config", "/etc/edgeguard.toml"]
    environment:
      EDGEGUARD_REDIS_URL: redis://redis:6379   # overrides ratelimit.redis_url
      UPSTREAM: http://app:3000
    volumes: ["./edgeguard.toml:/etc/edgeguard.toml:ro"]   # store = "redis"
  app:
    image: ghcr.io/example/app:latest
```

Drive more than `burst` requests through the load balancer: the **total** admitted across the three
replicas tracks the configured cap (~1×), versus ~3× with `store = "local"`. The [`loadtest/`](loadtest/README.md)
harness automates this comparison (`--scale edgeguard=3`).

> The Redis backend is exercised by `#[ignore]`d proof tests against a live server — the GCRA
> algorithm and the in-memory store are covered by the default suite. To run the live ones:
> `docker run -p 6379:6379 redis:7-alpine` then `cargo test --lib redis_ -- --ignored`. See
> [docs/ROADMAP.md](docs/ROADMAP.md), Phase 4.

## Public/private split

The internal `/__edgeguard/*` endpoints are normally served on the public port. To keep the ops
surface (health, readiness, **metrics**) off the public internet, give EdgeGuard a private admin
listener:

```toml
[server]
admin_port = 9090         # 0 (default) = keep internal endpoints on the public port
admin_addr = "127.0.0.1"  # loopback (same-host scraper); "0.0.0.0" for a private NIC
```

When `admin_port` is set, EdgeGuard binds a second, plain-HTTP listener serving
`/__edgeguard/health`, `/__edgeguard/ready`, and `/__edgeguard/metrics`. The public port then
serves only the proxy plus the browser-facing CSP report sink, and any other `/__edgeguard/*`
request to the public port returns `404` (never forwarded upstream). **Point your platform's
health check at the admin port** when you enable this, and keep the admin listener on a trusted
network (loopback, a private subnet, or a service-mesh interface) — it is plain HTTP, with no auth
unless `server.ops_token` is set (then its metrics, `/tls` and `/upstreams` want the bearer token
too, so give the scraper it; health and readiness stay open).

Where a second port is not an option, require a token instead: with `server.ops_token` (from
`EDGEGUARD_OPS_TOKEN`) set, `/__edgeguard/metrics`, `/tls` and `/upstreams` answer `401` without
`Authorization: Bearer <token>`, while health, readiness and the CSP sink stay open. With neither,
an edge that authenticates its callers says so at startup and in `doctor`, since its metrics name
them.

## Static & edge hosts

Static/edge hosts (Netlify, Cloudflare Pages, Vercel) can't run EdgeGuard's long-lived proxy, but
you can still get EdgeGuard's hardening there in one of two ways.

**1. Generate platform config.** `edgeguard generate` renders the `[headers]` policy into the
native config a static host understands — from the *same* source of truth (`security_headers`) the
live proxy uses, so the generated output can't drift from runtime behavior:

```bash
edgeguard generate --target _headers            # Netlify / Cloudflare Pages `_headers` file
edgeguard generate --target vercel              # vercel.json headers block
edgeguard generate --target vercel-middleware   # Vercel Edge Middleware (middleware.ts)
edgeguard generate --target netlify-edge        # Netlify Edge Function
edgeguard generate --target _headers --out ./public/_headers   # write to a file (else stdout)
```

A static `_headers` file (or header-only middleware) can only *add* response headers — it can't do
EdgeGuard's cookie hardening, leaky-header stripping, auth, or rate limiting. For those at the
edge, use the worker.

**2. Deploy the Cloudflare Worker.** [`worker/`](worker/README.md) is a Rust→WASM build of the
response-hardening **and** edge-auth subset (HTTP Basic / static API key). It authenticates the
request, forwards to your origin, and hardens the response — the same security-header set and
cookie hardening as the proxy. Build and deploy with `worker-build` + `wrangler`; configure the
origin, auth, and hardening via `wrangler.toml` vars / secrets. It has been **deployed** to a real Cloudflare account on 2026-11-14 (Free plan) behind both a custom domain and a zone route, with the credentials as Worker secrets:
401 unauthenticated, 401 on a wrong password, 200 from the origin with all six hardening headers,
and API-key mode from a secret. CI also runs it on workerd on every change. Rate limiting and JWT are out of
scope for the edge subset.

## Managed mode (optional)

By default each EdgeGuard runs standalone, configured from its local file/env. **Managed mode**
(`[control_plane]`, off by default) instead lets a fleet of edges pull their policy from — and
report to — a central **control plane**:

- **Policy pull + hot-reload.** The edge polls the control plane for its policy (a conditional
  `GET` with an ETag, so an unchanged policy is a cheap `304`) and applies it through the *same*
  hot-reload path a local file edit uses — no restart, no dropped connections. The control plane
  pushes the **policy** sections (auth, rate limits, validation, headers, WAF); the edge keeps its
  own local `[server]` / `[tls]` (its port, upstream, and certs are edge-specific). A local edit
  keeps the pushed policy on top.
- **Last-known-good policy** (`cache_path`). Each applied policy is also written to disk (`0600`),
  and read back at startup, so an edge restarted while the control plane is unreachable comes up
  on the policy it last had rather than on its local file. Usage the control plane has not
  accepted is kept beside it and reported by the next run. `boot_without_policy = "refuse"`
  answers `503` instead until a policy is available, for edges that must never serve on local
  config.
- **Private CA, client certificate, egress proxy** (`ca_path`, `client_cert_path`/`client_key_path`,
  `proxy`). For a self-hosted control plane: trust its private CA instead of the public roots,
  present this edge's client certificate (re-read on rotation, no restart), and reach it through
  an `http://` `CONNECT` proxy with TLS end to end. The edge token is still sent. The same four
  keys work in every section the edge sends from: log shipping, tracing, OTLP metrics, the JWKS
  fetch, alerts. `[outbound]` sets the proxy, the client certificate and an extra CA once for all
  of them. Its CA is added to the public roots, so public endpoints such as a chat webhook keep
  working.
- **Metrics reporting.** The edge accumulates per-period request and bandwidth counts and POSTs a
  delta to the control plane (for fleet visibility).
- **Quota enforcement** (`enforce_quota`, off by default). Beyond *reporting* metrics, the edge can
  *enforce* a configured quota: it polls the control plane's quota verdict and, while the
  edge is over its configured ceiling, rejects traffic with `429` + a `Retry-After` reset hint —
  the internal `/__edgeguard/*` endpoints stay served so health checks don't flap. A failed poll
  keeps the last verdict (fail-static). This is what turns the meter into a cap; leave it off to
  meter without blocking.
- **CSP forwarding.** Received CSP violation reports are forwarded to the control plane for
  aggregate analytics, in addition to the local count. Identical reports are folded and sent every
  10 s as one request with a count, and each client address has a budget at the sink, so the sink
  cannot be used to flood the control plane.

```toml
[control_plane]
enabled = true
url = "https://cp.example"        # control-plane base URL
tenant_id = "acme"                # this edge's tenant id
# edge_token via EDGEGUARD_CP_EDGE_TOKEN (a per-tenant bearer); poll/report intervals tunable.
```

It's a thin, generic "pull config / report usage to a URL" client (`src/cp.rs`) — with no
`[control_plane]` configured, the binary is byte-for-byte the standalone proxy. The control plane it
talks to is **eggrd Enterprise** — see [Editions](#editions).

## Editions

Everything in this repository is the **Community** edition: the proxy, Apache-2.0, free, with no
feature withheld. If one proxy in front of one app is what you run, it is all you need, and that
will not change — a capability that matters to a single proxy (certificate rotation, mTLS to an
upstream, tracing) belongs here, not behind a licence.

**eggrd Enterprise** is the layer above a *fleet* of proxies: a self-hosted control plane that
your edges pull their policy from and report to (managed mode). It is closed-source, runs
inside your own network — air-gapped included — and is licensed by annual agreement.

| | **Community** | **Enterprise** (self-hosted) | **Cloud** |
|---|---|---|---|
| What it is | The proxy (this repo) | Control plane for your edges, on your infrastructure | The same control plane, run for you |
| Licence | Apache-2.0 | Annual agreement + offline licence key | — |
| Availability | Now | Now, with a 30-day trial | **Not available yet** |
| Auth, rate limits, WAF-lite, headers, TLS + ACME + rotation, DLP, LLM metering and budgets | ✓ | ✓ (every edge runs Community) | planned |
| Central policy: versioned, edges pull it and hot-reload, no restart | — | ✓ | planned |
| Fleet view: every edge's version, liveness, policy drift and the certificate it serves | — | ✓ | planned |
| Certificate inventory with expiry alerts, following edge renewals | — | ✓ | planned |
| Fleet-wide ACME rate-limit coordination across edges | — | ✓ | planned |
| Usage and quotas across edges, enforced at the edge | — | ✓ | planned |
| Alert routing to webhooks (Slack- and Teams-compatible) | — | ✓ | planned |
| Operator SSO (any OIDC provider) with per-app roles | — | ✓ | planned |
| Tamper-evident audit log with export | — | ✓ | planned |
| Console, including an assistant on your own model provider | — | ✓ | planned |
| Postgres-backed; Helm chart and Kubernetes operator | — | ✓ | — |

The licence key is verified offline against a public key built into the control plane — nothing
calls home — and a lapsed licence turns the control plane **read-only**; it never stops your edges,
which keep serving on their last policy — across restarts too, with `control_plane.cache_path`. The table lists only what ships today; nothing on it is a
roadmap item.

**To evaluate Enterprise**, [open an issue with the `enterprise` label](https://github.com/lucheeseng827/eggrd/issues/new?labels=enterprise&title=Enterprise%20trial)
saying what you run and roughly how many edges. A trial is the full Enterprise edition for 30 days.

## Build & test

```bash
cargo build              # debug build
cargo build --release    # optimized static-ish binary
cargo test               # unit tests + in-process integration tests (stub upstream)
cargo clippy --all-targets -- -D warnings   # lints (CI denies warnings)
cargo fmt --all -- --check                  # formatting (CI checks this)
```

This crate is a member of the parent workspace; from the repo root you can target it with
`cargo build -p eggrd` (the crates.io package id; the binary/lib stay `edgeguard`). The edge worker in [`worker/`](worker/README.md) is a separate
(detached) crate — test its pure logic with `cargo test` in that directory, and build the wasm
artifact with `worker-build`.

## Roadmap

| Phase | Scope | Outcome |
| --- | --- | --- |
| v0 | Proxy + Basic auth + per-IP limit + header injection + logs | OSS single binary (this) |
| v1 | JWT/API-key auth, per-route limits, TLS/ACME, metrics, hot reload, CSP report-only | Self-hostable, production-usable |
| v2 | Heuristic input rules, custom deny patterns, distributed limiter | WAF-lite |
| v2.5 | Static-host config generator (`_headers`/edge middleware) + Rust→WASM Cloudflare Worker | Static/edge surface |

The detailed, checklisted plan lives in [docs/ROADMAP.md](docs/ROADMAP.md).

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). For design rationale
and scope, see [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this project by you, as defined in the Apache-2.0 license, shall be
licensed as above, without any additional terms or conditions.

## Testing ACME issuance

[docs/ACME_TESTING.md](docs/ACME_TESTING.md) has both recipes — Pebble locally for a ten-second loop, Let's Encrypt staging on a public host for the real thing — plus every trap that stopped them working.
