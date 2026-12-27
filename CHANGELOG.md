# Changelog

All notable changes to EdgeGuard are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.2] — 2026-12-26

Two fixes for LLM redaction (`[llm.dlp]` in `redact` mode); both problems are in every release that
has it. No config change is needed.

### Security

- **`[llm.dlp]` in `redact` mode leaves out `logprobs`** (Gemini's `logprobsResult`), which repeat the
  answer a token at a time and could still spell out what the text had redacted. Only an answer to a
  request that asks for them has any: until you upgrade, do not ask. An answer held whole
  loses them when something in it is redacted. With `stream_redact = true` a stream always does, as its
  first events go out before a value can be known. The member stays, as `null` or an empty list.
  A streamed event that writes its JSON on several `data:` lines now goes out on one.

### Fixed

- **`[llm.dlp]` in `redact` mode broke JSON at a bare number:** `{"card":4111…}` went out as
  `{"card":[REDACTED:credit_card]}`, in requests, in answers and in a tool call's `arguments`, streamed
  or not, and with `reversible` too. Such a number is now replaced by a string. A `custom_patterns` entry
  that matches past a value (`\d{6}\W`) no longer takes the quotes, commas or brackets of the JSON.
- **`[llm.dlp]` on streamed answers:** a `custom_patterns` entry that matches the character after a value
  (`EMP-\d+\W`) no longer takes the end of an `id:`, `event:` or comment line. With `reversible`, a
  `<edgeguard-` that nothing closes no longer keeps the placeholder after it from being restored.

### Also in this release

- The reference deployments run eggrd 0.8.1 by digest, and the smoke test of `hybrid-pools` works on
  Linux.

## [0.8.1] — 2026-12-26

A security fix for LLM redaction on streamed answers, and one for egress mode, both found by running
0.8.0 in the field. No config change is needed.

### Security

- **`[llm.dlp]` missed values split over the events of a streamed answer**, in every mode, on every
  release that has it. Models stream a few characters an event, so most values are split: an email or
  a card number could reach the client in `redact` (with `stream_redact`) and `block`, was not counted
  in `report`, and a `reversible` placeholder was not restored. The README said such values were
  caught. The text the events join up to is now scanned too. If you cannot upgrade yet, refuse
  requests with `"stream": true`; `block` mode does not help. Still not covered, streamed or not:
  `logprobs`, which repeat the answer a token at a time for a client that asks for them.
- **`[llm.dlp]` missed values at the start of a line**, in requests and answers, streamed or not, on
  every release that has it. JSON writes a line break as `\n`, and the scan read the `n` as part of the
  next word: a card number, an SSN, a key or an ID there was not found (`\t` and escaped letters such as
  `\u00e9` did the same), and an email was redacted with the `n`, which left invalid JSON. The scan now
  reads what the escapes stand for. A `custom_patterns` entry that asks for a backslash still reads
  the bytes of the body, and a streamed text as JSON writes it.

### Changed

- With `stream_redact = true`, a stream runs up to 256 bytes of text behind the model (before, 256
  bytes of the stream itself, about one event), so a short answer arrives at its end.
- An event that is rewritten may have its JSON members in another order. The others keep their bytes.
- A redacted event stays JSON: a number that reads as a card number is replaced by a string (before, by
  bare text, which broke the event).
- A `ping` event that comes while text waits goes out after it. A comment line goes out at once in its
  place, so that the connection does not look idle.

### Fixed

- **Egress mode:** a name that only `/etc/hosts` knows (`extra_hosts`, `hostAliases`) resolves on a
  network where no DNS server answers. The first lookup used up the whole `connect_timeout`; the
  hosts file is now read after half of that.

### Also in this release

- **Monitoring bundle 1.10.0:** a new Egress dashboard (`edgeguard-egress.json`); on the LLM
  dashboard, the response cache and the name model; on API usage, TLS key-exchange groups (post-quantum
  or classical) and log and trace shipping; on Overview, CSP reports dropped or not forwarded.
- The reference deployments run eggrd 0.8.0 by digest; the egress ones no longer need an image built
  from the tree.

## [0.8.0] — 2026-12-26

eggrd 0.8.0: egress mode, HTTP/2 and gRPC, and an LLM response cache. This section is written for an
upgrade from 0.7.3. It collects 0.8.0-rc.1, the published release candidate, and 0.8.0-rc.2, which
was never tagged; nothing but the version has changed since. The `[0.8.0-rc.2]` and `[0.8.0-rc.1]`
sections below hold the full list.

- **Egress mode** (`[egress]`, experimental): eggrd as a forward proxy that lets workloads reach only
  the destinations you list, per signed-in caller if you want, through a parent proxy if you have
  one, with an importer for a Squid config (`edgeguard egress import`).
- **HTTP/2 over TLS** to clients, **gRPC** to upstreams (`protocol = "http2"`), and post-quantum key
  exchange on by default.
- **An exact-match LLM response cache** (`[llm.cache]`, off by default).
- **`edgeguard check <url>`** grades what a running site serves.
- **Connectors** (`edgeguard connect`, experimental) for an app with no inbound route.
- **Static Linux binaries** on the GitHub release, each with a checksum and a Sigstore bundle.

### Security

- `serde_json` 1.0.157 (RUSTSEC-2026-0649, -0650, -0659): a crafted JSON body could abort the
  process. Upgrade from any earlier release.

### Upgrading from 0.7.3

- **Unnamed API keys get a new consumer id, once.** Access logs, consumer series and usage reports
  show them under new ids. Give each key a name (`{ name = "ci-runner", key = "sk_..." }`) to keep
  ids stable from here on.
- **A rolling upgrade on one shared Redis** counts an unnamed key under both ids, so its
  `ratelimit.per_key` budget is in effect doubled until the last old replica is gone.
- **Managed mode:** do not push named keys until every edge runs 0.8.0, and take them out of the
  policy before rolling an edge back. An older edge refuses such a policy.
- **Dashboards and alerts:** `ip_denied`, `cors_preflight` and `ws_upgrade` have their own `outcome`
  on `edgeguard_requests_total`; the `other` series is gone.
- **Tracing:** the caller's sampled flag now decides whether a request is recorded, so more spans may
  be sent. `tracing.follow_parent = false` keeps the old behaviour.
- **PROXY protocol v2:** a header whose TLVs run past its end is refused, and the connection closed.

## [0.8.0-rc.2] — 2026-12-26

The second release candidate for 0.8.0: rc.1 with one fix, and `docs/CONNECT.md` corrected (a
connector's connection already ends when its certificate does in 0.8, not from 0.9). The rest of
0.8.0, and what to read before upgrading, is under rc.1 below. Use rc.2 for the field run.

### Fixed

- **Up to 45 ms less on gRPC calls, streamed answers and connector requests.** The edge left Nagle's
  algorithm on, so when it sent something in two writes, the second waited until the other end had
  acknowledged the first, which Linux puts off for 40 ms. That was nearly every gRPC call
  (`protocol = "http2"`), the second piece of an answer passed on as it arrives
  (`stream_responses`), and most requests with a body through a connector. Its connections to
  clients, upstreams and connectors now set `TCP_NODELAY`, and so does `edgeguard connect`: upgrade
  both ends for the last.

## [0.8.0-rc.1] — 2026-12-26

The first release candidate for 0.8.0: everything since 0.7.2 (0.7.3's fixes were cut from the
0.7.2 tag and are in this tree too). The headline is egress mode, `[egress]`: eggrd as a forward
proxy with a destination allowlist, for workloads whose only way out it is. Beside it: HTTP/2
over TLS, gRPC to upstreams, post-quantum key exchange on by default, the LLM response cache,
CRLs from the control plane, `edgeguard check <url>`, and aws-lc-rs in place of ring. Read
**Changed** before upgrading: some defaults and answers move.

rc.1 is for the field run in the release plan (§2, and §3 I's egress checks): EKS again, the
managed-mode checks, and egress's client matrix, a chained parent and a rolling restart with
tunnels open.

### Security

- **`serde_json` 1.0.157** (RUSTSEC-2026-0649, -0650, -0659). Before it, a crafted, deeply nested
  JSON body could overflow the stack of the thread parsing it and abort the whole process. The
  CSP report sink (`POST /__edgeguard/csp-report`) reads JSON without authentication, and the LLM
  proxy reads request bodies as JSON.

### Added

- **An exact-match LLM response cache (0.8 plan F2), `[llm.cache]`, off by default.** A whole
  `200` answer is kept in memory and given again, without the upstream, to the same caller (the
  authenticated principal, or the `[[llm.keys]]` virtual key) for the same method, path and JSON
  body (key order and whitespace aside). A hit spends no tokens and no budget; what it saved is
  counted in `edgeguard_llm_cache_saved_tokens_total` and `…_saved_microdollars_total`, with
  `edgeguard_llm_cache_requests_total{result}` and the `edgeguard_llm_cache_entries`/`_bytes`
  gauges. Answers carry `X-EdgeGuard-Cache: hit` (with `Age`) or `miss`. Streams, non-`200`
  answers, anonymous requests and reversible DLP masking are never cached, nor an answer the
  upstream marks `no-store`/`no-cache` or sends with `Vary` or a `Content-Encoding`, nor one the
  outbound NER model did not finish screening. The vault's provider credential is part of the
  caller, and expired entries leave memory at the next lookup, write or scrape; a client's
  `Cache-Control: no-store`/`no-cache` opts a request out. Bounded by `ttl` (1 h), `max_entries`
  (10,000), `max_bytes` (64 MiB, at most 1 GiB) and `max_entry_bytes` (1 MiB); per replica, and
  emptied by a reload.
- **The managed-mode usage report counts `5xx` answers** (`status_5xx`, a subset of `requests` over time):
  the upstream's own and the edge's (`502`, `504`, a limiter error), since the last report, and
  carried over with the rest of a refused report. A control plane judges a canary policy on it
  (0.8 plan P12): with a cohort of edges on a new policy, it compares their `5xx` ratio with the
  rest of the app's fleet. An older control plane ignores the field.
- **CRLs from the control plane (0.8 plan P14, the edge half).** In managed mode, an edge that
  verifies client certificates (`[tls.client_auth]`, or `[trusted_client_cert_header]` with
  `ca_path`) pulls its tenant's CRLs on `poll_interval` (`GET /v3/edge/{tenant}/crls`, conditional
  on its ETag) and uses them beside `crl_paths`, with no restart and nothing to configure. A CA
  revokes a certificate once and every edge applies it. CRLs only: CAs stay in each edge's own
  `ca_path`, since a pushed CA could vouch for anyone. A bad set is refused whole, and a control
  plane without the endpoint (`404`) leaves the edge as it was. With `cache_path` the set is kept
  as `<cache_path>.crls` (rewritten each poll until a failed write succeeds) and restored at
  startup. Pushed CRLs are reported as
  `crl="control-plane:<id>"`.

- **DLP detectors for Southeast Asian ID numbers** (`[llm.dlp] national_ids`, opt-in), each
  reported under its own category:
  - `my_mykad`: Malaysia MyKad (`YYMMDD-PB-NNNN`), the birth date and place-of-birth code checked;
  - `sg_nric`: Singapore NRIC/FIN, the S, T, F or G check letter checked;
  - `id_nik`: Indonesia NIK, the province, regency, district, birth date and serial checked.

  A bare 12-digit MyKad, every NIK (card numbers share its shape) and an M-series FIN (its check
  letter is not checked) count only after a word such as `IC`, `NIK`, `KTP` or `FIN` in the 40
  bytes before. A NIK that also passes Luhn is reported as `id_nik`, not `credit_card`. They run
  on the stream too: a span held back for the next frame keeps its context window with it. An
  unknown name fails the load even with DLP off.

- **NER metrics** (`--features ner`): `edgeguard_llm_dlp_ner_scans_total{outcome}` (`ok`,
  `timeout`, `error`), the `edgeguard_llm_dlp_ner_seconds` histogram,
  `edgeguard_llm_dlp_ner_windows_total` and `edgeguard_llm_dlp_ner_truncated_total`.

- **`edgeguard-ner` 0.2.0**: `NerConfig::max_windows`, and `NerEngine::try_scan`, which returns the
  error and how many tokens and windows a scan took. The README no longer says a GLiNER export
  works: span-based models take different inputs.

- **gRPC to upstreams (C2, landed ahead of its 0.9 slot).** `[[upstreams]] protocol = "http2"` speaks HTTP/2 to
  the prefix's targets: h2c with prior knowledge to `http://`, `h2` by ALPN to `https://` (a
  target that does not agree to `h2` is a failed connection, never sent an HTTP/2 preface). The
  client's `te: trailers` is passed on, and answers keep their trailers, so `grpc-status` reaches
  the client. A gRPC answer (`application/grpc`) streams as it arrives, as SSE does, so a
  server-streaming call's messages are not held until it ends, and pass byte for byte: DLP
  reports what it finds in one, or in its request, but does not rewrite either (`redact`, `stream_redact` and reversible
  masking leave gRPC alone; `block` still holds the answer to scan it whole). Each target's
  connection is pinged only if the new `validation.upstream_http2_keepalive` asks (off by default:
  gRPC servers close connections pinged more often than they allow). `health_check.type = "grpc"`
  asks `grpc.health.v1.Health/Check` for `health_check.service` and takes a target that answers
  anything but `SERVING` out of rotation. `tests/grpc.rs` runs a unary and a server-streaming call
  end to end, over h2c and TLS, and a target going `NOT_SERVING` and back. The default stays
  `"http1"`.
- **Buffered answers keep their trailers.** An answer read whole before it is sent (the default
  when `stream_responses` is off) lost any trailers its upstream sent; they now follow its body
  to the client: an HTTP/1.1 one gets the answer chunked, with a `Trailer` header naming them. An
  answer DLP withholds keeps none of them.

- **PROXY v2 TLVs in the access log (E5, landed ahead of its 0.9 slot).** With
  `server.proxy_protocol`, a trusted balancer's v2 header is read past its addresses: `PP2_TYPE_SSL`
  (a TLS-terminating balancer's word on how the client connected, whether it presented a
  certificate, whether that verified, and its common name) and AWS's VPC endpoint id (an NLB
  behind PrivateLink). They are attached to each of the connection's requests as an extension
  and logged as the access record's new `proxy` object (`proxy_*` on stdout); the common name
  follows `log.principal`. Adding the key is not a schema bump. The tests parse an NLB-layout
  header byte for byte and HAProxy's SSL TLV, and read the record back through the listener.
- **Egress mode: client compatibility, tested (0.8, I2).**
  - `tests/egress_compat.rs` holds the listener to Squid 6.13's answers, recorded once and kept
    in the file: a `CONNECT`'s `200`, an HTTP/1.0 `CONNECT`, `403`, `407` with its challenge
    and the retry on the same connection, `502`, and `Proxy-Connection` dropped. The
    differences kept are listed there (a 1.0 client is answered in 1.0, Squid says 1.1; `502`
    where Squid says `503`; no `X-Forwarded-For`).
  - `deploy/reference/egress/matrix/`: curl, git, pip, npm, `go mod download`, Java 21's
    `HttpClient`, Python `requests`, Node `undici`'s `ProxyAgent` and Chromium through
    Playwright, each in its own container on an internal network, each reaching a listed local
    origin over HTTPS (a CA made each run) and refused on an unlisted one in under 5 s.
    `matrix.sh` prints the table; a manual CI job (`eggrd-egress-matrix`, `workflow_dispatch`
    only) runs it.
  - The matrix runs each client once per pass, each through an eggrd of its own: `auth`
    (`egress.auth = "basic"`, I3: curl, git and pip with credentials in the proxy URL, Chromium
    in Playwright's proxy settings; `407` without them and with a wrong password) and `chained`
    (I4: every client through eggrd with Squid 6.13 as `egress.parent`, Squid's access log
    checked for listed destinations only, and Squid's refusal of a `CONNECT` seen as
    `parent-refused`). An
    IPv6 pass (`IPV6=1`, `compose.ipv6.yaml`; the CI job's `ipv6` input) is written but has not
    run yet. `PASSES` picks passes.
  - CONFIG.md lists each client's proxy setting and CA setting, and how curl, git, pip and
    Chromium take credentials; DEPLOYMENT.md says that `NO_PROXY` is each client's own, so
    eggrd should be the network's only way out, and that in the release image (musl) a listed
    name the resolver answers `SERVFAIL` for is `502` only after twice resolv.conf's `timeout`.
- **Egress mode: moving from Squid (0.8, I5).**
  - `edgeguard egress import <squid.conf> [--partial] [-o FILE]` writes the `[egress]` section
    a Squid config maps to. It reads `acl` (`src`, `dst`, `dstdomain`, `port`, `proxy_auth`,
    `method CONNECT`, values from a quoted file), `http_access` in order, `http_port`, `include`
    (relative to the including file; a cycle or more than 16 levels is an error), `auth_param
    basic` and `access_log`. Every line it cannot map (`url_regex`, `dstdom_regex`, `ssl_bump`,
    `time`, `external_acl_type`, `deny_info`, delay pools, a `cache_peer`, anything unknown) is
    listed with its file and line, and fails the import (exit 1, nothing written) unless
    `--partial` is given. Squid's `.example.com` is eggrd's `.example.com`, unchanged.
  - The ordered `http_access` list is reduced to an allow-list: each allow rule, minus the deny
    rules before it, where a deny rule that cuts into exactly one of client, user, method,
    destination and port narrows that one. Rules that do not reduce are refused with the
    reason, never written: a deny that overlaps an allow in two dimensions, a list minus a name
    under one of its entries, a last deny that does not match every request (Squid would allow
    the rest), different clients for different destinations, or credentials asked by some rules
    only. A deny of internal addresses only (`to_localhost`) is left to `public_only`. What
    narrows is noted (plain `http://` beyond what `CONNECT` reached, port sets over 64 ports);
    the output never allows what the Squid config refused, `--partial` included. Lines are read
    as Squid reads them (a `#` line never continues, nor ends a continued directive); a rule uses
    each ACL's final definition, `acl` lines below it included; inside `if`/`else`/`endif`,
    `--partial` drops an allow and keeps a deny. `include` takes several files and glob patterns,
    read in Squid's order (sorted); one that cannot be expanded or read is an error, with
    `--partial` too. `dst all` is every destination; `proxy_auth -i` is not carried (eggrd
    matches user names exactly); Squid 7's predefined `CONNECT` is known. Credentials in an
    option (`cache_peer ... login=user:password`) are shown as `<redacted>`. Where Squid allowed
    `CONNECT` but not plain `http://`, the entry is written `connect_only = true`.
  - `[[egress.allow]] connect_only = true`: the entry admits `CONNECT` only; a forwarded
    `http://` request that only such entries list is refused `403` with the new reason `method`
    (also a value of `edgeguard_egress_requests_total`'s `reason`).
  - `egress.log_format = "squid"` (or `"both"`): the egress listener's stdout line in Squid's
    native format, `time elapsed client code/status bytes method URL user hierarchy/peer type`,
    with `TCP_TUNNEL/200`, `TCP_MISS/<status>`, `TCP_DENIED/403` or `/407`, `NONE_NONE` for the
    listener's own answers, and `HIER_DIRECT`, `FIRSTUP_PARENT` or `HIER_NONE/-`. The reverse
    proxy's lines and the record `[log.ship]` sends stay JSON. Checked by hand against the
    Logstash `SQUID3` grok pattern (Vector 0.43.1); not run in CI. The URL keeps nothing after a
    `?`, as Squid's `strip_query_terms`; with `"both"` the JSON line comes first.
  - `egress.pac = true` serves a proxy auto-config file at `/proxy.pac` and `/wpad.dat` on the
    egress listener, to the clients `sources` admits: listed hosts to `PROXY <egress.pac_proxy>`
    (required: the host:port clients reach eggrd at), the rest to `egress.pac_otherwise`
    (`DIRECT` by default). `*` leaves one-label names (`localhost`, `intranet`) to the fallback
    unless an entry names them. Every string is an escaped JavaScript literal. Off by default, as
    it publishes the list. In managed mode it gets the `503` `no-policy` stop until the first
    policy arrives; over quota it is still served.
  - `docs/EGRESS-MIGRATION.md`: Squid, tinyproxy, nginx with a forward-proxy module and Envoy's
    dynamic forward proxy, each to `[egress]`, with what does not carry over.
- **Egress mode: operations parity (0.8, I6).** Metrics for the egress listener, counted once
  per request or tunnel as its access record is written (a tunnel when it closes):
  - `edgeguard_egress_requests_total{outcome,reason}`, `reason` being `X-Eggrd-Egress`'s fixed
    vocabulary (`none` without one), so the series stay bounded; `ok`/`none` is always written,
    the other pairs once they occur.
  - `edgeguard_egress_tunnels_open` (gauge): tunnels and forwarded `http://` exchanges open now,
    what `egress.max_tunnels` bounds.
  - `edgeguard_egress_bytes_total{direction="up"|"down"}`, as the record's `bytes_in` and
    `bytes_out`.
  - Per destination, `edgeguard_egress_destination_requests_total{destination}` and
    `edgeguard_egress_destination_bytes_total{destination,direction}`. A destination takes a
    series once eggrd reached it: a name the list allows, including any name under a wildcard
    entry, that a tunnel opened to or that answered a forwarded request. A refused name, or one
    that did not resolve or could not be connected to, takes none. The cap bounds them:
    `metrics.consumer_series_max` destinations, then `_over_cap`; `0` turns them off. The label
    is the destination as the list matched it (`Example.COM.:443` is `example.com:443`). It says
    where the workloads go, so `doctor` warns when `[egress]` is on with these series and
    `/__edgeguard/metrics` is on the public port with no `server.ops_token`.
  - An egress row on the reference monitoring dashboard (`edgeguard-07-listeners`): requests by
    outcome, refusals by reason, tunnels open, bytes each way.
  - `deploy/reference/egress/`: a compose stack (a workload whose only route is eggrd, a listed
    origin and an unlisted one, all local) and a `smoke.sh` that checks `CONNECT` and
    absolute-form `http://` through, each refusal's reason (an unlisted name or port, a listed
    name resolving to a private address or to `169.254.169.254`), no way around the proxy, and
    the new series.
  - The Helm chart's `examples/networkpolicy-egress-only-way-out.yaml`: a NetworkPolicy for the
    workloads' namespace that allows DNS and eggrd's egress port only, so the proxy is their
    only way out. An example to edit and apply; the chart never installs it. The chart's CI
    validates it with kubeconform.
- **The `hybrid-pools` reference leaves through eggrd (0.8, I7).** Its egress proxy, a Squid
  stand-in until now, is a second eggrd in egress mode, in Squid's place on the network: the
  edge's ACME orders (and a control plane, were one added) go out through it, the edge's
  `[outbound] proxy` unchanged. Its `[egress]` section is what `edgeguard egress import` wrote
  from the old `squid.conf`, with nothing unmapped, reviewed and changed by hand in two places:
  a `cidr` entry for the test CA's one private address (eggrd refuses a name that resolves to
  one, where Squid connected; the imported `/0` entries open no private address), and `sources`
  narrowed from all of RFC 1918 to the edge's network. A sidecar carries the proxy's
  healthcheck, and the edge waits for it. `smoke.sh` checks what it checked before, and also
  that a server on the edge's network is refused (`private-address`, where Squid allowed it), a
  client off it is refused (`source`), the proxy's public listener is a dead end (`405`), and
  the ACME files are `0600`. It needs `EGGRD_IMAGE` (an image built from the tree) until 0.8 is
  released; the edge runs that image too. The old `squid.conf` stays as the importer's test
  fixture, no longer run.

- **Egress mode (experimental, in progress for 0.8): a forward proxy for the traffic workloads
  send out.** `[egress]`, off by default, runs a listener of its own (`listen`, default
  `127.0.0.1:3128`) for `HTTPS_PROXY`. A `CONNECT host:port` is tunnelled only to a destination
  `allow` lists, on a listed port: names as `server.allowed_hosts` matches them
  (`example.com`, `*.example.com`), a new `.example.com` for a domain and every name under it,
  `*`, and `cidr` ranges, each with its own `ports` or the default `[443, 80]`.
  - A name is resolved once. With `public_only` (on by default) every address must be public or
    listed by a `cidr` entry (a `/0` opens no private address), and the connection goes to an
    address that was checked: a name cannot be re-pointed at `169.254.169.254` or an internal
    host between the check and the connect. That holds only without `egress.parent` (below):
    a parent resolves the name again itself.
  - A refusal is `403` with `X-Eggrd-Egress: source | not-listed | port | private-address |
    parent-refused` and a
    one-line body, counted under a new `egress_denied` outcome. An unreachable destination is
    `502`, a full proxy (`max_tunnels`) `503`.
  - Tunnels close after `idle_timeout` (5 min) without a byte or at `max_tunnel_life` (12 h);
    `connect_timeout` (10 s) bounds resolving and connecting.
  - Without `sources`, only loopback clients may use it, and `doctor` errors on a non-loopback
    `listen` with no `sources` or with `0.0.0.0/0` in them (an open proxy); it warns on `*` or a
    `/0` in `allow` and on `public_only = false`, and says what a listed private range opens.
  - One access record per request or tunnel, with a new `egress` object (destination, address
    connected to, reason, how the tunnel ended) and the tunnel's bytes each way.
  - Plain `http://` goes through the same listener as an absolute-form request
    (`HTTP_PROXY=http://<listen>`): the same checks decide on the URL's host and port (`80` by
    default), never on `Host`, and the request is re-sent by hyper as origin-form HTTP/1.1 on a
    new connection to a checked address, with `Host` set to the URL's authority, hop-by-hop
    headers (`Connection` and what it names, `Proxy-Connection`, `Proxy-Authenticate`,
    `Proxy-Authorization`, `Keep-Alive`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`) removed
    both ways and `Via: 1.1 eggrd` added both ways. The response streams back under
    `idle_timeout`, counted from the last byte either way (an upload that keeps coming is not
    cut), and `max_tunnel_life`, kept even for a client that stops reading; no response head in
    time is `504`. Userinfo in the URL, a port that is not 1 to 65535 (`:65536`, `:abc`: never
    read as port 80), HTTP/2, and ambiguous framing (two `Content-Length`s that differ or a list,
    `Transfer-Encoding` other than `chunked`, two `Host`s, obs-fold) are `400` before anything is
    resolved; a request with both `Content-Length` and `Transfer-Encoding` is read as chunked
    and its connection closed after the answer. Property tests send generated request lines to the listener and check that
    nothing reaches a destination that is not listed.
  - A tunnel is bytes: the WAF, DLP and response hardening do not apply inside it, nor to a
    forwarded `http://` exchange. The PAC file and Squid's log format are still to come. On
    shutdown the listener stops accepting with the public port, and every request on it, open
    tunnels and forwarded exchanges included, is waited for until `drain_timeout` after
    accepting stopped (the public port's bound). What is still in flight then is cut and counted
    in a log line: a tunnel closes, a forwarded response ends, and a request still resolving,
    connecting or waiting on a parent's answer drops its upstream and is answered `503` with
    `X-Eggrd-Egress: shutdown`; every such record says `end: "shutdown"`, and the listener waits
    up to 2 s more for them to be written. A request that starts after the drain ends at once,
    the same way. `[log.ship]` now stops only after the listeners have drained, and the
    process waits up to 10 s for its last flush, so the drain's records are shipped rather than
    dropped (and counted as queue-full).
  - A parent proxy: `egress.parent = "http://[user:pass@]host:port"` (or `https://`) chains the
    listener to a corporate proxy. eggrd decides first, every check unchanged, then dials the
    parent instead of the destination, by name: `CONNECT` with the authority as the client gave
    it, absolute-form `http://` forwarded as absolute-form (re-serialised by hyper, one request
    per connection). The URL's credentials become the parent's `Proxy-Authorization`; the
    client's is never sent on. With `public_only` the name is still resolved and checked first,
    but the parent is sent the name and resolves it again, so against a rebinding answer the
    check is advisory: the parent's own resolver and policy are what keep it off internal
    addresses. Without `public_only` the name is left to the parent. An `http://` parent with
    credentials on a non-loopback host is warned about at load and by `doctor` (they cross in
    the clear, readable by anyone on the path: use an `https://` parent or a protected link). An
    `https://` parent is verified with `[outbound]`'s trust (`extra_ca_path`) and shown
    `[outbound]`'s client certificate; `doctor` and the startup log list it among `[outbound]`'s
    users, and `doctor` lints that certificate for expiry. Every parent, `http://` or `https://`,
    is dialled directly, never through `[outbound]`'s `proxy`. The parent's refusal (any final
    non-`2xx` to `CONNECT`, a `407` to a forwarded request) is `403` `parent-refused`;
    informational `1xx` heads before its answer to `CONNECT` are skipped, and a `101` is a
    failure. A parent that cannot be reached, answers `CONNECT` with `101`, or takes a forwarded
    request and fails or closes before answering (not retried) is `502`
    `X-Eggrd-Egress: parent-unreachable`. The URL is checked at load and redacted wherever it is
    logged; the check that the parent is not this listener compares addresses as written and
    resolves no name, so it is partial.
  - A config reload applies to new requests only: an open tunnel keeps the list it was decided
    on, even when the reload removes its destination (now tested).
  - In managed mode the listener stops when the reverse proxy stops: before any control-plane
    policy under `boot_without_policy = "refuse"`, `503` with `Retry-After: 5` and
    `X-Eggrd-Egress: no-policy` (`no_policy`); under an enforced over-quota verdict, `429` with
    the verdict's `Retry-After` and `X-Eggrd-Egress: over-quota` (`over_quota`), checked after
    `sources`. Nothing is resolved or dialled while stopped; a tunnel already open is not cut.
    `[egress]` stays edge-local, and standalone mode is unchanged. So the edge cannot lock
    itself out, the control-plane client's proxy (its own or `[outbound]`'s) may not be the
    egress listener in managed mode: refused at load.
  - Who is asking: `egress.auth = "basic"` asks every request `sources` admits for
    `Proxy-Authorization: Basic`, checked against `[auth]`'s users (argon2 through the same
    cache as the reverse proxy's Basic auth, in hashing slots of the egress listener's own, so
    a flood on one port never makes the other answer `auth_busy`; a flood of wrong passwords
    gets `503` with `Retry-After: 1`, `auth_busy`) or, as the password of the user `key`, one
    of `auth.api_keys`, compared in constant time. Missing, malformed, sent twice or wrong is
    `407` with `Proxy-Authenticate: Basic realm="eggrd"` and `X-Eggrd-Egress: auth`
    (`unauthorized`). Workloads put the credentials in the proxy URL
    (`http://user:pass@eggrd:3128`); the header is never forwarded.
  - `[[egress.principal]]` (`name`, `allow`) gives a caller, a user or a key's `apikey:<id>`
    (the raw principal, matched exactly), a list of its own that replaces `allow` for it. The
    access record's `principal` names the caller, as `log.principal` says; never a password or
    a key.
  - `auth` never widens who may connect: without `sources` the listener admits loopback only,
    as without `auth`; other addresses are listed in `sources` (`["0.0.0.0/0", "::/0"]` for
    any). With `auth`, loading refuses an empty `auth.api_keys` entry, a user named
    `apikey:...` and a user or principal name with spaces around it. `doctor`: the open-proxy
    error is every address in `sources` with `auth = "none"`, and with `auth` it is a warning
    (the credentials are the only gate); it also warns when `[auth]` has no one to sign in,
    when a principal names no one or a rotated key, when keys have no entry while others do,
    when `log.principal` is not `full` with principals set, and when a user is named `key`;
    principal lists get the default list's destination warnings; the users' values are
    checked for the egress listener too.
  - `auth.mode = "apikey"`: an empty or blank `auth.api_keys` entry is refused at load. Before,
    a request with an empty `X-API-Key:` (or `Authorization: Bearer `) matched it.
- **Egress mode in the Helm chart (experimental).** In `deploy/helm/eggrd`, `egress.enabled`
  (default `false`) writes the `[egress]` table from values (`sources`, `auth`, `allow`,
  `ports`, `publicOnly`, `parent`, `maxTunnels` and the timeouts).
  - It adds the egress container port and a ClusterIP Service of its own, `<fullname>-egress`
    (never a port on the public Service, which is often a `LoadBalancer`), and a `preStop`
    sleep (`egress.preStopSeconds`, 5 s, the kubelet's sleep action: Kubernetes 1.30 or later).
  - `terminationGracePeriodSeconds` becomes the preStop sleep + `drain_delay` +
    `drain_timeout` + 2 s (the tunnels' cut grace) + 10 s (the shipper's last flush) + 5 s
    (managed mode's last usage report, added whatever `config` holds) + the margin: 57 s by
    default.
  - `egress.sources` is required (the chart has no pod network to default to). With
    `auth: none`, a source with a prefix length of 0 however spelled, or shorter than `/8`
    (IPv4) or `/16` (IPv6), is refused; the chart checks each entry alone, so this catches
    slips rather than proving the list is not open.
  - Also refused: a parent URL with credentials in its authority (it would land in the
    ConfigMap), a `config` that opens `[egress]`, malformed `allow` entries, mistyped values
    (`sources` not a list, `publicOnly` not a boolean, a bare number for a duration, a Service
    port outside 1-65535), and `networkPolicy.enabled` without `egress.networkPolicyFrom`, the
    peers the chart's NetworkPolicy then admits to the egress port.
  - `ci/egress.yaml` (two replicas) is rendered, checked and run through `doctor` in the
    chart's CI; `tests/k3s-egress.sh` (local, not CI) shows a download in flight finishing
    intact through `kubectl rollout restart` on k3s, and new connections landing on the new
    pods.
- **Post-quantum key exchange, on by default.** Every TLS connection the edge accepts or makes
  offers the hybrid **X25519MLKEM768** (X25519 + ML-KEM-768) ahead of X25519, P-256 and P-384, so
  traffic recorded today cannot be decrypted later by a quantum computer ("harvest now, decrypt
  later"). Current browsers, curl and OpenSSL 3.5+ get it (measured: OpenSSL 3.5 and curl 8.14
  negotiate `X25519MLKEM768` with the listener); every other client and server negotiates X25519
  as before, with no extra round trip.
  - `[tls] post_quantum = "prefer" | "off"` for the listener; `[upstream_tls] post_quantum` for
    upstreams and every other server the edge calls (control plane, `[log.ship]`, OTLP, JWKS,
    ACME, the alert webhook, Redis over `rediss://`), overridable per `[[upstream_tls.targets]]`
    entry. Both default to `"prefer"`; `"off"` is 0.7's classical list. An unknown value fails
    at load, naming the key. Read at startup. `edgeguard doctor` notes each `"off"`.
  - `edgeguard_tls_handshake_groups_total{listener,group}` counts successful handshakes by the
    group negotiated, and the access log and `[log.ship]` records carry `tls_group` beside
    `tls_version` (a new key; record `schema` stays 2).
  - The cost, measured on x86_64 static musl release builds: the binary is **+12.8%**
    (19.9 → 22.5 MB), the image **23.2 → 25.9 MB**, and a clean release build **about 13 s
    longer** (aws-lc-sys's build script, 24 s); no new build tools. When the edge is the client,
    its ClientHello grows from 242 to 1,466 bytes. 988 tests passed unchanged on the switch.
    See OPERATIONS.md, "Post-quantum key exchange", for when to turn it off.

- **`edgeguard check <url>`: grade what a running site serves, from outside.** The certificate
  (trusted by the public web PKI, names the host, days to expiry), the TLS version, the redirect
  from plain HTTP and none back to it, HSTS, the CSP and whether it blocks inline script,
  framing, MIME sniffing, the Referrer-Policy, the Permissions-Policy, version banners, cookies'
  `Secure` and `HttpOnly`, and whether CORS hands credentials to any origin. Seventeen checks,
  each with a stable ID (`EG-EXT-001`…) naming the hardening item that fixes it, a score and a
  letter grade; a certificate a browser would refuse on any hop of the redirect chain is an `F`.
  Passive: one visit's requests and nothing more, response bodies never read, cookie values never
  in the report. A URL's query (which can carry a token) is sent only over HTTPS whose
  certificate verified, never over plain HTTP, and never shown in the report. `--json` prints
  the report (`version` 1); `--fail-on high|medium|low|info|never` sets the exit code (`1` at or
  above it, default `high`; `2` for a URL that cannot be checked); `--public-only` refuses a host
  that resolves to a non-public address before connecting, and every redirect hop is resolved and
  checked again. The engine is the library module `edgeguard::frontdoor`, with a resolver hook
  for callers that need their own egress rules.
- **One-time-code endpoints in the hardening checklist (EG-HARD-125).** Separate route limits for
  sending a code (`5/hour`, for what SMS pumping costs) and checking one (`10/min`, for guessing),
  and what only the app or the SMS provider can do (per number, per country). The checklist's
  block is the one `tests/otp_routes.rs` enforces. 78 items now.
- **A reference deployment behind Cloudflare** (`deploy/reference/cloudflare/`): the edge believes
  `X-Forwarded-For` only from Cloudflare's ranges *and* only over a connection presenting your own
  Authenticated Origin Pulls certificate (`[tls.client_auth] mode = "required"`), so a request to
  the origin's address that did not come through your zone fails the handshake.
  `update-ranges.sh` keeps the ranges current from Cloudflare's published lists, refuses a fetch
  that is not a list of valid CIDRs or a config without exactly one marker pair, and keeps the
  file's owner, group and mode across its atomic replace; `--check` exits `1` on drift. It runs on
  GNU and BusyBox userlands alike (Alpine included), and its tests run in CI on both. Run behind a
  real Cloudflare zone (Full (strict), Origin CA, origin pulls with our own certificate) with an
  origin open to the internet; `smoke.sh` runs the same checks with nginx standing in for
  Cloudflare.
- **Which TLS versions clients use, and how often the edge handshakes with an upstream.**
  `edgeguard_tls_handshake_versions_total{listener,version}` counts successful handshakes by the
  version negotiated (`TLSv1.2`, `TLSv1.3`): the clients to move before TLS 1.2 is turned off.
  `edgeguard_upstream_tls_handshakes_total{upstream,kind}` counts the TLS handshakes the edge
  completes to each `https://` upstream, `full` or `resumed`: one per connection the pool opens,
  so against the upstream's requests it says how well connections are reused (a health check on
  another port or host is not counted). Both have panels on the API usage dashboard.
- **Monitoring bundle 1.9.0: an LLM dashboard and alerts.** `edgeguard-llm.json` shows LLM
  requests by result, tokens, spend by model and team, time to first token and per output token,
  budgets, the key vault, DLP, and provider errors; none of the `edgeguard_llm_*` series had a
  panel before. A new `edgeguard-llm` alert group, each alert with promtool tests:
  `EdgeGuardLlmBudgetNearlySpent` (90%), `EdgeGuardLlmBudgetBlocking`,
  `EdgeGuardLlmBudgetReconcileFailing`, `EdgeGuardLlmTimeToFirstTokenSlow` (p95 over 5s) and
  `EdgeGuardLlmUnpricedModel`. Provider errors are the existing upstream alerts.
- **`auth.jwt.require`: claims a token must carry.** A verified JWT without them (`{ scope =
  "api:write" }`, `{ "realm_access.roles" = "admin" }`; every value listed, a `scope`/`scp` string
  read as its space-separated list, a dotted name as a nested claim) is refused `403` with
  `WWW-Authenticate: Bearer error="insufficient_scope"` and the scope wanted, counted as its own
  outcome, `insufficient_scope`, and as `blocked` in managed mode. An invalid token is still a
  `401`.
- **DNS-01 through Route 53.** `tls.acme.dns.provider = "route53"` publishes the
  `_acme-challenge` TXT record in a Route 53 hosted zone (`zone_id`), signed with AWS Signature
  Version 4, and answers the CA once Route 53 reports the change `INSYNC`. A wildcard and its
  base name, proven at the same name, are kept as two values of one record set, then removed.
  Credentials are found where the AWS SDKs look: `AWS_ACCESS_KEY_ID` and
  `AWS_SECRET_ACCESS_KEY` (with `AWS_SESSION_TOKEN`), an EKS service account's role (IRSA,
  exchanged at STS), or the container endpoint (EKS Pod Identity, ECS); temporary ones are kept
  until five minutes before they expire, and the log names the source. The IAM principal needs
  `route53:ChangeResourceRecordSets` and `route53:ListResourceRecordSets` on the zone and
  `route53:GetChange`. Not read: an EC2
  instance profile or `AWS_PROFILE`. Several edges ordering the same names (a wildcard and its
  base name each) keep each other's values: each reads the record set before writing it, and
  reads its value back once the change is in sync, merging it in again if another write dropped
  it. `tls.acme.dns.api_base` now defaults to empty, the provider's own API (it was Cloudflare's
  URL, which empty still means for it).
- **`server.trusted_forwarder_names`: believe `X-Forwarded-For` from a balancer by its
  certificate.** For a balancer on a network whose addresses others share, where
  `trusted_forwarders` cannot tell it apart: the headers are believed on a connection whose TLS
  client certificate, verified by `[tls.client_auth]`, has one of these names (exact, or a prefix
  ending in `*`, as `trusted_proxy_names`). With `trusted_forwarders` too, both must match.
  Startup refuses it without `[tls.client_auth]` on, a bare `*`, or without
  `trust_forwarded_for`; `doctor` counts it as listing the proxies. The Helm chart takes it as
  `forwarding.trustedForwarderNames`.
- **Connectors (experimental): publish an app that takes no inbound connections.**
  `edgeguard connect` runs next to the app and dials out to the edge's new `[connect]` port over
  TLS with a client certificate. The edge sends `connector://<name>` upstreams back down that
  connection as HTTP/2, with the roles swapped. See `docs/CONNECT.md`.
  - The edge accepts only certificates from `connect.ca_path`, and names each by
    `[[connect.connectors]] allowed` (URI, DNS and email names, then the common name). The
    connector checks the edge's certificate. Both speak ALPN `eggrd-connect/1` and nothing else.
  - Both sides ping every 20 s. The connector dials again after any drop, backing off from 1 s to
    30 s, and a new connection replaces the last. Every dial is a full TLS handshake: the connect
    port resumes no session, since a resumed one is not checked again, and would let a connector
    whose certificate has expired back in.
  - With no connector connected, a request fails as a refused connection does: `502`, or a pool's
    next target. A pool's connector target is back in rotation when its connector connects again,
    without waiting out `eject_for`. `/ready` follows the connector.
  - Not in 0.8: WebSocket upgrades through a connector, an `https://` app behind one,
    `health_check` on a pool with a connector target, and enrolment (issuing connectors their
    certificates), which is the control plane's. Experimental: run the edge and its connectors at
    the same release.
- **A Helm chart for the edge** (`deploy/helm/eggrd`; the only chart before was the control
  plane's). It writes `edgeguard.toml`'s `[server]` and `[tls]` from its values, so the
  Deployment's ports, probes and grace period and the config cannot disagree; the rest of the
  config is TOML in `config`.
  - The admin listener on its own port, probed there, with a ClusterIP Service of its own and
    never on the public one.
  - `terminationGracePeriodSeconds` from the drain (`drain_delay` + `drain_timeout` + a margin),
    rolls that add a pod before removing one, and a PodDisruptionBudget.
  - `server.trusted_forwarders` required with `X-Forwarded-For`, and trusted subnets with PROXY
    protocol: the chart refuses either without them.
  - A `restricted` pod on high ports, the Service mapping 443 and 80 to them, and
    `tls.redirect_to_port` set to the Service's port.
  - Values for an AWS NLB with PROXY protocol and an ALB in append mode (`examples/`).
  - CI renders it four ways and checks each refusal, validates every document with kubeconform,
    and runs `edgeguard doctor` on every rendered config (`scripts/helm-chart-check.sh`).
- **`tls.redirect_to_port`: the port the HTTP→HTTPS redirect sends visitors to.** The redirect
  listener wrote `server.port` into `Location`, so an edge on 8443 behind a Service or balancer on
  443 sent plaintext visitors to `https://host:8443/`, a port nothing outside reaches (the
  Kubernetes reference listened on 443 inside the pod to avoid it). `0` (default) is
  `server.port`, as before; `443` sends them to `https://host/`. `doctor` notes a redirect to a
  port other than 443 while it is unset.
- **HTTP/2 over TLS.** The TLS listener offers `h2` before `http/1.1` in ALPN, and serves
  whichever the client picks (the accept loop already told them apart for h2c). An h2 client's
  cookies are joined and its `:authority` is the request's host, as on h2c; upstreams are still
  spoken to over HTTP/1.1. A WebSocket stays on HTTP/1.1, which a browser asks for when it opens
  one, since there is no extended CONNECT. `tls.http2 = false` offers `http/1.1` only, as before.

- **`auth.forward_principal`: tell the app who called.** Set to a header name
  (`"X-EdgeGuard-Principal"`), it carries the principal the access log records on each
  authenticated request: `apikey:<id>` (never the key), the Basic user, the JWT `sub`, or the
  client certificate's name, on proxied requests and WebSocket handshakes alike. Off by default.
  - A client's own copy never reaches the app, and `X-EdgeGuard-Principal` is dropped from every
    request whether or not forwarding is on, so an app that believes it cannot be fooled by a
    client after forwarding is switched off.
  - Bytes a header cannot carry (a UTF-8 `sub`, a space) and `%` are percent-encoded.
  - A header the edge sets, strips or authenticates by is refused at startup.

- **Every rate limit's `429` says when to come back.** `Retry-After` is the whole seconds, rounded
  up, until the limit would admit the request: for the per-IP, per-route and per-key limits, on the
  local limiter and the shared store alike (the Redis script now returns the wait instead of a
  bare refusal). An LLM budget's `429`, and a cost budget's `402`, carry the seconds until the
  budget's window turns over. The `RateLimit-*` headers of the IETF draft are not sent: the draft
  has changed shape between versions, and `Retry-After` is what clients act on.

- **`server.ops_token`: a bearer token for the ops data endpoints.** With one set (from
  `EDGEGUARD_OPS_TOKEN` or `_FILE`), `/__edgeguard/metrics`, `/tls` and `/upstreams` answer `401`
  without `Authorization: Bearer <token>`, on whichever listener serves them (the public port, or
  the admin listener with `admin_port` set).
  Health, readiness and the CSP report sink stay open. Off by default; hot-reloads.
  - With `admin_port = 0`, no token and authentication on, the edge logs at startup that these
    endpoints answer anyone (its metrics name the consumers it authenticates), and `doctor` warns.
    `doctor` also warns on a token under 16 characters.
  - DEPLOYMENT.md's new "Keep the ops endpoints private" section gives the three ways to close them.

- **Prebuilt static Linux binaries on each release.** `x86_64-unknown-linux-musl` and
  `aarch64-unknown-linux-musl`, as `eggrd-<version>-<triple>.tar.gz` (the binary, `LICENSE` and
  the reference `edgeguard.toml`), each with a `.sha256` and a Sigstore bundle: six files.
  - The binary is the file the image ships: each build leg exports it from the same build (the
    Dockerfile's new `binary` stage), then refuses it unless it is static and reports the
    release's version.
  - Signed keyless by the release workflow, so there is no key to hold, and verified with
    `cosign verify-blob` in the release job before anything is attached. The README shows the
    check.
- **Monitoring bundle 1.8.0: per-route SLOs, and the 0.7 listener series on the dashboard.**
  - Recording rules (group `edgeguard-slo`) for each route's 5xx share and share of responses
    over 0.5s, over 5m, 30m, 1h and 6h. They are the SLIs a control plane's SLO engine can read.
    A route with no errors records `0`, not nothing.
  - Two objectives as rules of their own: `edgeguard:slo_objective:availability` (`0.999`) and
    `edgeguard:slo_objective:latency` (`0.99`). Change one number and every alert follows.
  - Multi-window, multi-burn-rate alerts on each: a fast burn (14.4 times the budget over 1h and
    5m, critical) and a slow one (6 times over 6h and 30m, warning). None fires below 0.1 req/s
    (about 360 requests an hour), so one 5xx on a quiet route does not page.
  - `EdgeGuardTlsHandshakeFailureRatio` moved into the bundle from the reference monitoring setup,
    with its tests.
  - The API usage dashboard gains two rows:
    - requests in flight, the TLS handshake failure ratio, connections closed before a
      ClientHello, and requests in flight to each pool target;
    - each route's 30-day error budget left and its burn rate against the alerts' thresholds.
  - promtool unit tests cover the fast and the slow burn of both, the traffic floor, and the
    `0` a route with no errors records.

- **`server.allowed_hosts`: the names this edge serves.** Any other name gets `421 Misdirected
  Request` (outcome `misdirected`) before the WAF, authentication or a rate limiter spends anything
  on it: a scanner addressing the edge by its IP, a forged `Host`, an HTTP/2 `:authority` for
  another site.
  - The name checked is the one the upstream gets as `X-Forwarded-Host`, from 0.7.1's one host per
    request, so HTTP/2 and absolute-form targets are covered.
  - Matching ignores the port, one trailing dot and case.
  - `*.example.com` covers exactly one more label.
  - An address is served only when listed.
  - `/__edgeguard/*` is not checked.
  - The redirect listener uses the list when `tls.redirect_hosts` is empty.
  - An entry with a scheme, a path or a port fails startup.
  - `doctor` warns on a certificate or redirect name the list leaves out, and points at a WAF rule
    on the Host line that the list replaces.
- **Managed mode: the heartbeat says where the edge's policy came from.** The usage report
  carries `policy_source`:
  - `pushed`: pulled from the control plane, or the cached copy once the control plane has
    answered for it (a `304` for its ETag confirms it).
  - `cache`: restored from `control_plane.cache_path` at startup, and the control plane has not
    answered since.
  - `local`: no control-plane policy.

  The ETag alone could not tell a confirmed policy from the copy an edge restarted on while the
  control plane was unreachable. A control plane that predates the field ignores it.
- **Managed mode: the usage report says who the requests were for.** `consumers` lists each
  consumer's requests since the last report, busiest first, named as
  `edgeguard_consumer_requests_total` names them: the principal, `_anon` for requests with none
  (those refused before authentication included), `_over_cap` past `metrics.consumer_series_max`.
  - They add up to the report's `requests`. Both are now counted at the same point in the
    pipeline, after the response, where the consumer is known.
  - A report the control plane refuses puts each consumer's share back for the next one, as it
    already did the totals.
  - Bounded by the cap: 10,000 keys in one interval give at most the cap plus two entries.
  - `consumer_series_max = 0` leaves it out. A control plane that predates the field ignores it.

### Changed

- **A connector's connection ends when its certificate does** (`[connect]`, experimental). The edge
  checked a connector's certificate only at the handshake, so an open connection went on serving
  after it expired. The edge now checks it again every 10 s: once it is no longer good, the
  connection gets no new requests, those in flight have 30 s to finish, and it is closed. **Before
  upgrading**, check that no connector is running on an expired certificate, since it would stop
  serving: `openssl x509 -noout -enddate -in <certificate>`. From this release the edge also logs
  `expires_in_days` when a connector connects, for the first certificate in its chain to expire.

- **A PROXY v2 header whose TLVs run past its end is refused** as `invalid`, rather than served
  with them skipped: a trusted balancer does not send one, and a header that is not what it says
  is not believed for the client's address either. A balancer that sent such headers before
  0.8 was believed; its connections are now closed.
- **An API key can have a name, and an unnamed key's id no longer depends on the Rust
  version.** A key's principal (`apikey:<...>`) is what the access log, the metrics' consumer
  series, managed mode's usage reports (`consumers`), the per-key rate limit and an
  `[[egress.principal]]` list know the caller by.
  - `auth.api_keys` entries may be `{ name = "ci-runner", key = "sk_..." }`: the principal is
    `apikey:ci-runner`, the same when the key is rotated. Bare strings are still accepted.
    From the environment, `EDGEGUARD_NAMED_API_KEYS` takes `name=key` entries,
    comma-separated, split at the first `=` (`EDGEGUARD_API_KEYS` stays bare keys only: a key
    may itself hold `=`, as base64 padding does).
  - A name is 1 to 64 of `A-Z a-z 0-9 . _ -`, and not 16 lowercase hex digits (the shape of a
    bare key's id, reserved for those). Loading refuses an invalid name, a name used twice, an
    entry repeated, and one key under two names. These errors, and those for a malformed
    `EDGEGUARD_NAMED_API_KEYS` entry, give the entry's place and the rule, never its text (a
    bare key pasted there would otherwise be printed as a "name").
  - **A one-time change of consumer ids for existing deployments.** An unnamed key's id was a
    `DefaultHasher` value, which a Rust toolchain upgrade could change without notice. It is
    now the first 8 bytes of the key's SHA-256, in hex: stable across versions, but a new
    value once, on this upgrade. Usage reports, consumer series and access logs show unnamed
    keys under new ids from then on. Name your keys, and name the lists by those names, so
    consumer ids and principal lists stay stable.
    - **eggrd now refuses to start (and a hot reload is refused, keeping the running config;
      the two agree, on a managed edge too) while an `[[egress.principal]]` entry names an `apikey:<x>` that no configured key has as
      its name or id**, as an entry written with an old id does: it would apply to no one, and
      its key would get `egress.allow`, perhaps more than its list. Update such entries: the
      error lists every configured key's principal by index (`auth.api_keys[0] =
      apikey:ci-runner, auth.api_keys[1] = apikey:b2817799acd7f333`), never the key, so the new
      ids can be read from it; name the key or change the entry. A bare key's new id is also
      `printf %s "$KEY" | sha256sum | cut -c1-16`.
    - During a rolling upgrade, old and new replicas that share one Redis limiter count a bare
      key under two ids, so its `ratelimit.per_key` budget is in effect doubled while both
      versions serve. Naming the key does not help mid-rollout (the old replicas still use the
      old id); finishing the rollout ends it.
  - `doctor` warns of each unnamed key where keys are used (`auth.mode = "apikey"` or
    `egress.auth = "basic"`). An `apikey:<x>` list that names no key is no longer a `doctor`
    warning: loading refuses it, and `doctor` reports it as the config's build error.
  - **Managed mode: a pushed credential never takes a local principal list.** A policy's
    `[auth]` replaces the edge's keys and users, and `[egress]` is never pushed, so every
    `[[egress.principal]]` list is the edge's own and now binds only to the edge's own
    credentials. Without this, a pushed key named like a local one (`ci-runner`) would take the
    local `apikey:ci-runner` list without the local key's secret (with ids derived from the key,
    binding needed the secret), and a pushed Basic user `alice` would take the local `alice`
    list (as it could before this release). While a pushed `[auth]` is in force, every pushed
    credential gets `egress.allow`; the load-time refusal above applies to the local `[auth]`
    only, so a policy that revokes a key is never refused for it. The local file is still
    judged on its own: a restart builds it alone before the cached policy goes on top, and a
    hot reload under a pushed `[auth]` now checks its key lists alone too, so reload and restart
    agree. A file with an orphaned `apikey:` list is refused by both, never taken on a reload
    only for the next start to refuse it (which would leave the edge down for as long as the
    control plane is).
  - **Upgrade and rollback in managed mode.** An older eggrd cannot read a policy whose
    `auth.api_keys` holds a `{ name, key }` table: a running old edge refuses that policy and
    keeps serving its current one, and after a restart it ignores the cached copy, so with
    `boot_without_policy = "refuse"` it stops proxying and with `"local"` it serves under its
    local file. Do not push named keys until every edge runs this version, and take them out of
    the policy before rolling an edge back.
- **Egress mode: a tunnel's `200` reads `HTTP/1.1 200 Connection established`**, as Squid's
  does, no longer `HTTP/1.1 200 OK`. A script that matched the old reason phrase must match the
  new one, or the status code alone.

- **aws-lc-rs is the crypto library, in place of ring.** rustls, tokio-rustls, instant-acme and
  rcgen use its provider, reqwest takes the process default (`-no-provider`), and the direct
  digest/HMAC/random uses moved to its ring-compatible API. `jsonwebtoken` 9 → 10 with its
  `aws_lc_rs` backend, so ring is no longer compiled at all and there is still exactly one rustls
  provider. Library users: `edgeguard::tls::init_crypto()` (or `init_crypto_for`) must run before
  building a `reqwest::Client` of your own (or build it from `edgeguard::tls::reqwest_builder()`,
  which does), as reqwest has no provider without it; the binary does this itself.

- **Tracing joins the caller's trace properly.** A trace from an instrumented caller through the
  edge to an instrumented app is now one trace, with a span for each upstream attempt.
  - **The caller's sampled flag decides** whether the edge records a request
    (`tracing.follow_parent`, new, on by default: OpenTelemetry's default, parent-based
    sampling). `tracing.sample_rate` now decides only for requests that arrive without a valid
    `traceparent`. Before, the rate decided for every request: a trace the caller sampled lost the
    edge's span to it, and one the caller did not sample could be recorded and passed on as
    sampled. Where callers sample more than the edge did, more spans are sent; `follow_parent =
    false` keeps the old behaviour.
  - **`tracestate` is passed on** when the edge continues the caller's trace, as the W3C spec
    asks of every participant; it was dropped whenever `traceparent` was rewritten. One that
    arrives without a valid `traceparent`, so with a trace the edge starts, is dropped.
  - **One CLIENT span per upstream attempt**, under the request's SERVER span, with the HTTP
    client semantic conventions (`server.address`, `server.port`, `url.full` with the query
    redacted as the access log's is, `http.response.status_code`, `error.type` for a `4xx`, a
    `5xx` or no answer, and `http.request.resend_count` on a retry). The app is told the attempt
    that reached it in `traceparent`, so its span hangs under that attempt. A request the first
    target refused and the second answered has two. A span ends when the response's headers
    arrive.
  - A WebSocket handshake is traced like any request; it carried no trace context before.
  - A `traceparent` with flags or a version that are not hex, uppercase hex in any field, version
    `ff`, or a version `00` with a fifth field is not one: the edge starts a fresh trace, as for any
    malformed one.

### Fixed

- **Of several CRLs from one CA for one scope, the newest is used.** WebPKI checks a certificate
  against the first CRL authoritative for it (same issuer, and an issuing distribution point that
  covers it) and ignores the rest, so with two `crl_paths` files from one CA (or, now, a file and a
  pushed CRL) a revocation in the later one was not applied, and a stale earlier one kept
  `EdgeGuardCrlStale` firing. A CA's CRLs for one scope are now reduced to the one issued last
  (`thisUpdate`), and only that one is reported. Partitions with different scopes are all kept.

- **An edge the control plane refuses no longer orders certificates on its own budget.** When the
  fleet ACME lease request came back `401` or `403`, eggrd treated it like an outage and ordered
  under its local budget. The control plane returns those for a revoked or wrong edge credential,
  or when the edge's app requires a client certificate it did not present. The local budget cannot
  see the CA allowance the fleet shares, so a shut-out edge could spend it uncounted. Now a `401` or
  `403` that the control plane marks as its own (the `x-edgeguard-denial: edge` response header,
  sent by control plane 0.3.0 and later) and that carries its JSON error shape defers the order:
  the current certificate keeps serving, and the log names the new `refused` source. The same codes
  from anything in front of the plane, such as a WAF, a gateway's HTML page or an auth proxy's own
  `{"error": …}` answer, carry no marker and still count as an outage. On a renewal,
  `/__edgeguard/tls` shows the reason. At startup with no certificate on disk, eggrd refuses to
  start and names the credential to check. The next renewal check asks again, so fixing the
  credential restores issuance. Outages still fall back to the local budget as before: no answer,
  a timeout, a `5xx`, the plane's `429` throttle, or an unmarked `401`/`403`. Against a control
  plane older than 0.3.0, which does not mark its refusals, nothing changes. **Behaviour change:**
  with control plane 0.3.0 or later, an edge with a bad `[control_plane] edge_token` and no
  certificate on disk now refuses to start instead of ordering one.

- **The DLP NER model reads the whole message, not the first 256 tokens of the body** (`--features
  ner`). It was given the raw request or response body cut at `max_seq_len` tokens: in a chat
  request those are JSON keys, the model name and the system prompt, so the user's latest message,
  which comes last, was never read for names, addresses or organizations. Now:
  - A JSON body is read as its string values (message text), without keys, identifier values
    (`model`, `role`, `id`, …) or inline `data:` images; spans map back to the body through
    escapes such as `\u00e9` and `\n`, so redaction keeps the JSON valid. Other bodies are read
    whole.
  - Text longer than `max_seq_len` tokens is read in overlapping windows (a quarter overlap), up to
    `[llm.dlp.ner] max_windows` (default 8); past it the last windows are read and the scan is
    counted as truncated. Truncation or padding set in the model's `tokenizer.json` is turned off;
    a model exported with a fixed sequence length gets each window padded to it instead.
  - A body that is not exactly one JSON object or array (`[Draft] Alice …`, text after the JSON)
    is read whole. An entity the model reads across two values is redacted in both, and `mask`
    keeps the last four decoded characters (`Smit\u0068` keeps `mith`).

- **The NER model no longer runs on a request thread.** A buffered scan runs it on the blocking
  pool, at most `max_concurrent` at once (default one per CPU, shared across a reload that keeps
  the limit) and waits for it at most `timeout_ms` (default 1000), time waiting for a slot
  included. The deadline stops the wait, not a run already started: that run keeps its slot until
  it ends, so later scans can time out behind it. A model that does not finish adds no findings,
  or, with `on_unavailable = "block"`, blocks the payload as block mode does (`403` inbound,
  response withheld). The telemetry content capture uses the same path, and under `block` leaves
  the content out of the span; the budget is settled before the response is captured.

- **A streamed request body is scanned without the NER model**, as streamed responses always were;
  it ran the model on each chunk on the request thread.

- **In managed mode, `doctor` and the startup log count a JWKS URL the control plane pushes.** The
  policy replaces `[auth]`, `jwks_url` included, but the JWKS client reaches that URL with this
  file's keys (`[auth.jwt]`'s, and so `[outbound]`'s). Both read only this file, so unless it set
  an `https://` `jwks_url` they did not count that client among `[outbound]`'s users. `doctor`
  also missed the certificate it presents when no other client did: `[auth.jwt]`'s own, or
  `[outbound]`'s when the control plane's client has one of its own. They now list it as
  `auth.jwt if the control plane pushes a jwks_url (…)`, with the keys it takes for an
  `https://` URL, and `doctor` lints its certificate.

- **A URL written `HTTPS://` is https everywhere.** A scheme is case-insensitive and the clients
  lowercase it, so such a URL was already dialled over TLS, but some checks compared the text with
  `https://` and took it for plain http:
  - A section on `HTTPS://` (`log.ship`, `tracing`, `metrics.otlp`, `auth.jwt`, `alerts`, …) had
    its own `ca_path` or client certificate refused at load ("is not https://"), and did not take
    `[outbound]`'s CA and certificate, so a private-CA endpoint failed verification; `doctor` and
    the startup log did not list it among `[outbound]`'s users.
  - `tls.acme.directory_url = "HTTPS://…"` was refused at load.
  - `server.upstream = "HTTPS://…"` (or `HTTP://…`) made `/__edgeguard/ready` answer `503` on
    every probe: the upstream's address could not be read from it.
  - An `HTTPS://` pool target whose health check goes to another port or host was checked with
    the TLS settings of where the check dials, not its own, so a target on a private CA could be
    marked down; `doctor` also failed to warn about an `[[upstream_tls.targets]]` entry for that
    check address, which is never used.

- **A restart during a control-plane partition no longer loses the usage served since it began.**
  A refused usage report was put back in memory only, so the course's Day 3 drill (a WAN cut, a
  restart, then healing) billed none of the requests served before the restart.
  - With `control_plane.cache_path` set, the unsent usage is kept in `<cache_path>.usage`
    (`0600`): after each refused report, and at shutdown before the last attempt.
  - The next run reads it back and reports it with its first delta. The file is removed once a
    report is accepted.
  - It is one record, superseded by each write, so a long partition does not grow it.
  - A spool written for another control plane or tenant is ignored.
  - The process now waits up to 5 s at exit for that last report.
- **Requests answered while a graceful stop drains are in the last usage report.** The reporter
  stopped on the signal, so its last report went out before the drain: everything answered
  during it (up to `server.drain_timeout`) was counted after and never reported. It now stops
  once the public listener has drained, with the wrapped app. A report already on its way gets
  2 s to be answered, so a plane that took it does not see its usage again in the last report;
  one still unanswered after that is abandoned and its usage kept on disk with the rest (with
  `cache_path`), so a cut network cannot hold it past the 5 s the process waits.
- **Every request outcome has its own series.** `edgeguard_requests_total` counted `ip_denied`,
  `cors_preflight` and `ws_upgrade` as `outcome="other"`, so a spike of `[access]` denials did not
  show on the dashboards; each now has its own label, as on the access log, and the `other` series
  is gone (nothing is counted under it). The outcomes are a type (`metrics::Outcome`), so one
  without a series cannot be written. In managed mode an `ip_denied` request now counts in the
  usage report's `blocked`, with the other requests the edge denied by policy.
- **A CIDR's prefix length is digits only.** `10.0.0.0/+8` and `0.0.0.0/+0` were read as `/8`
  and `/0` (Rust's integer parse takes a leading `+`), so `0.0.0.0/+0` in `egress.sources` was
  every address while neither a reader nor the Helm chart's open-proxy guard saw a `/0`. Any
  prefix that is not ASCII digits (`/+8`, `/-8`, `/ 8`, `/`) is now refused at load, on every
  config key that takes a CIDR: `[access]` `allow` and `deny`, `egress.sources` and `allow`,
  `server.trusted_forwarders`, `server.proxy_protocol_trusted` and
  `trusted_client_cert_header.trusted_proxies`. Leading zeros (`/08`) are still read.


## [0.7.3] — 2026-12-07

A security and fix release on 0.7.2. The ACME account key was written readable by other users on
the host, and how long a Basic-auth refusal took told a guesser which user names exist. It also
stops Basic auth with argon2 hashes from stalling the edge, closes idle upstream connections
before the upstream does, hot-reloads an in-place ConfigMap edit, and stops a stale LLM budget
ratio from keeping an alert firing.

**Upgrading.** No config change is needed. Three things behave differently:
- An idle upstream connection is closed after 4 s, not 90 s (`validation.upstream_pool_idle_timeout`,
  new; `"0"` keeps them with no limit).
- With `mode = "basic"` and argon2 hashes, a request that needs a hash while every hashing slot is
  taken is answered `503` with `Retry-After: 1` (`outcome="auth_busy"`, a new label value) rather
  than queued (`auth.max_concurrent_hashes`, new; `0`, the default, is the CPUs, at most 4).
- At startup with ACME on, an `account.json` or `tls.key_path` others can read is made `0600`, with
  a warning naming it.

### Security

- **The ACME account key is no longer readable by other users on the host.** `account.json` was
  written with the process umask, so `0644` as a rule, and it holds the account's private key:
  anyone on the host could act as the account, revoking its certificates among other things.
  - It is now written `0600`, atomically, in a `tls.acme.cache_dir` the edge creates `0700`.
  - At startup with ACME on, an `account.json` or `tls.key_path` that others can read is made
    `0600`, with a warning naming it. The issued key was already written `0600`; this covers
    one left loose by an older build, a restore or a config-management run.
  - The reference deployments' `chmod` workaround can go once they run 0.7.3.
- **How long a Basic-auth refusal takes no longer tells which user names exist.** A name not in
  `auth.users` was refused at once, and a configured one only after its argon2 hash, about 20 ms
  later, so the delay told a guesser which names to try passwords for. A missing name is now
  checked against a stand-in hash with a configured user's parameters. Plaintext users (dev mode,
  which `doctor` warns about) are compared at once, so with any of them configured their names can
  still be told apart; with plaintext users only, nothing is hashed, as before.

### Fixed

- **Basic auth with argon2 hashes no longer stalls the edge, and a client pays for one hash, not
  one per request.** Each request's password was hashed on the async worker serving it: about
  20 ms in which every other connection on that worker waited, health checks included. As many
  such requests at once as there are CPUs held every worker, and the edge served about 50 of them
  a second per core.
  - A password that checked out is remembered for five minutes, by an HMAC of the user, the stored
    hash and the password under a key made at startup: the password is not kept, and a changed
    hash does not match. A wrong password is never remembered. A reload or a pushed policy keeps
    them, so it does not send every signed-in client back to a hash at once.
  - Requests carrying the same credentials while they are being checked share the one hash, so a
    browser opening a page costs one.
  - Hashes run on blocking threads, at most `auth.max_concurrent_hashes` at once (new; `0`, the
    default, is the CPUs, at most 4), each about 19 MiB. A request that needs one more while every
    slot is taken is answered `503` with `Retry-After: 1` at once, counted as
    `outcome="auth_busy"`, rather than queued: a stream of wrong passwords costs the slots, not the
    workers or memory without bound.
  - A remembered password now takes about 1 µs to check, against 20–30 ms for a hash.
- **Idle upstream connections are closed after 4 s, not 90 s** (`validation.upstream_pool_idle_timeout`,
  new). The client kept hyper's default idle timeout, 90 s, which outlives most upstream
  keep-alives (Node.js: 5 s), so the edge could send a request into a connection the upstream was
  closing and answer `502`. It also kept a rotated `[upstream_tls]` client certificate from
  reaching an upstream the edge stayed connected to.
  - The default, `4s`, is under Node's 5 s. `"0"` keeps idle connections with no limit. Read at
    startup.
  - The client now has a timer, so expired connections are closed in the background rather than
    left open until the next request finds them.
- **An in-place ConfigMap edit is hot-reloaded.** The kubelet updates a ConfigMap volume by
  re-pointing a `..data` symlink, and the config watcher kept only events naming the config
  file, so a running edge on Kubernetes ignored the edit while its log said hot reload was on.
  - Any change in the file's directory now makes the edge look again; it reloads when the path
    leads somewhere else or the file holds something else. Another file in the directory
    reloads nothing, and a write that changes nothing reloads nothing.
  - A config mounted on its own (a single-file bind mount, or a Kubernetes `subPath`), which
    no edit outside the container reaches, is named in a warning at startup.
- **`edgeguard_llm_budget_consumed_ratio` reads `0` once its budget's window has ended.** It was
  the ratio of the last request admitted, kept until the next one: an edge with no LLM traffic
  since went on reporting a window long over, and the highest across edges kept a near-limit
  alert firing. A late sample from an earlier window no longer replaces the current one.

## [0.7.2] — 2026-11-06

A security release on 0.7.1. Anyone could POST to a managed edge's CSP report sink and have every
report relayed to the control plane as its own request. The sink now rate-limits each client,
drops what is not a CSP report, and forwards identical reports folded into one request with a
count. Standalone edges forward nothing, but get the same per-client limit and parsing on the
sink. The binary, the image and the config file need no change; a library user should read
"Using `eggrd` as a library" below.

### Security
- **The CSP report sink can no longer be used to flood the control plane.** `POST
  /__edgeguard/csp-report` is public by necessity, and in managed mode every report used to become
  one request to the control plane, from a task spawned per report, before the body was parsed — so
  anyone could drive an unbounded number of outbound requests through any managed edge. Now:
  - **Each client address has a budget** (120 reports a minute, 60 at once), resolved the same way
    the proxy resolves its client (`server.trust_forwarded_for`, `forwarded_hops`,
    `trusted_forwarders`). Past it the sink answers `429`. Idle addresses are pruned at most once
    every 10 s, and while 100 000 addresses are tracked new ones are answered `429` too, so a
    flood from many addresses can neither grow the limiter without bound nor make every request
    scan it.
  - **The body is parsed first.** Anything that is not a `report-uri` style CSP report is counted
    and dropped, never forwarded; the sink still answers `204`, as browsers expect.
  - **Reports are folded.** Identical `(directive, blocked URI)` pairs are sent every 10 s as one
    request with a `count`, at most 64 pairs and 10 000 reports per pair per interval, from one
    background task. Reports past either limit are counted as `overflow`, not sent.
  - **Query strings and fragments are stripped** from `blocked-uri` and `document-uri` before
    anything is kept or forwarded: the page URL a browser reports can carry a session id.
  - New series: `edgeguard_csp_reports_dropped_total{reason}` (`rate_limited`, `invalid`,
    `overflow`) and `edgeguard_csp_forward_requests_total{result}`.

  A control plane that predates `count` accepts the folded requests and counts each one once.

### Changed
- **Using `eggrd` as a library:** `proxy::AppState` has a public `csp` field (the sink), so a
  struct literal of it must name it (`csp: Arc::new(csp_sink::CspSink::new())`).
  `CpClient::forward_csp` is gone: `cp::csp_flush_loop` drains the sink and sends each folded
  report with `CpClient::send_csp`. `proxy::csp_report` now reads the connection's address
  (`ConnectInfo<SocketAddr>`) to find the client, as the proxy handler already did, so a router
  that mounts it on its own must be served with connect info. The new `csp_sink` module is public.

## [0.7.1] — 2026-11-05

A security release on 0.7.0. It fixes two holes: credentials in a configured URL reached the logs,
and the WAF's Host allow-list rule could be bypassed over cleartext HTTP/2, with an absolute-form
target, or with no `Host` at all. Read "Upgrading from 0.7.0" before rolling it out: an HTTP/1.1
or HTTP/2 request with no host, or one whose hosts disagree, now gets `400` (an HTTP/1.0 request
without `Host` is still served, or refused with `403` by the Host allow-list rule), and WebSocket
handshakes now go through the WAF. Crate users: 0.7.1 changes the library API (see "Library API"
under "Upgrading from 0.7.0"). It also carries what was merged since 0.7.0:
`server.trusted_forwarders`, reporting of unknown config keys, and LLM metering of Anthropic
Messages and OpenAI Responses traffic.

### Security

- **A WAF Host rule was bypassed over cleartext HTTP/2.** On a plain listener, an HTTP/2
  prior-knowledge (`h2c`) client carries the host in `:authority`, with no `Host` header line, so
  the WAF's `headers` location had nothing to match: the Host allow-list rule from
  `deploy/reference/tools/host-rule.sh` answered `403` to `curl --http1.1 -H 'Host: evil.example'`
  and `200` to the same request with `--http2-prior-knowledge`, and the app still received
  `X-Forwarded-Host: evil.example`. The TLS listener was not affected (its ALPN offers only
  `http/1.1`). The edge now has one effective host per request: `Host` as sent when there is one, else the
  HTTP/2 `:authority` (without the scheme's default port). A target's authority (HTTP/2
  `:authority`, or an HTTP/1.1 absolute-form target, which RFC 9112 says wins over `Host`) must
  agree with `Host`, case and the default port aside. The WAF always sees the effective host as
  its one `host:` line, `X-Forwarded-Host`, the span's
  `server.address` and the `:80` redirect use the same value, and a request whose authority and
  `Host` differ, or that sends `Host` twice, is refused with `400` (outcome `bad_request`, RFC 9113
  §8.3.1). So is a `Host` that is not visible ASCII text: the WAF reads header values as text and
  skipped it, so it too went past the rule. **A request with no host at all also slipped past the rule** (it needs a `host:` line
  to match, and its regex engine cannot say "absent"), over TLS and plain HTTP alike: an
  HTTP/1.1 or HTTP/2 request with no `Host` and no authority is now refused with `400`, as RFC 9112
  §3.2 and RFC 9113 §8.3.1 require, before the WAF runs. An empty or blank `Host:` counts as none
  (0.7.0 served it, with an empty `X-Forwarded-Host`). An HTTP/1.0 request may lawfully omit
  `Host`: it is still served, and the WAF sees an empty `host:` line, which the Host allow-list
  rule refuses (`403`). WebSocket upgrade handshakes, which went straight to the tunnel, are now
  screened by the WAF on their path and headers too.

- **Credentials in an upstream URL reached the logs.** With `server.upstream`, a route's `target`
  or a pool target written as `http://user:pass@host`, the `upstream unreachable` and `upstream
  timed out` warnings (and the pool's "trying the next target") printed the full URL, password
  included; at trace level the HTTP client's own connection-pool logs did too. The access record
  already named the upstream as `scheme://host:port`. Now one helper replaces URL userinfo with
  `***` in these places:
  - the upstream failure warnings, on the normal and the WebSocket path, and pool failover (only
    the configured URL is redacted there, never the request's path, so an `@` in a path keeps
    the upstream host in the line);
  - error chains from the upstream client, which also feed `/__edgeguard/upstreams`
    (`last_connect_error`, health-check results) and the health-check logs;
  - errors about a bad pool target, a Redis URL (`ratelimit.redis_url`, `llm.redis_url`) or an
    `[outbound]` section's URL, in startup errors and in `edgeguard doctor`'s output, every line of
    which is now redacted;
  - the startup lines naming the upstream, the log-ship, tracing and OTLP endpoints and the ACME
    directory, and the egress proxy (which used to keep the user name);
  - the send-failure warnings of log shipping, span shipping, the OTLP metrics push, LLM
    telemetry and the alert webhook (all five go through the upstream client's error chain).
    These did not leak in 0.7.0: reqwest moves URL userinfo into Basic auth and quotes the URL
    without it. The redaction guards against that changing, and a test runs the first three
    against a credentialed collector that refuses;
  - control-plane, JWKS, ACME and certificate-renewal errors, including `last_renewal.error` on
    `/__edgeguard/tls`.

  Upstream requests and active health checks are now built from the URL without its userinfo.
  Both go through the proxy's own HTTP client (hyper), which does not turn URL userinfo into an
  `Authorization` header, so the upstream received no credentials from it before and receives
  none now (a test asserts what the upstream sees); the client's trace logs no longer print it.
  To authenticate to an upstream, set the header on the app side or in front of it. Hash routing,
  sticky cookies and duplicate detection still key on the URL as configured, so two pool entries
  that differ only in credentials stay two targets; they are one backend on the wire, and
  `doctor` now warns about them. The edge's other
  clients (control plane, log shipping, tracing, OTLP metrics, alerts, JWKS) use `reqwest`, which
  does send URL userinfo as Basic auth: their URLs are unchanged and keep working; only what
  they log is redacted. The redaction over-hides rather than leaks: from `://`, everything up to
  the last `@` before the next whitespace is hidden, and when there is no `@` before it, up to the
  next `@` on the same line that comes before another `://`. So a password with `;`, `,`, `'`, `)`,
  or even an unencoded `/`, `?`, `#`, `"`, `` ` `` or a space in it is hidden whole. The cost: a
  logged path that contains an `@` is hidden too, and so is the text between a clean URL and an
  email address later on the same line (`http://a:1 failed; contact ops@example.com` is logged as
  `http://***@example.com`).

### Fixed

- **LLM metering, and so budgets, now see Anthropic Messages and OpenAI Responses traffic.** Only
  OpenAI Chat Completions' `prompt_tokens`/`completion_tokens` were read. Those two APIs report
  `input_tokens`/`output_tokens`, so their requests were metered `no_usage`, the budget
  reservation was released, and a token or cost budget never bound on them.
  - **Anthropic:** cache reads and writes count as input (Anthropic reports them beside
    `input_tokens`), and the reads as cached. Cache writes are priced at the input rate, not
    Anthropic's cache-write premium.
  - **Responses:** cached and reasoning tokens come from `input_tokens_details` and
    `output_tokens_details`. `max_output_tokens` sizes the budget reserve, as `max_tokens` does.
  - **Streams are read as they pass.** The meter kept only a stream's last 16 KiB. That held
    OpenAI's final usage frame, but not Anthropic's `message_start`, which carries the input side
    at the start of the stream, or a long Responses `response.completed`. Each line is now read as
    it arrives, keeping only the line being read.

### Upgrading from 0.7.0

- **A request with no host, or two, now gets `400`** (outcome `bad_request`): an HTTP/1.1 or
  HTTP/2 request with no `Host` header and no authority (RFC 9112 §3.2 already requires one), a
  request whose HTTP/2 `:authority` or absolute-form target differs from its `Host`, `Host`
  sent twice, and a `Host` that is not visible ASCII text (0.7.0 served that one, unchecked by
  the WAF). Browsers, `curl`, load-balancer and kubelet health checks all send a host and are
  unaffected; an HTTP/1.0 client without `Host` is still served. **With the Host allow-list
  rule (`host-rule.sh`), an HTTP/1.0 request without `Host` on a proxied path is now refused
  (`403`)**: 0.7.0's WAF had no host line to match and passed it. Some health checkers send
  exactly that (HAProxy's default `option httpchk`); point them at `/__edgeguard/health`, which no
  host check or WAF rule applies to. The `/__edgeguard/*` endpoints
  are not behind this check.
- **An HTTP/2 intermediary that rewrites `host` but not `:authority`, or the reverse, now gets
  `400`** on every request it forwards: the two must name the same host (RFC 9113 §8.3.1), and
  0.7.0 forwarded such requests with the WAF checking one and the app possibly using the other.
  There is no switch. After upgrading, check `edgeguard_requests_total{outcome="bad_request"}`; a
  steady count from one peer is such an intermediary, and the debug log line "request refused:
  bad host" says which rule it broke. An absolute-form HTTP/1.1 request whose target names a
  different host from its `Host` is refused the same way.
- **WebSocket upgrade handshakes now go through the WAF.** With
  `validation.websocket_passthrough` and the WAF in `block` mode, a handshake's path, query and
  (with `inspect_headers`) headers are screened by every enabled rule, the built-in SQLi, XSS and
  path-traversal sets included; 0.7.0 tunnelled them unscreened. A WebSocket URL that carries a
  token in its query can now be refused (`403`). Run the WAF in `report` mode for a while first
  and read `edgeguard_waf_hits_total` and the "WAF rule matched (report-only)" warnings.
- **Upstream URLs lose their userinfo when loaded** (see Security). The proxy's client never sent
  it, so upstreams see the same requests as before. Nothing to do.
- **`server.trust_forwarded_for = true` now wants `server.trusted_forwarders`.** Without the list
  it behaves as in 0.7, with a `doctor` warning and a line at startup and after each reload.
  **From 0.9 that combination fails startup.** Set it to your balancer's addresses.
- **`doctor` now fails on a config key the parser ignores.** A misspelt or retired key used to
  keep its setting's default without a word. If `doctor` gates your deploys, fix or remove the
  keys it names. The proxy itself only logs them and starts as before.
- **Library API (crate users only).** 0.7.1 changes the public library API, although it is a
  patch release. The `edgeguard` binary, the `mancube/eggrd` image and the config file are not
  affected. Three changes break code that uses `eggrd` as a library:
  - `WafEngine::evaluate` takes a required `host: Option<&str>` argument
    (`evaluate(path, headers, host, body)`). Pass the request's host to have it read as the one
    `host:` line in place of any `Host` header, as the proxy does, or `None` to read the
    headers as they are. A caller screening a request whose host is only in an HTTP/2
    `:authority` must pass it, or a Host rule never sees it.
  - `ServerCfg.forwarded_hops` is now a `ForwardedHops` (`Count(n)` or `Auto`), not a number:
    write `forwarded_hops: ForwardedHops::Count(2)` where you wrote `forwarded_hops: 2`, and
    update any code that reads it as a number. `..Default::default()` does not help here.
  - `Config` has a new public field, `unknown_keys`: a `Config` struct literal must name it or
    end in `..Default::default()` (`Config` and `ServerCfg` both implement `Default`).

  Pin `eggrd = "=0.7.0"` until you update those call sites.

### Added

- **`server.trusted_forwarders`: whom `X-Forwarded-For` is believed from.** 0.7 took the entry the
  balancer appended, so a client could no longer choose its address *through* the balancer, but
  the header was still believed on every connection: anything that reached the traffic port
  directly (another pod, a host in the VPC; the EKS run showed it from an in-cluster pod) wrote the
  whole header and chose its address.
  - The headers, `X-Forwarded-Proto` too, are believed only on a connection whose **TCP peer** is in
    the list, never an address a header or a PROXY header names. Any other peer is served as
    itself, not refused, and counted `edgeguard_forwarded_for_total{result="untrusted_peer"}`.
  - `forwarded_hops = "auto"`, with the list: the client is the rightmost entry outside it, for a
    chain whose length varies. Only the entries walked over and the chosen one are parsed, so
    garbage a client writes further left cannot force the fallback. At most 32 are walked.
  - `EdgeGuardForwardedForUntrusted` in monitoring bundle 1.7.0: most requests ignored for 15m,
    usually because the balancer's addresses changed.
  - `doctor`: warns on `trust_forwarded_for` without the list, and on a guarded
    `[trusted_client_cert_header]` beside an unguarded `X-Forwarded-For`; an overlap with
    `proxy_protocol_trusted` is an error. A `/0`, a list without `trust_forwarded_for`, and
    `"auto"` without a list fail at load.
- **Unknown config keys are reported.** `[auth] mdoe = "jwt"` used to leave `auth.mode` at its
  default, `none`, without a word. Now the startup log, and the log of every reload, say
  `unknown key auth.mdoe (did you mean auth.mode?)`, and `doctor` reports it as an error.
  - The check replays the parser itself, so it cannot drift from it. In the sections that take
    the outbound keys (`[control_plane]`, `[log.ship]`, `[tracing]` and the rest), where serde
    used to drop unknown keys unseen, they are caught too.
  - A key inside an array of tables is named by its place, e.g.
    `upstreams[1].health_check.paht`. A map's own keys (`[auth.users]`, `[llm.models]`) are yours
    and never reported, but what is inside them is checked.
  - The crate's example, reference-deployment, load-test and workshop configs are tested to have
    none.

- **`EdgeGuardProxyProtocolRefusedLowRate`, also in monitoring bundle 1.7.0:** a listener that
  refused every PROXY connection in the last hour and proxied none, for 30m. It is the low-traffic
  case of `EdgeGuardProxyProtocolRefused`, which a quiet listener never reaches at one refusal
  every 10s.

### Docs

- **Security guides for eggrd users** (`docs/security/`): a hardening checklist of 77 items with
  stable IDs (`EG-HARD-001`…) grouped by layer, each with why it matters, the exact 0.7.0 config,
  how to verify it, its severity and the reference setup that implements it (also as
  `checklist.yaml`); logging and evidence (every access-record field and event, retention,
  integrity, shipping with Vector, Fluent Bit and CloudWatch, and jq, LogQL and Logs Insights
  queries); and an incident-response runbook (triage, evidence scripts for Docker and Kubernetes,
  most containment levers timed against a running 0.7.0, eight playbooks). Every config block
  passes `edgeguard doctor` on 0.7.0 and every key was checked against `src/config.rs`; the jq and
  LogQL queries were run on a synthetic log; the CloudWatch Logs Insights queries are written to
  the documented grammar and were not run. Found while testing:
  - an in-place ConfigMap edit did hot-reload on k3s v1.31.14 (containerd), 27–62 s after the
    edit, four times out of four; one run on k3s v1.33.4 (Docker runtime) saw no reload, and
    other platforms are untested, so do not depend on it (the reference README and the 0.8 plan
    said it never does; both are corrected);
  - two security bugs in 0.7.0 and earlier, fixed in this release (the Security entries above): the
    `upstream unreachable` and `upstream timed out` lines printed credentials embedded in an
    upstream URL, and the WAF Host-allowlist rule did not see an HTTP/2 `:authority` (h2c prior
    knowledge on the plain listener) or a request with no `Host`. The guides give the 0.7.0
    reproduction and mitigations (EG-HARD-082, EG-HARD-165) for edges not yet upgraded;
  - `ip_denied`, `cors_preflight` and `ws_upgrade` are counted as `outcome="other"` in
    `edgeguard_requests_total` (API.md now says so), and the ACME account
    file is written `0644`: both planned for 0.8.0.
- **Tested reference deployments for 0.7** (`deploy/reference/`): one VM with Docker Compose, Kubernetes
  with kustomize (a LoadBalancer and a hostPort variant), an AWS NLB with PROXY protocol v2, L7
  balancers and chains (an ALB, CloudFront → ALB, GCP's external Application Load Balancer, ALB mTLS
  passthrough, `trusted_proxy_names`), a hybrid on-prem/cloud pool with mTLS to upstreams and ACME
  through an egress proxy, and Prometheus + Grafana with monitoring bundle 1.6.2 plus a dashboard
  and two alerts for the 0.7 listener series. Each has a README with a hardening checklist and a
  `smoke.sh` that brings it up and checks it; the cloud-only parts are validated (kubeconform,
  `terraform validate`) and their eggrd side is run against local stand-ins. `tools/host-rule.sh`
  writes the interim Host allow-list WAF rule until `allowed_hosts` lands.

### CI

- **The release now guards its image tags after it finishes, and runs once per release.** On
  0.5.0, 0.7.0-rc.1 and 0.7.0, about 22 minutes after the tag, `mancube/eggrd:X.Y.Z` (and on
  0.7.0 `latest`) were overwritten by an amd64-only image built outside the release workflow,
  after that workflow had pushed and verified the multi-arch index; `X.Y` stayed correct. The
  release workflow now runs one pipeline per release (the tag-push run stands down when a
  release exists for its tag), writes all tags only from the multi-arch index, asserts that
  every tag it wrote is that index with `linux/amd64` and `linux/arm64`, and then watches the
  tags for 45 minutes. A tag found overwritten is re-pointed to the index and the release fails,
  so the overwrite is fixed and reported instead of shipping silently. `0.5.0` and `0.7.0-rc.1`
  are still amd64-only on Docker Hub; pull `0.5` or `0.7.0` for both architectures.
- **The Windows test leg is green again.** It had failed since 0.7.0-rc.1, on eleven tests that
  assumed Unix and a twelfth that failed on Windows' timer only sometimes; eggrd itself behaved correctly on Windows in every case. The tests now hold on
  both: a certificate or CRL path in a metrics label is compared as the exposition escapes it
  (a Windows path's backslashes are doubled); a PEM folded onto one header line is split with
  `lines()`, since the test PKI writes CRLF on Windows; the tests that refuse a connection
  allow for the two seconds Windows takes to refuse one on loopback (it retries the SYN after
  the RST), in their timeouts, poll deadlines and ejection cap, and the drain test checks that
  serve is still running before it makes that connection; the dripped-header test paces its
  bytes against a schedule, as Windows rounds each sleep up to its 15.6 ms tick; and the ACME
  test's `SSL_CERT_FILE` half runs only where the platform verifier reads that variable, as on
  Windows and macOS it asks the OS store instead.

## [0.7.0] — 2026-11-03

eggrd 0.7.0: it stays up, shows who called what, and encrypts every hop. This section is written
for an upgrade from 0.5.0. It collects 0.7.0-rc.1, the published release candidate, and
0.7.0-rc.2, which was tagged but never published. The `[0.7.0-rc.2]` and `[0.7.0-rc.1]` sections
below keep the history. There was no 0.6.0: its hardening work ships here.

- **Hardening:** limits on slow and excess connections, graceful drain, and the last-known-good
  control-plane policy on disk.
- **API-usage monitoring:** series per route, per consumer and per upstream, schema-2 access
  records, and monitoring bundle 1.6.2.
- **Mutual TLS on every hop:** to clients, to upstreams, and to the control plane and every other
  outbound client, with private CAs and an egress proxy.
- **Hybrid connectivity:** health-checked upstream pools, PROXY protocol, and client certificates
  forwarded by a TLS-terminating balancer.

Tested end to end on EKS behind an NLB with PROXY protocol v2, an NLB doing mTLS passthrough, and
an ALB in mTLS passthrough mode.

### Security

- **A credential header sent twice could pass the edge with one value and reach the app
  with another.** The auth gate read the first `Authorization` (or API-key header), but the
  request was forwarded with the last, so an API key, Basic credentials or a JWT the edge checked
  could arrive at the app as a different token. An app that trusts the edge's check (decoding a
  JWT it does not verify again, telling tenants apart by key) would then act on a credential the
  edge never saw. Reproduced against the previous build: two `X-API-Key` headers, a valid one
  first, passed, and the upstream received only the second.
  - Whenever the edge authenticates with a header, a request carrying that header more than once
    is now refused with `401` and never reaches the app. The edge cannot know which copy the app
    will read, and RFC 9110 allows a client one.
  - Which header counts: `Authorization` for `basic` and `jwt`. For `apikey`, the configured
    header, and `Authorization` too when the key comes from it instead: the configured header
    absent, or holding bytes that are not text (found in review).
  - `mode = "none"` and `"mtls"` read no header, so they forward duplicates for the app to judge.
    An `apikey` request whose key is in its own header does the same for `Authorization`.
- **Any client could choose its address through an L7 balancer.** With
  `server.trust_forwarded_for = true`, the client IP was the *first* `X-Forwarded-For` entry. A
  balancer appends the address it saw after whatever the client sent, so the first entry is the
  client's own writing. Any client could therefore pick its address through the balancer: a new
  per-IP rate-limit bucket on every request, a way past `[access]` deny rules (or into allow
  rules), and a forged address in the access log, shipped log records, spans and the
  `X-Forwarded-For` the app receives. Letting only the balancer reach EdgeGuard did not help,
  since the balancer forwards the header. The client is now the entry `server.forwarded_hops`
  (default `1`) from the right: the one the trusted proxy appended. Several header lines are read
  as one list; a header with fewer entries, or a chosen entry that is not an address, falls back
  to the TCP peer. Every consumer of the client address goes through the one resolution, made
  once per request: rate limits, `[access]`, pool hashing on `client_ip`, the access log and
  shipped records, spans (which used the TCP peer before) and the upstream's forwarding headers.
  LLM metering is keyed by virtual key, not address. Found by the eggrd site review (#1718).
- **The client's other address headers reached the app unchanged.** Only `X-Forwarded-For` was
  replaced upstream; `X-Real-IP`, `True-Client-IP`, `Forwarded` (RFC 7239) and `X-Forwarded-Host`
  passed through as the client wrote them. Frameworks that prefer them (Go chi's `RealIP` reads
  `True-Client-IP` and `X-Real-IP` first) saw a client-chosen address despite the edge, and a
  client could send an `X-Forwarded-Host` that differed from the `Host` it asked for. On the
  normal and the WebSocket path alike, `X-Real-IP` is now the resolved client, `Forwarded` is
  replaced with `for=<client>;proto=<proto>` (an IPv6 client quoted and bracketed),
  `X-Forwarded-Host` is the `Host` the edge received, and `True-Client-IP` is removed. `Host` is
  still the client's choice and EdgeGuard has no allowed-hosts check, so an app that builds links
  (a password-reset email) from either header must still validate the host itself. Found by the
  post-merge review of #1721.

### Upgrading from 0.5

- **Connecting to an upstream now times out after 5 s** (`validation.upstream_connect_timeout`).
  An upstream that drops packets used to answer `504` after 30 s; it now answers `502` after 5 s.
  Set `"0"` to restore the old behaviour.
- **A client that sends its credential header twice now gets `401`.** This covers
  `Authorization` for `basic` and `jwt`, and the key header for `apikey`. A request like that used
  to be checked against one value and forwarded with another; see Security above. Under
  `auth.mode = "none"` or `"mtls"` duplicates are still forwarded.
- **A repeated header now reaches the app with every value, in order,** where it used to arrive
  with only its last value. An HTTP/2 client's several `Cookie` headers arrive as one, joined with
  `"; "`.
- **ACME requests time out:** 10 s to connect and 30 s per request. Before, they had no timeout.
- **A bad ACME client setting now fails at startup.** The client is built at startup even when a
  certificate is already on disk, so a directory that is not `https://`, an unreadable `ca_path` or
  a malformed proxy stops the edge then, rather than failing the renewal two months later.
- **Library users:** `UpstreamRoute` gained fields, and `ServeOpts` and `HealthCheckCfg` are new
  public structs that will keep growing. All three implement `Default`, so build them with
  `..Default::default()` rather than listing every field.
- **With `server.trust_forwarded_for`, the client is now the `X-Forwarded-For` entry
  `server.forwarded_hops` from the right** (see Security above). Set `forwarded_hops` from what the
  proxies in front append, before upgrading:
  - **GCP external Application Load Balancer: set `forwarded_hops = 2`.** It appends two entries,
    the client and then its own address. With the default `1`, every request resolves to the
    load balancer: one rate-limit bucket for everyone (a site-wide `429`), `[access]` allowlists
    that lock everyone out, `hash_on = "client_ip"` on one target.
  - **CloudFront → ALB: `forwarded_hops = 2`**, and the ALB must accept only CloudFront.
  - **An AWS ALB in its default `append` mode, Cloudflare, Azure Application Gateway, nginx with
    `$proxy_add_x_forwarded_for`, Traefik: nothing to do** (`1`). An ALB in `preserve` mode
    appends nothing, so its header is the client's own: do not trust it.
  - Anything else, Cloud Run and other Google Front End services included: check what reaches
    EdgeGuard first (`docs/DEPLOYMENT.md`).
  - A proxy that replaces the header with one value keeps working unchanged: a one-entry header
    gives the same answer either way. `X-Forwarded-Proto` is now read from its last value too.
- **The upstream no longer receives the client's `X-Real-IP`, `True-Client-IP`, `Forwarded` or
  `X-Forwarded-Host`** (see Security above). `X-Real-IP` and `Forwarded` now carry the edge's resolved
  client address, `X-Forwarded-Host` the `Host` the edge received, and `True-Client-IP` is
  removed. An app that relied on a proxy in front of EdgeGuard setting one of these (a CDN's
  `True-Client-IP`, a `Forwarded` chain, a CDN that rewrites `Host` and sends the viewer's as
  `X-Forwarded-Host`) now sees the edge's values: read `X-Forwarded-For` or `X-Real-IP` for the
  client, and have the CDN forward the original `Host`.
- **Every other new setting is off by default.** A 0.5 configuration loads and behaves as before.
  The exceptions are the changes listed above and the 30 s keep-alive idle limit described below.

From 0.7.0-rc.1, also read the `[0.7.0-rc.2]` notes below.

### Hardening (planned as 0.6.0)

0.6.0 was never released as a final version: only `0.6.0-beta.1` was cut, and it was never tagged.
Its hardening work ships here.

- **Connection limits on every listener** (`server.header_read_timeout`, `server.max_connections`).
  A connection that sent nothing, or sent its request a byte at a time, was held open forever on
  both the plain and the TLS listener: hyper's own 30 s header timeout needs a timer that was never
  installed, and its HTTP/1-or-2 check, which runs first, has no deadline at all. Every connection
  now has to deliver a complete request head within `header_read_timeout` (30 s), which also closes
  keep-alive connections left idle that long. The first bytes are read under that deadline before
  hyper sees them, so cleartext HTTP/2 with prior knowledge still works. `max_connections` (off by
  default) closes connections over the cap at accept. New series:
  `edgeguard_connections_open{listener}` and `edgeguard_connections_rejected_total{listener}`.
  The public, redirect and admin listeners now share one accept loop (`src/serve.rs`), so none of
  them can miss a protection the others have.
- **Last-known-good control-plane policy on disk** (`control_plane.cache_path`,
  `control_plane.boot_without_policy`). Managed mode's fail-static held only for the life of the
  process: an edge restarted while the control plane was unreachable came up on its local config
  file alone, typically looser than the pushed policy (no auth, WAF in report mode). Each applied
  policy is now also written to `cache_path` — `0600`, replaced atomically, never logged — and read
  back at startup before the listener binds. The first pull then sends its ETag, so an unchanged
  policy is a `304`. A cache for another control plane or tenant, from another format version, or
  that no longer builds is ignored and logged. `boot_without_policy = "refuse"` answers proxied
  requests and readiness with `503` until a policy arrives, health and metrics staying up (new
  outcome `no_policy`). `doctor` warns about managed mode without `cache_path` and a cache
  directory that does not exist. Proven with a stub control plane in `tests/policy_cache.rs`: the
  restart under an outage serves the pushed policy (and, without the cache, the local one).
- **Graceful drain** (`server.drain_delay`, `server.drain_timeout`). On `SIGTERM`,
  `/__edgeguard/ready` answers `503` at once while `/health` stays `200`. The public listener keeps
  accepting for `drain_delay` (default 0), then stops and lets in-flight requests finish for up to
  `drain_timeout` (25 s). Only then is a `--wrap`ped app stopped and the admin listener closed.
  `edgeguard doctor` warns when the drain is 30 s or longer, Kubernetes' default kill deadline, and
  when the header timeout is off.
- **Keep-alive connections idle for 30 s are closed** (by `server.header_read_timeout`). They
  used to be kept until the client closed them. Clients reconnect transparently; set a longer
  value, or `"0"` to restore the old behaviour.
- **HTTPS requests were cut on every restart.** The TLS listener returned as soon as shutdown was
  signalled, without waiting for its connections, and the process exited under them. It now
  drains like the plain listener did.
- **With `--wrap`, the app was stopped at the same moment as the listener**, so a request still in
  flight was answered `502`. Reproduced with the 0.6.0-beta.1 binary: a 2 s request in flight at
  `SIGTERM` got `502`, and `/ready` stopped answering instead of returning `503`. The app is now
  stopped after the drain, and the same request gets `200`.
- **In managed mode, editing the local config file dropped the pushed policy** until the control
  plane published a new one: the file reload rebuilt from the file alone, and the poller, holding
  the same ETag, kept getting `304`. The runtime is now built from both layers in one place, so a
  file edit keeps the pushed policy on top and a pushed policy keeps the file's edge-local sections.

### Added

- **A workload's identity as the LLM credential.** A `[[llm.keys]]` entry may name the `claims` of
  the request's verified JWT (`auth.mode = "jwt"`) in place of a `virtual_key`: a CI job presents
  its run's OIDC token, and the first entry whose every claim matches (by value, or by prefix with
  a trailing `*`) has its provider key injected upstream. The token never reaches the provider. A
  token whose claims match no entry is `401`. Such an entry needs `auth.jwt.issuer` and
  `auth.jwt.audience` set, and is refused at load without them.
- **A budget per claim** (`scope = "claim:<name>"`): `claim:run_id` holds each CI run to its own
  budget. Blocked requests count under `edgeguard_llm_budget_blocked_total{scope="claim"}`.
- **The access record says who called, where it went and how much moved** (schema 2). The line
  had request id, method, target, client IP, status, outcome and latency, so it could not answer
  "who made this request" or "was the edge or the app slow". Each record now also carries `route`,
  `principal`, `user_agent` (truncated to 256 bytes), `upstream` (`scheme://host:port`, no
  userinfo) and `upstream_ms`, `bytes_in`/`bytes_out`, `duration_ms`, and `tls_version` /
  `client_cert` when EdgeGuard terminates TLS. `log.principal = "full" | "hash" | "off"` decides
  how the caller is written. The shipped record gains `schema: 2` and keeps every key, `null` when
  it does not apply; a test pins the key set. Existing fields keep their names and meaning.
- **API usage by route and by consumer.** Request metrics had one dimension, `outcome`: there was no
  way to see which endpoint was slow or failing, or who was calling. New series:
  - `edgeguard_route_requests_total{route,method,status_class}`, with a latency histogram
    `edgeguard_route_request_duration_seconds{route}`. `route` is a configured label, never the
    request path: the longest matching `[[upstreams]]` or `[[ratelimit.routes]]` prefix, named
    by a new optional `name` or by the prefix, else `default`. Non-standard methods are `OTHER`.
    So the series count is set by the config. Proven by 1,000 random paths producing exactly the
    configured labels plus `default`.
  - `edgeguard_consumer_requests_total{consumer,status_class}` and
    `edgeguard_consumer_bytes_total{consumer,direction}`, keyed by the authenticated principal
    (`apikey:<id>`, never the key; the Basic user; the JWT `sub`; the client certificate's name),
    `_anon` without one. Capped by `metrics.consumer_series_max` (100), the rest sharing
    `_over_cap`; `0` turns them off. Bytes are counted on the buffered and the streamed response
    paths alike.

  Every request is counted on both, the edge's own `401`/`429` included, so the route, consumer
  and `edgeguard_requests_total` totals agree. Recording takes no lock: the counters are atomics
  reached through a read-mostly map. They sit outside the hot-swappable policy, so a reload does
  not reset them.
- **Balancing and failover across upstreams** (`[[upstreams]] targets`). A prefix could name one
  upstream, so spreading load over two servers, or an on-prem primary with a cloud standby, needed
  a load balancer in between.
  - **Pools:** `targets = [...]` instead of `target`. `path = "/"` puts the whole app behind a
    pool.
  - **Balance:** with `balance = "priority"` (the default), each request goes to the first target
    in rotation, in the order listed. With `"round_robin"`, requests take the targets in rotation
    in turn.
  - **Least connections:** `balance = "least_conn"` sends each request to the target in rotation
    with the fewest requests in flight for its weight, the least `(in flight + 1) / weight`.
    - Ties are taken in turn, so an idle pool still spreads requests.
    - A request is in flight until its response has been read, streamed bodies to their last
      byte. A WebSocket tunnel counts until it closes.
    - Only these pools count, so others pay nothing.
    - The count is `edgeguard_upstream_in_flight{route,upstream}`, and `in_flight` in the status.
  - **Weights:** an entry may be `{ url = "…", weight = 3 }` instead of a bare URL, giving that
    target three turns for each one a weight-1 target gets (round-robin), or three times the
    in-flight requests (least-connections).
    - Turns interleave: weights 3, 1, 2 go a, b, c, a, c, a.
    - Each cycle gives every target in rotation exactly its share, so a target out of rotation
      leaves the rest their ratio.
    - The pick is computed from the turn counter, with no lock.
    - A misspelled key in the table, a weight of 0, or a weight with `balance = "priority"` fails
      at load.
  - **Hashing:** `balance = "hash"` sends each request to the target its key ranks first, so the
    same key reaches the same target.
    - `hash_on` names the key: `"client_ip"` (default), `"path"`, `"header:<name>"`,
      `"cookie:<name>"` or `"query:<name>"`. A request without it is balanced in turn.
    - `"query:<name>"` hashes the first `<name>=` value as sent, not percent-decoded (HAProxy's
      `url_param`). An empty one counts as none, wherever the parameter sits in the query.
    - Ranking is rendezvous hashing with a fixed hash function, so every edge, of any version,
      ranks a key the same way with nothing shared, and a test pins the function.
    - A target leaving rotation moves only its own keys, each to its next-ranked target, which is
      also where a request goes when its target refuses the connection. Weights give a target its
      share of keys.
  - **Sticky sessions:** `sticky_cookie = "<name>"` keeps a client on the target that answered it.
    - The edge sets the cookie (`Path` set to the prefix, `HttpOnly`, `SameSite=Lax`, `Secure` as
      for every cookie) to a hash of the target's URL, shown as `sticky_cookie_value` in the
      status. Any edge reads another's.
    - A request carrying it goes to that target while it is in rotation, ahead of `balance`. One
      naming a target out of rotation is balanced as usual, and the cookie is replaced.
    - A backup target it names waits until no main target is in rotation. A WebSocket handshake
      follows the cookie but does not set it.
    - `sticky_cookie_max_age = "8h"` gives it a `Max-Age`, so a client stays across browser
      restarts. It counts from when the cookie was set and is not refreshed, so an active client
      is rebalanced when it runs out. Empty keeps a session cookie.
    - `sticky_cookie_strip = true` removes it from requests before the upstream sees them,
      WebSocket handshakes included, keeping the client's other cookies (HAProxy's `indirect`).
      What is left goes as one `Cookie` header, and a request without the cookie is untouched.
  - **Backup:** `backup = [...]` targets take requests only when no target in `targets` is in
    rotation, or when all of them refused the request.
  - **Failover:** a request that cannot connect to its target (refused, unreachable, past the new
    connect timeout, a failed TLS handshake) reached nothing, so it is sent to the next target,
    the backups last.
    That holds for a buffered body and for a WebSocket handshake, but not for a streamed body,
    which cannot be sent twice. A request that got an answer, even a `5xx`, is never retried.
  - **Ejection:** after `eject_after` (1) such failures in a row, a target is out of rotation for
    `eject_for` (30 s).
    - Repeat ejections grow: `eject_for` × the ejections in a row, up to `eject_for_max` (5 min,
      or `eject_for` if longer).
    - A target not ejected again for `eject_for_max` after its last ejection ends starts over.
    - The status shows `ejections_in_a_row` and each ejection's `length_s`.
  - **5xx ejection:** with `eject_after_5xx` (off by default), that many `5xx` answers in a row
    eject a target too: one that is up but broken. Any other answer resets the count. It never
    takes out the last target in rotation, since when every target answers `5xx` rotation can't
    help, and readiness would fail for the app's fault. Each `5xx` still reaches its client.
  - **Health checks:** `[upstreams.health_check]` `path` is fetched from each target every
    `interval` (5 s). A target is out after `unhealthy_after` (2) failures and back after
    `healthy_after` (2) passes. An answer in `expect_status` within `timeout` (2 s) passes.
    `expect_status` takes codes, ranges and classes (`"200,204"`, `"2xx"`; default `"200-399"`),
    and a failed check's reason names both.
    - `expect_body = '"status":"ok"'` also requires that text within the body's first 64 KiB,
      for an endpoint that answers `200` while saying it is degraded. The text may arrive split
      over several reads.
    - `expect_body_regex` matches a regular expression instead, in linear time whatever the
      pattern. It is matched once the body has ended or reached 64 KiB, never on part of it, so
      `^ok# Changelog

All notable changes to EdgeGuard are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

 cannot pass on a body that only starts with `ok`.
    - `method` (default `GET`; `HEAD` for the status alone, never `CONNECT`) and `headers`
      (`[["Host", "app.internal"]]`, a token) shape the request. A `User-Agent` among them
      replaces the edge's, and headers about a body or a connection fail at load. The status
      endpoint shows header names, never values.
    - `port = 8081` checks each target on another port, for an app whose health lives on a
      separate management port. HTTP or TCP, with the target's host, scheme and path kept, and
      for an `https://` target the TLS settings its requests use (its `[[upstream_tls.targets]]`
      entry included). The target is still named and ejected by the port requests use.
    - `type = "tcp"` only connects to each target's host and port, for a target with no health
      endpoint. HTTP settings set with it fail at load, since they would do nothing.
    - A check's log line names the target by label, never by its configured URL.
  - **Nothing in rotation:** requests try every target in order anyway, and
    `/__edgeguard/ready` answers `503` for a pool at `"/"`.
  - **Reloads:** pools are reloadable, and a reload keeps each kept target's health, so it neither
    restores an ejected target nor restarts its checks.
  - **TLS:** each `https://` target takes its own `[[upstream_tls.targets]]` settings.
  - **Visibility:**
    - `edgeguard_upstream_in_rotation{route,upstream}`,
      `edgeguard_upstream_health_checks_total{route,upstream,result}` and
      `edgeguard_upstream_ejections_total{route,upstream,reason}`.
    - Alerts: `EdgeGuardUpstreamTargetOut` (warning), `EdgeGuardUpstreamPoolDown` (critical), and
      `EdgeGuardUpstreamTargetFlapping` (warning: ejected 3 times in 15m), with promtool tests. `EdgeGuardUpstreamNotAnswering` no longer fires for a pool's targets,
      whose requests fail over.
    - Three dashboard panels (bundle 1.6.0), and log lines when a target leaves or rejoins.
    - `doctor` warns on a pool that cannot tell a target is gone.
    - `GET /__edgeguard/upstreams`, an ops endpoint (admin port in split mode), shows every route:
      - each target, by `scheme://host:port` and never the configured URL with any credentials;
      - each target's request counts by result;
      - for a pool, its `balance` and `state` (`normal`, `backup`, `all_out`);
      - for each pool target, whether it is in rotation and, if not, why: its last health check
        (time, result), or what ejected it and how long it stays out.

      Reading it does not advance round-robin.
  - `UpstreamRoute` gains fields, so a struct literal needs `..Default::default()`.
- **The client's address from an L4 load balancer** (`server.proxy_protocol`). A balancer that
  passes TCP through without keeping the client's address cannot add `X-Forwarded-For`. Behind
  one (an AWS NLB with IP targets, HAProxy `mode tcp`, nginx `stream`, a GCP TCP proxy), every
  connection came from the balancer. Rate limits were shared by every client, `[access]` rules
  saw one address, and so did the logs.
  - **Reading:** with `proxy_protocol = true`, the public and redirect listeners read a PROXY
    protocol header (v1 or v2) first, before the TLS handshake on a TLS listener. They serve the
    connection as the client it names: rate limits, `[access]`, `X-Forwarded-For`, the access log
    and spans see it. v2 TLVs (an AWS VPC endpoint id) are skipped. Only the bytes needed to tell
    a header from a request are read, so a connection without one loses nothing and cleartext
    HTTP/2 still works.
  - **Trust:** a header is believed only from `proxy_protocol_trusted`, which is required; a `/0`
    is refused. From any other peer a connection that starts with one is closed, because it would
    be a client choosing its own address. One that does not is served as it is. A header that
    names no client (v2 `LOCAL`, v1 `UNKNOWN`: the balancer's health check) is served as the
    balancer, and so is a trusted peer without one. A header that does not parse, or nothing
    within `header_read_timeout`, closes the connection. The admin listener never reads one.
  - **Certificate header:** `[trusted_client_cert_header]` stays trusted by the connection's own
    peer, the hop that wrote it, not the client a PROXY header names. Requests carry that peer as
    the `TcpPeer` extension.
  - **Visibility:**
    - `edgeguard_proxy_protocol_total{listener,result}` (`proxied`, `local`, `missing`, `direct`,
      `untrusted`, `invalid`, `timeout`).
    - Alerts: `EdgeGuardProxyProtocolRefused` for the balancer being cut off, and
      `EdgeGuardProxyProtocolMissing` for a balancer sending no headers. Both have promtool tests.
    - A dashboard panel (bundle 1.4.0).
    - `doctor` reports settings that refuse startup. It warns on `trust_forwarded_for` alongside
      it, and on a certificate header trusted from the PROXY balancer.
  - `docs/DEPLOYMENT.md` gains where the client's address is behind each kind of balancer, and
    each balancer's setting.
  - `ServeOpts` gains a `proxy_protocol` field.
- **Client certificates from a TLS-terminating load balancer** (`[trusted_client_cert_header]`).
  Behind an L7 balancer the client's TLS ends at the balancer, so mutual TLS could not work: the
  certificate never reached the edge. Balancers that do the mTLS themselves forward it in a header.
  - **Formats:** `format = "pem"` (URL-encoded or not: ALB, nginx), `"der"` (base64, URL-escaped
    or not: HAProxy, Traefik) and `"xfcc"` (Envoy, Istio, with or without `Cert`).
  - **Trust:** the header is believed only from `trusted_proxies`, matched against the
    connection's own peer, never `X-Forwarded-For`; a `/0` is refused. It is removed before
    forwarding whoever sent it.
  - **Trust by name:** `trusted_proxy_names` trusts the balancer by the TLS client certificate it
    presents, verified by `[tls.client_auth]`, rather than by its address. That is the answer for
    a shared edge network, where everyone's traffic shares the balancer's ranges.
    - Exact names or prefixes ending in `*`, as `[auth.mtls] allowed`.
    - With `trusted_proxies` too, both must match.
    - Set without `[tls.client_auth]`, or set to a bare `*`, it fails at load.
    - `GET /__edgeguard/tls` and the startup log list them. The `untrusted_peer` metric help and
      the dashboard panel's description say what it now covers (bundle 1.6.1).
  - **Use:** from a trusted peer it is the request's client certificate. `auth.mode = "mtls"`,
    `[auth.mtls] allowed`, `forward_client_cert = "xfcc"`, the access log and the consumer series
    take it, and the first two no longer need `[tls.client_auth]`.
  - **The balancer's own certificate is never the client's:** from a trusted peer, a request
    without the header, or with one refused, has no client certificate, even when the balancer
    presented one in its TLS handshake.
  - **Verification:** `ca_path`/`crl_paths` re-verify it for a balancer that forwards unchecked.
    They are watched, and in the certificate series as `header-ca:<CN>`.
  - **Visibility:** `edgeguard_client_cert_header_total{result}` (`accepted`, `untrusted_peer`,
    `invalid`, `unverified`), the `EdgeGuardClientCertHeaderRefused` alert with a promtool test,
    and a dashboard panel (bundle 1.3.0). `GET /__edgeguard/tls` reports the settings. `doctor`
    flags settings that refuse startup, and a header nothing requires.
  - **Edge-local:** a pushed policy cannot change it.
  - **Docs:** `docs/DEPLOYMENT.md` gains the matrix of what in front of the edge allows what, with
    each balancer's header and format. It also explains why a shared edge network's addresses are
    not enough on their own.
  - **Proven** in `tests/client_cert_header.rs`, one case per format, from an untrusted peer,
    garbage and duplicates, with `ca_path` and a CRL. The tests caught that base64 starting with
    a DER byte was taken for a certificate; the header path now parses it fully, as the handshake
    does.
- **Visibility for the certificates the edge depends on beyond the one it serves.**
  - **The client certificates it presents.** Upstream, control plane, collectors, JWKS, alerts:
    each appears in the expiry series as `cert="client:<path>"`, so the existing
    `EdgeGuardCertExpiringSoon` alert fires for one with no rule change (a promtool test proves
    it). They are listed in `GET /__edgeguard/tls` under `client_certs`, with `used_by`, and
    `doctor` warns 21 days ahead. Reported only while something presents the certificate, so a
    pair a reload stopped using drops out rather than paging about a file nothing reads. They
    show even when the listener serves plain HTTP, and the endpoint answers then too.
  - **The CAs in `tls.client_auth.ca_path`.** `cert="client-ca:<CN>"`, listed in the endpoint's
    `client_auth.cas`, with a `doctor` warning before one expires.
  - **CRL staleness.** `edgeguard_tls_crl_next_update_seconds{crl}`, `client_auth.crls[].stale`,
    a `doctor` warning, and the `EdgeGuardCrlStale` alert. rustls goes on using a CRL past its
    `nextUpdate`, so revocations since it are not applied. Nothing said so before.
  - Monitoring bundle 1.2.0 adds that alert and a CRL panel, and labels the overview's days-left
    panel by `cert`. Proven in `tests/cert_visibility.rs`, and live against OpenSSL-made
    certificates and an overdue CRL.
- **Monitoring bundle 1.1.0: an API usage dashboard and five alerts.**
  - **The dashboard** (`monitoring/grafana/dashboards/edgeguard-api-usage.json`) shows per-route
    rate, 5xx ratio and p99, per-upstream error ratio, failures by result and time to headers,
    the edge's own overhead, connections against the cap, refused client certificates, and the
    top consumers by requests, bytes and errors.
  - **The alerts** (group `edgeguard-api`): `EdgeGuardUpstreamErrorRatio` (over 5% for 5m, with a
    traffic floor), `EdgeGuardUpstreamNotAnswering` (no answers for 5m, at any traffic level),
    `EdgeGuardRouteLatencyRegression` (p99 over 250ms and double the same hour yesterday; a
    recent baseline would absorb the regression within minutes), `EdgeGuardConnectionsNearCap`
    (over 80% of `server.max_connections`) and `EdgeGuardClientCertRejectSpike`.
  - **Unit tests** in `monitoring/prometheus/alerts.test.yml` cover a firing input and inputs
    that must stay quiet for each alert.
  - **The bundle check** now runs those tests and parses every dashboard query with promtool. It
    also fails when a rule or panel names a metric the crate does not export, when panels overlap
    or miss the datasource variable, and when an `edgeguard-api` alert has no test.
  - Two series the dashboard and alerts need: `edgeguard_connections_max{listener}`, set for
    listeners with a cap, and `edgeguard_edge_overhead_seconds`. The overhead is the time to
    response headers less the wait on the upstream (headers, and the body when buffered), with
    buckets from 100 µs.
- **Per-upstream health** (`edgeguard_upstream_requests_total{upstream,result}`,
  `edgeguard_upstream_duration_seconds{upstream}`). An upstream failure showed only as an edge
  `outcome` (`upstream_error`, `upstream_timeout`), with no way to tell which upstream or why.
  Each exchange is now counted by upstream (`scheme://host:port`, as the access log's
  `upstream`) and by result: `ok`, `http_5xx`, `connect_error`, `tls_error` (TLS errors are
  found anywhere in the error chain), `timeout`, `reset` (a body cut short included) and
  `error`. Every result is written from an upstream's first request, so an error ratio is defined
  from the start. The histogram is the time to the upstream's headers, from the same reading as the
  access log's `upstream_ms`. Requests the edge answers or cuts short itself are not counted, and
  a body over `max_response_body` counts as an answer. Proven in `tests/upstream_metrics.rs`: a
  stopped upstream, a hung one, one that closes without answering, one that cuts its body short
  (with and without a response cap), an untrusted TLS one, a `503`, a streamed response and a
  refused WebSocket handshake, plus agreement with the access log to within a millisecond.
- **The same private-CA, client-certificate and proxy settings on every outbound client.**
  `ca_path`, `client_cert_path`/`client_key_path` and `proxy` now work, with the same meaning, in
  `[log.ship]`, `[tracing]`, `[metrics.otlp]`, `[auth.jwt]` (the JWKS fetch), `[alerts]`,
  `[llm.telemetry]` and `[tls.acme.dns]`, as well as `[control_plane]`. Each of those clients
  previously trusted only the public roots and the process-wide `HTTPS_PROXY`, so a collector or
  an identity provider on a corporate CA was unreachable. A certificate file pair is loaded once
  per process, whichever client names it, and watched once. Clients a config reload rebuilds
  present the same watched store, so a rotation reaches them without a reload. The JWKS fetch
  settings are edge-local: a pushed policy can change `jwks_url` but not how it is reached.
  Settings that do not load fail at startup and are reported by `doctor`. The log shipper, span
  shipper and OTLP exporter used to start silently without a client in that case. Their failure
  logs now carry the TLS cause (`UnknownIssuer`, `CertificateRequired`). Proven against a TLS
  endpoint that requires client certificates, one test per client, in `tests/outbound_tls.rs`.
  - **Defaults, written once** (`[outbound]`): `proxy`, `client_cert_path`/`client_key_path` and
    `extra_ca_path` apply to every one of those sections that leaves its own key empty, so an
    egress proxy or the edge's identity is set in one place rather than eight. A section's own
    value always wins, key by key. A certificate is inherited only as a pair, never half from
    each. `proxy = "none"` in a section opts it out of the proxy.
  - **No replacing CA as a default.** `extra_ca_path` is trusted beside the public roots, not
    instead of them, so the default reaches a public endpoint (an alert webhook on a chat
    service, a SaaS JWKS) without breaking it. `[outbound] ca_path` is refused at startup with
    that reason, rather than ignored. A section that should trust only a private CA keeps its
    own `ca_path`.
  - **TLS defaults reach `https://` URLs only.** On a plain `http://` URL they are left out rather
    than refused, unlike a section's own. `doctor` warns when a section on plain `http://` to
    another machine would otherwise have taken them.
  - **Checked and visible.** `[outbound]` is checked at startup, on every reload and by `doctor`,
    whether or not anything uses it yet. An inherited setting that fails names both places
    (`outbound.client_cert_path (inherited by log.ship)`). `doctor` and the startup log say which
    sections take which keys. An inherited certificate is linted for expiry once, and
    `GET /__edgeguard/tls` lists every section that presents it.
  - **Edge-local:** a control-plane policy cannot change it, since a pushed proxy plus a pushed CA
    could read every connection the edge opens, its own included. Upstreams (`[upstream_tls]`)
    do not use it.
  - Tested from a config file through `Config::load`: the sections that set nothing reach a
    private-CA endpoint that requires a client certificate, through a `CONNECT` proxy. One with
    `proxy = "none"` goes direct, and one with its own `ca_path` trusts only that.
- **ACME through an egress proxy** (`[tls.acme]` `proxy`, `ca_path`,
  `client_cert_path`/`client_key_path`, and `[outbound]`). instant-acme's own HTTP client honoured
  no proxy at all, not even `HTTPS_PROXY`. An edge whose only way out is an egress proxy therefore
  could not obtain or renew a certificate. Every ACME request (directory, account, orders,
  challenges, certificate download, renewal information) now goes out on the same outbound client
  as everything else the edge calls.
  - **Proxy:** `[tls.acme] proxy`, the `[outbound]` default, or `HTTPS_PROXY`/`NO_PROXY`, through a
    `CONNECT` tunnel with TLS end to end.
  - **Trust is unchanged by default:** with no `ca_path`, the directory is still verified against
    the operating system's trust store, not the roots built into the binary, so a private ACME CA
    whose root is installed on the host keeps working. `[outbound] extra_ca_path` is added to that
    store. `[tls.acme] ca_path` replaces it with one CA bundle, which suits Pebble or step-ca
    without touching the host.
  - **Fails early:** the client is built at startup even when a certificate is on disk, so a bad
    `ca_path` or proxy, or a directory that is not `https://`, is caught now rather than at the
    renewal two months later. `doctor` checks it too. Each request times out after 30 s, where
    instant-acme's client had no timeout. Every URL the directory hands out must be `https://`,
    as before.
  - Tested against a stub ACME server on a private CA, through `obtain_certificate`: registration
    and the refused order go through a `CONNECT` proxy with the JWS intact. The inherited
    `[outbound]` CA and proxy work, as does `proxy = "none"`. With nothing set the CA is trusted
    only once it is in the system store (`SSL_CERT_FILE`), and a directory pointing at plain
    `http://` gets no request. Run live against a fake ACME server through a proxy, both from
    `[tls.acme]` and from `HTTPS_PROXY` + `SSL_CERT_FILE` alone, in `tests/acme_client.rs`.
- **A control plane behind a private CA, client-certificate identity, and an egress proxy**
  (`control_plane.ca_path`, `client_cert_path`/`client_key_path`, `proxy`). The managed-mode
  client trusted only the public web PKI, presented no certificate and could reach the control
  plane only through the process-wide `HTTPS_PROXY`, so a self-hosted control plane on a corporate
  CA was unreachable. `ca_path` replaces the public roots for this connection. The client
  certificate is presented to a control plane that requires one. The bearer token is still sent:
  the certificate identifies the edge and the token binds it to the tenant. The certificate is
  re-read when it changes on disk, and the next request presents the new one. A client that
  presents a certificate neither resumes TLS sessions nor keeps idle connections, because both
  would carry the old certificate past a rotation; the live run caught each in turn. It gets the
  same expiry warnings as the listener's. `proxy = "http://…"` routes this client alone through a `CONNECT`
  proxy, with TLS end to end through the tunnel. `proxy = "none"` ignores the environment. The
  private settings with an `http://` URL are a startup error. `doctor` warns about plain `http://`
  to a control plane on another machine. Proven against a TLS control-plane stub that requires
  client certificates, directly and through a `CONNECT` proxy stub, in `tests/cp_tls.rs`.
- **Client certificates on the TLS listener: mutual TLS** (`[tls.client_auth]`, `auth.mode =
  "mtls"`). The listener verified no client certificates. Now `mode = "required"` refuses any
  handshake without a certificate from a CA in `ca_path`. `"optional"` verifies one if presented.
  `crl_paths` refuses revoked certificates. The CA bundle and CRLs reload when they change on disk,
  so a revocation applies to the next connection with no restart. **TLS session resumption is off
  while this is on**: a resumed session is not verified again, so a certificate revoked after its
  first connection kept connecting — reproduced in the tests, which fail with resumption back on.
  `auth.mode = "mtls"` authenticates by the certificate: `[auth.mtls] allowed` narrows it to names
  (exact, or a `*` prefix such as `spiffe://prod.example/ns/web/*`), and the first allowed name —
  URI (SPIFFE ID), DNS, email, then CN — is the principal per-key limits and budgets key on.
  `forward_client_cert = "xfcc"` sends the app `X-Forwarded-Client-Cert` with the certificate's
  SHA-256 and names; a client's own copy of that header is always removed while client
  authentication is on. Refusals are counted in a new series,
  `edgeguard_tls_handshake_failures_total{listener,reason}` (`client_cert`, `timeout`, `other`),
  since a refused handshake never reaches the request log. `auth.mode = "mtls"` without
  `[tls.client_auth]` is refused at load, so a pushed policy cannot ask for it either, and
  `doctor` reports client authentication without TLS, a CA or CRL that will not load, and
  `"optional"` with nothing reading the certificate. Names are read by the existing DER walker; the
  verifier is rustls's own. The only new dependency edge is `ring`, the provider already in use, for
  the fingerprint.
- **TLS and mutual TLS to upstreams** (`[upstream_tls]`). The upstream client spoke plain HTTP
  only: an `https://` upstream loaded without complaint, then every request was answered `502`
  and the upstream never saw a connection. `https://` upstreams now work with no configuration,
  verified against the public web PKI (the Mozilla roots, compiled in, so a distroless image needs
  no CA bundle). `ca_path` trusts only a private CA instead. `cert_path`/`key_path` present a client
  certificate to upstreams that require one, reloaded when the files change and warned about as
  they near expiry. A connection that presents one never resumes a TLS session, because a resumed
  session carries the certificate of the handshake it resumes: an upstream that issues tickets
  went on seeing the replaced certificate after a rotation (reproduced in the tests). `server_name` verifies an upstream dialled by IP against the name on its
  certificate. `[[upstream_tls.targets]]` gives one upstream its own settings. There is no option
  to skip verification. Edge-local: a control-plane policy cannot change it. WebSocket tunnels use
  it too. Built on tokio-rustls, already a dependency; the only new edge is `webpki-roots`, which
  reqwest already compiled in. Proven against rustls upstreams in `tests/upstream_tls.rs`: private
  CA, refused public-roots and wrong-CA cases, required client certificates, a name mismatch by IP,
  two upstreams with different CAs, and a client certificate replaced on disk.
- **`server.forwarded_hops`** (default `1`, `1` to `10`): how many `X-Forwarded-For` entries the
  trusted proxies in front of EdgeGuard append (`2` for a GCP external Application Load
  Balancer). `doctor` names it with `trust_forwarded_for`, and warns when it is set without. **`edgeguard_forwarded_for_total{result}`**, with
  `trust_forwarded_for`: `used`, or the TCP peer instead because the header was `absent`, `short`
  or `invalid`.
- **A pool's health check can go over another scheme, or to another address, than its requests**
  (#1713). This builds on `health_check.port` for an app whose health lives on a management port.
  - `health_check.scheme = "http"` (or `"https"`) checks over another scheme, for a TLS app whose
    management port is plain HTTP, or the reverse. The port is always written out, so
    `https://a` checked over HTTP goes to `http://a:443`. An `https://` check of an `https://`
    target uses the TLS settings its requests use. One of an `http://` target takes
    `[upstream_tls]`, or an entry naming the check's host and port, which `doctor` no longer
    reports as unused. Refused with `type = "tcp"` or without a `path`.
  - `check_host` in a target's table (`{ url = "…", check_host = "10.0.9.5" }`) sends that
    target's check to another host, such as the server's management network address, with the
    pool's `port` and `scheme`. It is per target, since a pool's targets are different servers.
    The check still sends the target's own name as `Host`. An `https://` check of an
    `https://` target verifies the target's own name and uses its TLS settings, as its requests
    do, whatever address it dials. Anything but a host name or IP address is refused, as is a
    `check_host` in a pool with no active check.
  - `GET /__edgeguard/upstreams` shows the check's `scheme` and each target's `check_host`.
- **Requests in flight and a TLS handshake total** (the last of the listener series planned for
  0.6.0).
  - `edgeguard_requests_in_flight{listener}` counts requests still being answered, from the
    request's head until the end of its response body. A streamed response counts until it
    ends, a WebSocket upgrade until its `101`. Beside `edgeguard_connections_open`, it
    tells idle or slow connections from a backed-up app. The admin listener counts its own
    (`listener="admin"`), never the public listener's.
  - `edgeguard_tls_handshakes_total{listener}` counts every handshake that ended on a TLS
    listener, successful or not. The existing `edgeguard_tls_handshake_failures_total` is a
    subset, so a failure ratio needs no other series. A connection that closes before its
    ClientHello is not a handshake and is in neither (see the next entry).
  - Both are in the OTLP export too.
- **`edgeguard_tls_no_client_hello_total{listener}`:** connections to a TLS listener that closed,
  or were reset, before sending a byte of handshake (TCP and PROXY protocol health checks, scans).
  In neither `edgeguard_tls_handshakes_total` nor the failures.
- **`doctor` warns about `trusted_proxy_names` with `auth.mode = "mtls"` and an empty
  `[auth.mtls] allowed`.** The balancer is trusted by a certificate from the CA in
  `tls.client_auth.ca_path`, so any other certificate from that CA, presented by a client that
  connects directly, authenticates as itself. With `allowed` set it is a note instead: `allowed`
  narrows who may connect directly, not the path. To require the balancer, give it a CA of its
  own, or let only the balancer reach the listener.

### Changed

- **Connecting to an upstream times out after 5 s** (`validation.upstream_connect_timeout`, new).
  It was bounded only by `upstream_timeout`, so an upstream whose packets are dropped (a
  partitioned network, a firewall) held each request for 30 s before a `504`. It now fails after
  5 s with `502` (`connect_error`), which is also what lets a pool move on in time. For an
  `https://` upstream it covers the TLS handshake too, so one that accepts the connection and
  never answers the handshake fails the same way. `"0"` restores the old behaviour.
- **A streamed response's access line is written when its last byte is sent**, rather than when
  its headers were, so its `bytes_out` and `duration_ms` are what was actually sent. `latency_ms`
  keeps its meaning, the time to the response headers. A long stream's line now appears when the
  stream ends.
- **An upstream URL that is not `http://` or `https://` fails at load** (`server.upstream`,
  `[[upstreams]] target`). It used to load and then answer every request with `502`.
- **Upstream connection errors are logged with their cause**: `client error (Connect): invalid peer
  certificate: UnknownIssuer` rather than hyper's bare `client error (Connect)`.

### Fixed

- **A header sent more than once reached the upstream with only its last value.** Headers were
  copied to the upstream request one value at a time with a replacing insert, so `Accept` sent
  twice, or any repeated field, lost all but its last value, on proxied requests and WebSocket
  handshakes alike. Every value is now forwarded, in the order sent.
  - Several `Cookie` headers become one, joined with `"; "`, as RFC 9113 §8.2.3 asks of a hop
    from HTTP/2 to HTTP/1.1. That is how HTTP/2 clients (the plain listener accepts h2c) send
    cookies, and until now an h2c client's request reached the app with one cookie.
  - Headers the edge sets itself (`X-Forwarded-For`, `X-Forwarded-Proto`, the request id,
    `traceparent`, a key-vault `Authorization`) still replace every value the client sent.
  - Tested over HTTP/1.1, HTTP/2 with prior knowledge and a WebSocket handshake, in
    `tests/header_forwarding.rs`.
- **A `[[upstreams]]` route at `path = "/"` delayed startup by 30 s.** With no `server.upstream`,
  startup waited for the local `app_port` to accept connections. A `/` route sends it no
  requests, so the wait was pointless, and the startup log named that unused upstream. Startup no
  longer waits unless `--wrap` started the app, and the log names the route's upstreams.

### Fixed since 0.7.0-rc.1

These fix features new in 0.7, so they matter only to anyone who ran rc.1.

- **An NLB's HTTP health check of the admin port failed every target with PROXY protocol on.** The
  NLB sends a v2 `LOCAL` header on health-check connections, also to a separate health-check
  port, and the admin listener read no header, so the request did not parse (`invalid HTTP method
  parsed`) and the NLB failed open. With `server.proxy_protocol`, the admin listener now reads a
  v1 or v2 header with the public listener's parsing and `proxy_protocol_trusted`: from a trusted
  peer it is read (`LOCAL` serves the check), from anyone else it is refused. A connection without
  a header is served as itself and counted `direct`, from a trusted address or not, so kubelet
  probes and Prometheus scrapes keep working and don't fire `EdgeGuardProxyProtocolMissing`.
- **Health checks inflated the TLS handshake failure count.** On a TLS listener, a connection that
  sent only a PROXY header (an NLB's `LOCAL` check) or nothing, and closed, counted as
  `edgeguard_tls_handshake_failures_total{reason="other"}`, about 0.6/s per target behind an NLB.
  It now counts in `edgeguard_tls_no_client_hello_total`. A ClientHello cut off partway is still
  a failed handshake. With `proxy_protocol` on, a connection reset before sending any byte (no
  header, no ClientHello) is counted there too, as it is without PROXY protocol; it used to count
  nowhere.
- **With PROXY protocol, a slow client was held for two `header_read_timeout`s.** The PROXY
  header had the timeout to itself, and hyper's timeout for the request head started only after
  it. A client dripping both kept a connection for about twice `header_read_timeout` (60 s at
  the default) before it was closed, on the public listeners and, now that it reads PROXY
  headers, the admin listener. A new connection now gets one deadline from accept to its first
  complete request head, PROXY header included. A TLS handshake between them keeps its own 10 s
  bound and is not counted. Later requests on a kept-alive connection get the timeout each, as
  before. With `header_read_timeout = "0"`, nothing changes. Without PROXY protocol, one corner
  case tightens the same way: a client that sent a first byte just before the deadline used to
  get a second timeout for the rest of the head. HTTP/2 connections are unchanged; the timeout
  is HTTP/1's.

### Docs

- Health checks behind an NLB with PROXY protocol (`DEPLOYMENT.md`, `OPERATIONS.md`): check
  `/__edgeguard/ready` on the admin port over HTTP from this release, and what to do on 0.7.0-rc.1
  and earlier. A TCP check reports targets healthy while every connection is refused for a wrong
  `proxy_protocol_trusted`. The HTTP check catches the NLB's subnets leaving the list, but not
  client IP preservation, where its checks still come from trusted addresses; deploy
  `EdgeGuardProxyProtocolRefused`, which catches both. `doctor`'s drain warning (30 s or more) is
  expected behind an NLB once `terminationGracePeriodSeconds` is raised, and says so.
- What a client sees behind an NLB: a connection closed at accept (over `max_connections`) or for
  idling looks open until the client writes, then is reset; idle connections count as a PROXY
  protocol `timeout`, since the NLB sends the header with the first data.
- A NetworkPolicy that locks egress to the proxy, with the EKS note: the VPC CNI's network policy
  agent needed an `ipBlock` for the service CIDR to reach a multi-port Service's ClusterIP.
- A dedicated CA for balancers trusted by `trusted_proxy_names`, or `[auth.mtls] allowed`.
- `trust_forwarded_for` behind an L7 balancer (`DEPLOYMENT.md`, `OPERATIONS.md`, `CONFIG.md`):
  how `forwarded_hops` counts a chain, and that the header is still believed from every peer, so
  only the balancer should reach the traffic port. A trusted-forwarder address list is planned for
  0.8 (`docs/RELEASE-0.8.0-PLAN.md`).
- Rolling restarts behind an NLB: `drain_delay` of 20–30 s, and `terminationGracePeriodSeconds`
  that covers `drain_delay` + `drain_timeout`. The NLB keeps opening connections to a draining
  target for about 15 s, and in the EKS re-run `drain_delay = 15s` let 1 of 7,963 requests be
  refused.
- Troubleshooting rows for each of the above.
- Monitoring bundle 1.6.2: the "TLS handshakes refused" panel says that connections closed before
  a ClientHello are not in it.

### CI

- **The crate's own `Cargo.lock` is checked on every change to a manifest or the lock.** #1712
  added a dependency without updating the crate's own `Cargo.lock`, so the `--locked` builds of
  this repository and of the image broke, while the development build, which resolves through a
  different lock, passed. Each such change is now resolved standalone, as this repository has it,
  with `cargo metadata --locked`.

## [0.7.0-rc.2] — 2026-11-03

Tagged in the monorepo but never published; its changes ship in 0.7.0. It brings:

- fixes from the 0.7 end-to-end run on EKS: an NLB with PROXY protocol v2, an NLB doing mTLS
  passthrough, and an ALB in mTLS passthrough mode;
- the last listener series planned for 0.6.0 (M5);
- the pool health-check settings from #1713, which did not ship in 0.7.0-rc.1.
- two security fixes for the client address. With `server.trust_forwarded_for`, it is now the
  `X-Forwarded-For` entry the trusted proxies appended (`server.forwarded_hops`; GCP needs `2`),
  not the one the client wrote. The client's own `X-Real-IP`, `True-Client-IP`, `Forwarded` and
  `X-Forwarded-Host` no longer reach the app.

### Upgrading from 0.7.0-rc.1

- **A single `target` now refuses its `health_check` settings rather than ignoring them.**
  0.7.0-rc.1 refused only `path` and `type = "tcp"` there. Any other setting (`port`, `method`,
  `headers`, `expect_status`, `interval`, …) was accepted and did nothing, since a single target
  keeps no health. Now any `health_check` setting that differs from its default fails at load with
  `health_check needs a pool`. One written out at its default, such as `type = "http"`, is still
  accepted. To keep the check, write the target as a one-entry pool (`targets = ["…"]`).
  Otherwise, remove the setting.
- **With `server.proxy_protocol` on, the admin listener reads PROXY headers too** (as optional),
  and exports `edgeguard_proxy_protocol_total{listener="admin",…}`. A connection to it without a
  header is served as before. `EdgeGuardProxyProtocolRefused` can therefore now fire with
  `listener="admin"`, for example when the NLB's health checks come from an address outside
  `proxy_protocol_trusted`.
- **TLS connections that close before a ClientHello are no longer counted in
  `edgeguard_tls_handshake_failures_total{reason="other"}`,** but in the new
  `edgeguard_tls_no_client_hello_total`. Behind a balancer, `reason="other"` drops by its health
  check rate.
- **With `server.trust_forwarded_for`, the client is now the `X-Forwarded-For` entry
  `server.forwarded_hops` from the right** (see Security). Set `forwarded_hops` from what the
  proxies in front append, before upgrading:
  - **GCP external Application Load Balancer: set `forwarded_hops = 2`.** It appends two entries,
    the client and then its own address. With the default `1`, every request resolves to the
    load balancer: one rate-limit bucket for everyone (a site-wide `429`), `[access]` allowlists
    that lock everyone out, `hash_on = "client_ip"` on one target.
  - **CloudFront → ALB: `forwarded_hops = 2`**, and the ALB must accept only CloudFront.
  - **An AWS ALB in its default `append` mode, Cloudflare, Azure Application Gateway, nginx with
    `$proxy_add_x_forwarded_for`, Traefik: nothing to do** (`1`). An ALB in `preserve` mode
    appends nothing, so its header is the client's own: do not trust it.
  - Anything else, Cloud Run and other Google Front End services included: check what reaches
    EdgeGuard first (`docs/DEPLOYMENT.md`).
  - A proxy that replaces the header with one value keeps working unchanged: a one-entry header
    gives the same answer either way. `X-Forwarded-Proto` is now read from its last value too.
- **The upstream no longer receives the client's `X-Real-IP`, `True-Client-IP`, `Forwarded` or
  `X-Forwarded-Host`** (see Security). `X-Real-IP` and `Forwarded` now carry the edge's resolved
  client address, `X-Forwarded-Host` the `Host` the edge received, and `True-Client-IP` is
  removed. An app that relied on a proxy in front of EdgeGuard setting one of these (a CDN's
  `True-Client-IP`, a `Forwarded` chain, a CDN that rewrites `Host` and sends the viewer's as
  `X-Forwarded-Host`) now sees the edge's values: read `X-Forwarded-For` or `X-Real-IP` for the
  client, and have the CDN forward the original `Host`.

### Security

- **Any client could choose its address through an L7 balancer.** With
  `server.trust_forwarded_for = true`, the client IP was the *first* `X-Forwarded-For` entry. A
  balancer appends the address it saw after whatever the client sent, so the first entry is the
  client's own writing. Any client could therefore pick its address through the balancer: a new
  per-IP rate-limit bucket on every request, a way past `[access]` deny rules (or into allow
  rules), and a forged address in the access log, shipped log records, spans and the
  `X-Forwarded-For` the app receives. Letting only the balancer reach EdgeGuard did not help,
  since the balancer forwards the header. The client is now the entry `server.forwarded_hops`
  (default `1`) from the right: the one the trusted proxy appended. Several header lines are read
  as one list; a header with fewer entries, or a chosen entry that is not an address, falls back
  to the TCP peer. Every consumer of the client address goes through the one resolution, made
  once per request: rate limits, `[access]`, pool hashing on `client_ip`, the access log and
  shipped records, spans (which used the TCP peer before) and the upstream's forwarding headers.
  LLM metering is keyed by virtual key, not address. Found by the eggrd site review (#1718).
- **The client's other address headers reached the app unchanged.** Only `X-Forwarded-For` was
  replaced upstream; `X-Real-IP`, `True-Client-IP`, `Forwarded` (RFC 7239) and `X-Forwarded-Host`
  passed through as the client wrote them. Frameworks that prefer them (Go chi's `RealIP` reads
  `True-Client-IP` and `X-Real-IP` first) saw a client-chosen address despite the edge, and a
  client could send an `X-Forwarded-Host` that differed from the `Host` it asked for. On the
  normal and the WebSocket path alike, `X-Real-IP` is now the resolved client, `Forwarded` is
  replaced with `for=<client>;proto=<proto>` (an IPv6 client quoted and bracketed),
  `X-Forwarded-Host` is the `Host` the edge received, and `True-Client-IP` is removed. `Host` is
  still the client's choice and EdgeGuard has no allowed-hosts check, so an app that builds links
  (a password-reset email) from either header must still validate the host itself. Found by the
  post-merge review of #1721.

### Added

- **`server.forwarded_hops`** (default `1`, `1` to `10`): how many `X-Forwarded-For` entries the
  trusted proxies in front of EdgeGuard append (`2` for a GCP external Application Load
  Balancer). `doctor` names it with `trust_forwarded_for`, and warns when it is set without. **`edgeguard_forwarded_for_total{result}`**, with
  `trust_forwarded_for`: `used`, or the TCP peer instead because the header was `absent`, `short`
  or `invalid`.

- **A pool's health check can go over another scheme, or to another address, than its requests**
  (#1713). This builds on `health_check.port` for an app whose health lives on a management port.
  - `health_check.scheme = "http"` (or `"https"`) checks over another scheme, for a TLS app whose
    management port is plain HTTP, or the reverse. The port is always written out, so
    `https://a` checked over HTTP goes to `http://a:443`. An `https://` check of an `https://`
    target uses the TLS settings its requests use. One of an `http://` target takes
    `[upstream_tls]`, or an entry naming the check's host and port, which `doctor` no longer
    reports as unused. Refused with `type = "tcp"` or without a `path`.
  - `check_host` in a target's table (`{ url = "…", check_host = "10.0.9.5" }`) sends that
    target's check to another host, such as the server's management network address, with the
    pool's `port` and `scheme`. It is per target, since a pool's targets are different servers.
    The check still sends the target's own name as `Host`. An `https://` check of an
    `https://` target verifies the target's own name and uses its TLS settings, as its requests
    do, whatever address it dials. Anything but a host name or IP address is refused, as is a
    `check_host` in a pool with no active check.
  - `GET /__edgeguard/upstreams` shows the check's `scheme` and each target's `check_host`.

- **Requests in flight and a TLS handshake total** (the last of the listener series planned for
  0.6.0).
  - `edgeguard_requests_in_flight{listener}` counts requests still being answered, from the
    request's head until the end of its response body. A streamed response counts until it
    ends, a WebSocket upgrade until its `101`. Beside `edgeguard_connections_open`, it
    tells idle or slow connections from a backed-up app. The admin listener counts its own
    (`listener="admin"`), never the public listener's.
  - `edgeguard_tls_handshakes_total{listener}` counts every handshake that ended on a TLS
    listener, successful or not. The existing `edgeguard_tls_handshake_failures_total` is a
    subset, so a failure ratio needs no other series. A connection that closes before its
    ClientHello is not a handshake and is in neither (see the next entry).
  - Both are in the OTLP export too.
- **`edgeguard_tls_no_client_hello_total{listener}`:** connections to a TLS listener that closed,
  or were reset, before sending a byte of handshake (TCP and PROXY protocol health checks, scans).
  In neither `edgeguard_tls_handshakes_total` nor the failures.
- **`doctor` warns about `trusted_proxy_names` with `auth.mode = "mtls"` and an empty
  `[auth.mtls] allowed`.** The balancer is trusted by a certificate from the CA in
  `tls.client_auth.ca_path`, so any other certificate from that CA, presented by a client that
  connects directly, authenticates as itself. With `allowed` set it is a note instead: `allowed`
  narrows who may connect directly, not the path. To require the balancer, give it a CA of its
  own, or let only the balancer reach the listener.

### Fixed

- **An NLB's HTTP health check of the admin port failed every target with PROXY protocol on.** The
  NLB sends a v2 `LOCAL` header on health-check connections, also to a separate health-check
  port, and the admin listener read no header, so the request did not parse (`invalid HTTP method
  parsed`) and the NLB failed open. With `server.proxy_protocol`, the admin listener now reads a
  v1 or v2 header with the public listener's parsing and `proxy_protocol_trusted`: from a trusted
  peer it is read (`LOCAL` serves the check), from anyone else it is refused. A connection without
  a header is served as itself and counted `direct`, from a trusted address or not, so kubelet
  probes and Prometheus scrapes keep working and don't fire `EdgeGuardProxyProtocolMissing`.
- **Health checks inflated the TLS handshake failure count.** On a TLS listener, a connection that
  sent only a PROXY header (an NLB's `LOCAL` check) or nothing, and closed, counted as
  `edgeguard_tls_handshake_failures_total{reason="other"}`, about 0.6/s per target behind an NLB.
  It now counts in `edgeguard_tls_no_client_hello_total`. A ClientHello cut off partway is still
  a failed handshake. With `proxy_protocol` on, a connection reset before sending any byte (no
  header, no ClientHello) is counted there too, as it is without PROXY protocol; it used to count
  nowhere.
- **With PROXY protocol, a slow client was held for two `header_read_timeout`s.** The PROXY
  header had the timeout to itself, and hyper's timeout for the request head started only after
  it. A client dripping both kept a connection for about twice `header_read_timeout` (60 s at
  the default) before it was closed, on the public listeners and, now that it reads PROXY
  headers, the admin listener. A new connection now gets one deadline from accept to its first
  complete request head, PROXY header included. A TLS handshake between them keeps its own 10 s
  bound and is not counted. Later requests on a kept-alive connection get the timeout each, as
  before. With `header_read_timeout = "0"`, nothing changes. Without PROXY protocol, one corner
  case tightens the same way: a client that sent a first byte just before the deadline used to
  get a second timeout for the rest of the head. HTTP/2 connections are unchanged; the timeout
  is HTTP/1's.

### CI

- **The crate's own `Cargo.lock` is checked on every change to a manifest or the lock.** #1712
  added a dependency without updating the crate's own `Cargo.lock`, so the `--locked` builds of
  this repository and of the image broke, while the development build, which resolves through a
  different lock, passed. Each such change is now resolved standalone, as this repository has it,
  with `cargo metadata --locked`.

### Docs

- Health checks behind an NLB with PROXY protocol (`DEPLOYMENT.md`, `OPERATIONS.md`): check
  `/__edgeguard/ready` on the admin port over HTTP from this release, and what to do on 0.7.0-rc.1
  and earlier. A TCP check reports targets healthy while every connection is refused for a wrong
  `proxy_protocol_trusted`. The HTTP check catches the NLB's subnets leaving the list, but not
  client IP preservation, where its checks still come from trusted addresses; deploy
  `EdgeGuardProxyProtocolRefused`, which catches both. `doctor`'s drain warning (30 s or more) is
  expected behind an NLB once `terminationGracePeriodSeconds` is raised, and says so.
- What a client sees behind an NLB: a connection closed at accept (over `max_connections`) or for
  idling looks open until the client writes, then is reset; idle connections count as a PROXY
  protocol `timeout`, since the NLB sends the header with the first data.
- A NetworkPolicy that locks egress to the proxy, with the EKS note: the VPC CNI's network policy
  agent needed an `ipBlock` for the service CIDR to reach a multi-port Service's ClusterIP.
- A dedicated CA for balancers trusted by `trusted_proxy_names`, or `[auth.mtls] allowed`.
- `trust_forwarded_for` behind an L7 balancer (`DEPLOYMENT.md`, `OPERATIONS.md`, `CONFIG.md`):
  how `forwarded_hops` counts a chain, and that the header is still believed from every peer, so
  only the balancer should reach the traffic port. A trusted-forwarder address list is planned for
  0.8 (`docs/RELEASE-0.8.0-PLAN.md`).
- Rolling restarts behind an NLB: `drain_delay` of 20–30 s, and `terminationGracePeriodSeconds`
  that covers `drain_delay` + `drain_timeout`. The NLB keeps opening connections to a draining
  target for about 15 s, and in the EKS re-run `drain_delay = 15s` let 1 of 7,963 requests be
  refused.
- Troubleshooting rows for each of the above.
- Monitoring bundle 1.6.2: the "TLS handshakes refused" panel says that connections closed before
  a ClientHello are not in it.

## [0.7.0-rc.1] — 2026-11-02

A release candidate. 0.7.0 final will be cut from this same code after a soak, so it is published
as a prerelease: the crate as `0.7.0-rc.1`, and the image under the exact tag `0.7.0-rc.1` only,
with `latest` and `0.7` left where they are. Its themes are a hardening pass, mutual TLS on every
hop, API-usage monitoring, and hybrid connectivity (load-balanced upstream pools, PROXY protocol,
and client certificates forwarded by a TLS-terminating load balancer).

### Upgrading from 0.5

- **Connecting to an upstream now times out after 5 s** (`validation.upstream_connect_timeout`).
  An upstream that drops packets used to answer `504` after 30 s; it now answers `502` after 5 s.
  Set `"0"` to restore the old behaviour.
- **A client that sends its credential header twice now gets `401`.** This covers
  `Authorization` for `basic` and `jwt`, and the key header for `apikey`. A request like that used
  to be checked against one value and forwarded with another; see Security below. Under
  `auth.mode = "none"` or `"mtls"` duplicates are still forwarded.
- **A repeated header now reaches the app with every value, in order,** where it used to arrive
  with only its last value. An HTTP/2 client's several `Cookie` headers arrive as one, joined with
  `"; "`.
- **ACME requests time out:** 10 s to connect and 30 s per request. Before, they had no timeout.
- **A bad ACME client setting now fails at startup.** The client is built at startup even when a
  certificate is already on disk, so a directory that is not `https://`, an unreadable `ca_path` or
  a malformed proxy stops the edge then, rather than failing the renewal two months later.
- **Library users:** `UpstreamRoute` gained fields, and `ServeOpts` and `HealthCheckCfg` are new
  public structs that will keep growing. All three implement `Default`, so build them with
  `..Default::default()` rather than listing every field.
- **Every other new setting is off by default.** A 0.5 configuration loads and behaves as before.
  The exceptions are the changes listed above and the 30 s keep-alive idle limit described below.

### Security

- **A credential header sent twice could pass the edge with one value and reach the app
  with another.** The auth gate read the first `Authorization` (or API-key header), but the
  request was forwarded with the last, so an API key, Basic credentials or a JWT the edge checked
  could arrive at the app as a different token. An app that trusts the edge's check (decoding a
  JWT it does not verify again, telling tenants apart by key) would then act on a credential the
  edge never saw. Reproduced against the previous build: two `X-API-Key` headers, a valid one
  first, passed, and the upstream received only the second.
  - Whenever the edge authenticates with a header, a request carrying that header more than once
    is now refused with `401` and never reaches the app. The edge cannot know which copy the app
    will read, and RFC 9110 allows a client one.
  - Which header counts: `Authorization` for `basic` and `jwt`. For `apikey`, the configured
    header, and `Authorization` too when the key comes from it instead: the configured header
    absent, or holding bytes that are not text (found in review).
  - `mode = "none"` and `"mtls"` read no header, so they forward duplicates for the app to judge.
    An `apikey` request whose key is in its own header does the same for `Authorization`.

### Hardening (planned as 0.6.0)

0.6.0 was never released as a final version: only `0.6.0-beta.1` was cut, and it was never tagged.
Its hardening work ships here.

- **Connection limits on every listener** (`server.header_read_timeout`, `server.max_connections`).
  A connection that sent nothing, or sent its request a byte at a time, was held open forever on
  both the plain and the TLS listener: hyper's own 30 s header timeout needs a timer that was never
  installed, and its HTTP/1-or-2 check, which runs first, has no deadline at all. Every connection
  now has to deliver a complete request head within `header_read_timeout` (30 s), which also closes
  keep-alive connections left idle that long. The first bytes are read under that deadline before
  hyper sees them, so cleartext HTTP/2 with prior knowledge still works. `max_connections` (off by
  default) closes connections over the cap at accept. New series:
  `edgeguard_connections_open{listener}` and `edgeguard_connections_rejected_total{listener}`.
  The public, redirect and admin listeners now share one accept loop (`src/serve.rs`), so none of
  them can miss a protection the others have.
- **Last-known-good control-plane policy on disk** (`control_plane.cache_path`,
  `control_plane.boot_without_policy`). Managed mode's fail-static held only for the life of the
  process: an edge restarted while the control plane was unreachable came up on its local config
  file alone, typically looser than the pushed policy (no auth, WAF in report mode). Each applied
  policy is now also written to `cache_path` — `0600`, replaced atomically, never logged — and read
  back at startup before the listener binds. The first pull then sends its ETag, so an unchanged
  policy is a `304`. A cache for another control plane or tenant, from another format version, or
  that no longer builds is ignored and logged. `boot_without_policy = "refuse"` answers proxied
  requests and readiness with `503` until a policy arrives, health and metrics staying up (new
  outcome `no_policy`). `doctor` warns about managed mode without `cache_path` and a cache
  directory that does not exist. Proven with a stub control plane in `tests/policy_cache.rs`: the
  restart under an outage serves the pushed policy (and, without the cache, the local one).
- **Graceful drain** (`server.drain_delay`, `server.drain_timeout`). On `SIGTERM`,
  `/__edgeguard/ready` answers `503` at once while `/health` stays `200`. The public listener keeps
  accepting for `drain_delay` (default 0), then stops and lets in-flight requests finish for up to
  `drain_timeout` (25 s). Only then is a `--wrap`ped app stopped and the admin listener closed.
  `edgeguard doctor` warns when the drain is 30 s or longer, Kubernetes' default kill deadline, and
  when the header timeout is off.
- **Keep-alive connections idle for 30 s are closed** (by `server.header_read_timeout`). They
  used to be kept until the client closed them. Clients reconnect transparently; set a longer
  value, or `"0"` to restore the old behaviour.
- **HTTPS requests were cut on every restart.** The TLS listener returned as soon as shutdown was
  signalled, without waiting for its connections, and the process exited under them. It now
  drains like the plain listener did.
- **With `--wrap`, the app was stopped at the same moment as the listener**, so a request still in
  flight was answered `502`. Reproduced with the 0.6.0-beta.1 binary: a 2 s request in flight at
  `SIGTERM` got `502`, and `/ready` stopped answering instead of returning `503`. The app is now
  stopped after the drain, and the same request gets `200`.
- **In managed mode, editing the local config file dropped the pushed policy** until the control
  plane published a new one: the file reload rebuilt from the file alone, and the poller, holding
  the same ETag, kept getting `304`. The runtime is now built from both layers in one place, so a
  file edit keeps the pushed policy on top and a pushed policy keeps the file's edge-local sections.

### Added
- **A workload's identity as the LLM credential.** A `[[llm.keys]]` entry may name the `claims` of
  the request's verified JWT (`auth.mode = "jwt"`) in place of a `virtual_key`: a CI job presents
  its run's OIDC token, and the first entry whose every claim matches (by value, or by prefix with
  a trailing `*`) has its provider key injected upstream. The token never reaches the provider. A
  token whose claims match no entry is `401`. Such an entry needs `auth.jwt.issuer` and
  `auth.jwt.audience` set, and is refused at load without them.
- **A budget per claim** (`scope = "claim:<name>"`): `claim:run_id` holds each CI run to its own
  budget. Blocked requests count under `edgeguard_llm_budget_blocked_total{scope="claim"}`.
- **The access record says who called, where it went and how much moved** (schema 2). The line
  had request id, method, target, client IP, status, outcome and latency, so it could not answer
  "who made this request" or "was the edge or the app slow". Each record now also carries `route`,
  `principal`, `user_agent` (truncated to 256 bytes), `upstream` (`scheme://host:port`, no
  userinfo) and `upstream_ms`, `bytes_in`/`bytes_out`, `duration_ms`, and `tls_version` /
  `client_cert` when EdgeGuard terminates TLS. `log.principal = "full" | "hash" | "off"` decides
  how the caller is written. The shipped record gains `schema: 2` and keeps every key, `null` when
  it does not apply; a test pins the key set. Existing fields keep their names and meaning.
- **API usage by route and by consumer.** Request metrics had one dimension, `outcome`: there was no
  way to see which endpoint was slow or failing, or who was calling. New series:
  - `edgeguard_route_requests_total{route,method,status_class}`, with a latency histogram
    `edgeguard_route_request_duration_seconds{route}`. `route` is a configured label, never the
    request path: the longest matching `[[upstreams]]` or `[[ratelimit.routes]]` prefix, named
    by a new optional `name` or by the prefix, else `default`. Non-standard methods are `OTHER`.
    So the series count is set by the config. Proven by 1,000 random paths producing exactly the
    configured labels plus `default`.
  - `edgeguard_consumer_requests_total{consumer,status_class}` and
    `edgeguard_consumer_bytes_total{consumer,direction}`, keyed by the authenticated principal
    (`apikey:<id>`, never the key; the Basic user; the JWT `sub`; the client certificate's name),
    `_anon` without one. Capped by `metrics.consumer_series_max` (100), the rest sharing
    `_over_cap`; `0` turns them off. Bytes are counted on the buffered and the streamed response
    paths alike.

  Every request is counted on both, the edge's own `401`/`429` included, so the route, consumer
  and `edgeguard_requests_total` totals agree. Recording takes no lock: the counters are atomics
  reached through a read-mostly map. They sit outside the hot-swappable policy, so a reload does
  not reset them.
- **Balancing and failover across upstreams** (`[[upstreams]] targets`). A prefix could name one
  upstream, so spreading load over two servers, or an on-prem primary with a cloud standby, needed
  a load balancer in between.
  - **Pools:** `targets = [...]` instead of `target`. `path = "/"` puts the whole app behind a
    pool.
  - **Balance:** with `balance = "priority"` (the default), each request goes to the first target
    in rotation, in the order listed. With `"round_robin"`, requests take the targets in rotation
    in turn.
  - **Least connections:** `balance = "least_conn"` sends each request to the target in rotation
    with the fewest requests in flight for its weight, the least `(in flight + 1) / weight`.
    - Ties are taken in turn, so an idle pool still spreads requests.
    - A request is in flight until its response has been read, streamed bodies to their last
      byte. A WebSocket tunnel counts until it closes.
    - Only these pools count, so others pay nothing.
    - The count is `edgeguard_upstream_in_flight{route,upstream}`, and `in_flight` in the status.
  - **Weights:** an entry may be `{ url = "…", weight = 3 }` instead of a bare URL, giving that
    target three turns for each one a weight-1 target gets (round-robin), or three times the
    in-flight requests (least-connections).
    - Turns interleave: weights 3, 1, 2 go a, b, c, a, c, a.
    - Each cycle gives every target in rotation exactly its share, so a target out of rotation
      leaves the rest their ratio.
    - The pick is computed from the turn counter, with no lock.
    - A misspelled key in the table, a weight of 0, or a weight with `balance = "priority"` fails
      at load.
  - **Hashing:** `balance = "hash"` sends each request to the target its key ranks first, so the
    same key reaches the same target.
    - `hash_on` names the key: `"client_ip"` (default), `"path"`, `"header:<name>"`,
      `"cookie:<name>"` or `"query:<name>"`. A request without it is balanced in turn.
    - `"query:<name>"` hashes the first `<name>=` value as sent, not percent-decoded (HAProxy's
      `url_param`). An empty one counts as none, wherever the parameter sits in the query.
    - Ranking is rendezvous hashing with a fixed hash function, so every edge, of any version,
      ranks a key the same way with nothing shared, and a test pins the function.
    - A target leaving rotation moves only its own keys, each to its next-ranked target, which is
      also where a request goes when its target refuses the connection. Weights give a target its
      share of keys.
  - **Sticky sessions:** `sticky_cookie = "<name>"` keeps a client on the target that answered it.
    - The edge sets the cookie (`Path` set to the prefix, `HttpOnly`, `SameSite=Lax`, `Secure` as
      for every cookie) to a hash of the target's URL, shown as `sticky_cookie_value` in the
      status. Any edge reads another's.
    - A request carrying it goes to that target while it is in rotation, ahead of `balance`. One
      naming a target out of rotation is balanced as usual, and the cookie is replaced.
    - A backup target it names waits until no main target is in rotation. A WebSocket handshake
      follows the cookie but does not set it.
    - `sticky_cookie_max_age = "8h"` gives it a `Max-Age`, so a client stays across browser
      restarts. It counts from when the cookie was set and is not refreshed, so an active client
      is rebalanced when it runs out. Empty keeps a session cookie.
    - `sticky_cookie_strip = true` removes it from requests before the upstream sees them,
      WebSocket handshakes included, keeping the client's other cookies (HAProxy's `indirect`).
      What is left goes as one `Cookie` header, and a request without the cookie is untouched.
  - **Backup:** `backup = [...]` targets take requests only when no target in `targets` is in
    rotation, or when all of them refused the request.
  - **Failover:** a request that cannot connect to its target (refused, unreachable, past the new
    connect timeout, a failed TLS handshake) reached nothing, so it is sent to the next target,
    the backups last.
    That holds for a buffered body and for a WebSocket handshake, but not for a streamed body,
    which cannot be sent twice. A request that got an answer, even a `5xx`, is never retried.
  - **Ejection:** after `eject_after` (1) such failures in a row, a target is out of rotation for
    `eject_for` (30 s).
    - Repeat ejections grow: `eject_for` × the ejections in a row, up to `eject_for_max` (5 min,
      or `eject_for` if longer).
    - A target not ejected again for `eject_for_max` after its last ejection ends starts over.
    - The status shows `ejections_in_a_row` and each ejection's `length_s`.
  - **5xx ejection:** with `eject_after_5xx` (off by default), that many `5xx` answers in a row
    eject a target too: one that is up but broken. Any other answer resets the count. It never
    takes out the last target in rotation, since when every target answers `5xx` rotation can't
    help, and readiness would fail for the app's fault. Each `5xx` still reaches its client.
  - **Health checks:** `[upstreams.health_check]` `path` is fetched from each target every
    `interval` (5 s). A target is out after `unhealthy_after` (2) failures and back after
    `healthy_after` (2) passes. An answer in `expect_status` within `timeout` (2 s) passes.
    `expect_status` takes codes, ranges and classes (`"200,204"`, `"2xx"`; default `"200-399"`),
    and a failed check's reason names both.
    - `expect_body = '"status":"ok"'` also requires that text within the body's first 64 KiB,
      for an endpoint that answers `200` while saying it is degraded. The text may arrive split
      over several reads.
    - `expect_body_regex` matches a regular expression instead, in linear time whatever the
      pattern. It is matched once the body has ended or reached 64 KiB, never on part of it, so
      `^ok$` cannot pass on a body that only starts with `ok`.
    - `method` (default `GET`; `HEAD` for the status alone, never `CONNECT`) and `headers`
      (`[["Host", "app.internal"]]`, a token) shape the request. A `User-Agent` among them
      replaces the edge's, and headers about a body or a connection fail at load. The status
      endpoint shows header names, never values.
    - `port = 8081` checks each target on another port, for an app whose health lives on a
      separate management port. HTTP or TCP, with the target's host, scheme and path kept, and
      for an `https://` target the TLS settings its requests use (its `[[upstream_tls.targets]]`
      entry included). The target is still named and ejected by the port requests use.
    - `type = "tcp"` only connects to each target's host and port, for a target with no health
      endpoint. HTTP settings set with it fail at load, since they would do nothing.
    - A check's log line names the target by label, never by its configured URL.
  - **Nothing in rotation:** requests try every target in order anyway, and
    `/__edgeguard/ready` answers `503` for a pool at `"/"`.
  - **Reloads:** pools are reloadable, and a reload keeps each kept target's health, so it neither
    restores an ejected target nor restarts its checks.
  - **TLS:** each `https://` target takes its own `[[upstream_tls.targets]]` settings.
  - **Visibility:**
    - `edgeguard_upstream_in_rotation{route,upstream}`,
      `edgeguard_upstream_health_checks_total{route,upstream,result}` and
      `edgeguard_upstream_ejections_total{route,upstream,reason}`.
    - Alerts: `EdgeGuardUpstreamTargetOut` (warning), `EdgeGuardUpstreamPoolDown` (critical), and
      `EdgeGuardUpstreamTargetFlapping` (warning: ejected 3 times in 15m), with promtool tests. `EdgeGuardUpstreamNotAnswering` no longer fires for a pool's targets,
      whose requests fail over.
    - Three dashboard panels (bundle 1.6.0), and log lines when a target leaves or rejoins.
    - `doctor` warns on a pool that cannot tell a target is gone.
    - `GET /__edgeguard/upstreams`, an ops endpoint (admin port in split mode), shows every route:
      - each target, by `scheme://host:port` and never the configured URL with any credentials;
      - each target's request counts by result;
      - for a pool, its `balance` and `state` (`normal`, `backup`, `all_out`);
      - for each pool target, whether it is in rotation and, if not, why: its last health check
        (time, result), or what ejected it and how long it stays out.

      Reading it does not advance round-robin.
  - `UpstreamRoute` gains fields, so a struct literal needs `..Default::default()`.
- **The client's address from an L4 load balancer** (`server.proxy_protocol`). A balancer that
  passes TCP through without keeping the client's address cannot add `X-Forwarded-For`. Behind
  one (an AWS NLB with IP targets, HAProxy `mode tcp`, nginx `stream`, a GCP TCP proxy), every
  connection came from the balancer. Rate limits were shared by every client, `[access]` rules
  saw one address, and so did the logs.
  - **Reading:** with `proxy_protocol = true`, the public and redirect listeners read a PROXY
    protocol header (v1 or v2) first, before the TLS handshake on a TLS listener. They serve the
    connection as the client it names: rate limits, `[access]`, `X-Forwarded-For`, the access log
    and spans see it. v2 TLVs (an AWS VPC endpoint id) are skipped. Only the bytes needed to tell
    a header from a request are read, so a connection without one loses nothing and cleartext
    HTTP/2 still works.
  - **Trust:** a header is believed only from `proxy_protocol_trusted`, which is required; a `/0`
    is refused. From any other peer a connection that starts with one is closed, because it would
    be a client choosing its own address. One that does not is served as it is. A header that
    names no client (v2 `LOCAL`, v1 `UNKNOWN`: the balancer's health check) is served as the
    balancer, and so is a trusted peer without one. A header that does not parse, or nothing
    within `header_read_timeout`, closes the connection. The admin listener never reads one.
  - **Certificate header:** `[trusted_client_cert_header]` stays trusted by the connection's own
    peer, the hop that wrote it, not the client a PROXY header names. Requests carry that peer as
    the `TcpPeer` extension.
  - **Visibility:**
    - `edgeguard_proxy_protocol_total{listener,result}` (`proxied`, `local`, `missing`, `direct`,
      `untrusted`, `invalid`, `timeout`).
    - Alerts: `EdgeGuardProxyProtocolRefused` for the balancer being cut off, and
      `EdgeGuardProxyProtocolMissing` for a balancer sending no headers. Both have promtool tests.
    - A dashboard panel (bundle 1.4.0).
    - `doctor` reports settings that refuse startup. It warns on `trust_forwarded_for` alongside
      it, and on a certificate header trusted from the PROXY balancer.
  - `docs/DEPLOYMENT.md` gains where the client's address is behind each kind of balancer, and
    each balancer's setting.
  - `ServeOpts` gains a `proxy_protocol` field.
- **Client certificates from a TLS-terminating load balancer** (`[trusted_client_cert_header]`).
  Behind an L7 balancer the client's TLS ends at the balancer, so mutual TLS could not work: the
  certificate never reached the edge. Balancers that do the mTLS themselves forward it in a header.
  - **Formats:** `format = "pem"` (URL-encoded or not: ALB, nginx), `"der"` (base64, URL-escaped
    or not: HAProxy, Traefik) and `"xfcc"` (Envoy, Istio, with or without `Cert`).
  - **Trust:** the header is believed only from `trusted_proxies`, matched against the
    connection's own peer, never `X-Forwarded-For`; a `/0` is refused. It is removed before
    forwarding whoever sent it.
  - **Trust by name:** `trusted_proxy_names` trusts the balancer by the TLS client certificate it
    presents, verified by `[tls.client_auth]`, rather than by its address. That is the answer for
    a shared edge network, where everyone's traffic shares the balancer's ranges.
    - Exact names or prefixes ending in `*`, as `[auth.mtls] allowed`.
    - With `trusted_proxies` too, both must match.
    - Set without `[tls.client_auth]`, or set to a bare `*`, it fails at load.
    - `GET /__edgeguard/tls` and the startup log list them. The `untrusted_peer` metric help and
      the dashboard panel's description say what it now covers (bundle 1.6.1).
  - **Use:** from a trusted peer it is the request's client certificate. `auth.mode = "mtls"`,
    `[auth.mtls] allowed`, `forward_client_cert = "xfcc"`, the access log and the consumer series
    take it, and the first two no longer need `[tls.client_auth]`.
  - **The balancer's own certificate is never the client's:** from a trusted peer, a request
    without the header, or with one refused, has no client certificate, even when the balancer
    presented one in its TLS handshake.
  - **Verification:** `ca_path`/`crl_paths` re-verify it for a balancer that forwards unchecked.
    They are watched, and in the certificate series as `header-ca:<CN>`.
  - **Visibility:** `edgeguard_client_cert_header_total{result}` (`accepted`, `untrusted_peer`,
    `invalid`, `unverified`), the `EdgeGuardClientCertHeaderRefused` alert with a promtool test,
    and a dashboard panel (bundle 1.3.0). `GET /__edgeguard/tls` reports the settings. `doctor`
    flags settings that refuse startup, and a header nothing requires.
  - **Edge-local:** a pushed policy cannot change it.
  - **Docs:** `docs/DEPLOYMENT.md` gains the matrix of what in front of the edge allows what, with
    each balancer's header and format. It also explains why a shared edge network's addresses are
    not enough on their own.
  - **Proven** in `tests/client_cert_header.rs`, one case per format, from an untrusted peer,
    garbage and duplicates, with `ca_path` and a CRL. The tests caught that base64 starting with
    a DER byte was taken for a certificate; the header path now parses it fully, as the handshake
    does.
- **Visibility for the certificates the edge depends on beyond the one it serves.**
  - **The client certificates it presents.** Upstream, control plane, collectors, JWKS, alerts:
    each appears in the expiry series as `cert="client:<path>"`, so the existing
    `EdgeGuardCertExpiringSoon` alert fires for one with no rule change (a promtool test proves
    it). They are listed in `GET /__edgeguard/tls` under `client_certs`, with `used_by`, and
    `doctor` warns 21 days ahead. Reported only while something presents the certificate, so a
    pair a reload stopped using drops out rather than paging about a file nothing reads. They
    show even when the listener serves plain HTTP, and the endpoint answers then too.
  - **The CAs in `tls.client_auth.ca_path`.** `cert="client-ca:<CN>"`, listed in the endpoint's
    `client_auth.cas`, with a `doctor` warning before one expires.
  - **CRL staleness.** `edgeguard_tls_crl_next_update_seconds{crl}`, `client_auth.crls[].stale`,
    a `doctor` warning, and the `EdgeGuardCrlStale` alert. rustls goes on using a CRL past its
    `nextUpdate`, so revocations since it are not applied. Nothing said so before.
  - Monitoring bundle 1.2.0 adds that alert and a CRL panel, and labels the overview's days-left
    panel by `cert`. Proven in `tests/cert_visibility.rs`, and live against OpenSSL-made
    certificates and an overdue CRL.
- **Monitoring bundle 1.1.0: an API usage dashboard and five alerts.**
  - **The dashboard** (`monitoring/grafana/dashboards/edgeguard-api-usage.json`) shows per-route
    rate, 5xx ratio and p99, per-upstream error ratio, failures by result and time to headers,
    the edge's own overhead, connections against the cap, refused client certificates, and the
    top consumers by requests, bytes and errors.
  - **The alerts** (group `edgeguard-api`): `EdgeGuardUpstreamErrorRatio` (over 5% for 5m, with a
    traffic floor), `EdgeGuardUpstreamNotAnswering` (no answers for 5m, at any traffic level),
    `EdgeGuardRouteLatencyRegression` (p99 over 250ms and double the same hour yesterday; a
    recent baseline would absorb the regression within minutes), `EdgeGuardConnectionsNearCap`
    (over 80% of `server.max_connections`) and `EdgeGuardClientCertRejectSpike`.
  - **Unit tests** in `monitoring/prometheus/alerts.test.yml` cover a firing input and inputs
    that must stay quiet for each alert.
  - **The bundle check** now runs those tests and parses every dashboard query with promtool. It
    also fails when a rule or panel names a metric the crate does not export, when panels overlap
    or miss the datasource variable, and when an `edgeguard-api` alert has no test.
  - Two series the dashboard and alerts need: `edgeguard_connections_max{listener}`, set for
    listeners with a cap, and `edgeguard_edge_overhead_seconds`. The overhead is the time to
    response headers less the wait on the upstream (headers, and the body when buffered), with
    buckets from 100 µs.
- **Per-upstream health** (`edgeguard_upstream_requests_total{upstream,result}`,
  `edgeguard_upstream_duration_seconds{upstream}`). An upstream failure showed only as an edge
  `outcome` (`upstream_error`, `upstream_timeout`), with no way to tell which upstream or why.
  Each exchange is now counted by upstream (`scheme://host:port`, as the access log's
  `upstream`) and by result: `ok`, `http_5xx`, `connect_error`, `tls_error` (TLS errors are
  found anywhere in the error chain), `timeout`, `reset` (a body cut short included) and
  `error`. Every result is written from an upstream's first request, so an error ratio is defined
  from the start. The histogram is the time to the upstream's headers, from the same reading as the
  access log's `upstream_ms`. Requests the edge answers or cuts short itself are not counted, and
  a body over `max_response_body` counts as an answer. Proven in `tests/upstream_metrics.rs`: a
  stopped upstream, a hung one, one that closes without answering, one that cuts its body short
  (with and without a response cap), an untrusted TLS one, a `503`, a streamed response and a
  refused WebSocket handshake, plus agreement with the access log to within a millisecond.
- **The same private-CA, client-certificate and proxy settings on every outbound client.**
  `ca_path`, `client_cert_path`/`client_key_path` and `proxy` now work, with the same meaning, in
  `[log.ship]`, `[tracing]`, `[metrics.otlp]`, `[auth.jwt]` (the JWKS fetch), `[alerts]`,
  `[llm.telemetry]` and `[tls.acme.dns]`, as well as `[control_plane]`. Each of those clients
  previously trusted only the public roots and the process-wide `HTTPS_PROXY`, so a collector or
  an identity provider on a corporate CA was unreachable. A certificate file pair is loaded once
  per process, whichever client names it, and watched once. Clients a config reload rebuilds
  present the same watched store, so a rotation reaches them without a reload. The JWKS fetch
  settings are edge-local: a pushed policy can change `jwks_url` but not how it is reached.
  Settings that do not load fail at startup and are reported by `doctor`. The log shipper, span
  shipper and OTLP exporter used to start silently without a client in that case. Their failure
  logs now carry the TLS cause (`UnknownIssuer`, `CertificateRequired`). Proven against a TLS
  endpoint that requires client certificates, one test per client, in `tests/outbound_tls.rs`.
  - **Defaults, written once** (`[outbound]`): `proxy`, `client_cert_path`/`client_key_path` and
    `extra_ca_path` apply to every one of those sections that leaves its own key empty, so an
    egress proxy or the edge's identity is set in one place rather than eight. A section's own
    value always wins, key by key. A certificate is inherited only as a pair, never half from
    each. `proxy = "none"` in a section opts it out of the proxy.
  - **No replacing CA as a default.** `extra_ca_path` is trusted beside the public roots, not
    instead of them, so the default reaches a public endpoint (an alert webhook on a chat
    service, a SaaS JWKS) without breaking it. `[outbound] ca_path` is refused at startup with
    that reason, rather than ignored. A section that should trust only a private CA keeps its
    own `ca_path`.
  - **TLS defaults reach `https://` URLs only.** On a plain `http://` URL they are left out rather
    than refused, unlike a section's own. `doctor` warns when a section on plain `http://` to
    another machine would otherwise have taken them.
  - **Checked and visible.** `[outbound]` is checked at startup, on every reload and by `doctor`,
    whether or not anything uses it yet. An inherited setting that fails names both places
    (`outbound.client_cert_path (inherited by log.ship)`). `doctor` and the startup log say which
    sections take which keys. An inherited certificate is linted for expiry once, and
    `GET /__edgeguard/tls` lists every section that presents it.
  - **Edge-local:** a control-plane policy cannot change it, since a pushed proxy plus a pushed CA
    could read every connection the edge opens, its own included. Upstreams (`[upstream_tls]`)
    do not use it.
  - Tested from a config file through `Config::load`: the sections that set nothing reach a
    private-CA endpoint that requires a client certificate, through a `CONNECT` proxy. One with
    `proxy = "none"` goes direct, and one with its own `ca_path` trusts only that.
- **ACME through an egress proxy** (`[tls.acme]` `proxy`, `ca_path`,
  `client_cert_path`/`client_key_path`, and `[outbound]`). instant-acme's own HTTP client honoured
  no proxy at all, not even `HTTPS_PROXY`. An edge whose only way out is an egress proxy therefore
  could not obtain or renew a certificate. Every ACME request (directory, account, orders,
  challenges, certificate download, renewal information) now goes out on the same outbound client
  as everything else the edge calls.
  - **Proxy:** `[tls.acme] proxy`, the `[outbound]` default, or `HTTPS_PROXY`/`NO_PROXY`, through a
    `CONNECT` tunnel with TLS end to end.
  - **Trust is unchanged by default:** with no `ca_path`, the directory is still verified against
    the operating system's trust store, not the roots built into the binary, so a private ACME CA
    whose root is installed on the host keeps working. `[outbound] extra_ca_path` is added to that
    store. `[tls.acme] ca_path` replaces it with one CA bundle, which suits Pebble or step-ca
    without touching the host.
  - **Fails early:** the client is built at startup even when a certificate is on disk, so a bad
    `ca_path` or proxy, or a directory that is not `https://`, is caught now rather than at the
    renewal two months later. `doctor` checks it too. Each request times out after 30 s, where
    instant-acme's client had no timeout. Every URL the directory hands out must be `https://`,
    as before.
  - Tested against a stub ACME server on a private CA, through `obtain_certificate`: registration
    and the refused order go through a `CONNECT` proxy with the JWS intact. The inherited
    `[outbound]` CA and proxy work, as does `proxy = "none"`. With nothing set the CA is trusted
    only once it is in the system store (`SSL_CERT_FILE`), and a directory pointing at plain
    `http://` gets no request. Run live against a fake ACME server through a proxy, both from
    `[tls.acme]` and from `HTTPS_PROXY` + `SSL_CERT_FILE` alone, in `tests/acme_client.rs`.
- **A control plane behind a private CA, client-certificate identity, and an egress proxy**
  (`control_plane.ca_path`, `client_cert_path`/`client_key_path`, `proxy`). The managed-mode
  client trusted only the public web PKI, presented no certificate and could reach the control
  plane only through the process-wide `HTTPS_PROXY`, so a self-hosted control plane on a corporate
  CA was unreachable. `ca_path` replaces the public roots for this connection. The client
  certificate is presented to a control plane that requires one. The bearer token is still sent:
  the certificate identifies the edge and the token binds it to the tenant. The certificate is
  re-read when it changes on disk, and the next request presents the new one. A client that
  presents a certificate neither resumes TLS sessions nor keeps idle connections, because both
  would carry the old certificate past a rotation; the live run caught each in turn. It gets the
  same expiry warnings as the listener's. `proxy = "http://…"` routes this client alone through a `CONNECT`
  proxy, with TLS end to end through the tunnel. `proxy = "none"` ignores the environment. The
  private settings with an `http://` URL are a startup error. `doctor` warns about plain `http://`
  to a control plane on another machine. Proven against a TLS control-plane stub that requires
  client certificates, directly and through a `CONNECT` proxy stub, in `tests/cp_tls.rs`.
- **Client certificates on the TLS listener: mutual TLS** (`[tls.client_auth]`, `auth.mode =
  "mtls"`). The listener verified no client certificates. Now `mode = "required"` refuses any
  handshake without a certificate from a CA in `ca_path`. `"optional"` verifies one if presented.
  `crl_paths` refuses revoked certificates. The CA bundle and CRLs reload when they change on disk,
  so a revocation applies to the next connection with no restart. **TLS session resumption is off
  while this is on**: a resumed session is not verified again, so a certificate revoked after its
  first connection kept connecting — reproduced in the tests, which fail with resumption back on.
  `auth.mode = "mtls"` authenticates by the certificate: `[auth.mtls] allowed` narrows it to names
  (exact, or a `*` prefix such as `spiffe://prod.example/ns/web/*`), and the first allowed name —
  URI (SPIFFE ID), DNS, email, then CN — is the principal per-key limits and budgets key on.
  `forward_client_cert = "xfcc"` sends the app `X-Forwarded-Client-Cert` with the certificate's
  SHA-256 and names; a client's own copy of that header is always removed while client
  authentication is on. Refusals are counted in a new series,
  `edgeguard_tls_handshake_failures_total{listener,reason}` (`client_cert`, `timeout`, `other`),
  since a refused handshake never reaches the request log. `auth.mode = "mtls"` without
  `[tls.client_auth]` is refused at load, so a pushed policy cannot ask for it either, and
  `doctor` reports client authentication without TLS, a CA or CRL that will not load, and
  `"optional"` with nothing reading the certificate. Names are read by the existing DER walker; the
  verifier is rustls's own. The only new dependency edge is `ring`, the provider already in use, for
  the fingerprint.
- **TLS and mutual TLS to upstreams** (`[upstream_tls]`). The upstream client spoke plain HTTP
  only: an `https://` upstream loaded without complaint, then every request was answered `502`
  and the upstream never saw a connection. `https://` upstreams now work with no configuration,
  verified against the public web PKI (the Mozilla roots, compiled in, so a distroless image needs
  no CA bundle). `ca_path` trusts only a private CA instead. `cert_path`/`key_path` present a client
  certificate to upstreams that require one, reloaded when the files change and warned about as
  they near expiry. A connection that presents one never resumes a TLS session, because a resumed
  session carries the certificate of the handshake it resumes: an upstream that issues tickets
  went on seeing the replaced certificate after a rotation (reproduced in the tests). `server_name` verifies an upstream dialled by IP against the name on its
  certificate. `[[upstream_tls.targets]]` gives one upstream its own settings. There is no option
  to skip verification. Edge-local: a control-plane policy cannot change it. WebSocket tunnels use
  it too. Built on tokio-rustls, already a dependency; the only new edge is `webpki-roots`, which
  reqwest already compiled in. Proven against rustls upstreams in `tests/upstream_tls.rs`: private
  CA, refused public-roots and wrong-CA cases, required client certificates, a name mismatch by IP,
  two upstreams with different CAs, and a client certificate replaced on disk.

### Changed
- **Connecting to an upstream times out after 5 s** (`validation.upstream_connect_timeout`, new).
  It was bounded only by `upstream_timeout`, so an upstream whose packets are dropped (a
  partitioned network, a firewall) held each request for 30 s before a `504`. It now fails after
  5 s with `502` (`connect_error`), which is also what lets a pool move on in time. For an
  `https://` upstream it covers the TLS handshake too, so one that accepts the connection and
  never answers the handshake fails the same way. `"0"` restores the old behaviour.
- **A streamed response's access line is written when its last byte is sent**, rather than when
  its headers were, so its `bytes_out` and `duration_ms` are what was actually sent. `latency_ms`
  keeps its meaning, the time to the response headers. A long stream's line now appears when the
  stream ends.
- **An upstream URL that is not `http://` or `https://` fails at load** (`server.upstream`,
  `[[upstreams]] target`). It used to load and then answer every request with `502`.
- **Upstream connection errors are logged with their cause**: `client error (Connect): invalid peer
  certificate: UnknownIssuer` rather than hyper's bare `client error (Connect)`.

### Fixed
- **A header sent more than once reached the upstream with only its last value.** Headers were
  copied to the upstream request one value at a time with a replacing insert, so `Accept` sent
  twice, or any repeated field, lost all but its last value, on proxied requests and WebSocket
  handshakes alike. Every value is now forwarded, in the order sent.
  - Several `Cookie` headers become one, joined with `"; "`, as RFC 9113 §8.2.3 asks of a hop
    from HTTP/2 to HTTP/1.1. That is how HTTP/2 clients (the plain listener accepts h2c) send
    cookies, and until now an h2c client's request reached the app with one cookie.
  - Headers the edge sets itself (`X-Forwarded-For`, `X-Forwarded-Proto`, the request id,
    `traceparent`, a key-vault `Authorization`) still replace every value the client sent.
  - Tested over HTTP/1.1, HTTP/2 with prior knowledge and a WebSocket handshake, in
    `tests/header_forwarding.rs`.
- **A `[[upstreams]]` route at `path = "/"` delayed startup by 30 s.** With no `server.upstream`,
  startup waited for the local `app_port` to accept connections. A `/` route sends it no
  requests, so the wait was pointless, and the startup log named that unused upstream. Startup no
  longer waits unless `--wrap` started the app, and the log names the route's upstreams.

## [0.5.0] — 2026-10-02

### Added
- **ACME Renewal Information (ARI, RFC 9773)** (`tls.acme.ari`, on by default). Renewal still
  happens at two-thirds of a certificate's lifetime, and now also when the CA's suggested window
  opens earlier, which is how a CA asks for certificates to be replaced after an incident. The
  window can bring renewal forward but never push it later. The point inside the window is fixed
  per certificate, so hourly checks do not re-roll it. Renewal orders name the certificate they
  replace, which some CAs exempt from rate limits, and fall back to a plain order if the CA refuses.
  The ARI identifier is read by the existing DER walker, so no X.509 crate is added. `GET
  /__edgeguard/tls` shows `ari_renew_at`. Proven against Pebble in the `acme-pebble` job: window read
  for an issued certificate, then a renewal naming it.
- **Monitoring as a versioned bundle.** `monitoring/VERSION` (1.0.0) versions the alert rules and
  the Grafana dashboards together, with a SemVer policy in `monitoring/README.md` (rename or remove
  is major, a new alert or panel minor, a threshold or wording patch). The Enterprise control-plane
  Helm chart (0.5.0) can now install them as a `PrometheusRule` and a Grafana-sidecar dashboards
  ConfigMap, both off by default and stamped with the bundle version. CI validates the rules with
  promtool, checks the dashboards, fails if the chart's copy drifts from `monitoring/`, and packs
  `eggrd-monitoring-<version>.tar.gz`.
- **Streaming documented end to end.** A README "Streaming" section, and a table in
  `docs/CONFIG.md` of exactly which features keep a request or response buffered with streaming
  on. `docs/ROADMAP.md` marks the "the real fix is streaming" gap closed.
- **Streamed uploads inspected on a bounded window** (`[[validation.stream_inspect]]`, opt-in per
  route). With `stream_requests` on, a WAF body rule or inbound DLP still forced an upload to
  buffer. A listed route now streams anyway. The WAF and DLP inspect the first `window` bytes
  before anything reaches the upstream, so a match there is a clean `403`. Every later frame is
  then scanned as it passes, with `overlap` bytes carried between frames, and a blocking match cuts
  the upload with a `403`. Weaker than whole-body inspection, and documented as such: a match
  longer than the overlap across a frame boundary is missed, and a block in the tail comes after the
  upstream has seen the start of the upload. DLP `redact` and LLM routes keep buffering.
- **Community files.** A Code of Conduct (Contributor Covenant 2.1), issue forms for bugs and
  feature requests, and a pull request template. The issue chooser points security reports to
  private vulnerability reporting rather than a public issue.
- **Cloudflare Worker built and run in CI.** `scripts/worker-check.sh` builds the worker's
  deployable bundle with `worker-build --release`, from a newly committed `worker/Cargo.lock`, and
  serves it on workerd, the runtime Cloudflare runs. It checks that a request without credentials
  or with a wrong password gets `401` without reaching the origin, and that the right credentials
  get the origin's `200` with the hardening headers added and `Server` stripped. `worker-build`
  and `wrangler` are pinned. A Cloudflare deploy is still untested. `docs/ROADMAP.md` no longer
  says the build is broken: that failure was `strip = true`, fixed earlier.
- **Live-Redis tests in CI.** The Redis-backed rate limiter and LLM budget tests were `#[ignore]`d
  and ran nowhere. `scripts/redis-live-test.sh` starts a Redis, runs them, and fails if any of them
  skipped. It runs in CI here and in the public repository's `ci.yml`.
- **OTLP metrics export** (`[metrics.otlp]`, off by default). Metrics were Prometheus-scrape only,
  which leaves out a pipeline that collects with OpenTelemetry and does not scrape. Every metric
  `/__edgeguard/metrics` serves is now pushed as OTLP-JSON to a `/v1/metrics` endpoint on an
  interval, plus once on shutdown. It is converted from the Prometheus exposition itself rather than
  instrumented twice, so the two cannot disagree and a new metric needs no second change. Counters
  become cumulative monotonic Sums, gauges become Gauges, and the request-duration histogram becomes
  an OTLP Histogram (per-bucket counts with explicit bounds). Edge-local like `[tracing]`: a pushed
  policy cannot repoint it. Proven with the real binary pushing to a stub collector: 17 families, the
  request counter and histogram matching the traffic sent. `[tracing]` (one SERVER span per request,
  shipped earlier) is now documented in `docs/CONFIG.md` alongside it.
- **ACME over DNS-01, and wildcard certificates** (`tls.acme.challenge = "dns-01"`). HTTP-01 was the
  only challenge, so a wildcard could never be issued and a host the CA cannot reach on :80 could
  not be certified. A DNS-01 order publishes `_acme-challenge` TXT records through `[tls.acme.dns]`,
  waits `propagation_secs`, then answers. Its records are removed afterwards whatever the outcome,
  and nothing binds :80. The first provider is **Cloudflare** (zone id plus a token scoped to
  `Zone.DNS:Edit`, read from the environment variable `api_token_env` names, never from the config
  and never logged or included in errors). `challtestsrv` drives Pebble's test DNS server.
  Renewal uses the same challenge. A wildcard over HTTP-01, an unknown challenge, or a provider
  that cannot be built (no zone, unset token) fails before any order is sent or budget spent, and
  `edgeguard doctor` reports each. Proof: provider requests against recorded API shapes, and a
  DNS-01 wildcard order against Pebble in the `acme-pebble` CI job, which now also fails if that
  test skips.
- **Several certificates on one listener, chosen by hostname (SNI).** `[[tls.certs]]` entries
  (`cert_path`, `key_path`, `hosts`) add pairs to the TLS listener; the `[tls]` pair stays the
  default for any other name and for clients that send none, so self-signed and ACME keep working
  as before. Matching is exact name first, then a one-label wildcard (`*.example.com`), then the
  default, case-insensitively. Each extra pair is its own live store, so it is watched, reloaded
  and swapped on its own (proven over real handshakes: replacing one pair on disk changed only that
  hostname's certificate). Its expiry is checked hourly and warned about, but nothing here renews
  it. `GET /__edgeguard/tls` lists them under `sni`, and the certificate metrics gain one series
  per pair labelled `cert="<first host>"`. The default pair's series are unchanged, so existing
  alerts and dashboards keep working and the expiry alerts now cover the extra pairs too. Host
  patterns that cannot match as written (empty, wildcard not in the first label, a name claimed
  twice) fail startup, and `edgeguard doctor` reports them first.
- **Request bodies can stream** (`validation.stream_requests`, off by default). Every upload was
  read whole into memory before a byte went upstream, so `max_body` (2 MiB by default) capped
  uploads for everyone. With the switch on, a request body is forwarded as it arrives whenever
  nothing reads it first. A WAF rule targeting the body, inbound DLP and the LLM features (metering,
  key vault, budgets) still buffer, decided by `streams_request` with a test per reader.
  `max_body` still holds: a declared `Content-Length` over it gets `413` before the upstream is
  contacted; a body without one that grows past it is cut and the client gets `413` (not `502`),
  though the upstream has seen the start of it. Ingress bytes for usage are counted as the body
  flows. The upstream client now carries a boxed body, so one client serves both paths.
- **Responses of any content type can stream** (`validation.stream_responses`, off by default).
  Until now only `text/event-stream` could skip buffering; a download was held whole in memory,
  and `max_response_body` defaults to unbounded. With the switch on, a response streams as it
  arrives whenever nothing on the request needs the whole body. LLM metering, reversible DLP and
  outbound DLP scanning still buffer, decided in one place (`streams_any_response`) with a test per
  feature. `max_response_body` is still enforced, as the bytes flow: over it the connection is cut
  (the status was already sent) and the client sees a truncated body, never the bytes past the
  cap. The upstream's `Content-Length` is kept, since the body passes through unchanged. The first
  slice of 0.6's "streaming bodies end to end".
- **Certificates rotate on their own, and a running proxy picks up a new certificate without a
  restart.** Up to 0.4.0 the listener read its certificate once at boot and kept it for the life
  of the process: nothing renewed an ACME certificate, nothing regenerated a self-signed one, and a
  certificate replaced on disk by cert-manager, Vault Agent or certbot was ignored until someone
  restarted. Every one of those ends the same way — a running proxy serving an expired certificate
  it could have replaced. The 90-day self-signed certificates 0.4.0 generates would have started
  expiring in December.

  - **Hot swap.** The listener now serves from a live certificate store (a rustls
    `ResolvesServerCert` over an `ArcSwap`). New handshakes get the current certificate;
    established connections keep theirs. Proven against a live listener under concurrent traffic:
    zero failed requests across the swap.
  - **`[tls] watch`** (on by default) reloads `cert_path`/`key_path` when they change on disk. It
    watches the directories rather than the files, so atomic renames and a Kubernetes secret's
    `..data` symlink flip are both seen. A pair that does not load — including the moment between
    another tool writing the certificate and writing its key — is refused and the current pair keeps
    serving, the same contract as config hot-reload. An hourly re-read is the backstop for
    filesystems that deliver no change events.
  - **ACME renewal** (`[tls.acme] renew`, on by default) at two-thirds of the certificate's
    lifetime — day 60 of 90 — through the same issuance budget and control-plane lease as the first
    order. With `redirect_port = 80` the redirect listener now answers the renewal's HTTP-01
    challenge from a shared token map, rather than the order trying to bind a port the listener
    already holds; any other path under `/.well-known/acme-challenge/` is still `404`. Failed
    attempts keep serving the current certificate and retry from 5 minutes, doubling to 12 hours.
    Proven against Pebble: issue, then renew while the redirect listener holds `:80`, then serve
    the renewed certificate with no restart.
  - **Self-signed renewal** (`self_signed_renew`, on by default) at the same point, **signed with
    the existing key** so anything that trusted the certificate by public key keeps trusting it
    (`self_signed_rotate_key = true` to rotate). Only a certificate that is itself self-signed is
    ever replaced: a CA-issued certificate at `cert_path` is left alone and logged, not overwritten
    with an untrusted one.
  - **Visibility.** `GET /__edgeguard/tls` (an ops endpoint, so admin-port only in split mode)
    reports source, serial, validity, days left, whether renewal is due and the last renewal
    attempt with its error. New series: `edgeguard_tls_cert_not_after_seconds{source}`,
    `…_not_before_seconds`, `…_reloads_total{outcome}`, `…_renewals_total{source,outcome}`.
    `monitoring/` gains `EdgeGuardCertExpiringSoon` (14 days), `EdgeGuardCertExpiringCritical`
    (3 days), `EdgeGuardCertRenewalFailing`, and two dashboard panels. `doctor` now reads the
    certificate at `cert_path` and reports an expired or under-7-day certificate as an error, and
    under 21 days as a warning when nothing in the process renews it.

  **Build cost: no new crates.** Certificate validity is read by a ~100-line DER walker rather than
  `x509-parser`, which is not otherwise in the graph; `arc-swap` and `notify` were already
  dependencies for config hot-reload.

- **Managed mode reports the certificate this edge serves.** With `[control_plane]` enabled and TLS
  on, the usage report carries the served certificate's expiry and source (and, for ACME, the ordered
  domains), so the control plane can show which edges are about to serve an expired certificate and
  follow renewals of the certificates it manages. The fields are omitted when TLS is off, so an older
  control plane receives exactly the body it always did.

- **Editions, stated in the README.** What this repository is (the Community edition: the whole
  proxy, Apache-2.0, nothing withheld) and what eggrd Enterprise adds above a fleet of edges — a
  self-hosted control plane, licensed by annual agreement with a 30-day trial. Only shipped
  capabilities are listed; the hosted option is marked as not available yet.

### Changed
- **An idle edge in managed mode now reports every interval.** The usage report is also the edge's
  heartbeat, and it used to be skipped when no traffic had arrived — so a quiet edge went "stale" in
  the fleet view after three minutes, and its certificate was never reported, exactly when nobody was
  watching its traffic. Idle reports carry a zero delta, which the control plane does not record as
  usage.

### Fixed
- **The ACME challenge listener could still hold `:80` after an order returned.** It was torn down
  by aborting its task, and an aborted task only drops its listener when the runtime next polls it
  — so whatever bound `:80` immediately afterwards could fail with `AddrInUse`. That includes the
  redirect listener, which binds `:80` straight after first-boot issuance with `redirect_port = 80`.
  Found by the renewal test, which binds `:80` the same way. The order now waits for the listener
  to close before returning, on success and failure alike.
- **ACME wrote the certificate and key as two separate, non-atomic writes**, so a crash or I/O
  error between them could leave a new certificate on disk against the old key. It now goes through
  the same stage-both-then-rename writer self-signed generation uses: both files change, or neither.
- Windows CI: `clippy -D warnings` failed on `src/selfsigned.rs` (`unused variable: private`) —
  the parameter is only read inside the `#[cfg(unix)]` chmod-0600 blocks, so it was genuinely
  unused on the Windows build. No behavior change on any platform; the private-key file still
  gets no permission restriction on Windows, which remains a known best-effort-platform gap.

## [0.4.0] — 2026-09-14

Three new hardening defaults, so this is a minor release per `docs/RELEASE.md`'s versioning
policy, not a patch. Two ship new capability that stays off until configured (self-signed TLS,
the `:80` redirect listener) — the third changes what a running deployment already does:
**`[log] query` now defaults to `redact`.** A deployment that scrapes access logs expecting the
full query string — a dashboard keyed on a `?campaign=` value, a SIEM rule matching on
`?session=` — will see `<redacted>` there after upgrading. Set `[log] query = "full"` to keep the
previous verbatim behaviour; nothing else about the request, routing or the upstream changes.

### Added
- **HTTPS works without first obtaining a certificate, and plaintext traffic is upgraded rather
  than dropped.** These were the two remaining places where "secure by default" required the
  operator to already know something. `tls.enabled = true` used to be a promise you could not
  keep until you had a PEM pair in hand, and even once TLS was up, nothing listened on `:80` — so
  a visitor typing a bare hostname got a connection error, and an app still bound there answered
  in the clear. The proxy was hardening a door people were walking past.

  - `[tls] self_signed = true` generates a certificate at `cert_path`/`key_path` when none is
    there yet, then serves it. The key is written `0600` — a private key that lands
    world-readable is a worse outcome than the missing certificate it fixes. Generation is
    skipped once the files exist, so a restart does not hand every client a new identity, and
    ACME still wins when both are configured: `self_signed` is a floor ("never fail to start for
    want of a certificate"), not a ceiling. `self_signed_hosts` sets the SANs (empty means
    `localhost`/`127.0.0.1`/`::1`), with IP literals becoming IP SANs rather than DNS names,
    because that is what clients actually match an address against.

    **What it buys is stated plainly, in the docs and by `doctor`.** It encrypts the connection —
    which is what makes HSTS, `Secure` cookies and the hardening headers mean anything at all —
    and it proves no identity, so browsers warn and strict clients refuse. Right for localhost, a
    private network, a sidecar hop or staging; wrong for a public domain, where `[tls.acme]` is
    the answer. Selling it as more than that would be the same overstatement the Status table in
    the README exists to prevent.

  - `edgeguard cert [--host h]... [--days n] [--cert-out p] [--key-out p] [--force]` writes the
    same pair as a standalone utility — no config file, no listener — for a Docker build stage or
    a compose init step. It refuses to overwrite without `--force`: replacing a certificate is
    not recoverable, since the previous key is gone and anything that trusted it breaks.

  - `[tls] redirect_port` (also `REDIRECT_PORT`) runs a small plaintext listener that redirects to
    HTTPS. The default status is **308, not 301**, so a `POST` that lands on the plaintext port is
    replayed over TLS instead of being silently downgraded to a `GET`. The TLS port is carried
    into the `Location`, so a proxy on `:8443` redirects there rather than to a `:443` nothing is
    listening on.

    **It does not ship the hole it exists to close.** The `Host` header is attacker-controlled, and
    a redirect listener that reflects it unchecked is an open redirect wearing the site's own
    name. A malformed host — spaces, CR/LF, userinfo, an over-long name — is answered `400`
    rather than reflected, and `redirect_hosts` pins redirects to an allow-list.
    `/.well-known/acme-challenge/` is answered `404` and never redirected: a CA must read the
    HTTP-01 token in plaintext, and bouncing it to the port whose certificate is being issued
    would deadlock the order. With ACME enabled, issuance runs first and the redirect listener
    binds afterwards, so the two never contend for `:80`.

  - `doctor` gained the checks that make the above discoverable rather than documented: TLS on
    with no certificate source at all is an **error** (it will not start), `self_signed` warns
    that it is not publicly trusted, a `redirect_port` colliding with `server.port` or
    `admin_port` is an error, a non-3xx `redirect_status` is an error, and `redirect_port = 0`
    is called out because TLS that nothing redirects to is the most common way it gets bypassed.
    It also now flags **`headers.hsts = true` with `tls.enabled = false`** — the shipped default —
    which reads as protected and is not, since browsers ignore HSTS on a plain-HTTP response.

  **Review round.** Eight findings from the PR review bot, seven acted on. The one that
  mattered: the code did the *opposite* of its own comment. `self_signed` generation ran before
  ACME, wrote to the same `cert_path`, and the ACME branch skips issuance when a certificate is
  already there — so with both enabled on a public domain, the untrusted self-signed certificate
  silently won over the publicly trusted one the operator asked for. ACME now runs first, which
  is also what makes `self_signed` the floor it was documented to be. Alongside it: `Host` is now
  parsed as a whole authority rather than split on the first colon (`attacker.example:443@victim.example`
  was reduced to `attacker.example` and redirected instead of refused — the strictness the docs
  already claimed); `redirect_status` is validated before the listener binds, since failing inside
  the spawned task left the port closed while HTTPS carried on, turning a typo into "connection
  refused"; an out-of-range `--days` returns an error instead of panicking on `OffsetDateTime`
  overflow; identical `cert_path`/`key_path` is refused rather than writing the key over the
  certificate and reporting success; and both files are now staged and renamed into place, which
  also fixes a real permissions hole — `OpenOptions::mode` only applies when it *creates* a file,
  so regenerating over an existing `0644` key had been leaving new key material world-readable.
  Not taken: a cross-process lock around generation — with the reasoning stated more carefully
  than the first draft managed, because whether a lock helps depends on the storage. On **shared**
  storage one would work: the first replica generates, the rest find a complete pair and reuse it,
  and they converge on one identity. On **per-replica** storage it cannot — there is nothing to
  coordinate through, so each replica necessarily holds a different self-signed identity. The
  second case has no fix at this layer and the first is better solved by not generating at boot,
  so the documented answer for either is to generate once with `edgeguard cert` and mount it
  read-only, and `ensure` now says exactly that rather than dismissing locks outright.

  A second round found four more, all taken. `is_redirection()` accepts the whole 3xx class, so
  `redirect_status = 304` was allowed and would answer a cache validator with a `Location`,
  leaving the client on plaintext — the exact failure the feature exists to prevent, reached
  through a value we accepted; only 301/302/303/307/308 now pass. The ACME skip-issuance guard
  tested `cert_path` alone, so a certificate whose key was missing skipped the order and handed
  the half-pair to `ensure`, which regenerates both — the precedence bug again, through a
  different door; both files must now be present to skip. And `Path::exists()` follows symlinks,
  so a dangling one read as "absent" and let a no-force `edgeguard cert` replace the operator's
  symlink with a regular file; presence is now tested with `symlink_metadata`.

  A third round closed the pair-publication gap properly. The previous attempt staged and
  renamed one file at a time while its own comment claimed it staged both first — the third
  comment/code mismatch this change produced, and the reviewer was right that an ordinary I/O
  error on the key (not just a crash) could therefore leave a new certificate live against the
  old key. Both files are now staged before either live path moves, and the live certificate is
  set aside first and put back if the key never lands, so **any** failure leaves the operator's
  existing pair exactly as it was. Writing the test for that caught the remaining hole in the
  fix: a `rename` fails on its own too (a directory in the way, a read-only mount), so staging
  alone was not enough — hence the rollback.

  **Build cost: none measurable.** `rcgen` is declared directly for the first time since 0.3.0, but
  `instant-acme` already depends on it, so it was compiled on every build regardless: the graph
  stays at **218 crates**, cold release build time is unchanged, and the stripped binary grows
  **331 KiB (+1.9%)**, from 16.63 MiB to 16.96 MiB. Both features are always-on code paths with
  no feature flag, because a security default behind an opt-in flag is not a default.

- **Access logs no longer carry credentials.** The request line is the most useful field in an
  access log and the easiest place to leak a secret: password-reset links, OAuth `?code=`,
  presigned URLs and `?api_key=` all travel in the query string, and access logs are the
  most-copied artifact a service produces — scraped, shipped to a SIEM, retained for months, read
  by people who were never meant to hold the credential. EdgeGuard was logging
  `path_and_query()` verbatim, which for a proxy that advertises DLP is the wrong component to be
  writing them to disk.

  Query values are now redacted on two independent signals: **by name** (a built-in list covering
  `key`, `token`, `secret`, `password`, `auth`, `code`, `state`, `email`, … matched
  case-insensitively as substrings, plus whatever `[log] redact_params` adds) and **by shape** (a
  JWT, or a long high-entropy token — which catches `?t=eyJhbGciOi…` where the parameter name is
  innocuous and a name list never would). Ordinary values — page numbers, slugs, dates, search
  terms — stay readable, so the log keeps its debugging value. The replacement is a fixed
  `<redacted>`, so neither the value nor its length leaks.

  `[log] query` selects `redact` (default), `drop` (path only), or `full` (verbatim, opt-in).

  **Only the log is affected.** The upstream receives the client's target byte-for-byte, and the
  WAF, per-route rate limits, route-scoped DLP and upstream selection all still see the raw
  request — redacting those would break routing and blind the security pipeline. Both properties
  are covered by integration tests, including a WAF test whose SQLi payload sits in a parameter
  named `code`, which is on the redaction list.

  Path segments are *not* redacted: `/reset/<token>` cannot be distinguished from `/users/<id>`
  without knowing the application's routes, and guessing would mangle ordinary paths. Use `drop`
  where secrets ride in path segments.

  **Encoded parameters do not slip past it.** Classification runs on the decoded form as well as the
  raw text, so `?%74%6f%6b%65%6e=secret` (that is `?token=secret`) and a JWT whose dots are `%2E`
  are both caught — otherwise redaction would have covered exactly the credentials nobody bothered
  to obfuscate. Only classification decodes; the logged text keeps the original encoding, because
  rewriting it would change what the request actually said.

  **Upstream failure logs are covered too.** `upstream timed out` and `upstream unreachable` printed
  the forwarded URI, query and all — redacting the access line and then leaking the same `?api_key=`
  in a `warn!` would give it up on the path an operator is most likely to be reading. The forwarded
  URI is still verbatim; only the logged one is sanitised.

  The setting is deliberately **not** pushable from a control plane. A managed plane able to flip
  an edge to `query = "full"` could turn that edge's own logs into an exfiltration channel for
  every credential its users put in a URL, without touching the edge's config file.
- **A documentation site at `eggrd.dev/docs`, so the reference is not the source.** The landing
  page's "Documentation" link pointed at the GitHub README, which meant every question about a
  configuration key ended in `config.rs`. There are now four pages: an overview, the CLI and
  environment variables, the full configuration reference, and operations (endpoints, every
  Prometheus series, and what fails closed).

  **The configuration page is generated** from `src/config.rs` by
  `scripts/build-config-reference.py` — 151 keys across 21 tables, with the doc comment as the
  description and the `Default` impl as the stated default. It cannot describe a binary that
  does not exist, and a field added without a doc comment fails the generator rather than
  producing a blank row: a reference with silent holes looks complete and is not.

  Writing it found **21 public config fields with no doc comment at all**, including
  `auth.realm`, all six `[headers]` policy values and every `enabled` flag. Those are now
  documented in `config.rs`, which improves the source as much as the page.

### Added
- **The LLM gateway's ordering guarantee is now enforced by tests, not asserted in comments.**
  The landing page claims the budget reserve, model allowlist and DLP gates run *before the
  provider is called* — the whole economic argument, since a request that reaches the provider has
  been paid for whatever the client eventually sees. Every denial test checked the client's status
  and the metric and said "never reaches the upstream" in a comment; none of them observed the
  upstream. A gate that forwarded first and denied afterwards would have passed all of them.

  Five tests now use a counting stub provider and assert it saw **exactly zero** requests: over
  budget, DLP block, off-allowlist model, and a budget-store outage (fail-closed, the default).
  A control test asserts an admitted request registers exactly one hit — without it, a counter
  that never incremented would make the rest pass vacuously.

  Confirmed to have teeth by mutation: making the denial path call the provider before returning
  makes `over_budget_request_never_reaches_the_provider` fail with `left: 1, right: 0`, while the
  client still receives the same `429` the old test accepted.
- **The same guarantee is now covered for the gates in front of an ordinary app**, not just the
  LLM path: unauthenticated (`401`), WAF block (`403`), IP-denied (`403`), oversized body (`413`),
  rate-limited (`429`), and a rate-limiter store outage (`503`, fail-closed). Each asserts the
  upstream saw zero requests, with a control asserting an allowed request reaches it exactly once.
  Mutating the auth path to forward before rejecting makes
  `unauthenticated_request_never_reaches_the_upstream` fail the same way.

### Changed
- **`aws-lc-sys` is gone from the dependency graph.** It was the single most expensive crate in
  the build — 54.8s of a 139s cold `cargo build --release --bin edgeguard` on 4 cores, 17.4% of
  total unit-time — and nothing used it. `src/tls.rs` has always pinned `ring`: `init_crypto()`
  installs the ring provider and `load_server_config()` builds the `ServerConfig` with an
  explicit one. The aws-lc stack was in the graph purely by feature unification, because
  `rustls = { features = ["ring"] }` adds `ring` *on top of* rustls's defaults rather than
  replacing them, leaving `aws_lc_rs` on — and `tokio-rustls` and `instant-acme` each turned it
  back on through their own defaults, so fixing only `rustls` was not enough.

  All three now take an explicit ring path (`default-features = false` plus the features the
  crate actually uses). `reqwest` and `redis` needed no change and are annotated as such in
  `Cargo.toml`, so the next person does not re-derive it: reqwest's `rustls-tls` already implies
  `__rustls-ring`, and redis declares rustls with `default-features = false`.

  Measured on the same 4-core box, cold target and warm registry: **139s → 111s wall**, total
  unit-time **314.7s → 255.7s**, 285 → 271 compilation units, and `cargo tree -i aws-lc-rs`
  reports nothing under default, `--all-features` and `--features ner`. The stripped release
  binary goes from **16.6 MiB to 7.5 MiB** — 54.7% smaller, since the whole of libcrypto was
  being linked in unused. It also removes the build's only cmake/bindgen C dependency, which was
  the piece most likely to break on a new toolchain or a musl/cross target — the thing the
  single-static-binary and distroless claims rest on.

  Nothing changes on the wire. rustls's `prefer-post-quantum` default is dropped along with the
  rest (it is an `aws_lc_rs` alias), but it was already inert: the listener builds with an
  explicit ring provider and ring has no ML-KEM. Before and after both negotiate
  `TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519 / RSASSA-PSS`.

- **The single-provider rule is now enforced, not just documented.**
  `scripts/check-crypto-provider.sh` fails the build if `aws-lc-rs` or `aws-lc-sys` reappears
  anywhere in the resolved graph, and names what pulled it in. It runs in CI and as `make deps`
  (part of `make test-all`).

  It has to be a graph check rather than a test, because neither consequence surfaces as a test
  failure: the C build is a build-time and binary-size cost, and the provider ambiguity only
  bites the `rediss://` path at runtime. A lockfile does not remove the need for it: a
  `cargo update`, a new dependency, or a point release that flips a default feature anywhere
  across rustls / tokio-rustls / instant-acme / hyper-rustls / rcgen can put aws-lc back, and in
  a ~26k-line workspace lock diff the handful of changed edges is not something a reviewer
  spots. The crate also ships without a lock of its own, so the OSS cut resolves fresh every
  time.

  The check reads `cargo tree`, not `Cargo.lock`, because the lock keeps entries for optional
  dependencies that no enabled feature activates — `aws-lc-rs` is still listed there under
  `rustls-webpki` — so grepping the lock would report a regression that is not one. Both package
  names are matched: `rcgen` can pull `aws-lc-rs` without touching rustls's features, so neither
  name implies the other.

### Fixed
- **`ratelimit.store = "redis"` over `rediss://` aborted the process when TLS termination was
  off.** Linking two rustls crypto providers makes `rustls::ClientConfig::builder()` panic —
  *"Could not automatically determine the process-level CryptoProvider"* — unless a default has
  been installed first. `tls::init_crypto()` installs one, but only runs under `[tls] enabled`,
  and the `redis` crate calls that builder when it opens a `rediss://` connection. So an operator
  terminating TLS at a load balancer (the documented deployment) and pointing the distributed
  limiter at a TLS Redis lost the process on the first rate-limited request, with a panic
  message about crate features rather than anything resembling their config.

  With `ring` now the only provider linked, the lookup resolves from crate features and the path
  behaves like every other store failure: the connection is attempted, and an unreachable store
  fails closed with `503` and a `rate-limit store error` warning.

- **`dead_addr()` in the integration tests was racy.** It bound an ephemeral port and dropped it,
  assuming nothing would claim it — but the OS is free to hand that port to the next listener, and
  with more concurrent tests it does. The "down" upstream then answered `200` and
  `bad_gateway_when_upstream_down` failed pointing at the proxy, when the fault was in the
  fixture. Now returns `127.0.0.1:1`, which is privileged, unallocated, and refuses immediately.

### Fixed (release tooling, no crate change)
- **The crate is published to crates.io again.** The mirror's release workflow had a `crates`
  job that published `edgeguard-ner` and then `eggrd`; rewriting that workflow upstream dropped
  it, and nothing noticed because the images kept publishing. crates.io stopped at **0.2.1**
  (2026-07-14) while 0.2.2, 0.3.0 and 0.3.1 shipped as containers — so `cargo install eggrd`,
  which the site and this README both recommend, was installing the version whose ACME issuance
  is broken.

  Restored, and deliberately independent of the image jobs so a Docker Hub outage cannot block
  the crate. It keeps the ordering the original had, which a dry run confirms is still required:
  `eggrd` declares `edgeguard-ner = "^0.1.1"`, only `0.1.0` is on the index, and packaging
  `eggrd` fails outright until the new `edgeguard-ner` is published *and* indexed. Both steps
  treat an already-published version as success, and the retry loop waits only on index
  propagation — any other failure exits immediately rather than burning four minutes to report
  the wrong cause.

  A `workflow_dispatch` with `push: false` now skips the crate publish as well as the image
  push. A crates.io release cannot be withdrawn, only yanked, so a "dry run" that publishes one
  is not a dry run.

## [0.3.1] — 2026-08-24

A patch release, but read the argument-parsing note before upgrading: it changes what happens to
a command line the proxy previously accepted.

Both fixes came from the same habit as 0.3.0 — running the thing rather than reading it. Both
turned out to be the project being wrong about itself: one flag that silently did nothing, and
one build failure blamed on the wrong component for weeks.

### Added
- **`edgeguard --version` / `-V`.** There was previously no way to ask a binary or a published
  image what version it was — the flag fell through the parser's catch-all and started a proxy
  instead. Works for the subcommands too (`edgeguard doctor --version`).

### Fixed
- **The WASM edge worker builds and runs — the toolchain was never the problem.** `worker-build`
  failed with `externref table required for catch wrappers`, which was recorded as a pinned-
  toolchain incompatibility and left the worker as the one unproven capability. It was actually
  `strip = true` in the worker's own `[profile.release]`: `worker-build` invokes wasm-bindgen with
  `--force-enable-abort-handler`, whose catch wrappers need the externref table, and stripping
  removes the symbols used to find it. The error names neither `strip` nor the manifest.

  Bisected by holding everything else constant — `lto = true` + no strip builds; `lto = false` +
  strip fails. LTO, the usual suspect, was never involved.

  With `strip` removed, `worker-build --release` emits the bundle (`index.js` +
  a 415 KB `index_bg.wasm`), and it was **run on workerd**, the runtime Cloudflare runs in
  production: `401` unauthenticated, `401` on a wrong password, `200` fetched from a live origin
  carrying all six hardening headers with `Server` and `X-Powered-By` stripped. Deployment to a
  Cloudflare account — routes, custom domains, secret bindings — remains untested.
- **Unknown arguments are rejected instead of silently discarded.** The serve path and
  `generate` ended in `_ => {}`, so any token the parser did not recognise was dropped without
  a word. A typo such as `--wrpa "npm start"` started an unwrapped, unconfigured proxy that
  looked healthy, and `generate --targt vercel` emitted the default `_headers` target and
  reported success. Both now fail with the offending argument named, matching what `doctor` and
  `init` already did. A front door that ignores its instructions is worse than one that refuses
  to open.

  This is a **behaviour change**: a deployment currently passing an argument that was being
  ignored will now fail at startup rather than run with settings it did not ask for.

### Fixed (release tooling, no crate change)
- **The 0.3.0 manifest assertion could never pass.** It grepped the raw manifest for
  `"architecture":"amd64"`, but `docker buildx imagetools inspect --raw` returns
  pretty-printed JSON — `"architecture": "amd64"`, with a space. The 0.3.0 release therefore
  reported `amd64 missing` and failed while all three tags were in fact correctly
  multi-arch. It now parses the index with `jq` and prints what it found, so a real failure
  is diagnosable and a false one cannot recur. An assertion that cannot pass is worse than
  no assertion: it teaches people to re-run through red.
- **Two release pipelines could run concurrently.** `gh release create` creates the tag,
  raising a push event alongside the release event, so 0.3.0 ran the whole pipeline twice
  against the same tags. Serialized with a concurrency group keyed on the ref, deliberately
  *without* `cancel-in-progress` — cancelling mid-push is what leaves half-written tags.
- **The Docker Hub overview stopped updating.** `dockerhub-readme.yml` existed only on the
  public mirror, hand-placed and untracked upstream, so the first sync that owned
  `.github/workflows/` deleted it. The overview kept advertising 0.2.1 after 0.3.0 shipped.
  Restored upstream and added to the sync manifest, which is the only place it survives.

## [0.3.0] — 2026-08-24

Three capabilities this crate shipped were compiled but had never been run against real
infrastructure. Running them found one of the three genuinely broken, and that fix is the
reason this is a minor bump rather than a patch.

### Fixed
- **ACME certificate issuance was broken in the field, and is now proven working.**
  The pinned `instant-acme` 0.7.2 (October 2024) could no longer parse Let's Encrypt's
  current authorization payload, so every issuance attempt failed at the first
  authorization with:

      Error: ACME certificate provisioning
      Caused by:
        0: fetching authorizations
        1: missing field `token`

  This affected anyone relying on `[tls] acme = true` for automatic certificates — the
  proxy started, then failed to obtain a certificate. Bumped to `instant-acme` 0.8 and
  reworked the order flow around its API: the HTTP-01 challenge responder is now started
  **before** the authorizations are walked (the previous order raced the CA's validation),
  challenges are marked ready explicitly, and both the order and the certificate are polled
  with a retry policy instead of a hand-rolled sleep loop.

  Verified end to end twice: against a local Pebble CA, and against Let's Encrypt's staging
  environment, which issued a real certificate in about five seconds
  (`CN=acme-test.eggrd.dev`, issuer `(STAGING) Artificial Amaranth YE1`).
  `docs/ACME_TESTING.md` carries both recipes and every trap that stopped them working.

### Removed
- **The `rcgen` dependency.** `instant-acme` 0.8 generates the key pair and CSR inside
  `finalize()` and returns the private key, so nothing in this crate constructed a
  certificate itself any more. `rcgen` had been left behind as an unused dependency — in a
  proxy that terminates TLS, an unused crypto dependency is supply-chain surface with no
  compensating benefit.

### Added
- **Native `linux/arm64` images.** Releases now build each architecture on its own native
  runner (`ubuntu-24.04` and `ubuntu-24.04-arm`), push by digest, and merge the two into one
  multi-arch manifest. The release fails if the merged manifest does not contain both
  architectures, so a half-published image cannot pass as a green release. Previous images
  were amd64 only. The release also now asserts that `Cargo.toml` matches the tag being
  released — the image tag came from the git tag while `--version` came from the manifest,
  and nothing compared them, so a forgotten bump could have published an image labelled
  `0.3.0` containing a binary reporting `0.2.2`.
- **`examples/tls-termination.toml`** — a TLS configuration that has actually been run,
  with the reproduce recipe in its header. Explicitly marked as a demonstration rather than
  a production template.
- **`docs/ACME_TESTING.md`** — how to test ACME locally against Pebble and against Let's
  Encrypt staging, plus each failure encountered on the way and the misleading symptom it
  presented.

### Changed
- **CI now runs on the public repository.** The crate's `ci.yml` travelled with the source
  but was never registered, so the public repository had no CI at all after 2026-07-28. It
  and the new `release.yml` are now shipped by the release pipeline and run on every push
  there.

### Proven, not changed
No code change, but previously undemonstrated and now exercised:
- **TLS termination with a supplied certificate** — TLS 1.3 negotiated, certificate
  verified, the upstream response proxied back through it, plaintext refused on the TLS
  port, and all six hardening headers present on the response.
- **The shared-store rate limiter** — two replicas against one Redis, thirty requests from
  a single client alternating between them: **5 allowed** against one shared key. The same
  run with the per-replica store allowed **10**, exactly twice, which is the reason the
  shared store exists.

The **WASM edge worker remains unproven.** The crate compiles to
`wasm32-unknown-unknown`, but `worker-build` — the step that produces the deployable
bundle — fails on the pinned toolchain, so there is no artifact to run.

## [0.2.2] — 2026-07-28

### Changed
- **Documentation comments describe failure modes rather than attributing them.** A number of
  doc comments across the LLM metering, DLP and alerting paths justified a design choice by
  pointing at a specific defect in another vendor's issue tracker. The engineering rationale is
  unchanged and still stated — an unmask that can restore another caller's value is still the
  thing reversible masking is built to avoid, and an unknown model is still never served at a
  silent `$0` — but the reasoning now stands on its own rather than on a third-party bug report
  that this project does not re-check and cannot keep current.

## [0.2.1] — 2026-07-15

### Fixed
- **Cookie hardening no longer forces `HttpOnly` on cookies that must stay JS-readable.**
  EdgeGuard's `[headers]` hardening added `HttpOnly` to every `Set-Cookie` unconditionally,
  which silently broke apps behind the proxy that use a **double-submit CSRF cookie** the
  frontend reads from `document.cookie` (the cookie became unreadable → the app saw no
  session). Two new `[headers]` keys make it configurable:
  - `httponly_cookies` (bool, default `true`) — global toggle for adding `HttpOnly`.
  - `httponly_cookie_exempt` (string list, default `[]`) — cookie **names** to never add
    `HttpOnly` to, e.g. `["app_csrf"]`. The surgical fix.

  `Secure` and the `SameSite=Lax` default are unchanged. Existing configs keep the previous
  behaviour (HttpOnly on by default); opt out only for cookies you intend JS to read.

## [0.2.0] — 2026-06-28

### Hardened (pre-release review follow-ups)
- **CORS on error responses**: EdgeGuard-generated `401`/`403`/`429` are now CORS-decorated too
  (centralized in `proxy::handle`), so an allowed browser origin sees the real status instead of a
  generic CORS failure.
- **WebSocket upgrade path**: forwards under the same `upstream_timeout`, caps a rejected
  (non-`101`) body by `max_response_body`, and strips hop-by-hop headers before forwarding (so a
  client can't smuggle connection-scoped headers upstream).
- **`[[upstreams]]` validation**: a `path` without a leading `/` (e.g. `api/`) is now rejected at
  startup instead of silently never matching.
- **`edgeguard doctor`**: also validates the managed-mode control-plane path (`CpClient::from_cfg`),
  no longer prints "no issues found" when info-level findings were emitted, and no longer warns
  about secrets "in the config file" when they were actually sourced from the env / `*_FILE`.
- **CLI**: `doctor` / `init` now reject unknown flags (a typo like `--confg` no longer silently
  validates the default config).

### Added
- **Request IDs** (`X-Request-Id`): for every request EdgeGuard reuses a well-formed inbound id (a
  short, printable-ASCII token — validated so it can't inject control characters into the log) or
  mints a UUID v4, forwards it upstream, echoes it on every response (including errors), and adds it
  to the JSON access log — one id correlates the client, EdgeGuard, and the app. Always on. See
  `src/proxy.rs`.
- **Per-path upstreams** (`[[upstreams]]`, single upstream by default): a static path-prefix →
  upstream map (longest prefix wins; unmatched falls back to the default upstream), for the common
  "static frontend + `/api` backend" shape. Deliberately not a gateway — no service discovery, load
  balancing, or request rewriting. Edge-local (not pushed by the control plane). See `src/config.rs`.
- **Response compression** (`validation.compress_responses`, off by default): gzip for clients that
  send `Accept-Encoding: gzip`, via `tower-http`, skipping small/already-compressed responses and
  (always) `text/event-stream` so SSE streaming is never buffered by the compressor. Listener-level
  (restart to toggle). See `src/lib.rs`.
- **Prometheus alert rules** (`monitoring/prometheus/alerts.yml`): reusable alerts on upstream-5xx
  ratio, p95 latency, auth-failure / WAF / rate-limit spikes, and limiter-store errors, wired into
  the bundled monitoring stack and droppable into any Prometheus.
- **WebSocket / `Upgrade` passthrough** (`[validation] websocket_passthrough`, **off by default**):
  tunnel WebSocket connections through to the upstream. The normal path strips the hop-by-hop
  `Upgrade`/`Connection` headers (so a handshake would fail); when enabled, an authenticated,
  rate-limited upgrade request is forwarded intact and, on the upstream's `101 Switching
  Protocols`, EdgeGuard splices the client and upstream connections into a raw bidirectional tunnel
  (`tokio::io::copy_bidirectional` over `hyper::upgrade`). A non-`101` reply is passed back
  unchanged. Response hardening / WAF body inspection don't apply to a tunneled connection. See
  `src/proxy.rs`.
- **IP access control** (`[access]`, allow-all by default): CIDR `allow`/`deny` lists (IPv4 + IPv6)
  evaluated by client IP **before auth and rate limiting** — lock the app to an office/VPN range or
  drop an abusive subnet. `deny` wins over `allow`; a non-empty `allow` is a whitelist. Matching is
  implemented directly (no new dependency); a bad CIDR fails at startup/reload. Keys on the same
  resolved client IP rate limiting uses. See `src/access.rs`.
- **`*_FILE` secret loading**: every secret env var now also accepts a `*_FILE` variant
  (`EDGEGUARD_JWT_SECRET_FILE`, `EDGEGUARD_API_KEYS_FILE`, `EDGEGUARD_REDIS_URL_FILE`,
  `EDGEGUARD_CP_EDGE_TOKEN_FILE`) pointing at a file whose contents are the value — the Docker /
  Kubernetes / systemd-`LoadCredential` secret-mount convention, so secrets stay out of the config
  file and the process environment. The direct variable wins when both are set; an unreadable
  `*_FILE` is a hard startup error. See `src/config.rs`.
- **Deploy examples**: a hardened systemd unit (`examples/edgeguard.service` — sandboxed, binds
  80/443 via `CAP_NET_BIND_SERVICE`, secrets via `LoadCredential` + `*_FILE`) and a
  `docker compose` front-door layout (`examples/docker-compose.yml` — app reachable only through
  EdgeGuard, file-mounted secret).
- **CORS** (`[cors]`, **off by default**): a small, explicit Cross-Origin Resource Sharing policy
  so a separate-origin browser frontend (a static host, a preview URL, `localhost:5173` in dev) can
  call the app EdgeGuard fronts. EdgeGuard answers browser **preflight** `OPTIONS` requests itself —
  *before* auth, since preflights carry no credentials — and **decorates** actual responses with the
  matching `Access-Control-*` headers (echoing the request `Origin` + `Vary: Origin` for an explicit
  allow-list, or the cacheable `*` for a wildcard). A credentialed wildcard
  (`allow_credentials = true` with `allow_origins = ["*"]`) is rejected at startup/reload, since the
  Fetch spec forbids it. Configure `allow_origins`/`allow_methods`/`allow_headers`/`expose_headers`/
  `allow_credentials`/`max_age`. Compiled into a `crate::cors::CorsPolicy` on the hot-swappable
  runtime. See `src/cors.rs`.
- **`edgeguard init`**: scaffold a starter `edgeguard.toml` (the annotated, secure-by-default
  reference, embedded so it can't drift) plus a `Dockerfile.edgeguard` that wraps your app behind
  EdgeGuard — tailored to the runtime detected from the working directory (Node / Python / Go /
  Rust). Refuses to clobber existing files unless `--force`. Turns adoption from "read the README and
  hand-write a config + Dockerfile" into one command. See `src/scaffold.rs`.
- **`edgeguard doctor`**: load + validate a config (the same `Config::load` + `build_runtime` paths
  the proxy uses) and report the common deployment foot-guns — the shipped **placeholder credential**
  still in place (a malformed argon2 hash that can never authenticate), `auth.mode = "none"`, secrets
  committed to the file, an over-permissive or credentialed-wildcard CORS policy, a `redis` store with
  no URL, `enforce_quota` without managed mode, and more. Exits non-zero on a hard error, so it can
  gate a deploy in CI. See `src/doctor.rs`.

## [0.1.5] — 2026-06-21

### Added
- **Streaming / LLM-proxy passthrough** (`[validation] stream_passthrough`, **off by default**):
  forward `text/event-stream` (Server-Sent Events) responses **unbuffered, frame-by-frame** instead
  of buffering the whole body first. This makes EdgeGuard a viable front door for **streaming LLM
  backends** (OpenAI-compatible token streams) and any SSE app — time-to-first-byte is preserved
  rather than collapsing to time-to-completion. A small `CountingBody` wrapper tallies egress bytes
  as frames flow, so managed-mode usage stays correct without buffering. On a streamed response the
  `max_response_body` cap and the body-read deadline don't apply (the connect/first-byte
  `upstream_timeout` still does). Non-SSE responses are unchanged. See `src/proxy.rs`.

### Docs
- Grafana dashboard for the load-test harness (`loadtest/grafana/`): an auto-provisioned
  **"EdgeGuard — proxy overview"** dashboard (request rate by outcome, p50/p95/p99 latency from the
  histogram, rate-limit hits by scope, WAF hits by rule) wired to the harness Prometheus, plus a
  pinned datasource uid so it binds deterministically.

## [0.1.4] — 2026-06-20

### Added
- **Managed mode** (`[control_plane]`, **off by default**): an optional client that pulls this
  edge's policy from a remote control plane and hot-reloads it (conditional `GET` with an ETag →
  `304`, applied through the same `build_runtime` + arc-swap path as a local file edit), reports
  usage deltas (requests + ingress/egress bytes), and forwards received CSP reports. The pushed
  policy is the *policy subset* (auth/ratelimit/validation/headers/waf) — the edge keeps its own
  local `[server]`/`[tls]`. The edge token comes from `EDGEGUARD_CP_EDGE_TOKEN`. With no
  `[control_plane]` configured the proxy is byte-for-byte unchanged. See `src/cp.rs`.
- **Live-dependency proof tests** (`#[ignore]`d — no effect on the default suite): two against a
  live **Redis** exercising the real GCRA Lua script (global per-IP + per-key limits;
  `cargo test --lib redis_ -- --ignored`), and one **ACME HTTP-01** end-to-end against
  [Pebble](https://github.com/letsencrypt/pebble) (`src/acme.rs`), plus a
  `loadtest/pebble.compose.yaml` starting point.

### Docs
- Expanded the **distributed rate-limiting** README section: *why* a shared store (a per-replica
  limit multiplies under autoscale — Redis keeps one global cap) and *how to run it* (a local
  one-Redis snippet and a 3-replica compose).

## [0.1.3] — 2026-06-19

### Added
- README **"Where it fits"** section: high-level architecture diagrams (front-door + wider-stack
  placement), a "what it does *not* replace" list, and migration examples for moving an existing
  app behind EdgeGuard (from no-proxy / plain nginx / a hosted gate / a static host).
- **Multi-arch release image** `mancube/eggrd` (Docker Hub) — `linux/amd64` + `linux/arm64`, a
  static musl binary on `distroless/static`; see `Dockerfile`.

### Changed
- Deploy templates and docs point the container image at `mancube/eggrd` (Docker Hub) and the
  build-from-source step at `cargo install eggrd`; repository links use `lucheeseng827/eggrd`.

## [0.1.2] — 2026-06-18

### Changed
- Crate `repository` metadata now points at the public mirror `lucheeseng827/eggrd` (was the
  development monorepo, whose link 404s for the public). Metadata-only; no code change.

## [0.1.1] — 2026-06-18

### Changed
- README rewritten to a neutral, data-plane-only, user-facing tone. No code change.

## [0.1.0] — 2026-06-18

First public release on crates.io, published as the **`eggrd`** package — the name `edgeguard`
was already taken, so the crate is `eggrd` while the binary and library keep the name
`edgeguard` (the CLI, the `EDGEGUARD_*` env vars, and the `/__edgeguard/*` namespace are
unchanged). Ships the v0–v2.5 feature set below.

> **Note:** 0.1.0 and 0.1.1 are **yanked** — they carried, respectively, a `repository` link that
> 404s for the public and an interim README. Use **0.1.2+**.

### Changed
- **License consolidated to Apache-2.0** (was MIT OR Apache-2.0), pre-release.

### Added
- **Phase 5 / v2.5 (static/edge surface):**
  - **Static-host / edge config generator** (`edgeguard generate --target <t>`): renders the
    `[headers]` policy into a `_headers` file (Netlify / Cloudflare Pages), a `vercel.json` headers
    block, a Vercel Edge Middleware (`middleware.ts`), or a Netlify Edge Function. `--out <path>`
    writes to a file (otherwise stdout). Every target renders from a new shared
    `proxy::security_headers` — the **same** source of truth the live proxy injects — so generated
    config can't drift from runtime; an integration test cross-checks the generated `_headers`
    against a real proxied response. (A static `_headers` file can only *add* headers, so cookie
    hardening / leaky-header stripping / auth are documented as worker-only.) See `src/generate.rs`.
  - **Rust→WASM Cloudflare Worker** (`worker/`): a detached-workspace crate that compiles to
    `wasm32-unknown-unknown` via `worker-build`. It authenticates at the edge (HTTP Basic / static
    API key, constant-time), forwards to the configured origin, and hardens the response (security
    headers + cookie hardening + leaky-header stripping) — mirroring `src/proxy.rs` / `src/auth.rs`.
    The pure logic (header set, auth decision, cookie hardening, env parsing, origin-URL joining)
    is unit-tested on the native target and the wasm entrypoint compiles clean under
    `cargo clippy --target wasm32-unknown-unknown -D warnings`; the `fetch` runtime is *proven only
    against a live Cloudflare deploy* (like ACME / Redis). Rate limiting and JWT are out of scope
    for the edge subset. See `worker/README.md`.
  - Refactor: extracted `proxy::security_headers` + `proxy::HSTS_VALUE` as the single source of
    truth for the injected security-header set, now shared by the live proxy and the generator.
- **Phase 4 / v2 (WAF-lite), in progress:**
  - **WAF-lite input inspection** (`[waf]`, **off by default**): built-in heuristic **SQLi**,
    **XSS**, and **path-traversal** rulesets screen the request path/query (matched both raw and
    percent-decoded) and, opt-in (`inspect_headers` / `inspect_body`), header values and the
    size-capped request body. `mode = "report"` logs + counts matches without blocking;
    `mode = "block"` returns `403 Forbidden`. Each built-in ruleset is individually toggleable.
    Runs after auth and the size/method checks; the internal `/__edgeguard/*` endpoints are
    never inspected. See `src/waf.rs`.
  - **Custom deny patterns / pluggable rule sets** (`[[waf.rules]]`): operator-defined RE2 regex
    rules with a per-rule `target` (`path` / `headers` / `body` / `all`), evaluated alongside the
    built-ins. RE2 matching is linear-time and rejects backreferences/lookaround, so an operator
    pattern can't cause catastrophic backtracking (ReDoS); a pattern that fails to compile (or an
    unknown `target`) is rejected at startup/reload like any other config error.
  - `edgeguard_waf_hits_total{rule="sqli|xss|path_traversal|custom"}` metric, counting both
    report-only and blocked matches; blocked requests are additionally counted under the existing
    `forbidden` request outcome. The startup log line now also reports the active `waf` mode.
  - **Distributed (shared-store) rate limiter** (`ratelimit.store`): in addition to the default
    in-process `governor` limiter (`"local"`), a **Redis**-backed shared store (`"redis"`) so
    multiple replicas enforce one global GCRA limit (`redis_url` / `redis_prefix`, or the
    `EDGEGUARD_REDIS_URL` env var; `rediss://` TLS supported). The GCRA check-and-update runs
    atomically as a Redis Lua script. `ratelimit.fail_open` controls behavior when the store is
    unreachable: fail-closed `503` (default) or fail-open allow — this is the failure path the
    removed `fail_mode` knob was meant for. A `"memory"` store exercises the same shared-store
    code path in-process. *The Redis transport is compiled but, like ACME, is not covered by the
    in-process test suite (the GCRA core and the in-memory store are); see `src/limiter.rs`.*
  - **Public/private service split** (`server.admin_port` / `server.admin_addr`, or the
    `ADMIN_PORT` env var): when set, the internal ops endpoints (`/__edgeguard/health`, `/ready`,
    `/metrics`) are served on a separate, plain-HTTP **private listener**, keeping them off the
    public port; the public port serves only the proxy plus the browser-facing CSP report sink.
    The `/__edgeguard/*` namespace is now **reserved** — unknown internal paths return `404`
    rather than being forwarded upstream (`not_found` outcome). New `build_public_router` /
    `build_admin_router`, and a `limiter_error` outcome for fail-closed store errors.
- **Phase 3 / v1 (self-hostable & production-usable):**
  - **JWT auth** (`auth.mode = "jwt"`): HS/RS/ES/PS/EdDSA verification with either a static
    secret/PEM key or a fetched, **cached JWKS** (keys selected by `kid`, refreshed on miss or
    TTL expiry). The configured algorithm is pinned, so a token can't substitute its own `alg`
    (`alg=none`/HS-vs-RS confusion). Optional `issuer`/`audience`/leeway checks.
  - **Static API-key / bearer-token gate** (`auth.mode = "apikey"`): constant-time match of
    `Authorization: Bearer <key>` or a configurable header (default `X-API-Key`); keys may come
    from `EDGEGUARD_API_KEYS`.
  - **Per-route and per-key rate limits**: per-route overrides matched by longest path prefix
    (`[[ratelimit.routes]]`) and an optional per-principal limit (`[ratelimit.per_key]`) keyed
    by API-key id / JWT subject.
  - **TLS termination** (`[tls]`) via `rustls` + `tokio-rustls`, loading a PEM cert/key, with
    **ACME / Let's Encrypt** automatic certificates over HTTP-01 (`[tls.acme]`, via
    `instant-acme` + `rcgen`; staging by default). *ACME is compiled/CI-checked but provable
    only against a live CA — it binds port 80 and needs a public domain.*
  - **Prometheus metrics** at `/__edgeguard/metrics`: requests by outcome, rate-limit hits by
    scope, a request-latency histogram, and CSP report count (hand-rolled text exposition, no
    new metrics dependency).
  - **Config hot-reload** via `notify`: the config file is watched and policy is rebuilt and
    swapped atomically (`arc-swap`) with no dropped connections; an invalid edit is logged and
    the previous policy retained. The connection pool and metric counters survive a reload.
  - **CSP report-only mode + violation sink**: `headers.csp_report_only` emits
    `Content-Security-Policy-Report-Only`; `headers.csp_report_uri` appends a `report-uri`
    directive, and `POST /__edgeguard/csp-report` logs + counts received reports.
  - **Max-header-size limit** (`validation.max_header_bytes`): requests whose total header
    bytes exceed the cap get `431` (completes the Phase 3 timeout/header-size item).
- OSS launch scaffolding: dual `LICENSE-MIT` / `LICENSE-APACHE`, `CONTRIBUTING.md`, this
  changelog, and the `docs/` set (`REQUIREMENTS.md`, `DEPLOYMENT.md`, `ROADMAP.md`).
- `examples/` directory holding the deploy templates (`Dockerfile.node`,
  `Dockerfile.python`, `render.yaml`, `fly.toml`).
- Test suite (Phase 0): unit tests for `parse_size`, `parse_rate`, `client_ip` (XFF
  parsing), `harden_cookie`, and `check_basic_auth` (plaintext + argon2 + bad-creds paths);
  and in-process integration tests that drive the real pipeline against a stub upstream —
  401 without auth, 200 with auth, 429 over the limit, 413 on oversized body, 405 on a
  disallowed method, security headers injected, leaky headers stripped, cookie hardened, 502
  when the upstream is down, plus the health/readiness endpoints.
- `edgeguard --hash`: reads a password on stdin and prints an Argon2id PHC hash for
  `auth.users`, so operators don't need a separate argon2 tool.
- Configurable upstream timeout (`validation.upstream_timeout`, default `30s`; `0` disables):
  the proxy bounds the upstream request + body read with a single deadline and returns
  `504 Gateway Timeout` if the upstream stalls, instead of pinning the handler task.
- Library target (`src/lib.rs`) exposing `build_state` / `build_router`, so the binary and
  the tests share one code path rather than a reimplementation.

### Changed
- Restructured the repository into `src/` + `docs/` + `examples/` and rewrote the README as
  a clean, user-facing document (the product/requirements prose moved to `docs/`).
- `/__edgeguard/ready` now probes the upstream — it returns `200` only when the upstream
  accepts a connection, `503` otherwise — instead of always returning `200`.
  `/__edgeguard/health` remains unconditional liveness.
- Made the co-process supervisor cross-platform: Unix keeps full process-group signaling;
  Windows uses a `cmd /C` launch with a best-effort child kill on shutdown.
- `libc` is now a Unix-only dependency (`[target.'cfg(unix)'.dependencies]`).
- `argon2` now enables its `std` feature (provides the getrandom-backed `OsRng` the `--hash`
  helper uses to generate a salt).

### Removed
- `server.fail_mode` config field. It was parsed but never honored, and v0 has no failure
  path for it to govern (the in-memory limiter cannot fail; an unreachable upstream stays a
  `502`). EdgeGuard remains fail-closed; a configurable fail-open returns with the
  distributed limiter (see `docs/ROADMAP.md`, Phase 4). Configs that still set `fail_mode`
  are ignored, not rejected.

### Security
- `X-Forwarded-For` is no longer trusted by default — client identity uses the real peer
  address unless `server.trust_forwarded_for` is enabled (behind a trusted proxy). Prevents
  spoofed per-IP rate limiting and forged access logs.
- Cookie hardening now parses cookie attributes by token instead of substring matching, so
  a value like `session=securetoken` can no longer skip the `Secure` flag.
- The default `auth.users` value is a non-working placeholder rather than a plaintext
  password, so the shipped config can't be copied straight to production.

### Fixed
- The crate now compiles on Windows (previously failed with 7 errors from Unix-only
  `setsid`/`pre_exec`/`libc::kill` usage in the supervisor).
- `parse_size` is now overflow-checked (returns an error instead of silently wrapping).
- The startup readiness wait is skipped when pointing at an external `UPSTREAM`, avoiding a
  needless cold-start stall.
- Added an optional `validation.max_response_body` cap so a huge upstream response can't
  OOM the proxy.

[Unreleased]: https://github.com/lucheeseng827/eggrd/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/lucheeseng827/eggrd/compare/v0.7.3...v0.8.0
[0.8.0-rc.1]: https://github.com/lucheeseng827/eggrd/compare/v0.7.3...v0.8.0-rc.1
[0.7.3]: https://github.com/lucheeseng827/eggrd/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/lucheeseng827/eggrd/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/lucheeseng827/eggrd/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/lucheeseng827/eggrd/compare/v0.5.0...v0.7.0
[0.7.0-rc.1]: https://github.com/lucheeseng827/eggrd/compare/v0.5.0...v0.7.0-rc.1
[0.5.0]: https://github.com/lucheeseng827/eggrd/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/lucheeseng827/eggrd/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/lucheeseng827/eggrd/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/lucheeseng827/eggrd/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/lucheeseng827/eggrd/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/lucheeseng827/eggrd/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/lucheeseng827/eggrd/compare/v0.1.5...v0.2.0
[0.1.3]: https://github.com/lucheeseng827/eggrd/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/lucheeseng827/eggrd/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/lucheeseng827/eggrd/releases/tag/v0.1.1
[0.1.0]: https://crates.io/crates/eggrd/0.1.0
