# EdgeGuard (eggrd) monitoring stack

A small, self-contained **Prometheus + Grafana** deployment that scrapes an EdgeGuard instance's
`/__edgeguard/metrics` exposition and renders the `edgeguard_*` series on a ready-made dashboard.
Its purpose is twofold:

1. **Validation** — prove, end to end, that EdgeGuard's metrics actually work: bring the stack
   up and watch real request, latency, rate-limit, and WAF series populate a dashboard.
2. **OSS reference template** — the dashboard
   ([`grafana/dashboards/edgeguard-overview.json`](grafana/dashboards/edgeguard-overview.json))
   is a portable, importable template anyone running EdgeGuard can drop into their own Grafana.

This is intentionally **separate from [`../loadtest/`](../loadtest/)**: the load-test harness
drives the proxy to its performance ceiling, while this stack is about observability and
correctness validation, not load.

```text
   [ traffic gen ] ──HTTP──▶ edgeguard:8080 (proxy) ──▶ upstream:80 (nginx stub, static 200)
                             edgeguard:9090 (admin/metrics) ◀──scrape── prometheus ──▶ grafana
```

## Prerequisites

- **Podman** + **podman-compose** (or `podman compose`). Docker Compose works too — the file is
  plain Compose; just swap `podman` for `docker`.
- Outbound access to pull `mancube/eggrd`, `prom/prometheus`, `grafana/grafana`, `nginx`, and
  `curlimages/curl`.

## Quick start (turnkey demo)

From the crate root:

```bash
podman compose -f monitoring/compose.yaml up -d
```

This brings up **everything** — EdgeGuard (the published `mancube/eggrd` image), a stub upstream,
a traffic generator that drives clean + attack-shaped + over-limit requests, Prometheus, and
Grafana with the dashboard pre-provisioned. Within ~15s the dashboard is populated.

| Service | URL | Notes |
|---|---|---|
| **Grafana** | http://localhost:3000 | anonymous, no login → dashboards **EdgeGuard / eggrd — Overview** and **— API usage** (folder *EdgeGuard*) |
| **Prometheus** | http://localhost:9091 | check **Status → Targets**: `edgeguard` should be **UP** |
| **EdgeGuard proxy** | http://localhost:8080 | the public proxy port (try `curl localhost:8080/`) |

Tear down (and drop the Prometheus/Grafana volumes):

```bash
podman compose -f monitoring/compose.yaml down -v
```

### What you should see

The traffic generator exercises every series, so the dashboard's panels all move:

- **Targets up** = 1 (Prometheus is reaching EdgeGuard — metrics work).
- **Request rate by outcome** — a dominant `ok` line plus `rate_limited` from the bursts.
- **Rate-limit hits by scope** — `ip` climbs (the demo limit is `20/sec`, burst `10`).
- **WAF hits by rule** — `sqli`, `xss`, `path_traversal` register (WAF runs in `report` mode, so
  these are counted without blocking the demo traffic).
- **Request latency percentiles** — p50/p90/p99 from the histogram.

The **API usage** dashboard reads the per-route, per-consumer and per-upstream series, the edge's
own overhead, and the connection cap, which the pinned 0.7.0 image exports. The `api` route
answers, and the `legacy` route points at a closed port, so one upstream shows `connect_error`
beside a healthy one. Its last two rows are the 0.7 listener series (requests in flight, the TLS
handshake failure ratio, connections closed before a ClientHello, requests in flight to each
pool target) and the per-route service-level objectives (30-day error budget left, and the 1h
burn rate against the alerts' thresholds). The demo serves plain HTTP, so the TLS panels stay
empty here; for them with traffic, see `deploy/reference/monitoring`.

## Monitor your own EdgeGuard

To point this stack at an EdgeGuard **you** run (instead of the bundled demo):

1. Run EdgeGuard with the metrics listener reachable from the Prometheus container — the
   recommended [public/private split](../README.md#publicprivate-split):

   ```toml
   [server]
   admin_port = 9090
   admin_addr = "0.0.0.0"   # bind on a reachable interface (keep it on a trusted network)
   ```

2. In [`prometheus/prometheus.yml`](prometheus/prometheus.yml), comment out the `edgeguard:9090`
   target and uncomment the `edgeguard-host` job (it scrapes `host.containers.internal:9090`, the
   Podman host gateway already wired up in `compose.yaml`).

3. Start **only** the monitoring services (skip the bundled proxy/upstream/traffic):

   ```bash
   podman compose -f monitoring/compose.yaml up -d prometheus grafana
   ```

If your EdgeGuard keeps the ops endpoints on the public port (`admin_port = 0`, the default),
point the target at that port and `/__edgeguard/metrics` instead.

## Using the dashboard in your own Grafana (OSS template)

The dashboard is datasource-agnostic — it exposes a **`Data source`** template variable (any
Prometheus datasource), so it imports cleanly anywhere:

- **Grafana UI:** *Dashboards → New → Import →* upload
  [`grafana/dashboards/edgeguard-overview.json`](grafana/dashboards/edgeguard-overview.json),
  then pick your Prometheus datasource.
- **Provisioning:** drop the JSON into your dashboards provider path (this stack does exactly
  that — see [`grafana/provisioning/`](grafana/provisioning/)).

It assumes the standard EdgeGuard metric names (`edgeguard_requests_total`,
`edgeguard_request_duration_seconds`, `edgeguard_ratelimit_hits_total`,
`edgeguard_waf_hits_total`, `edgeguard_csp_reports_total`) — no relabeling required. The
**API usage** dashboard
([`grafana/dashboards/edgeguard-api-usage.json`](grafana/dashboards/edgeguard-api-usage.json))
the **LLM** dashboard
([`grafana/dashboards/edgeguard-llm.json`](grafana/dashboards/edgeguard-llm.json)) and the
**Egress** dashboard, for an edge with `[egress]` on
([`grafana/dashboards/edgeguard-egress.json`](grafana/dashboards/edgeguard-egress.json)), import
the same way.

### Metrics referenced

| Metric | Type | Labels | Panels |
|---|---|---|---|
| `edgeguard_requests_total` | counter | `outcome` | request rate, success ratio, outcome breakdowns, totals |
| `edgeguard_request_duration_seconds` | histogram | `le` | p50/p90/p99 + avg latency |
| `edgeguard_ratelimit_hits_total` | counter | `scope` (`ip`/`route`/`key`) | rate-limit hits |
| `edgeguard_waf_hits_total` | counter | `rule` (`sqli`/`xss`/`path_traversal`/`custom`) | WAF hits |
| `edgeguard_csp_reports_total` | counter | — | CSP reports |
| `up` | gauge | `job` | Targets up (scrape health) |

API usage dashboard:

| Metric | Type | Labels | Panels |
|---|---|---|---|
| `edgeguard_route_requests_total` | counter | `route`, `method`, `status_class` | requests and 5xx ratio by route |
| `edgeguard_route_request_duration_seconds` | histogram | `route`, `le` | p99 latency by route |
| `edgeguard_upstream_requests_total` | counter | `upstream`, `result` | upstream error ratio, failures by result |
| `edgeguard_upstream_duration_seconds` | histogram | `upstream`, `le` | upstream p99 time to headers |
| `edgeguard_edge_overhead_seconds` | histogram | `le` | edge overhead p50/p99/mean |
| `edgeguard_connections_open` / `edgeguard_connections_max` | gauge | `listener` | connections vs cap |
| `edgeguard_tls_handshake_failures_total` | counter | `listener`, `reason` | client certificates refused, handshake failures |
| `edgeguard_consumer_requests_total` / `edgeguard_consumer_bytes_total` | counter | `consumer`, `status_class` / `direction` | top consumers by requests, bytes, errors |
| `edgeguard_upstream_in_rotation` | gauge | `route`, `upstream` | pool targets in rotation |
| `edgeguard_upstream_health_checks_total` | counter | `route`, `upstream`, `result` | failed health checks |
| `edgeguard_upstream_ejections_total` | counter | `route`, `upstream`, `reason` | ejections |
| `edgeguard_client_cert_header_total` | counter | `result` | forwarded client certificates |
| `edgeguard_proxy_protocol_total` | counter | `listener`, `result` | PROXY protocol headers |
| `edgeguard_tls_handshake_versions_total` | counter | `listener`, `version` | client TLS versions |
| `edgeguard_tls_handshake_groups_total` | counter | `listener`, `group` | client key exchange (`X25519MLKEM768` = post-quantum) |
| `edgeguard_upstream_tls_handshakes_total` | counter | `upstream`, `kind` | upstream handshakes per request, share resumed |

LLM dashboard:

| Metric | Type | Labels | Panels |
|---|---|---|---|
| `edgeguard_llm_requests_total` | counter | `result` (`metered`/`unpriced`/`no_usage`) | requests/s, requests by result |
| `edgeguard_llm_tokens_total`, `…_cached_tokens_total`, `…_reasoning_tokens_total` | counter | `direction` | tokens by direction |
| `edgeguard_llm_cost_microdollars_total` | counter | — | spend rate |
| `edgeguard_llm_model_tokens_total` / `…_model_cost_microdollars_total` | counter | `model`, `kind` / `model` | tokens and spend by model |
| `edgeguard_llm_team_cost_microdollars_total` | counter | `team` | spend by team |
| `edgeguard_llm_ttft_seconds`, `edgeguard_llm_tpot_seconds` | histogram | `le` | time to first token, time per output token |
| `edgeguard_llm_budget_consumed_ratio` | gauge | `budget` | most spent budget, budget consumed |
| `edgeguard_llm_budget_blocked_total`, `…_budget_reconcile_failures_total` | counter | `scope` / — | refused by a budget |
| `edgeguard_llm_keyvault_total`, `…_dlp_findings_total`, `…_dlp_blocked_total` | counter | `result` / `category` / — | key vault and DLP |
| `edgeguard_upstream_requests_total` | counter | `upstream`, `result` | provider errors |

## Alerts

[`prometheus/alerts.yml`](prometheus/alerts.yml) carries five groups:
- **`edgeguard`**: request-level availability, latency, abuse signals and limiter health.
- **`edgeguard-api`**: per upstream, route and listener, the group the API usage dashboard
  pairs with.
- **`edgeguard-slo`**: per-route service-level objectives: the SLIs as recording rules and
  multi-window, multi-burn-rate alerts on them (below).
- **`edgeguard-acme-budget`**: certificate issuance and expiry. The expiry alerts read the whole
  `edgeguard_tls_cert_not_after_seconds` family, so they cover the client certificates the edge
  presents and the CAs it trusts for client certificates (`cert="client:…"`, `cert="client-ca:…"`).
  `EdgeGuardCrlStale` fires for a client-auth CRL past its `nextUpdate`.
- **`edgeguard-llm`**: LLM budgets, time to first token and unpriced models, the group the LLM
  dashboard pairs with (below). Provider errors are the `edgeguard-api` upstream alerts, per
  upstream, providers among them.

The `edgeguard-api` alerts:

| Alert | Fires when |
|---|---|
| `EdgeGuardUpstreamErrorRatio` | more than 5% of one upstream's requests fail or are answered 5xx for 5m, at more than 0.1 req/s |
| `EdgeGuardUpstreamNotAnswering` | requests are sent to an upstream and none is answered for 5m, at any traffic level |
| `EdgeGuardRouteLatencyRegression` | a route's p99 is over 250ms and more than double the same hour yesterday, for 15m |
| `EdgeGuardConnectionsNearCap` | a listener's open connections are above 80% of `server.max_connections` for 5m |
| `EdgeGuardClientCertRejectSpike` | more than one handshake every 5s is refused for its client certificate, for 10m |
| `EdgeGuardClientCertHeaderRefused` | more than one request every 10s has its `[trusted_client_cert_header]` refused, per reason, for 10m |
| `EdgeGuardUpstreamPoolDown` (critical) | no target of a pool is in rotation, for 1m |
| `EdgeGuardUpstreamTargetOut` | one target of a pool is out of rotation while another is in, for 5m |
| `EdgeGuardUpstreamTargetFlapping` | a pool target is ejected 3 times or more in 15m, for 5m |
| `EdgeGuardProxyProtocolRefused` (critical) | more than one connection every 10s is closed for an `untrusted` or `invalid` PROXY header, for 5m |
| `EdgeGuardProxyProtocolRefusedLowRate` | connections are closed for an `untrusted` or `invalid` PROXY header in the last hour and none was proxied, for 30m (the low-traffic case of the alert above) |
| `EdgeGuardProxyProtocolMissing` | connections from `proxy_protocol_trusted` arrive without a PROXY header and none with one, for 15m |
| `EdgeGuardForwardedForUntrusted` | more than half of the requests carry an `X-Forwarded-For` from outside `server.trusted_forwarders`, at more than one request every 20s, for 15m |
| `EdgeGuardTlsHandshakeFailureRatio` | more than 20% of a listener's TLS handshakes fail, at more than one handshake every 20s, for 10m (connections closed before a ClientHello are not handshakes) |

The `edgeguard-llm` alerts:

| Alert | Fires when |
|---|---|
| `EdgeGuardLlmBudgetNearlySpent` | a budget has used 90% or more of its limit, for 10m |
| `EdgeGuardLlmBudgetBlocking` | a hard budget refuses requests (`over_budget`), per scope, for 5m |
| `EdgeGuardLlmBudgetReconcileFailing` | settling budget reservations against the shared store failed on an edge in the last 15m, for 5m |
| `EdgeGuardLlmTimeToFirstTokenSlow` | the p95 time to first token of streamed responses is over 5s, at 20 or more in 10m, for 15m (the histogram's last bucket is 10s) |
| `EdgeGuardLlmUnpricedModel` (info) | requests name a model `[llm.models]` does not price, so their cost is not metered, for 15m |

### Service-level objectives

The `edgeguard-slo` group records, per route and over 5m, 30m, 1h and 6h:

| Recording rule | What it is |
|---|---|
| `edgeguard:route_error_ratio:rate<window>` | share of the route's requests answered 5xx (by the edge or the upstream); `0`, not absent, for a route with none |
| `edgeguard:route_slow_ratio:rate<window>` | share of the route's requests whose response headers took longer than 0.5s |
| `edgeguard:slo_objective:availability` | the availability objective, `0.999` |
| `edgeguard:slo_objective:latency` | the latency objective: `0.99` of requests within 0.5s |

The alerts burn the error budget the objective leaves (`1 - objective`), on two windows each, so
that a burst that stopped clears within minutes:

| Alert | Fires when |
|---|---|
| `EdgeGuardRouteAvailabilityBudgetBurnFast` (critical) | over 1h and 5m, 5xx at more than 14.4 times the budget: 2% of a 30-day budget in an hour, for 2m |
| `EdgeGuardRouteAvailabilityBudgetBurnSlow` | over 6h and 30m, at more than 6 times: 5% in six hours, for 15m |
| `EdgeGuardRouteLatencyBudgetBurnFast` (critical) | the same as the fast availability burn, for responses over 0.5s |
| `EdgeGuardRouteLatencyBudgetBurnSlow` | the same as the slow availability burn, for responses over 0.5s |

None fires for a route below 0.1 req/s (about 360 requests an hour) over the long window, the
floor `EdgeGuardUpstreamErrorRatio` uses: one failure among a few dozen requests is not a burn
rate. To change an objective, edit the number in its
`edgeguard:slo_objective:*` rule: every alert reads it. To change the latency threshold, pick
another bucket bound of `edgeguard_route_request_duration_seconds` (0.005 0.01 0.025 0.05 0.1
0.25 0.5 1 2.5 5 10) in the four `edgeguard:route_slow_ratio:*` rules. With several deployments
in one Prometheus sharing route names, add `job` to the rules' `by (route)`. The API usage
dashboard's *Service-level objectives* row shows each route's 30-day error budget left (from the
recorded 1h ratios averaged over 30 days, so it reads no raw counters across the month) and its
burn rate against the alerts' thresholds.

Each `edgeguard-api` and `edgeguard-slo` alert has a unit test in
[`prometheus/alerts.test.yml`](prometheus/alerts.test.yml), as do `EdgeGuardCrlStale` and the
expiry alert on a client certificate: an input that
makes it fire, and inputs that must not, such as a quiet upstream under the traffic guard or a
listener under the threshold. Run them with
`promtool test rules monitoring/prometheus/alerts.test.yml`.

## The versioned bundle

The alert rules (`prometheus/alerts.yml`) and the dashboards (`grafana/dashboards/*.json`) are
versioned together as one bundle; the version is in [`VERSION`](VERSION). It follows SemVer:

- **major**: an alert or dashboard renamed or removed, or a metric it reads renamed (your routing or
  links break);
- **minor**: a new alert or panel;
- **patch**: a threshold, a description or a layout fix.

On Kubernetes with the Prometheus Operator, the rules file becomes a `PrometheusRule` unchanged:
indent it under `spec:`. The dashboards go into a ConfigMap labelled for the Grafana sidecar
(`grafana_dashboard: "1"` in kube-prometheus-stack). The Enterprise control-plane Helm chart ships
both, stamped with the bundle version (`monitoring.prometheusRule.enabled`,
`monitoring.grafanaDashboards.enabled`).

## Files

```
monitoring/
├── compose.yaml                 # Podman/Docker Compose: edgeguard + upstream + traffic + prometheus + grafana
├── edgeguard.demo.toml          # demo proxy config (public/private split, limiter on, WAF report mode)
├── upstream.conf                # nginx stub backend (static 200)
├── VERSION                      # the bundle version (alerts.yml + dashboards)
├── prometheus/
│   ├── prometheus.yml           # scrape config (bundled demo + commented host-gateway target)
│   ├── alerts.yml               # alerting rules (part of the bundle)
│   └── alerts.test.yml          # promtool unit tests for the edgeguard-api, certificate and LLM alerts
└── grafana/
    ├── provisioning/
    │   ├── datasources/prometheus.yml   # auto-wired Prometheus datasource
    │   └── dashboards/edgeguard.yml     # dashboard provider
    └── dashboards/
        ├── edgeguard-overview.json      # the reference dashboard (publishable template)
        ├── edgeguard-api-usage.json     # routes, upstreams, edge overhead, consumers
        ├── edgeguard-llm.json           # LLM requests, tokens, spend, latency, budgets, cache
        └── edgeguard-egress.json        # egress mode: outcomes, refusals, bytes, destinations
```
