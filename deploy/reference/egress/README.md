# Reference: egress mode, the workloads' only way out

eggrd 0.8's `[egress]` listener as a forward proxy for workloads that may reach a listed origin
and nothing else. `./smoke.sh` brings it up, checks each claim below, and takes it down again.
Everything runs locally: the origins are containers beside eggrd, and nothing leaves the machine.

Needs eggrd 0.8 (egress mode). `./smoke.sh` runs the released 0.8.0, pinned by digest;
`EGGRD_IMAGE=eggrd:dev ./smoke.sh` runs a build of this tree (`docker build -t eggrd:dev .` in the crate root).

## When to use it

- Workloads (CI jobs, an agent's browser, an app) that must reach a known set of destinations,
  where you want the list in one place, every connection in the access log, and a refusal that
  says why (`X-Eggrd-Egress`).
- In place of Squid or tinyproxy as an allow-list proxy: `HTTPS_PROXY` and `http_proxy` work as
  they do with those. curl reads only the lowercase `http_proxy` for `http://` URLs; set
  `HTTP_PROXY` too for clients that read the uppercase one.

Not a TLS-inspecting proxy: a `CONNECT` tunnel is bytes, so eggrd sees the destination and the
byte counts, never what is inside (no WAF, DLP or auth to the origin in it). On Kubernetes, the
Helm chart's `egress.enabled` and `examples/networkpolicy-egress-only-way-out.yaml` do what the
networks below do.

## Architecture

```
  "workloads" (internal)          eggrd                        "origins" (internal)
  client (curl)  ──HTTPS_PROXY──► :3128 [egress] ──listed────► listed.example  10.233.21.10:8000
  10.233.20.128+                  10.233.20.2                  other.example / inside.example
                                  10.233.21.2                                   10.233.21.11:8000
                                  10.233.22.2 "ops" (internal): admin :9090 ◄── ops (curl, Prometheus's place)
```

The client is on `workloads` only, a network with no route anywhere but eggrd, so it cannot go
round the proxy: proxy-only egress enforced by the topology, as a NetworkPolicy enforces it on
Kubernetes. eggrd's admin listener binds its `ops` address only, so a workload cannot read the
metrics or the other admin endpoints; the `ops` container reads them, where Prometheus would:
`docker compose exec ops curl -s http://edge:9090/__edgeguard/metrics | grep egress`. All three
networks are internal and nothing is published, so the stack has no way off the machine; in
production eggrd's own network is the one that reaches the internet.

| File | What it is |
|---|---|
| `compose.yaml` | eggrd, the workload (`curlimages/curl`, with `HTTPS_PROXY`, `http_proxy` and `HTTP_PROXY` set), `ops` (curl, for the admin listener), the listed origin and an unlisted one (`traefik/whoami`, which echoes the request it got), and the three networks. |
| `config/edgeguard.toml` | `[egress]`: `sources` the workloads' network, `public_only`, and the allow list. eggrd always runs a public listener too, on every address, so a workload can connect to it; its `upstream` is eggrd's own egress listener on loopback, which answers a forwarded (origin-form) request `405`, so it leads nowhere and is no way round the list, while `/__edgeguard/ready` still finds an upstream that accepts connections. `doctor`'s two warnings (no `[auth]` gate, HSTS without TLS) are about it, not the proxy. |
| `smoke.sh` | The test. |

The allow list, and what each entry shows:

| Entry | Asked for | Answer |
|---|---|---|
| `{ host = "listed.example", ports = [8000] }` and `{ cidr = "10.233.21.10/32", ports = [8000] }` | `listed.example:8000` | Through: its address is private, so the `cidr` entry lists it too (without it, `public_only` refuses the name) |
| (nothing lists it) | `other.example:8000` | `403 not-listed` |
| the first entry, on another port | `listed.example:9999` | `403 port` |
| `{ host = "inside.example", ports = [8000] }` | `inside.example:8000` | `403 private-address`: listed, but it resolves to `10.233.21.11`, which no `cidr` entry lists |
| `{ host = "metadata.example", ports = [8000] }` | `metadata.example:8000` | `403 private-address`: listed, but pointed at `169.254.169.254` (an `extra_hosts` line, as a tampered DNS answer would), so never connected to |
| (nothing lists them) | `169.254.169.254:80`, `10.233.21.11:8000` | `403 not-listed` |

## Deploy it

1. List the destinations your workloads need in `allow` (`.example.com` for a domain and every
   name under it; `*.example.com` for exactly one more label), and their ports.
2. Set `sources` to the workloads' addresses and nothing wider. A non-loopback `listen` with no
   `sources` admits no one (a `doctor` error); `0.0.0.0/0` with `auth = "none"` is an open proxy
   (an error too). For per-workload lists, `auth = "basic"` and `[[egress.principal]]`.
3. Keep `public_only = true`, and list an internal address as a `cidr` entry only when a workload
   must reach it.
4. Give the workloads no other route out (internal networks here; a NetworkPolicy on
   Kubernetes; security groups or a firewall on VMs), and set `HTTPS_PROXY` and `http_proxy` (curl reads only the
   lowercase one for `http://`), and `HTTP_PROXY` for clients that read that.
5. `edgeguard doctor --config edgeguard.toml`: 0 errors.

## Hardening checklist

- [x] `sources` is the workloads' network (`10.233.20.0/24`), not every address.
- [x] `public_only = true`; the one private address reachable is listed by its own `/32`.
- [x] The workloads have no route but eggrd (`workloads` is internal; the origins are on another
  internal network).
- [x] The admin listener is on eggrd's `ops` address only; nothing is published on the host.
- [x] Read-only root, a tmpfs `/tmp`, `cap_drop: ALL`, `no-new-privileges`, user `65532`, memory,
  CPU and PID limits; the listener ports are above 1024, so no capability is added back.
- [ ] Pin the image by digest once 0.8 is released.

## Watch it

The egress series are on `/__edgeguard/metrics` (`docs/API.md` lists them):
`edgeguard_egress_requests_total{outcome,reason}`, `edgeguard_egress_tunnels_open`,
`edgeguard_egress_bytes_total{direction}`, and per destination
`edgeguard_egress_destination_requests_total` and `_bytes_total`, up to
`metrics.consumer_series_max` destinations. The `edgeguard-07-listeners` dashboard in
`../monitoring/` has an egress row with them. A rise in `private-address` refusals is a listed
name pointed inside the network.

## Verify

`EGGRD_IMAGE=eggrd:dev ./smoke.sh` (Docker or Podman; `KEEP=1` leaves it running; a stack of
the same project already there is refused unless `FORCE=1`, and a run takes down only the stack
it started), locally or
from the manual CI job (`eggrd-egress-reference`, `workflow_dispatch` only: it does not run on
each change). Rootless
Podman without cgroup controllers delegated refuses `mem_limit`, `cpus` and `pids_limit`; an
override file that resets them (`mem_limit: !reset null` ...) in `COMPOSE_FILE` runs it there.
It checks:

- `doctor` passes the config with 0 errors;
- `CONNECT listed.example:8000` and `GET http://listed.example:8000/` through eggrd reach the
  origin, which sees `Via: 1.1 eggrd` and the URL's `Host`;
- each row of the table above is refused `403` with its `X-Eggrd-Egress` reason;
- the workload cannot reach the origin, or eggrd's admin listener, without the proxy, and eggrd's
  public listener gives it no origin either;
- `/metrics` counts the two requests that went through, each refusal under its reason, the bytes,
  the listed destination's own series (and none for the unlisted name), and no tunnel left open.

The workload here is curl. `matrix/` puts git, pip, npm, `go mod download`, Java's `HttpClient`,
Python `requests`, Node `undici` and Chromium through the same listener, over HTTPS to a local
CA, and shows how each is pointed at the proxy (`matrix/README.md`); it also runs them with proxy
credentials (`auth = "basic"`) and through eggrd chained to Squid.
