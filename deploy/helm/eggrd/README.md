# eggrd Helm chart

The eggrd edge on Kubernetes: a Deployment of `mancube/eggrd` in front of your app's Service, with
what the reference deployments (`deploy/reference/`) learned built in:

- **The admin listener split out.** Health, readiness, metrics, `/tls` and `/upstreams` are on
  their own port (9090), probed there by the kubelet and given a ClusterIP Service of their own for
  Prometheus. The public Service never carries it, and the public port answers `404` for
  `/__edgeguard/*`.
- **Drains that outlast the balancer.** On `SIGTERM` eggrd turns `/ready` `503`, keeps accepting
  for `drain.delaySeconds` while endpoints and balancers stop sending to it, then finishes
  in-flight requests for up to `drain.timeoutSeconds`. The pod's `terminationGracePeriodSeconds`
  is their sum plus a margin, so the kubelet never kills it mid-drain. A roll adds a pod before
  removing one, and a PodDisruptionBudget keeps a node drain to one replica at a time.
- **The client's address believed only from the balancer.** `forwarding.trustForwardedFor` needs
  `forwarding.trustedForwarders` (`server.trusted_forwarders`) or the names in the balancer's
  TLS client certificate, `forwarding.trustedForwarderNames` (`server.trusted_forwarder_names`),
  and PROXY protocol needs its trusted subnets: the chart refuses either without them.
- **A pod that meets the `restricted` Pod Security Standard**: non-root, no capabilities, a
  read-only root, no service account token. It listens on high ports (8443, 8080); the Service maps
  the world's 443 and 80 to them, and `tls.redirect_to_port` is set to the Service's port, so the
  `:80` redirect sends visitors to `https://host/`, not to `:8443`.
- **A config change rolls the pods** (a checksum on the pod template), and the config's directory is
  mounted, not the file, so an in-place edit can reload too.

It needs eggrd 0.8.0 or later: it writes `tls.redirect_to_port` and `server.trusted_forwarders`.

## Install

```bash
kubectl create namespace eggrd-edge
kubectl -n eggrd-edge create secret tls eggrd-tls --cert=tls.crt --key=tls.key   # or cert-manager
helm install eggrd deploy/helm/eggrd -n eggrd-edge \
  --set upstream=http://web.app.svc.cluster.local:8080 \
  --set 'allowedHosts={app.example.com}'
```

The Secret's name is `<fullname>-tls`: the release name, or `<release>-eggrd` when the release
name does not contain `eggrd`. Check the config the pods run with `edgeguard doctor` (the chart's
notes print the commands), and pin the image by digest (`image.digest`).

**The admin port answers any pod in the cluster** unless you fence it: `/__edgeguard/metrics` names
the consumers the edge authenticates, and `/tls` and `/upstreams` describe what is behind it. Turn
on the NetworkPolicy with Prometheus in `networkPolicy.adminFrom`, or require a token for those
three (health and readiness stay open for the kubelet). The install notes warn when neither is set.

```bash
kubectl -n eggrd-edge create secret generic eggrd-ops --from-literal=token="$(openssl rand -hex 32)"
cat > ops.yaml <<'YAML'
env:
  - { name: RUST_LOG, value: info }
  - name: EDGEGUARD_OPS_TOKEN
    valueFrom: { secretKeyRef: { name: eggrd-ops, key: token } }
YAML
helm upgrade eggrd deploy/helm/eggrd -n eggrd-edge --reuse-values -f ops.yaml
```

Prometheus then sends it as `Authorization: Bearer <token>` (its `authorization` scrape setting).

## How the config is made

The chart writes `edgeguard.toml`'s `[server]` and `[tls]` tables from its values: the ports, the
admin listener, the drain, the forwarding settings, the certificate's paths, the redirect. That way
the Deployment's ports, probes and grace period and the config the edge runs cannot disagree. More
`[server]` and `[tls]` keys go in `serverExtra` and `tlsExtra`. Every other table, `[waf]`,
`[auth]`, `[ratelimit]`, `[[upstreams]]` and the rest, goes in `config` as TOML; the default turns
the WAF on in report mode. Secrets go in `env` from a Secret, not in `config`.

| Value | Default | What it is |
|---|---|---|
| `upstream` | (required) | The app's Service, e.g. `http://web.app.svc.cluster.local:8080`. |
| `allowedHosts` | `[]` | `server.allowed_hosts`: other names get `421`, and the redirect names only these. |
| `ports.https` / `http` / `admin` | `8443` / `8080` / `9090` | In the pod, all 1024 or above. `http: 0` runs no redirect listener. |
| `tls.mode` | `secret` | `secret` (a `kubernetes.io/tls` Secret, `tls.secretName`, default `<fullname>-tls`: `eggrd-tls` for a release named `eggrd`, `web-eggrd-tls` for one named `web`), `selfSigned` (one per pod, proves no identity), or `off` (behind a balancer that sends plain HTTP). |
| `service.type` / `annotations` / `loadBalancerClass` | `ClusterIP` | The public Service; `LoadBalancer` for a cloud balancer made from it. |
| `ingress.enabled` | `false` | An Ingress to the Service's https port. |
| `forwarding.*` | off | `trustForwardedFor`, `hops`, `trustedForwarders` (addresses) or `trustedForwarderNames` (the balancer's certificate names; needs TLS and a `[tls.client_auth]` table in `config`, as in `ci/names.yaml`) behind an L7 balancer; `proxyProtocol`, `proxyProtocolTrusted` behind an L4 one. |
| `drain.delaySeconds` / `timeoutSeconds` / `marginSeconds` | `10` / `15` / `10` | The drain, and the grace period it sets. Behind an NLB, `25` / `25`. |
| `podDisruptionBudget.maxUnavailable` | `1` | With two replicas or more. |
| `networkPolicy.enabled` | `false` | The traffic ports from `ingressFrom`, the admin port from `adminFrom` only. |
| `serverExtra` / `tlsExtra` / `config` | | The rest of the config, as above. |
| `egress.enabled` | `false` | Egress mode, a forward proxy for the cluster's workloads: see below. |

## Egress mode (experimental)

With `egress.enabled=true` the edge is also a forward proxy for the traffic the cluster's
workloads send out (eggrd 0.8's `[egress]`, `docs/CONFIG.md`). Workloads set
`HTTPS_PROXY=http://<fullname>-egress.<namespace>:3128`; a `CONNECT` is tunnelled only to a
destination `egress.allow` lists.

```bash
helm upgrade eggrd deploy/helm/eggrd -n eggrd-edge --reuse-values \
  --set egress.enabled=true \
  --set 'egress.sources={10.42.0.0/16}' \
  --set 'egress.allow[0].host=.pypi.org' --set 'egress.allow[1].host=files.pythonhosted.org'
```

The chart writes the `[egress]` table from these values (`config` must not open `[egress]`;
`[[egress.principal]]` tables go in `config`, beside it):

| Value | Default | What it is |
|---|---|---|
| `egress.port` | `3128` | The listener in the pod; `egress.listen` is `0.0.0.0:<port>`. 1024 or above, and not another of the pod's ports. |
| `egress.service.port` / `annotations` | `3128` | The `<fullname>-egress` Service: always `ClusterIP`, a Service of its own rather than a port on the public one, which is often a `LoadBalancer` or an Ingress's backend; a forward proxy must not be published to the world. |
| `egress.sources` | (required) | `egress.sources`: who may connect, such as the pod CIDR (`10.42.0.0/16` on k3s). The chart has no notion of the pod network to default to, and on the pod's address no sources admits no one. A list. With `auth: none` a prefix length of 0 however spelled (`0.0.0.0/0`, `::/0`, `0::/0`, `/00`, spaces around it) is refused, an open proxy, and so is any prefix shorter than `/8` (IPv4) or `/16` (IPv6), as near one. That is a guard against slips, not a proof: the chart checks each entry alone and cannot add several up, so narrower ranges that together cover most addresses pass; `edgeguard doctor` and your review of the list are the rest. |
| `egress.networkPolicyFrom` | `[]` | With `networkPolicy.enabled`: the NetworkPolicy peers (the workloads) admitted to the egress port. Required then. |
| `egress.auth` | `none` | Or `basic`: `Proxy-Authorization` against `[auth]`'s users (in `config`) and keys (`EDGEGUARD_NAMED_API_KEYS`, `name=key` with each key known as `apikey:<name>`, or `EDGEGUARD_API_KEYS`, bare keys, in `env` from a Secret). |
| `egress.allow` | `[]` | `{ host: "example.com" }`, `{ host: "*.example.com" }`, `{ host: ".example.com" }` or `{ cidr: "203.0.113.0/24" }`, each with optional `ports`. Empty: nothing. |
| `egress.ports` / `publicOnly` | `[443, 80]` / `true` | `egress.ports`, `egress.public_only` (a boolean). |
| `egress.parent` | `""` | A parent proxy, `http://host:port` or `https://host:port`. One with credentials (an `@` in its authority) is refused: the URL lands in the ConfigMap. |
| `egress.maxTunnels` / `connectTimeout` / `idleTimeout` / `maxTunnelLife` | `4096` / `10s` / `5m` / `12h` | Per replica. The three durations are strings: a bare number is refused. |
| `egress.preStopSeconds` | `5` | A `preStop` sleep (the kubelet's own action: the image has no shell; Kubernetes 1.30 or later, refused before) while the pod leaves the Service's endpoints, so new tunnels open on the other replicas before this one drains. `0`: none. |

**Rolling restarts and long transfers.** On a restart a pod sleeps `egress.preStopSeconds`, then on
`SIGTERM` keeps accepting for `drain.delaySeconds`, then waits up to `drain.timeoutSeconds` for its
open tunnels; one still open then is closed (`end: "shutdown"` in its record). The egress listener
then gives the tunnels it cut 2 s to write their records, and the process waits up to 10 s for the
access-log shipper's last flush; in managed mode it also waits up to 5 s for its last usage report.
So with egress on, `terminationGracePeriodSeconds` is `egress.preStopSeconds + drain.delaySeconds +
drain.timeoutSeconds + 2 + 10 + 5 + drain.marginSeconds` (5 + 10 + 15 + 2 + 10 + 5 + 10 = 57 s by
default), computed by the chart. The 5 s is added whether or not `config` opens `[control_plane]`:
TOML spells that header too many ways for the chart to tell. Raise `drain.timeoutSeconds`
to let longer downloads finish through a restart. `tests/k3s-egress.sh` runs one: a download in
flight through a `kubectl rollout restart` finishes intact, and new connections land on the new
pods. It runs locally, not in CI (see its header).

**NetworkPolicy.** With `networkPolicy.enabled` the chart's policy admits the egress port from
`egress.networkPolicyFrom` only, a list of NetworkPolicy peers such as the workloads' namespaces;
with both on it is required, since the policy would otherwise admit no one to the proxy.

```yaml
networkPolicy: { enabled: true }
egress:
  networkPolicyFrom:
    - namespaceSelector: { matchLabels: { egress-proxy: allowed } }
```

**The only way out.** That policy guards eggrd's pods; it does not stop a workload from ignoring
`HTTPS_PROXY` and connecting out directly. For that, the workloads' namespace needs a policy of its
own: `examples/networkpolicy-egress-only-way-out.yaml` is one (a manifest to edit and
`kubectl apply`, not values; the chart never installs it), which lets the namespace's pods reach
the cluster DNS and eggrd's egress port in eggrd's pods, and nothing else. Its header says what
to change: the namespaces, the release, and the port, which is `egress.port` (the pod's), not the
Service's. It needs a network plugin that enforces egress rules.

NetworkPolicies are additive: if another policy selecting those pods already grants them wider
egress, this one closes nothing. Check that none does (`kubectl get networkpolicy -n <ns>`), then
check on the cluster that a direct connection from a workload pod fails and one through the
proxy works.

## Behind an AWS load balancer

`examples/aws-nlb.yaml`: an NLB made from the Service by the AWS Load Balancer Controller, PROXY
protocol v2, eggrd terminating TLS, the NLB checking `/ready` on the admin port, a 25 s drain.

`examples/aws-alb.yaml`: an ALB made from the Ingress, terminating the client's TLS and redirecting
`:80` itself, appending to `X-Forwarded-For` (one hop, believed from its subnets only), sending to
the pods over HTTPS.

```bash
helm install eggrd deploy/helm/eggrd -n eggrd-edge -f deploy/helm/eggrd/examples/aws-nlb.yaml \
  --set upstream=http://web.app.svc.cluster.local:8080
```

Set the balancer's subnets in each before installing. They carry the settings of
`deploy/reference/aws-nlb` and `deploy/reference/aws-alb`; they are rendered and validated in CI,
not yet run on AWS from this chart.

## What the chart refuses

Values that would deploy an edge that comes up healthy and is wrong fail the install: no
`upstream`; a port under 1024 (the pod has no capability to bind it), or two ports the same;
`trustForwardedFor` or `proxyProtocol` without the addresses (or names) to believe them from;
`trustedForwarderNames` without TLS or a `[tls.client_auth]` table to ask for the certificate; a `config` that
opens `[server]`, `[tls]` or `[egress]`, or a `serverExtra`/`tlsExtra` key the chart writes itself; a zero
margin on the drain. With egress on: no `egress.sources`, or sources that are not a list of
strings; with `auth: none`, a source with a prefix length of 0, or shorter than `/8` (IPv4) or
`/16` (IPv6); an `egress.port` under 1024 or the same as another, an `egress.service.port` outside
1-65535; an `egress.auth` other than `none` or `basic`; an `egress.publicOnly` that is not a
boolean; durations that are not strings; an `egress.parent` with credentials; an `egress.allow`
entry that is not one `host` or one `cidr` with optional `ports`; `networkPolicy.enabled` without
`egress.networkPolicyFrom`; a `preStop` sleep on Kubernetes before 1.30.

## Checks

`bash scripts/helm-chart-check.sh` runs `helm lint` with each set of values, then
`ci/check_render.py`: it renders the defaults, plain HTTP with one replica, both examples, and
egress mode with two replicas (`ci/egress.yaml`), asserts the properties above both ways, checks that each refusal refuses, validates every document
with kubeconform against Kubernetes 1.31, and runs `edgeguard doctor` on every rendered config.
