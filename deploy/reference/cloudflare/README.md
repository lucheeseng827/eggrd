# Reference: behind Cloudflare

eggrd 0.8 as the origin behind a proxied Cloudflare DNS record. Cloudflare terminates the
visitor's TLS, applies its own WAF, DDoS protection and caching, then opens its own TLS connection
to eggrd. eggrd is the app's own front door behind it: who may reach the app at all, the visitor's
real address, per-route limits, the WAF on what Cloudflare let through, and the response headers.

**Run behind a real Cloudflare zone** on 2026-11-14, with this `edgeguard.toml` (only the two
names changed) on an EC2 origin open to the internet on 443, a Free-plan zone in "Full (strict)",
a Cloudflare Origin CA certificate, and zone-level Authenticated Origin Pulls with our own
certificate:

- through Cloudflare, the app saw the visitor's address in `X-Real-IP`, `X-Forwarded-For` and
  `CF-Connecting-IP`; an `X-Forwarded-For` the visitor sent was not believed (Cloudflare replaced
  it with the visitor's address rather than appending to it, so `forwarded_hops = 1` holds either
  way); the login limit answered `429` on the fourth try; SQL injection in a query got `403`;
  `http://` was redirected by Cloudflare; `edgeguard check` graded it **A (100/100)**;
- the origin's log showed every request arriving with the origin-pull certificate's name, from
  peers inside Cloudflare's ranges;
- straight at the origin's address from the internet: no certificate, or a self-made one with the
  right name, failed the TLS handshake (`000`, the `curl` below); our own certificate from an
  address outside the ranges got in, but its `X-Forwarded-For` was not believed;
- replacing `origin.pem` on the running edge was picked up without a restart;
- `update-ranges.sh --check` on the origin (Amazon Linux) reported the file current.

**Without an account:** [`smoke.sh`](smoke.sh) runs the same checks against nginx standing in for
Cloudflare (`sim/cloudflare.conf`), with no account: `EGGRD_IMAGE=<0.8 image> ./smoke.sh`.
`update-ranges.sh` is tested by `update-ranges.test.sh` (no network) in CI with both GNU and
BusyBox `diff`, and checked weekly against Cloudflare's live lists. The Authenticated Origin Pulls
names below are Cloudflare's as of 2026-11-14; check their current dashboard before relying on
them.

| File | What it is |
|---|---|
| `edgeguard.toml` | The edge's config |
| `update-ranges.sh` | Rewrites `trusted_forwarders` from Cloudflare's published ranges |
| `update-ranges.test.sh` | Its tests, against local files |
| `smoke.sh`, `sim/cloudflare.conf` | The whole setup with nginx as Cloudflare, assert by assert |

## The two locks

Cloudflare's addresses are shared by every Cloudflare customer. A request from a Cloudflare
address proves only that it came through *some* Cloudflare zone, and anyone can create a zone
that points at your server's address. So the config asks for two things, and both must hold:

1. **The peer is a Cloudflare address** (`server.trusted_forwarders`). Without it, anything that
   reaches the port directly writes its own `X-Forwarded-For` and chooses its own address: a fresh
   rate-limit bucket per request, and forged entries in the log.
2. **The peer presents your certificate** (`server.trusted_forwarder_names` with
   `[tls.client_auth] mode = "required"`). This is Cloudflare's Authenticated Origin Pulls with a
   certificate **you** upload, at zone level or per hostname. The default origin-pull certificate
   is Cloudflare's own, shared by every zone, and proves no more than the addresses do.

With `mode = "required"` a connection without your certificate fails the TLS handshake, so
someone who finds the origin's address gets nothing: not the app, not a `401`, not a banner. That
is EG-HARD-001 enforced cryptographically, for a front whose addresses you cannot firewall to.

## Set it up

1. **Origin certificate.** In "Full (strict)" SSL mode Cloudflare verifies eggrd's certificate.
   A Cloudflare Origin CA certificate for `app.example.com` (trusted only by Cloudflare) or a
   public one. Put it at `tls.cert_path` / `tls.key_path`.
2. **Origin-pull certificate.** Make a CA that issues this one certificate and nothing else, issue
   a client certificate named e.g. `origin-pull.app.example.com`, upload it to Cloudflare for
   Authenticated Origin Pulls, and turn origin pulls on for the zone or hostname. Put the **CA**
   at `tls.client_auth.ca_path` and the certificate's name in `server.trusted_forwarder_names`.
3. **Names.** `server.allowed_hosts` lists the hostnames the zone sends here. With an origin
   certificate for one name, "Full (strict)" already stops Cloudflare at any other name (`526`);
   with a wildcard one (`*.example.com`, common with Origin CA), every proxied name in the zone
   reaches eggrd, and `allowed_hosts` is what answers `421` (both measured).
4. **Ranges.** Run `./update-ranges.sh` on a schedule (daily is plenty; `--check` exits 1 when the
   file is out of date). eggrd hot-reloads `trusted_forwarders`. The script refuses anything that
   is not a list of valid CIDRs, so an error page never becomes the trust list, and it keeps the
   config's owner, group and mode, so a root job does not lock eggrd out of its own file. It needs a
   POSIX shell, `curl` and `awk`, and works with GNU or BusyBox tools (Alpine included).
5. **Health checks** go to the admin port (`http://127.0.0.1:9090/__edgeguard/health`): a checker
   that cannot present the origin-pull certificate cannot complete a handshake on 443.
6. **Firewall** 443 to Cloudflare's ranges as well, if your host or cloud lets you. The certificate
   is the lock that holds when the firewall rule is wrong.

## The visitor's address

Cloudflare puts the visitor last in `X-Forwarded-For`, so `forwarded_hops = 1`. (Measured: when
the visitor sent an `X-Forwarded-For` of its own, Cloudflare replaced it with the visitor's address
rather than appending; the rightmost entry is the visitor either way.) eggrd then sends the
app its own `X-Forwarded-For` and `X-Real-IP`, carrying that address. Have the app read those.
`CF-Connecting-IP` arrives unchanged; it is Cloudflare's only because the locks above hold, and
eggrd's headers say the same thing.

If the zone has Cloudflare's "Pseudo IPv4" turned on, it rewrites IPv6 visitors' addresses before
they reach eggrd; measure what arrives before relying on per-address limits for IPv6 visitors.

## What each side does

| Concern | Cloudflare | eggrd |
|---|---|---|
| DDoS, bot scoring, caching | yes | no |
| Redirect to HTTPS | "Always Use HTTPS" | no listener on `:80` (`redirect_port = 0`) |
| WAF | managed rules, every zone's traffic | `[waf] mode = "block"` on what Cloudflare let through |
| Rate limits | zone rules | per visitor and per route: login (EG-HARD-121), one-time codes (EG-HARD-125) |
| Who reaches the app | — | only your zone's origin pulls |
| Response headers | can add | sets and strips them (`[headers]`) |

## Check it from outside

Once the record is proxied:

```sh
edgeguard check https://app.example.com
```

It grades what a visitor gets through Cloudflare: the certificate Cloudflare serves, the redirect,
the headers and the cookies. A direct request to the origin's address should not complete a TLS
handshake at all:

```sh
curl -sk --connect-timeout 5 https://ORIGIN_IP/ -H 'Host: app.example.com' -o /dev/null \
  -w '%{http_code}\n'     # 000: the handshake was refused
```
