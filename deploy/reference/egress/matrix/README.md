# Egress client matrix: real clients through eggrd

eggrd 0.8's `[egress]` listener with the clients workloads actually use: curl, git, pip, npm,
`go mod download`, Java 21's `HttpClient`, Python `requests`, Node `undici`'s `ProxyAgent` and
Chromium through Playwright, each in its own container. Each must reach the listed origin, and
be refused on the unlisted one in under 5 seconds: a refusal is an answer, never a hang.
`./matrix.sh` builds what it needs, runs every client, prints a pass/fail table and takes it all
down. Everything the clients talk to is local; nothing leaves the machine while they run.

Each client runs once per **pass**, each pass through an eggrd of its own:

| Pass | eggrd | Clients | What it adds |
|---|---|---|---|
| `edge` | `edge`, `config/edgeguard.toml` | all nine, every case | the matrix itself (I2) |
| `auth` | `edge-auth`, the same list behind `auth = "basic"` | curl, git, pip, Chromium | credentials (I3): in the proxy URL (curl, git, pip) or Playwright's proxy settings (Chromium); without them and with a wrong password, `407`; with them to the unlisted origin, `403` |
| `chained` | `edge-chained`, the same list with Squid 6.13 as `egress.parent` | all nine | chaining (I4): every client through eggrd then Squid; Squid's access log must name `listed.example` only, from eggrd only, and Squid's refusal of a `CONNECT` must come back as eggrd's `parent-refused` |
| `v6` | `edge-v6` (`compose.ipv6.yaml`), only with `IPV6=1` | curl | IPv6 both ways (EGRESS-MODE's risk 4): **not run yet**, see below |

Needs eggrd 0.8 (egress mode). `./matrix.sh` runs the released 0.8.1, pinned by digest;
`EGGRD_IMAGE=eggrd:dev ./matrix.sh` runs a build of this tree (`docker build -t eggrd:dev .` in the crate root).

## Architecture

```
  "workloads" (internal)               eggrd                       "origins" (internal)
  curl, git, pip, npm, go,  ──proxy──► edge :3128    ──listed───►  listed.example    10.233.31.10
  java, requests, undici,              10.233.30.2                  :443 TLS, :80
  chromium (one container each)        10.233.31.2   ──refused──✗  unlisted.example  10.233.31.11
  10.233.30.11-19, one each            (403 not-listed, before resolving)
                            ──proxy──► edge-auth     ──listed───►  (the same origins)
                                       10.233.30.3, 10.233.31.3
                                       (407 without credentials)
                            ──proxy──► edge-chained  ──"parent"──► Squid 6.13 ──► (the same origins)
                                       10.233.30.4   10.233.32.4   10.233.32.10, 10.233.31.4
                                       (no route to the origins but through Squid)
```

Each client has an address of its own (`compose.yaml`), so `matrix.sh` reads eggrd's access
records per client: one client's refusal cannot stand in for another's.

As in the reference one level up, a client is on `workloads` only, which has no route anywhere
but eggrd, so nothing it does can go round the proxy (the curl client checks that). Both origins
are the same small server (`origin/server.py`) under two names; `unlisted.example` is in no list,
so eggrd answers its `CONNECT` with `403` and `X-Eggrd-Egress: not-listed` without resolving it.

| Path | What it is |
|---|---|
| `compose.yaml` | The three eggrds and Squid, the two origins, the three setup steps (profile `setup`) and one service per client (profile `clients`). |
| `compose.ipv6.yaml` | The IPv6 pass, over `compose.yaml` (`IPV6=1`): `edge-v6`, the listed origin on an IPv6-only network, and curl on another. |
| `config/edgeguard.toml` | `[egress]`: `sources` the clients' network, `listed.example` on 443 and 80 (and its address as a `cidr` entry, since it is private), and the PAC file for the Chromium case that uses one. |
| `config/edgeguard-auth.toml` | The same list with `auth = "basic"` and one user, `matrix` (password `matrix-secret`, test only), as an argon2id hash. |
| `config/edgeguard-chained.toml`, `config/squid.conf` | The same list with `egress.parent` the Squid beside it (`public_only = false`: eggrd resolves nothing, Squid does), and Squid's config: it allows what eggrd sends it, but a `CONNECT` to a port other than 443. |
| `config/edgeguard-v6.toml` | The IPv6 pass's eggrd: `listen = "[::]:3128"`, the clients' IPv6 network in `sources`, the origin's IPv6 address as a `cidr` entry. |
| `setup/` | Run before the origins start, with no network: `pki.sh` a CA and the origins' certificate (made fresh every run), `git.sh` a bare repository for "dumb" HTTP, `packages.py` a pip simple index with a real wheel, an npm registry packument and tarball, and a GOPROXY module. |
| `origin/server.py` | The origins: HTTPS on 443 and HTTP on 80, serving the fixtures; `/` and `/hello.txt` say which origin answered. |
| `clients/` | One script per client (`curl.sh` ...), its cases for each pass it runs in (`PASS`, with the pass's eggrd in `PROXY`), the small programs some of them run (`Fetch.java`, `fetch_requests.py`, `fetch_undici.cjs`, `browse.cjs`), and `lib.sh`, which times each case and decides PASS or FAIL. |
| `images/` | The three client images that need a package their base image lacks: `requests`, `undici`, and `playwright` (the `playwright` package and `certutil`). `matrix.sh` builds them. |
| `matrix.sh` | The run. |

## Each client: its proxy setting and its CA

Each is configured the way that client is configured in practice. The CA is the run's own,
generated by `setup/pki.sh` and mounted read-only at `/fixtures/pki/ca.pem`.

| Client (image) | Proxy | CA trusted through | Refused as |
|---|---|---|---|
| curl (`curlimages/curl:8.11.1`) | `HTTPS_PROXY` for `https://`; lowercase `http_proxy` for `http://` (curl ignores `HTTP_PROXY`) | `CURL_CA_BUNDLE` | `(56) CONNECT tunnel failed, response 403` |
| git (`alpine/git:v2.47.2`) | `git -c http.proxy=http://edge:3128` (or `git config http.proxy`) | `http.sslCAInfo` | `CONNECT tunnel failed, response 403` |
| pip (`python:3.12.8-alpine3.21`) | `pip install --proxy http://edge:3128` | `--cert` | `Tunnel connection failed: 403 Forbidden` (see pip below) |
| npm (`node:22.12.0-alpine3.21`, npm 10) | `--https-proxy` and `--proxy` (or `npm config set https-proxy`) | `--cafile` | `npm error code E403` |
| go (`golang:1.23.4-alpine3.21`) | `HTTPS_PROXY`, with `GOPROXY` the local module proxy | `SSL_CERT_FILE` | `Forbidden` |
| Java 21 (`eclipse-temurin:21.0.5_11-jdk-alpine`) | `HttpClient.Builder.proxy(ProxySelector.of(...))`, and `-Dhttps.proxyHost`/`-Dhttps.proxyPort` with `ProxySelector.getDefault()` | a PKCS#12 trust store made with `keytool`, `-Djavax.net.ssl.trustStore` | `IOException: Tunnel failed, got: 403` |
| Python requests (`images/requests`: 2.32.3) | `HTTPS_PROXY` | `REQUESTS_CA_BUNDLE` | `ProxyError ... Tunnel connection failed: 403 Forbidden` |
| Node undici (`images/undici`: 6.21.0) | `new ProxyAgent({ uri: process.env.HTTPS_PROXY })` as `fetch`'s `dispatcher` | `NODE_EXTRA_CA_CERTS` | `Proxy response (403) !== 200 when HTTP Tunneling` |
| Chromium (`images/playwright`: Playwright 1.56.1) | `--proxy-server=http://edge:3128`, and `--proxy-pac-url=http://edge:3128/proxy.pac` (eggrd's own PAC file, `egress.pac`) | Chromium's NSS database, `$HOME/.pki/nssdb`, with `certutil` | `net::ERR_TUNNEL_CONNECTION_FAILED` |

What each run showed, worth knowing before you deploy:

- **pip retries a refused connection.** By default 5 times with backoff, so a refused index
  takes it about 9 seconds to give up (every attempt is refused at once; the matrix allows that
  case 15 s). With `--retries 0` it gives up in its own start-up time, but then says only "No
  matching distribution found" unless `-vvv` shows the `403`.
- **npm does not.** It reports the proxy's `403` at once, as `E403`, though its words ("forbidden
  by your security policy") read as the registry's.
- **Chromium's PAC needs the full browser.** Playwright's default Chromium for headless runs,
  `chromium-headless-shell`, never fetched the `--proxy-pac-url` file and went direct
  (`ERR_NAME_NOT_RESOLVED` here); the full Chromium (`channel: "chromium"`) fetched it and went
  through eggrd. `--proxy-server` works in both. The matrix uses the full browser.
- **undici does not read `HTTPS_PROXY` by itself**: the `ProxyAgent` is built from it
  (`EnvHttpProxyAgent` reads `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`). The JDK never reads
  `HTTPS_PROXY`.
- **`NO_PROXY` is each client's own.** eggrd never sees a request a client sent direct. The
  clients here set it empty; on a real network give the workloads no route but eggrd, so a
  `NO_PROXY` entry fails rather than leaks.
- **Credentials: curl, git and pip take them from the proxy URL** (`http://user:password@eggrd:3128`).
  curl and pip send them with their first request; git, with its default
  `http.proxyAuthMethod = anyauth`, asks without them first and answers eggrd's `407` with them,
  then sends them unasked on that command's later tunnels (`-c http.proxyAuthMethod=basic` sends
  them at once). **Chromium takes none from `--proxy-server`'s URL**: they go to the browser's own
  proxy authentication (Playwright's `proxy: { server, username, password }` here), which answers
  eggrd's `407` with them; a browser never sends them before it is asked. So each git command's
  first tunnel, and a browser's first to eggrd, starts with a `407` in eggrd's log, which is not
  a wrong password.
- **What a browser does with a `407` it cannot answer is its embedder's.** Playwright 1.56.1
  cancels the challenge at once: without credentials the page fails with
  `net::ERR_INVALID_AUTH_CREDENTIALS`, and after a wrong password (sent once, `407` again) with
  `net::ERR_HTTP_RESPONSE_CODE_FAILURE`. An earlier run with Playwright 1.49.1 (Python, a
  persistent context) left the browser waiting for credentials until the page's timeout, behind
  Squid as behind eggrd. Either way eggrd's `407` is immediate.

## Verify

`EGGRD_IMAGE=eggrd:dev ./matrix.sh` (Docker or Podman). `CLIENTS="curl git"` runs only those;
`PASSES="edge auth"` only those passes (default `edge auth chained`); `IPV6=1` adds the `v6`
pass; `SKIP_BUILD=1` reuses the three client images from an earlier run; `KEEP=1` leaves the
stack running; `FORCE=1` takes down a stack of the same project first, and stops if it is still
there after; `LOGS=dir` keeps each client's output (`<client>.out` for the `edge` pass,
`<pass>-<client>.out` for the others), each eggrd's log (`edge.log`, `edge-auth.log`,
`edge-chained.log`), Squid's access log (`squid-access.log`) and every service's (`compose.log`)
there. Building the client images needs the network (PyPI, the npm registry, Ubuntu's mirror),
as pulling the others does; the run itself does not. It checks:

- `doctor` passes each eggrd's config, the IPv6 one's too, with 0 errors;
- each client reports every one of its cases in each pass (26 in the `edge` pass, 17 in `auth`,
  22 in `chained`, 2 in `v6`) and exits 0, so a client that stopped early fails rather than
  passing on the cases it did run; a case that hangs is killed, with everything it started,
  after 60 s (`ATTEMPT_CAP`);
- each client reaches the listed origin and gets its content (a page, a file, a cloned
  repository, an installed package, a downloaded module), and curl a `HEAD` and then a `GET` on
  one tunnel;
- each is refused on `unlisted.example` in under 5 seconds, by its own error for the proxy's
  `403` (pip with its default retries: 15 s);
- curl cannot reach the origin without the proxy;
- each pass's eggrd's access records, read as JSON, from each client's own address: at least
  one refusal per refused case, of the kind the case is: `403 not-listed` for
  `unlisted.example`, `407 auth` (the `auth` pass), `403 parent-refused` (the `chained` pass's
  `CONNECT listed.example:80`, which Squid refuses); no refusal of any other kind; no
  `listed.example` refused by the list on any port, and no refusal from an address of no client;
  and at least one request to `listed.example` passed on by that pass's eggrd per listed case of
  the client's, so a client that took any of them anywhere else fails.
  Chromium's own background requests (Google's hosts, at start) are refused too, as they should
  be; the run names them and does not fail on them;
- in the `auth` pass, curl, git and pip reach the listed origin with the credentials in the
  proxy URL and Chromium with them in Playwright's settings; each fails in under 5 s on the
  `407` without them and with a wrong password, and on the `403` with them to the unlisted
  origin;
- in the `chained` pass, every client reaches the listed origin through eggrd and then Squid,
  and is refused the unlisted one by eggrd; Squid's access log, from after the readiness probe,
  has a `TCP_TUNNEL/200` or `TCP_MISS/200` line for every listed request `edge-chained` passed
  on (it has no other way to the origins), every line from eggrd's address on the `parent`
  network (10.233.32.4), naming `listed.example` alone (eggrd refused the rest before Squid heard
  of them), and no other result but its `TCP_DENIED/403` for `CONNECT listed.example:80`, at
  least as many as the clients' cases of it, which eggrd answered as `parent-refused`. (Only a refused
  `CONNECT` is `parent-refused`; to a forwarded `http://` request only a parent's `407` is, and
  its other answers reach the client as the origin's would.)
- the checks of each eggrd's records and of Squid's log read only what was logged after that
  pass's readiness probe, which runs from curl's address and may fail while a service starts.

The table it prints ends the run; a refusal's time is the client's own command, or, marked `*`,
the request alone, timed by the program, without the JVM's or the browser's start. A teardown
that leaves the stack behind is reported and fails the run (exit 3 when the checks passed). The
manual CI job `eggrd-egress-matrix` (`workflow_dispatch` only) runs it on a runner, and keeps
the `LOGS` directory as an artifact when it fails.

Locally on Windows: run it from Git Bash with `LC_ALL=C.UTF-8` (Git Bash's `grep` otherwise
misreads some client output) and `ENGINE=podman` when there is no `docker` CLI. Rootless Podman
works as it is: the stack sets no memory, CPU or PID limits, unlike the reference.

## What it does not cover

- **The `v6` pass has not been run.** `compose.ipv6.yaml` and `config/edgeguard-v6.toml` are
  written and `doctor` passes the config, but the machine they were written on has no IPv6 in its
  kernel, so `IPV6=1` stays off by default until a run on an engine with IPv6 (the CI job's
  `ipv6` input) shows it passing.
- Credentials with npm, Go, Java, Python `requests` and undici: the `auth` pass runs the four
  clients EGRESS-MODE's I3 names. `tests/egress_auth.rs` and `tests/egress_compat.rs` cover the
  `407` and the retry on the same connection.
- A parent over TLS (`egress.parent = "https://..."` with the `[outbound]` CA), and a parent
  with credentials: the `chained` pass's Squid is plain HTTP and asks for none.
  `tests/egress_parent.rs` is the in-process specification.
- The resolver load of EGRESS-MODE's risk 2 (every `CONNECT` resolves, with no cache): nothing
  here measures eggrd's lookups under load.
- Images are pinned by tag, not digest, but for Squid's (the image `tests/egress_compat.rs`
  recorded, by digest too); the three built ones pin their base image and the package version
  they add.
