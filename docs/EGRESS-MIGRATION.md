# Moving a forward proxy to eggrd's egress mode

eggrd's egress mode (`[egress]`, experimental in 0.8) is a forward proxy for the traffic your
workloads send out. Workloads set `HTTPS_PROXY=http://<eggrd>:3128`; eggrd tunnels a
`CONNECT host:port`, or forwards a plain `http://` request, only to a destination its list
names, on a listed port, from a client it admits. This page maps the four proxies teams most
often run for that job to `[egress]`: Squid (with an importer), tinyproxy, nginx with a
forward-proxy module, and Envoy's dynamic forward proxy. Each section ends with what does not
carry over.

## What eggrd's egress mode is, in one table

| | |
|---|---|
| Who may ask | `sources`: client addresses and CIDRs (empty: loopback only). With `auth = "basic"`, also `Proxy-Authorization: Basic`, checked against `[auth]` `users` (argon2 hashes or plaintext) and API keys (the user `key`). |
| Where to | `allow`: `{ host = "example.com" }` (exactly), `{ host = ".example.com" }` (the name and every name under it), `{ host = "*.example.com" }` (exactly one label more), `{ host = "*" }` (any name), `{ cidr = "203.0.113.0/24" }` (IP-literal destinations); each with its own `ports`, else `ports` (default `[443, 80]`). |
| Per caller | `[[egress.principal]]` `name`, `allow`: a signed-in caller's own list, which replaces `allow` for it. |
| Internal addresses | `public_only = true` (the default): a name that resolves to any private, loopback or link-local address is refused, unless a `cidr` entry lists the address. The address checked is the one connected to. |
| A parent | `parent = "http://[user:pass@]host:port"` (or `https://`): everything goes through it once eggrd has decided. |
| Limits | `connect_timeout`, `idle_timeout`, `max_tunnel_life`, `max_tunnels`. |
| Logs | One record per request or tunnel; `log_format = "json"`, `"squid"` (Squid's native line) or `"both"`. |
| PAC | `pac = true`, `pac_proxy`, `pac_otherwise`: `/proxy.pac` and `/wpad.dat` on the listener, generated from `allow`. |
| Refusals | `403` with `X-Eggrd-Egress: source`, `not-listed`, `port`, `private-address`; `407` with `X-Eggrd-Egress: auth`. |

Three things hold for every proxy below:

- **eggrd's list is an allow-list.** There are no deny entries. A config that is "allow
  everything except these sites" does not carry; one that is "deny everything except these"
  does.
- **A tunnel is bytes.** eggrd never decrypts a `CONNECT`, so it sees the destination name and
  port and a byte count, never a URL path, a header or a body inside it. Rules on those (URL
  regexes, content filters, TLS inspection or peeking) have no counterpart.
- **One client set for every destination.** `sources` applies to the whole list. When groups of
  clients may reach different destinations, sign them in and give each a
  `[[egress.principal]]` list, or run one eggrd listener per group.

## Squid

### The importer

```sh
edgeguard egress import -o egress.toml /etc/squid/squid.conf
edgeguard egress import --partial -o egress.toml /etc/squid/squid.conf
```

It reads the config (and what it includes), writes the `[egress]` section it maps to on stdout
or to `-o`, and prints to stderr every note (what was narrowed or has nothing to carry) and every
line it cannot map, each with its file and line number. The output starts with the same notes as
comments. Use `-o` rather than a shell redirect: `-o` writes the file only once the import has
succeeded, while `> egress.toml` empties it before an import that is then refused. The value of
an option that can carry a credential (`cache_peer ... login=user:password`) is shown as
`<redacted>`, on stderr and in the output alike.

| Exit | When |
|---|---|
| `0` | Written. |
| `1` | A line cannot be mapped, and `--partial` was not given: nothing is written. Or the `http_access` rules do not reduce to an allow-list (below): nothing is written, `--partial` or not, and the reason names the rules. |
| `2` | A file cannot be read, an `include` cannot be expanded (a pattern that matches nothing, or with a wildcard in a directory name), cycles or goes more than 16 levels deep, or an `if` has no `endif` (or an `else` or `endif` no `if`), which Squid refuses too. Never skipped with `--partial`: a file not read could hold a deny. |

With `--partial`, what maps is written and the rest is listed. The partial output is never wider
than the Squid config: an ACL that is not carried counts as matching nothing in an `allow` rule
and as matching every request it could in a `deny` rule. Squid's `if`/`else`/`endif` blocks are
not carried (eggrd's config has no conditionals), and with `--partial` what is inside one is
read so the output holds whichever way the condition went: an `allow` there is dropped, a `deny`
is kept as a deny, an `acl` defined or extended there is not carried, and any other line there is
not carried. The same holds for a file included from inside a block.

Load the output before using it: `edgeguard doctor --config egress.toml` checks it as startup
does, and warns of anything open (`*`, a `/0`, a non-loopback listener without `sources`).

### What it reads

| Squid | `[egress]` |
|---|---|
| `http_port 3128`, `http_port 10.0.0.1:3128` | `listen = "0.0.0.0:3128"`, `"10.0.0.1:3128"`. A second `http_port`, or one with options (`intercept`, `tproxy`, `ssl-bump`, `accel`...), is not carried. |
| `acl NAME src 10.0.0.0/8 192.168.0.0/255.255.0.0 10.0.0.1-10.0.0.9` | `sources` (masks and IPv4 ranges become CIDRs). The built-in `localhost` is `127.0.0.1/32` and `::1/128`. |
| `acl NAME dstdomain example.com .example.org` | `allow` host entries. Squid's `.example.org` (the domain and every name under it) is eggrd's `.example.org`, unchanged; `example.com` is that name exactly. |
| `acl NAME dst 203.0.113.0/24` | `allow` cidr entries. Squid also matched the address a *name* resolved to; eggrd's `cidr` entry matches an IP-literal destination (and exempts the address from `public_only`), so a name is reached only when listed by name. Noted. |
| `acl NAME port 443 8443 1025-65535` | each entry's `ports`, or `ports` when they share them. A set of more than 64 ports keeps only 80 and 443 (eggrd lists ports one by one): noted. |
| `acl NAME proxy_auth REQUIRED` | `auth = "basic"`. Users and their password hashes are not imported: add each to `[auth] users` (`edgeguard --hash` makes the argon2 hash), or give workloads API keys. |
| `acl NAME proxy_auth alice bob` | `auth = "basic"` and an `[[egress.principal]]` for each user, holding what the rules let that user reach (the default list included, since a principal's list replaces it). |
| `acl NAME method CONNECT`, and Squid 7's predefined `CONNECT` | The `CONNECT` part of the rules (below). Other methods are not carried. |
| `acl NAME proxy_auth -i alice` | Not carried: Squid matches the names in any case, eggrd exactly. |
| `acl NAME dst all` | Every destination. |
| `acl NAME dstdomain "/etc/squid/sites.txt"` | Values read from the file, one or more a line, `#` comments, relative to the config's directory. |
| `http_access allow\|deny [!]acl...`, in order | The allow-list, by the reduction below. Each ACL as its last `acl` line leaves it: as in Squid, an `acl` line further down with the same name extends the ACL for the rules above it too. |
| `# comment`, a line ending in `\` | As Squid reads them: a line whose first non-blank is `#` is skipped whole, so it never continues onto the next line, even ending in `\`, and never ends a directive continued past it; a line ending in `\` goes on with the next line that is not blank or a comment. A directive still going on at the end of its file is dropped, as Squid drops it: noted. |
| `include conf.d/acls.conf`, `include conf.d/*.conf a.conf b.conf` | Read in place, relative to the including file: each file in order, a pattern's files sorted by name as Squid's glob does (a name starting with `.` only for a pattern that does). A pattern that matches nothing, or has a wildcard in a directory name, is an error. |
| `auth_param basic ...` | `auth = "basic"`, with a note that the helper's users must be added to `[auth]`. Other schemes are not carried. |
| `access_log stdio:/dev/stdout` or `access_log <file> squid` | `log_format = "squid"`, on stdout. Another format, or an ACL on the log, is not carried. |
| `cache*`, `refresh_pattern`, `coredump_dir`, `pid_filename`, `visible_hostname`... | Nothing to carry (eggrd does not cache); noted. |
| The built-ins `all`, `manager`, `to_localhost`, `to_linklocal` | `all` matches every request; `manager` (the cache manager) matches nothing eggrd serves; `to_localhost` and `to_linklocal` are internal ranges (below). |

### How an ordered list becomes an allow-list

Squid takes the first `http_access` rule whose ACLs all match, and with none matching, the
opposite of the last rule. eggrd lets a request through when its client is in `sources`, it signed
in (with `auth = "basic"`), and its destination and port are on its list. The importer works out
the set of requests Squid allows and checks that it has eggrd's shape:

1. **A rule is a product.** A request has five dimensions: client address, user, method
   (`CONNECT`, or anything else: plain `http://`), destination, port. Each ACL constrains one;
   a rule's ACLs, all of which must match, intersect per dimension, and `!acl` is the complement.
2. **An allow rule lets through what it matches, minus every deny rule before it.** Split into
   its `CONNECT` part and its plain `http://` part, each part has the earlier deny rules taken
   out, in order. Against a deny rule, each dimension of the part is *inside* the deny rule,
   *outside* it, or *partly* in it:
   - any dimension outside: the deny rule does not touch the part;
   - every dimension inside: the part is denied whole;
   - exactly one dimension partly: that dimension loses what the deny rule covers
     (`deny !Safe_ports` keeps the safe ports; `deny !auth` makes the part need credentials;
     `deny CONNECT !SSL_ports` leaves the `CONNECT` part 443);
   - two or more partly: **refused**. "These clients may reach those sites, except guests to the
     ad servers" is not an allow-list.

   A difference eggrd's lists cannot write is also refused: a domain minus a name under it
   (`deny ads` for `ads.example.com` before `allow ... .example.com`), or every destination minus
   some (`deny bad_sites` before `allow localnet`).
3. **A deny of internal addresses only is already done.** A deny rule whose destinations are all
   addresses `public_only` refuses (`to_localhost`, `to_linklocal`, `dst 10.0.0.0/8`) removes
   nothing eggrd would let through, as long as the allow rule lists none of them as a `cidr`:
   `public_only = true` refuses those addresses, for a name that resolves to one too. Noted.
4. **The end of the list.** A last rule `http_access deny all` is the usual end and maps cleanly;
   a last allow rule makes Squid deny the rest, as eggrd does. A last deny rule that does not match
   every request makes Squid **allow** what no rule matched: refused, as eggrd cannot allow
   "everything else". No rules at all: Squid denies everything, and so does the output (an empty
   list).
5. **One client set, one answer on credentials.** The parts (with their clients merged where all
   else is equal, so `allow localhost` and `allow localnet` to the same places become one
   `sources`) must share one client set: refused otherwise. Either every part needs a user or
   none does: refused otherwise. Parts for any signed-in user make `allow`; a part naming users
   goes on each user's `[[egress.principal]]`.
6. **One list for both methods.** eggrd's list decides `CONNECT` and plain `http://` alike, so it
   is made from the `CONNECT` parts. Where Squid allowed `CONNECT` but not plain `http://` (a
   destination, or some of its ports), the entry is written with `connect_only = true`, and
   eggrd refuses plain `http://` to it (`403`, `method`): noted.
   Plain `http://` that Squid allowed where it denied `CONNECT` (Squid's stock
   `deny CONNECT !SSL_ports` with port 80 allowed) is not carried, as listing it would open
   tunnels Squid refused: noted as narrowed. Add those destinations by hand if they are needed.

The output never allows a request the Squid config refused. Where it allows less (a narrowed
port set, plain `http://` beyond `CONNECT`, a `dst` that matched resolved names), a note says so.

### An example

```text
http_port 3128
acl office src 10.1.0.0/16
acl sites dstdomain .pypi.org files.pythonhosted.org
acl SSL_ports port 443
acl Safe_ports port 80 443
acl CONNECT method CONNECT
http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access deny to_localhost
http_access allow office sites
http_access deny all
access_log stdio:/dev/stdout squid
```

becomes (notes trimmed):

```toml
# Notes:
#   squid.conf:9: http_access deny to_localhost
#     denies internal addresses only: egress.public_only = true already refuses them ...
#   squid.conf:10: http_access allow office sites
#     narrowed: plain http:// that this rule allows where CONNECT was denied is not carried ...
#   squid.conf:12: access_log stdio:/dev/stdout squid
#     log_format = "squid": Squid's native line, on stdout ...

[egress]
enabled = true
listen = "0.0.0.0:3128"
sources = ["10.1.0.0/16"]
log_format = "squid"
public_only = true
ports = [443]
allow = [
  { host = "files.pythonhosted.org" },
  { host = ".pypi.org" },
]
```

### What does not carry over from Squid

| Squid | Why |
|---|---|
| `url_regex`, `urlpath_regex`, `dstdom_regex`, `srcdom_regex` | eggrd's list matches names, not patterns, and a tunnel shows no URL. List the names. |
| `ssl_bump`, `sslcrtd_*`, `ssl::server_name`, `sslproxy_*` | eggrd never decrypts a tunnel. |
| `time` | No time-of-day rules. |
| `external_acl_type`, `external` ACLs, auth helpers | No external helpers: credentials are `[auth]`'s. |
| `deny_info` | The refusal is a fixed `403` with `X-Eggrd-Egress` and a one-line reason. |
| `delay_pools` and the rest of the delay directives | No bandwidth shaping. |
| `cache_peer`, `never_direct`, `always_direct` | Set `parent` by hand. eggrd has one parent and always goes through it once it is set (as `never_direct allow all`); no per-domain parent, no fallback to direct. |
| `maxconn`, `max_user_ip` | `max_tunnels` limits tunnels in total, not per client. |
| `http_reply_access`, `request_header_access`, `reply_header_access` | No response filtering or header rules; eggrd removes hop-by-hop headers and adds `Via`. |
| `url_rewrite_program`, `store_id_program`, ICAP, eCAP | No rewriting or content adaptation. |
| `logformat` | Squid's native line or JSON only. |
| `dns_nameservers`, `hosts_file` | The system resolver. |
| `tcp_outgoing_address` | The address the operating system picks. |
| Different destinations for different client networks | One `sources` for the whole list; use principals or one listener per network. |

### The access log

With `log_format = "squid"`, each egress record is one line in Squid's native format
(`logformat squid`), on stdout:

```text
1765280000.123    250 10.0.0.7 TCP_TUNNEL/200 5120 CONNECT example.com:443 alice HIER_DIRECT/93.184.215.14 -
1765280000.123      2 10.0.0.7 TCP_DENIED/403 0 CONNECT internal.example:443 - HIER_NONE/- -
1765280000.123     41 10.0.0.7 TCP_MISS/200 512 GET http://example.com/ - HIER_DIRECT/93.184.215.14 text/html
```

`TCP_TUNNEL` for a `CONNECT` (with the error status when the destination or the parent failed
it), `TCP_MISS` for a forwarded `http://` request, `TCP_DENIED/403` and `TCP_DENIED/407` for
refusals, `NONE_NONE` for what the listener answered without deciding a destination (a malformed
request, the health check, the PAC file, the managed-mode stops). `HIER_DIRECT/<address>`,
`FIRSTUP_PARENT/<address>` through a parent, `HIER_NONE/-` otherwise. The bytes are those sent
to the client; for eggrd's own answers they are `0`, where Squid counts its error page. The URL
keeps nothing after a `?` (Squid's default `strip_query_terms`).

The lines share stdout with eggrd's JSON logs: a shipper takes the lines that do not start with
`{`. A Squid parser should read them unchanged; for example Vector, with the Logstash `SQUID3`
grok pattern (checked by hand with Vector 0.43.1, not by a test):

```coffee
. = parse_groks!(.message, patterns: ["%{SQUID3}"], aliases: {
  "SQUID3": s'%{NUMBER:timestamp}\s+%{NUMBER:duration}\s%{IP:client_address}\s%{WORD:cache_result}/%{NONNEGINT:status_code}\s%{NUMBER:bytes}\s%{WORD:request_method}\s%{NOTSPACE:url}\s(%{NOTSPACE:user}|-)\s%{WORD:hierarchy_code}/(%{IPORHOST:server}|-)\s%{NOTSPACE:content_type}'
})
```

`log_format = "both"` writes the JSON line and then Squid's, while both parsers run. The record
sent by `[log.ship]` is JSON either way, and the reverse proxy's lines are always JSON.

### A PAC file

If browsers or desktops found Squid through a PAC file or WPAD, eggrd can serve one generated
from its list:

```toml
[egress]
pac           = true
pac_proxy     = "proxy.corp.example:3128"   # as clients reach eggrd, not listen's bind address
pac_otherwise = "DIRECT"                    # or "PROXY proxy.corp.example:3128" to send all
```

It is at `http://<eggrd>:3128/proxy.pac` and `/wpad.dat`, for the clients `sources` admits. It
routes by host (a listed host to eggrd, the rest to `pac_otherwise`); eggrd still decides each
request. A `[[egress.principal]]` list and IPv6 `cidr` entries are not in it. An `allow` entry
`*` sends every name with a dot in it; a one-label name (`localhost`, `intranet`) goes to
`pac_otherwise` unless an entry names it.

## tinyproxy

| tinyproxy | `[egress]` |
|---|---|
| `Port 8888`, `Listen 10.0.0.1` | `listen = "10.0.0.1:8888"` |
| `Allow 10.0.0.0/8` (one or more) | `sources`. tinyproxy with no `Allow` admits everyone; eggrd without `sources` admits loopback only. |
| `Deny 10.9.0.0/16` | Not carried: `sources` has no deny entries. List the allowed ranges around it. |
| `ConnectPort 443` (one or more) | `ports`. tinyproxy with no `ConnectPort` tunnels to any port; eggrd needs the ports listed. |
| `Filter "/etc/tinyproxy/filter"` with `FilterDefaultDeny Yes` | `allow`, from the filter file's names. tinyproxy matches each line as a regular expression (or, with `FilterExtended`, an extended one) against the host, so `example\.com` matches `www.example.com` and `example.com.evil.net` alike: write each as eggrd's `.example.com` (the name and every name under it) or an exact name. Patterns do not carry. |
| `Filter` with `FilterDefaultDeny No` (the default: the filter is a block list) | Not carried: eggrd has no deny entries. Turn it into the list of what is allowed. |
| `FilterURLs On` | Not carried: a tunnel shows no URL. |
| `BasicAuth user password` | `auth = "basic"`, and the user in `[auth] users` with an argon2 hash (`edgeguard --hash`; a plaintext value works but is kept in the clear). |
| `Upstream http parent:3128` | `parent = "http://parent:3128"`. Per-domain upstreams (`Upstream http p:3128 ".example.com"`) and `Upstream none ".internal"` do not carry: eggrd has one parent, for everything. |
| `MaxClients 100` | `max_tunnels` (tunnels and forwarded requests open at once). |
| `Timeout 600` | `idle_timeout = "10m"`. |
| `LogFile`, `Syslog`, `LogLevel` | eggrd logs to stdout: one JSON record per request (or Squid's line, `log_format`). |
| `ViaProxyName`, `DisableViaHeader`, `XTinyproxy`, `Anonymous` | Not carried: eggrd adds `Via: 1.1 eggrd` and forwards other headers as they are. |
| `ReversePath`, `ReverseOnly` | Not egress: that is eggrd's reverse proxy (its main listener and `[[upstreams]]`). |

tinyproxy connects to whatever a name resolves to. eggrd refuses internal addresses by default
(`public_only`): list internal destinations as `cidr` entries.

## nginx with a forward-proxy module

nginx's core does not answer `CONNECT`; forward-proxy setups add a third-party module (commonly
`ngx_http_proxy_connect_module`) for tunnels, and `proxy_pass http://$host$request_uri` with a
`resolver` for plain `http://`.

| nginx | `[egress]` |
|---|---|
| `listen 3128;` | `listen = "0.0.0.0:3128"` |
| `allow 10.0.0.0/8; deny all;` (`ngx_http_access_module`) | `sources = ["10.0.0.0/8"]`. A `deny` before an `allow` that overlaps it does not carry. |
| `proxy_connect; proxy_connect_allow 443 563;` | Tunnels are always on; `ports = [443, 563]`. `proxy_connect_allow all` has no counterpart: list the ports. |
| `proxy_connect_connect_timeout 10s;` | `connect_timeout = "10s"` |
| `proxy_connect_read_timeout`, `proxy_connect_send_timeout` | `idle_timeout` (no bytes either way for this long). |
| Destinations limited with `map $host ...` or `if ($host !~* ...) { return 403; }` | `allow` host entries, written out by name. A regular expression does not carry; `\.example\.com$` is eggrd's `.example.com` minus the bare `example.com`, so check what it meant. |
| `server_name` per tunnel destination | `allow` host entries. |
| `resolver 10.0.0.2;` | eggrd uses the system resolver: set it there. |
| `proxy_connect_address`, `proxy_connect_bind` | Not carried: eggrd connects to the address it checked, from the address the operating system picks. |
| `auth_basic` with `auth_basic_user_file` | nginx's `auth_basic` answers `401`, which proxy clients do not answer with credentials; if a setup checks `Proxy-Authorization` by hand, move the users to `auth = "basic"` and `[auth] users`. htpasswd hashes (bcrypt, apr1) are not read: re-hash with `edgeguard --hash`. |
| `access_log` with a custom `log_format` | `log_format = "json"` or `"squid"`. |
| `proxy_pass` to a fixed parent proxy | `parent`. |

nginx connects to whatever `$host` resolves to, which is how an internal service or a cloud
metadata address ends up reachable through such a proxy. eggrd refuses those addresses by default
(`public_only`), and connects only to the address it checked.

## Envoy's dynamic forward proxy

An Envoy forward proxy is a listener whose `http_connection_manager` has a route matching
`CONNECT` (`connect_matcher`, `upgrade_configs: [{upgrade_type: CONNECT}]`), the
`envoy.filters.http.dynamic_forward_proxy` filter, and a cluster of type
`envoy.clusters.dynamic_forward_proxy` with a `dns_cache_config`.

| Envoy | `[egress]` |
|---|---|
| The listener's `socket_address` | `listen` |
| `virtual_hosts[].domains: ["example.com", "example.com:443"]` | `allow = [{ host = "example.com", ports = [443] }]`. A domain without a port matches any port in Envoy; eggrd needs the ports. |
| `domains: ["*.example.com"]` | Envoy's suffix wildcard matches names at any depth under `example.com`, not the bare name: eggrd's `.example.com` (which also admits `example.com` itself) or, for exactly one label, `*.example.com`. |
| `domains: ["*"]` | `{ host = "*" }` (and `cidr` entries for IP literals): an open list, which `doctor` warns of. |
| `envoy.filters.http.rbac` with `remote_ip` or `direct_remote_ip` principals | `sources` (the client address; eggrd reads the PROXY protocol's when `server.proxy_protocol` is on). |
| RBAC policies on the `:authority` header | `allow`, written out by name. Deny policies and regular expressions do not carry. |
| `connect_timeout` on the dynamic cluster | `connect_timeout` |
| `idle_timeout` (stream or connection), `max_stream_duration` | `idle_timeout`, `max_tunnel_life` |
| `circuit_breakers` `max_connections` / `max_requests` | `max_tunnels` |
| `dns_cache_config.dns_lookup_family` | eggrd tries IPv4 addresses first, then IPv6, and connects only to addresses it checked. |
| `tunneling_config` towards an upstream proxy | `parent` |
| `access_log` with a `text_format` or `json_format` | `log_format = "json"` or `"squid"` |
| Proxy authentication with `ext_authz`, `lua` or `basic_auth` filters | `auth = "basic"` against `[auth]` users and keys; external authorisation does not carry. |

Envoy resolves and connects without looking at what the address is; eggrd's `public_only` refuses
private, loopback and link-local answers (the cloud metadata address among them), so list internal
destinations as `cidr` entries. Per-route clusters (one destination through one parent, another
directly), header rewrites, retries and filters on the requests inside a tunnel do not carry.
