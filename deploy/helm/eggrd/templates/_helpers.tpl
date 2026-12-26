{{- define "eggrd.name" -}}
{{- .Chart.Name -}}
{{- end }}

{{- define "eggrd.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "eggrd.selectorLabels" -}}
app.kubernetes.io/name: {{ include "eggrd.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "eggrd.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "eggrd.selectorLabels" . }}
app.kubernetes.io/version: {{ .Values.image.tag | default .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "eggrd.image" -}}
{{- $tag := .Values.image.tag | default .Chart.AppVersion -}}
{{- if .Values.image.digest -}}
{{- printf "%s:%s@%s" .Values.image.repository $tag .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository $tag -}}
{{- end -}}
{{- end }}

{{- define "eggrd.tlsSecret" -}}
{{- .Values.tls.secretName | default (printf "%s-tls" (include "eggrd.fullname" .)) -}}
{{- end }}

{{/* Whether the ops endpoints ask for a token: server.ops_token, from serverExtra or the env. */}}
{{- define "eggrd.opsToken" -}}
{{- if hasKey .Values.serverExtra "ops_token" -}}true{{- end -}}
{{- range .Values.env -}}
{{- if has .name (list "EDGEGUARD_OPS_TOKEN" "EDGEGUARD_OPS_TOKEN_FILE") -}}true{{- end -}}
{{- end -}}
{{- end }}

{{/* Whether the pod runs the HTTP -> HTTPS redirect listener. */}}
{{- define "eggrd.redirect" -}}
{{- if and (ne .Values.tls.mode "off") (ne (int .Values.ports.http) 0) -}}true{{- end -}}
{{- end }}

{{/*
How long the pod may take to stop, before the margin: drain_delay + drain_timeout. With egress on,
also the preStop sleep (the grace period counts from its start), the 2 s the egress listener gives
the tunnels it cuts at drain_timeout to write their records (CUT_GRACE in src/egress/tunnel.rs),
and the 10 s main waits for the access-log shipper's last flush once both listeners have drained,
and the 5 s main waits for managed mode's last usage report after the drain. The 5 s is always
added with egress on: TOML has too many spellings of a [control_plane] header for the chart to
tell managed mode from config, and 5 s too many only lengthens a stop the pod ends sooner.
*/}}
{{- define "eggrd.stopSeconds" -}}
{{- $s := add (int .Values.drain.delaySeconds) (int .Values.drain.timeoutSeconds) -}}
{{- if .Values.egress.enabled -}}
{{- $s = add $s (int .Values.egress.preStopSeconds) 2 10 5 -}}
{{- end -}}
{{- $s -}}
{{- end }}

{{/*
"true" when config (dict "config", "table") has a header naming exactly that table: bare, "double"
or 'single' quoted, with any spaces inside the brackets and a trailing comment, on LF or CRLF
lines. Dotted headers ([egress.x]) and arrays of tables ([[egress.principal]]) are other tables.
*/}}
{{- define "eggrd.configOpens" -}}
{{- $t := regexQuoteMeta .table -}}
{{- $header := printf "(?m)^[ \\t]*\\[[ \\t]*(%s|\"%s\"|'%s')[ \\t]*\\][ \\t]*(#.*)?$" $t $t $t -}}
{{- if regexMatch $header (replace "\r\n" "\n" (default "" .config)) -}}true{{- end -}}
{{- end }}

{{/* terminationGracePeriodSeconds: the stop, and a margin, so the kubelet never cuts it short. */}}
{{- define "eggrd.grace" -}}
{{- add (int (include "eggrd.stopSeconds" .)) (int .Values.drain.marginSeconds) -}}
{{- end }}

{{/* Whether the pod has a preStop sleep: with egress on and egress.preStopSeconds above 0. */}}
{{- define "eggrd.preStop" -}}
{{- if and .Values.egress.enabled (gt (int .Values.egress.preStopSeconds) 0) -}}true{{- end -}}
{{- end }}

{{/* One [egress] allow entry as a TOML inline table. */}}
{{- define "eggrd.egressEntry" -}}
{{- $e := .entry -}}
{{- if not (kindIs "map" $e) -}}
{{- fail (printf "%s must be a map such as { host: \"example.com\" } (got %v)" .key $e) -}}
{{- end -}}
{{- range $k, $_ := $e -}}
{{- if not (has $k (list "host" "cidr" "ports")) -}}
{{- fail (printf "%s.%s: an allow entry has host or cidr, and ports" $.key $k) -}}
{{- end -}}
{{- end -}}
{{- if eq (hasKey $e "host") (hasKey $e "cidr") -}}
{{- fail (printf "%s needs exactly one of host and cidr" .key) -}}
{{- end -}}
{ {{- if hasKey $e "host" }} host = {{ toJson $e.host }}{{ else }} cidr = {{ toJson $e.cidr }}{{ end }}
{{- if hasKey $e "ports" }}, ports = {{ toJson $e.ports }}{{ end }} }
{{- end }}

{{/*
Refuse values that would deploy an edge that comes up healthy and is wrong. Rendered by the
ConfigMap, which everything else depends on.
*/}}
{{- define "eggrd.validate" -}}
{{- $_ := required "upstream is required: the app's Service, e.g. http://web.app.svc.cluster.local:8080" .Values.upstream -}}
{{- if not (has .Values.tls.mode (list "secret" "selfSigned" "off")) -}}
{{- fail (printf "tls.mode must be secret, selfSigned or off (got %v)" .Values.tls.mode) -}}
{{- end -}}
{{- if lt (int .Values.replicaCount) 1 -}}
{{- fail "replicaCount must be at least 1" -}}
{{- end -}}
{{- $https := int .Values.ports.https -}}
{{- $http := int .Values.ports.http -}}
{{- $admin := int .Values.ports.admin -}}
{{- range $name, $port := dict "https" $https "admin" $admin -}}
{{- if or (lt $port 1024) (gt $port 65535) -}}
{{- fail (printf "ports.%s = %d: the pod runs as a non-root user with no capabilities, so it listens on 1024-65535; the Service maps the world's ports to it" $name $port) -}}
{{- end -}}
{{- end -}}
{{- if and (ne $http 0) (or (lt $http 1024) (gt $http 65535)) -}}
{{- fail (printf "ports.http = %d: 0 (no redirect listener) or 1024-65535, as for the other ports" $http) -}}
{{- end -}}
{{- if or (eq $https $admin) (eq $http $https) (eq $http $admin) -}}
{{- fail (printf "ports.https (%d), ports.http (%d) and ports.admin (%d) must differ" $https $http $admin) -}}
{{- end -}}
{{- if and .Values.forwarding.trustForwardedFor (empty .Values.forwarding.trustedForwarders) (empty .Values.forwarding.trustedForwarderNames) -}}
{{- fail "forwarding.trustForwardedFor needs forwarding.trustedForwarders, the balancers' addresses or subnets, or forwarding.trustedForwarderNames, the names in their certificates: without either X-Forwarded-For is believed from any peer that reaches the pod" -}}
{{- end -}}
{{- if .Values.forwarding.trustedForwarderNames -}}
{{- if or (eq .Values.tls.mode "off") (not (regexMatch "(?m)^[ \\t]*\\[[ \\t]*tls\\.client_auth[ \\t]*\\][ \\t]*(#.*)?\\n(?:[ \\t]*(?:#.*|[A-Za-z0-9_-]+[ \\t]*=.*)?\\n)*?[ \\t]*mode[ \\t]*=[ \\t]*(\"(optional|required)\"|'(optional|required)')" .Values.config)) -}}
{{- fail "forwarding.trustedForwarderNames needs TLS on the pod (tls.mode secret or selfSigned) and a [tls.client_auth] table in config with mode = \"optional\" or \"required\": the names are read from the certificate the balancer presents in its TLS handshake, which the pod asks for only with client authentication on" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.forwarding.proxyProtocol (empty .Values.forwarding.proxyProtocolTrusted) -}}
{{- fail "forwarding.proxyProtocol needs forwarding.proxyProtocolTrusted, the balancer's subnets: a PROXY header is believed from them only" -}}
{{- end -}}
{{- if lt (int .Values.drain.delaySeconds) 0 -}}
{{- fail "drain.delaySeconds must not be negative" -}}
{{- end -}}
{{- if lt (int .Values.drain.timeoutSeconds) 1 -}}
{{- fail "drain.timeoutSeconds must be at least 1" -}}
{{- end -}}
{{- if lt (int .Values.drain.marginSeconds) 1 -}}
{{- fail "drain.marginSeconds must be at least 1: the kubelet must not kill the pod as its drain ends" -}}
{{- end -}}
{{- if include "eggrd.configOpens" (dict "config" .Values.config "table" "egress") -}}
{{- fail "config must not open [egress]: the chart writes it from the egress values (egress.enabled and the rest; [[egress.principal]] tables are fine in config)" -}}
{{- end -}}
{{- if .Values.egress.enabled -}}
{{- $egress := int .Values.egress.port -}}
{{- if or (lt $egress 1024) (gt $egress 65535) -}}
{{- fail (printf "egress.port = %d: the pod runs as a non-root user with no capabilities, so it listens on 1024-65535; the egress Service maps egress.service.port to it" $egress) -}}
{{- end -}}
{{- $servicePort := int .Values.egress.service.port -}}
{{- if or (lt $servicePort 1) (gt $servicePort 65535) -}}
{{- fail (printf "egress.service.port = %v: a port, 1-65535" .Values.egress.service.port) -}}
{{- end -}}
{{- if or (eq $egress $https) (eq $egress $admin) (and (include "eggrd.redirect" .) (eq $egress $http)) -}}
{{- fail (printf "egress.port (%d) must differ from ports.https, ports.http and ports.admin" $egress) -}}
{{- end -}}
{{- if not (has .Values.egress.auth (list "none" "basic")) -}}
{{- fail (printf "egress.auth must be none or basic (got %v)" .Values.egress.auth) -}}
{{- end -}}
{{- /* The listener binds the pod's addresses: without sources eggrd admits loopback only, which no workload is, and doctor calls it an error. The chart has no pod network to default to. */ -}}
{{- if not (kindIs "slice" .Values.egress.sources) -}}
{{- fail (printf "egress.sources must be a list of addresses or CIDRs, such as [\"10.42.0.0/16\"] (got %v)" .Values.egress.sources) -}}
{{- end -}}
{{- if empty .Values.egress.sources -}}
{{- fail "egress.sources is required with egress.enabled: the client addresses that may connect, such as the pod CIDR (\"10.42.0.0/16\" on k3s); the listener is on the pod's address, where no sources admits no one" -}}
{{- end -}}
{{- range $i, $s := .Values.egress.sources -}}
{{- if not (kindIs "string" $s) -}}
{{- fail (printf "egress.sources[%d] must be an address or a CIDR as a string (got %v)" $i $s) -}}
{{- end -}}
{{- /* Without auth the sources are the only gate. A prefix length of 0, however spelled (/0, /00,
::0/0, 0::/0, spaces around it), is every address: an open proxy. Halves such as 0.0.0.0/1 and
128.0.0.0/1 add up to every address too, and no template can sum them, so any prefix shorter
than /8 (IPv4) or /16 (IPv6) is refused as near one. */ -}}
{{- /* A prefix length is digits and nothing else. eggrd reads it as an integer, and Rust's
integer parse takes a leading "+" ("/+0" is /0), so anything but digits after the "/" is refused
here, with or without auth, before the checks below read it. */ -}}
{{- if and (contains "/" $s) (not (regexMatch "^[^/]+/[0-9]+$" (trim $s))) -}}
{{- fail (printf "egress.sources[%d] = %q: the prefix length after \"/\" must be digits only (a CIDR such as 10.0.0.0/8)" $i $s) -}}
{{- end -}}
{{- if eq $.Values.egress.auth "none" -}}
{{- $t := trim $s -}}
{{- if regexMatch "/0+$" $t -}}
{{- fail (printf "egress.sources[%d] = %q is every address, and with egress.auth none that is an open proxy: list the workloads' ranges, or set egress.auth basic" $i $s) -}}
{{- end -}}
{{- $len := regexFind "[0-9]+$" (regexFind "/[0-9]+$" $t) -}}
{{- $min := ternary 16 8 (contains ":" $t) -}}
{{- if and $len (lt (atoi $len) $min) -}}
{{- fail (printf "egress.sources[%d] = %q is wider than /%d, with egress.auth none near an open proxy (prefixes shorter than /8 for IPv4 or /16 for IPv6 are refused): list the workloads' ranges, or set egress.auth basic" $i $s $min) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if not (kindIs "bool" .Values.egress.publicOnly) -}}
{{- fail (printf "egress.publicOnly must be true or false (got %v)" .Values.egress.publicOnly) -}}
{{- end -}}
{{- range $key := list "connectTimeout" "idleTimeout" "maxTunnelLife" -}}
{{- $v := index $.Values.egress $key -}}
{{- if not (kindIs "string" $v) -}}
{{- fail (printf "egress.%s must be a duration string such as \"10s\" or \"5m\" (got %v): a bare number is written as a TOML integer, which eggrd does not read as a duration" $key $v) -}}
{{- end -}}
{{- end -}}
{{- $parent := default "" .Values.egress.parent -}}
{{- if not (kindIs "string" $parent) -}}
{{- fail (printf "egress.parent must be a URL string, \"http://host:port\" or \"https://host:port\" (got %v)" $parent) -}}
{{- end -}}
{{- /* Credentials are an @ in the authority (or before the first / without a scheme); one in the path or query is not. */ -}}
{{- if regexMatch "^([A-Za-z][A-Za-z0-9+.-]*://)?[^/?#]*@" $parent -}}
{{- fail "egress.parent must not carry credentials: the URL is written into the ConfigMap, where anyone who can read it would read them" -}}
{{- end -}}
{{- if not (kindIs "slice" (default (list) .Values.egress.networkPolicyFrom)) -}}
{{- fail (printf "egress.networkPolicyFrom must be a list of NetworkPolicy peers (podSelector, namespaceSelector, ipBlock) (got %v)" .Values.egress.networkPolicyFrom) -}}
{{- end -}}
{{- if and .Values.networkPolicy.enabled (empty .Values.egress.networkPolicyFrom) -}}
{{- fail "networkPolicy.enabled with egress.enabled needs egress.networkPolicyFrom, the NetworkPolicy peers (the workloads) that may reach the egress port: without it the chart's policy admits no one to the proxy" -}}
{{- end -}}
{{- if lt (int .Values.egress.preStopSeconds) 0 -}}
{{- fail "egress.preStopSeconds must not be negative" -}}
{{- end -}}
{{- if and (include "eggrd.preStop" .) (not (semverCompare ">=1.30.0-0" .Capabilities.KubeVersion.Version)) -}}
{{- fail (printf "egress.preStopSeconds uses the kubelet's preStop sleep action, Kubernetes 1.30 or later (this is %s): set egress.preStopSeconds=0 and a longer drain.delaySeconds instead" .Capabilities.KubeVersion.Version) -}}
{{- end -}}
{{- /* terminationGracePeriodSeconds is the stop plus drain.marginSeconds, at least 1 (checked above), so it is always above the stop. */ -}}
{{- range $i, $e := .Values.egress.allow -}}
{{- $_ := include "eggrd.egressEntry" (dict "key" (printf "egress.allow[%d]" $i) "entry" $e) -}}
{{- end -}}
{{- end -}}
{{- $serverOwned := list "port" "admin_port" "admin_addr" "upstream" "allowed_hosts" "drain_delay" "drain_timeout" "trust_forwarded_for" "forwarded_hops" "trusted_forwarders" "trusted_forwarder_names" "proxy_protocol" "proxy_protocol_trusted" -}}
{{- range $key, $_ := .Values.serverExtra -}}
{{- if has $key $serverOwned -}}
{{- fail (printf "serverExtra.%s is written by the chart; set it through its own value (see values.yaml)" $key) -}}
{{- end -}}
{{- end -}}
{{- $tlsOwned := list "enabled" "cert_path" "key_path" "self_signed" "redirect_port" "redirect_to_port" "http2" -}}
{{- range $key, $_ := .Values.tlsExtra -}}
{{- if has $key $tlsOwned -}}
{{- fail (printf "tlsExtra.%s is written by the chart; set it through its own value (see values.yaml)" $key) -}}
{{- end -}}
{{- end -}}
{{- if regexMatch "(?m)^[ \\t]*\\[[ \\t]*(server|tls)[ \\t]*\\][ \\t]*(#.*)?$" .Values.config -}}
{{- fail "config must not open [server] or [tls]: the chart writes them; put their keys in serverExtra or tlsExtra (sub-tables such as [tls.acme] are fine)" -}}
{{- end -}}
{{- /* A key before config's first table header would land in [tls], the last table the chart writes. */ -}}
{{- if regexMatch `\A(?:[ \t\r]*(?:#[^\n]*)?\n)*[ \t\r]*[^\[ \t\r\n#]` .Values.config -}}
{{- fail "config must start with a table header such as [headers]: a key before the first one would be written into [tls]" -}}
{{- end -}}
{{- end }}

{{/* One TOML value: a string, number, boolean, or a list of them. JSON writes each the way TOML reads it. */}}
{{- define "eggrd.tomlValue" -}}
{{- if kindIs "map" .value -}}
{{- fail (printf "%s is a table, not a value: put it in config as TOML" .key) -}}
{{- end -}}
{{- toJson .value -}}
{{- end }}

{{/* edgeguard.toml: [server] and [tls] from the values, then `config`. */}}
{{- define "eggrd.toml" -}}
# Rendered by the eggrd chart: [server] and [tls] from its values, the rest from `config`.
[server]
port = {{ int .Values.ports.https }}
admin_port = {{ int .Values.ports.admin }}
# For the kubelet's probes and Prometheus; never on the public Service.
admin_addr = "0.0.0.0"
upstream = {{ toJson .Values.upstream }}
{{- with .Values.allowedHosts }}
allowed_hosts = {{ toJson . }}
{{- end }}
# drain_delay + drain_timeout, under terminationGracePeriodSeconds ({{ include "eggrd.grace" . }}).
drain_delay = "{{ int .Values.drain.delaySeconds }}s"
drain_timeout = "{{ int .Values.drain.timeoutSeconds }}s"
trust_forwarded_for = {{ .Values.forwarding.trustForwardedFor }}
{{- if .Values.forwarding.trustForwardedFor }}
forwarded_hops = {{ int .Values.forwarding.hops }}
trusted_forwarders = {{ toJson .Values.forwarding.trustedForwarders }}
{{- with .Values.forwarding.trustedForwarderNames }}
trusted_forwarder_names = {{ toJson . }}
{{- end }}
{{- end }}
{{- if .Values.forwarding.proxyProtocol }}
proxy_protocol = true
proxy_protocol_trusted = {{ toJson .Values.forwarding.proxyProtocolTrusted }}
{{- end }}
{{- range $key, $value := .Values.serverExtra }}
{{ $key }} = {{ include "eggrd.tomlValue" (dict "key" (printf "serverExtra.%s" $key) "value" $value) }}
{{- end }}

[tls]
{{- if eq .Values.tls.mode "off" }}
enabled = false
{{- else }}
enabled = true
cert_path = "/etc/eggrd-tls/tls.crt"
key_path = "/etc/eggrd-tls/tls.key"
{{- if eq .Values.tls.mode "selfSigned" }}
self_signed = true
{{- end }}
http2 = {{ .Values.tls.http2 }}
{{- if include "eggrd.redirect" . }}
redirect_port = {{ int .Values.ports.http }}
# The Service's https port, not the pod's: visitors are sent where the world reaches the edge.
redirect_to_port = {{ int .Values.service.ports.https }}
{{- end }}
{{- end }}
{{- range $key, $value := .Values.tlsExtra }}
{{ $key }} = {{ include "eggrd.tomlValue" (dict "key" (printf "tlsExtra.%s" $key) "value" $value) }}
{{- end }}
{{- if .Values.egress.enabled }}

# From the egress values: the forward proxy, on the pod's address for the <fullname>-egress Service.
[egress]
enabled = true
listen = "0.0.0.0:{{ int .Values.egress.port }}"
sources = {{ toJson .Values.egress.sources }}
auth = {{ toJson .Values.egress.auth }}
{{- if .Values.egress.allow }}
allow = [
{{- range $i, $e := .Values.egress.allow }}
  {{ include "eggrd.egressEntry" (dict "key" (printf "egress.allow[%d]" $i) "entry" $e) }},
{{- end }}
]
{{- else }}
allow = []
{{- end }}
ports = {{ toJson .Values.egress.ports }}
public_only = {{ .Values.egress.publicOnly }}
parent = {{ toJson (default "" .Values.egress.parent) }}
max_tunnels = {{ int .Values.egress.maxTunnels }}
connect_timeout = {{ toJson .Values.egress.connectTimeout }}
idle_timeout = {{ toJson .Values.egress.idleTimeout }}
max_tunnel_life = {{ toJson .Values.egress.maxTunnelLife }}
{{- end }}

{{ .Values.config }}
{{- end }}
