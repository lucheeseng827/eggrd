#!/usr/bin/env python3
"""Render checks for the eggrd chart.

    python3 ci/check_render.py --helm helm [--kubeconform kubeconform] [--edgeguard path/to/edgeguard]

Renders the chart with each set of values: the defaults (ci/default.yaml), plain HTTP with one
replica (ci/plain.yaml), the two EKS examples (examples/aws-nlb.yaml, examples/aws-alb.yaml), and
egress mode with two replicas (ci/egress.yaml). For each it asserts what the chart is for, then
that each refusal refuses:

- the config the pod runs and the pod agree (ports, probes, the redirect's port);
- the admin listener is never on the public Service, and its own Service is ClusterIP;
- the egress listener is never on the public Service either: a ClusterIP Service of its own, and
  with the chart's NetworkPolicy on, admitted from egress.networkPolicyFrom only;
- terminationGracePeriodSeconds outlasts drain_delay + drain_timeout, and with egress on the
  preStop sleep, the tunnels' 2 s cut grace, the shipper's 10 s flush and the last usage
  report's 5 s too;
- a config change rolls the pods (the checksum moves), the same values do not;
- the pod meets the `restricted` Pod Security Standard;
- a PodDisruptionBudget with two replicas or more, none with one.

With --edgeguard, every rendered edgeguard.toml must pass `edgeguard doctor` with no errors (an
unknown key is one). With --kubeconform, every document must validate against Kubernetes 1.31's
schemas. Every check prints what it checked; any failure exits 1. Needs PyYAML and Python 3.11.
`.helmignore` keeps ci/ out of the packaged chart.
"""

import argparse
import copy
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib

import yaml

CHART = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RELEASE = "eggrd"
NAMESPACE = "eggrd-edge"
FAILURES = []


def check(ok, what):
    print(f"  {'ok  ' if ok else 'FAIL'}  {what}")
    if not ok:
        FAILURES.append(what)


def workloads_policy_problems(wl):
    """What is wrong with examples/networkpolicy-egress-only-way-out.yaml's policy, if anything.

    Both rules are compared whole: every peer of `to` (namespaceSelector included) and every
    port, so an edited namespace, an extra peer or a missing DNS protocol is a problem.
    """
    dns = {
        "to": [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
            "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
        }],
        "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
    }
    proxy = {
        "to": [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}},
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "eggrd",
                                            "app.kubernetes.io/instance": RELEASE}},
        }],
        "ports": [{"protocol": "TCP", "port": 3128}],
    }
    problems = []
    spec = wl.get("spec", {})
    if not (wl.get("kind") == "NetworkPolicy" and spec.get("policyTypes") == ["Egress"]
            and spec.get("podSelector") == {}):
        problems.append("not an Egress NetworkPolicy over every pod")
    rules = spec.get("egress", [])
    if len(rules) != 2:
        problems.append(f"{len(rules)} egress rules, not 2")
        return problems
    for got, want, name in ((rules[0], dns, "DNS"), (rules[1], proxy, "eggrd's egress port")):
        if set(got) != {"to", "ports"} or got["to"] != want["to"]:
            problems.append(f"the {name} rule's peers are not exactly {want['to']}")
        ports = sorted((p.get("protocol"), p.get("port")) for p in got.get("ports", []))
        if ports != sorted((p["protocol"], p["port"]) for p in want["ports"]):
            problems.append(f"the {name} rule's ports are {ports}")
    return problems


def render(helm, values=(), sets=(), extra=()):
    cmd = [helm, "template", RELEASE, CHART, "--namespace", NAMESPACE, *extra]
    for v in values:
        cmd += ["-f", os.path.join(CHART, v)]
    for s in sets:
        cmd += ["--set-string" if s.startswith("config=") else "--set", s]
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr


class StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses a mapping with a key twice. PyYAML, and Helm, keep the last value: a
    template that wrote `securityContext:` twice would pass the checks below on the second alone."""


def _unique_mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=True)
        try:
            again = key in seen
        except TypeError:  # a sequence or mapping as a key: no Kubernetes object has one
            raise yaml.constructor.ConstructorError(
                None, None, f"unhashable key {key!r}", key_node.start_mark
            ) from None
        if again:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {key!r}", key_node.start_mark
            )
        seen.add(key)
    return loader.construct_mapping(node, deep)


StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


def documents(text):
    return [d for d in yaml.load_all(text, Loader=StrictLoader) if d]


def kind(docs, k):
    return [d for d in docs if d.get("kind") == k]


def seconds(duration):
    m = re.fullmatch(r"(\d+)s", duration)
    assert m, duration
    return int(m.group(1))


def kubeconform(binary, text, label):
    if not binary:
        print(f"  skip  kubeconform ({label}): no --kubeconform given")
        return
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
        f.write(text)
        path = f.name
    # The default schema location spelled out, so a schema-host outage reads as an outage
    # rather than as a pass with the schemas skipped.
    r = subprocess.run(
        [binary, "-strict", "-kubernetes-version", "1.31.0", "-summary", "-schema-location", "default", path],
        capture_output=True, text=True,
    )
    os.unlink(path)
    out = (r.stdout + r.stderr).strip()
    check(r.returncode == 0, f"kubeconform -strict 1.31.0 accepts every document ({label}): {out.splitlines()[-1] if out else ''}")
    if r.returncode != 0:
        print(out)


def doctor(binary, toml_text, label):
    if not binary:
        print(f"  skip  doctor ({label}): no --edgeguard given")
        return
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "edgeguard.toml")
        with open(path, "w") as f:
            f.write(toml_text)
        r = subprocess.run([binary, "doctor", "--config", path], capture_output=True, text=True)
    out = (r.stdout + r.stderr).strip()
    check(r.returncode == 0, f"edgeguard doctor finds no error in the rendered config ({label})")
    if r.returncode != 0:
        print(out)


def common(docs, label, args):
    """What holds for every render. Returns the parts the per-case checks read."""
    [cm] = kind(docs, "ConfigMap")
    toml_text = cm["data"]["edgeguard.toml"]
    cfg = tomllib.loads(toml_text)
    [dep] = kind(docs, "Deployment")
    pod = dep["spec"]["template"]
    spec = pod["spec"]
    [c] = spec["containers"]
    ports = {p["name"]: p["containerPort"] for p in c["ports"]}
    server, tls = cfg["server"], cfg["tls"]
    services = {s["metadata"]["name"]: s for s in kind(docs, "Service")}
    public = services[RELEASE]
    admin_svc = services.get(f"{RELEASE}-admin")

    check(server["port"] == ports["https"], f"server.port is the container's https port, {ports['https']} ({label})")
    check(server["admin_port"] == ports["admin"], f"server.admin_port is the container's admin port ({label})")
    check(server["admin_addr"] == "0.0.0.0", f"the admin listener takes the kubelet's probes ({label})")
    check(c["args"] == ["--config", "/etc/eggrd/edgeguard.toml"], f"the edge runs the rendered config ({label})")
    mounts = {m["name"]: m for m in c["volumeMounts"]}
    check(mounts["config"]["mountPath"] == "/etc/eggrd" and "subPath" not in mounts["config"],
          f"the config's directory is mounted, not the file by subPath ({label})")

    for probe, path in (("readinessProbe", "/__edgeguard/ready"), ("livenessProbe", "/__edgeguard/health"),
                        ("startupProbe", "/__edgeguard/health")):
        get = c[probe]["httpGet"]
        check(get == {"path": path, "port": "admin"}, f"{probe} asks {path} on the admin port ({label})")

    drain = seconds(server["drain_delay"]) + seconds(server["drain_timeout"])
    grace = spec["terminationGracePeriodSeconds"]
    check(grace > drain, f"terminationGracePeriodSeconds {grace} outlasts the drain, {drain} s ({label})")
    egress = cfg.get("egress")
    pre_stop = c.get("lifecycle", {}).get("preStop")
    if egress:
        # The grace period counts from the preStop sleep's start; the egress listener waits
        # drain_delay + drain_timeout, then CUT_GRACE (2 s) for the cut tunnels' records; then main
        # waits up to 10 s for the shipper's last flush, and in managed mode up to 5 s for the
        # last usage report (the chart adds it always).
        sleep = pre_stop["sleep"]["seconds"] if pre_stop else 0
        stop = sleep + drain + 2 + 10 + 5
        check(grace > stop, f"terminationGracePeriodSeconds {grace} outlasts preStop {sleep} + drain {drain} + 2 + 10 + 5 = {stop} s ({label})")
    else:
        check(pre_stop is None, f"no preStop hook without egress ({label})")
    public_targets = {p["targetPort"] for p in public["spec"]["ports"]}
    public_ports = {p["port"] for p in public["spec"]["ports"]}
    check("egress" not in public_targets and ports.get("egress") not in public_targets and 3128 not in public_ports,
          f"the public Service never carries the egress port ({label})")

    checksum = pod["metadata"]["annotations"].get("checksum/config", "")
    check(re.fullmatch(r"[0-9a-f]{64}", checksum) is not None, f"the pods carry the config's checksum ({label})")

    psc, csc = spec["securityContext"], c["securityContext"]
    check(psc.get("runAsNonRoot") is True and psc.get("seccompProfile") == {"type": "RuntimeDefault"},
          f"the pod runs as non-root under RuntimeDefault seccomp ({label})")
    check(csc.get("allowPrivilegeEscalation") is False and csc.get("readOnlyRootFilesystem") is True
          and csc.get("capabilities") == {"drop": ["ALL"]},
          f"the container drops every capability, with a read-only root ({label})")
    check(not spec.get("hostNetwork") and all("hostPort" not in p for p in c["ports"]) and "sysctls" not in psc,
          f"no host network, host ports or sysctls ({label})")
    check(spec.get("automountServiceAccountToken") is False, f"no service account token ({label})")

    selector = dep["spec"]["selector"]["matchLabels"]
    labels = pod["metadata"]["labels"]
    check(all(labels.get(k) == v for k, v in selector.items()), f"the Deployment selects its own pods ({label})")
    check(public["spec"]["selector"] == selector, f"the public Service selects the edge's pods ({label})")
    targets = {p["targetPort"] for p in public["spec"]["ports"]}
    check("admin" not in targets and ports["admin"] not in targets, f"the public Service never carries the admin port ({label})")
    if admin_svc:
        check(admin_svc["spec"]["type"] == "ClusterIP"
              and [p["targetPort"] for p in admin_svc["spec"]["ports"]] == ["admin"],
              f"the admin Service is ClusterIP, to the admin port only ({label})")

    https_port = next(p["port"] for p in public["spec"]["ports"] if p["name"] == "https")
    if tls["enabled"] and "http" in ports:
        check(tls.get("redirect_port") == ports["http"], f"tls.redirect_port is the container's http port ({label})")
        check(tls.get("redirect_to_port") == https_port,
              f"the redirect sends visitors to the Service's https port, {https_port}, not the pod's ({label})")
        check(any(p["targetPort"] == "http" for p in public["spec"]["ports"]), f"the Service carries the redirect ({label})")
    else:
        check("redirect_port" not in tls and all(p["targetPort"] != "http" for p in public["spec"]["ports"]),
              f"no redirect listener and no http port on the Service ({label})")

    pdbs = kind(docs, "PodDisruptionBudget")
    replicas = dep["spec"]["replicas"]
    if replicas > 1:
        check(len(pdbs) == 1 and pdbs[0]["spec"]["maxUnavailable"] == 1
              and pdbs[0]["spec"]["selector"]["matchLabels"] == selector,
              f"a PodDisruptionBudget for the {replicas} replicas, one down at a time ({label})")
    else:
        check(not pdbs, f"no PodDisruptionBudget for one replica, which would block every node drain ({label})")

    doctor(args.edgeguard, toml_text, label)
    return cfg, dep, spec, c, ports, services


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--helm", required=True)
    ap.add_argument("--kubeconform")
    ap.add_argument("--edgeguard")
    args = ap.parse_args()

    print("defaults (ci/default.yaml)")
    rc, out, err = render(args.helm, ["ci/default.yaml"])
    check(rc == 0, f"renders: {err.strip()}")
    docs = documents(out)
    cfg, dep, spec, c, ports, services = common(docs, "defaults", args)
    vols = {v["name"]: v for v in spec["volumes"]}
    check(vols["tls"].get("secret") == {"secretName": f"{RELEASE}-tls"}, "TLS from the <release>-tls Secret, read-only")
    check(cfg["tls"]["cert_path"] == "/etc/eggrd-tls/tls.crt" and "self_signed" not in cfg["tls"], "the Secret's pair is the certificate")
    check(ports == {"https": 8443, "http": 8080, "admin": 9090}, "the pod listens on 8443, 8080 and 9090")
    check(dep["spec"]["strategy"]["rollingUpdate"] == {"maxSurge": 1, "maxUnavailable": 0}, "a roll never drops below the replica count")
    check(cfg["waf"]["mode"] == "report", "the WAF starts in report mode")
    check(not kind(docs, "NetworkPolicy") and not kind(docs, "Ingress"), "no NetworkPolicy or Ingress unless asked for")
    check("egress" not in cfg and "egress" not in ports and f"{RELEASE}-egress" not in services,
          "egress off by default: no [egress], no egress port, no egress Service")
    check(spec["terminationGracePeriodSeconds"] == 10 + 15 + 10, "without egress the grace period is the drain plus the margin, 35 s, as before")
    kubeconform(args.kubeconform, out, "defaults")

    # The same values render the same checksum; a config edit moves it.
    def checksum(sets=()):
        rc, out, _ = render(args.helm, ["ci/default.yaml"], sets)
        return kind(documents(out), "Deployment")[0]["spec"]["template"]["metadata"]["annotations"]["checksum/config"]
    # A PodDisruptionBudget given as a percentage keeps it, rather than becoming 0.
    rc, out, _ = render(args.helm, ["ci/default.yaml"], ["podDisruptionBudget.maxUnavailable=25%"])
    [pdb] = kind(documents(out), "PodDisruptionBudget")
    check(pdb["spec"]["maxUnavailable"] == "25%", "a percentage maxUnavailable stays a percentage")
    kubeconform(args.kubeconform, out, "pdb-percentage")

    first = checksum()
    check(first == checksum(), "the same values give the same checksum, so nothing rolls for nothing")
    check(first != checksum(["config=[waf]\nmode = \"block\"\n"]), "a config edit changes the checksum, so the pods roll")

    print("plain HTTP, one replica (ci/plain.yaml)")
    rc, out, err = render(args.helm, ["ci/plain.yaml"])
    check(rc == 0, f"renders: {err.strip()}")
    docs = documents(out)
    cfg, dep, spec, c, ports, services = common(docs, "plain", args)
    check(cfg["tls"] == {"enabled": False}, "TLS off, and nothing else in [tls]")
    check("tls" not in {v["name"] for v in spec["volumes"]}, "no TLS volume")
    check(cfg["server"]["allowed_hosts"] == ["app.example.com", "*.app.example.com"], "allowedHosts is server.allowed_hosts")
    check(cfg["server"]["max_connections"] == 512 and cfg["server"]["header_read_timeout"] == "20s",
          "serverExtra overrides the chart's defaults, key by key")
    kubeconform(args.kubeconform, out, "plain")

    print("EKS behind an NLB (examples/aws-nlb.yaml)")
    rc, out, err = render(args.helm, ["ci/default.yaml", "examples/aws-nlb.yaml"])
    check(rc == 0, f"renders: {err.strip()}")
    docs = documents(out)
    cfg, dep, spec, c, ports, services = common(docs, "nlb", args)
    public = services[RELEASE]
    ann = public["metadata"]["annotations"]
    check(cfg["server"]["proxy_protocol"] is True and cfg["server"]["proxy_protocol_trusted"] == ["10.0.0.0/24", "10.0.1.0/24"],
          "PROXY protocol, believed from the NLB's subnets only")
    check(cfg["server"]["trust_forwarded_for"] is False, "no X-Forwarded-For behind an L4 balancer")
    check(public["spec"]["type"] == "LoadBalancer" and public["spec"]["loadBalancerClass"] == "service.k8s.aws/nlb",
          "a LoadBalancer Service for the AWS Load Balancer Controller")
    check(ann["service.beta.kubernetes.io/aws-load-balancer-healthcheck-port"] == str(ports["admin"])
          and ann["service.beta.kubernetes.io/aws-load-balancer-healthcheck-path"] == "/__edgeguard/ready",
          "the NLB checks /ready on the admin port")
    check(spec["terminationGracePeriodSeconds"] >= 60 and cfg["server"]["drain_delay"] == "25s",
          "a 25 s drain delay, longer than endpoints take, and a grace period of at least 60 s")
    [np] = kind(docs, "NetworkPolicy")
    rules = np["spec"]["ingress"]
    admin_rule = [r for r in rules if r["ports"] == [{"port": ports["admin"], "protocol": "TCP"}]]
    check(len(admin_rule) == 1 and {"ipBlock": {"cidr": "10.0.0.0/24"}} in admin_rule[0]["from"],
          "the admin port admits the NLB's subnets, for its health checks")
    kubeconform(args.kubeconform, out, "nlb")

    print("EKS behind an ALB (examples/aws-alb.yaml)")
    rc, out, err = render(args.helm, ["ci/default.yaml", "examples/aws-alb.yaml"])
    check(rc == 0, f"renders: {err.strip()}")
    docs = documents(out)
    cfg, dep, spec, c, ports, services = common(docs, "alb", args)
    check(cfg["server"]["trust_forwarded_for"] is True and cfg["server"]["forwarded_hops"] == 1
          and cfg["server"]["trusted_forwarders"] == ["10.0.0.0/24", "10.0.1.0/24"],
          "X-Forwarded-For, one hop, believed from the ALB's subnets only")
    check(cfg["tls"]["self_signed"] is True and {v["name"]: v for v in spec["volumes"]}["tls"].get("emptyDir") is not None,
          "a self-signed certificate per pod, written to a pod volume")
    [ing] = kind(docs, "Ingress")
    backend = ing["spec"]["rules"][0]["http"]["paths"][0]["backend"]["service"]
    check(backend == {"name": RELEASE, "port": {"name": "https"}}, "the Ingress sends to the public Service's https port")
    check(ing["metadata"]["annotations"]["alb.ingress.kubernetes.io/healthcheck-port"] == str(ports["admin"]),
          "the ALB checks the admin port")
    kubeconform(args.kubeconform, out, "alb")

    print("X-Forwarded-For believed by the balancer's certificate (ci/names.yaml)")
    rc, out, err = render(args.helm, ["ci/default.yaml", "ci/names.yaml"])
    check(rc == 0, f"renders: {err.strip()}")
    docs = documents(out)
    [cm] = kind(docs, "ConfigMap")
    cfg = tomllib.loads(cm["data"]["edgeguard.toml"])
    check(cfg["server"]["trust_forwarded_for"] is True
          and cfg["server"]["trusted_forwarder_names"] == ["spiffe://prod.example/ns/ingress/*"]
          and cfg["server"]["trusted_forwarders"] == [],
          "X-Forwarded-For believed by the balancer's certificate name, from no listed address")
    check(cfg["tls"]["client_auth"] == {"mode": "optional", "ca_path": "/etc/eggrd-client-ca/ca.crt"},
          "the pod asks for the balancer's certificate and verifies it against the mounted CA")
    # Not `doctor`: the CA it would load is the cluster's Secret. The key is the edge's own
    # (tests/client_auth.rs runs it).
    kubeconform(args.kubeconform, out, "names")
    # A TOML literal string is the same mode.
    for mode in ("optional", "required"):
        rc, out, err = render(args.helm, ["ci/default.yaml", "ci/names.yaml"],
                              [f"config=[tls.client_auth]\nmode = '{mode}'\nca_path = '/c.pem'\n"])
        check(rc == 0, f"mode = '{mode}' (single-quoted) renders: {err.strip()}")
        if rc == 0:
            [cm] = kind(documents(out), "ConfigMap")
            cfg = tomllib.loads(cm["data"]["edgeguard.toml"])
            check(cfg["tls"]["client_auth"]["mode"] == mode, f"and reads as {mode}")

    print("egress mode, two replicas behind one egress Service (ci/egress.yaml)")
    rc, out, err = render(args.helm, ["ci/default.yaml", "ci/egress.yaml"])
    check(rc == 0, f"renders: {err.strip()}")
    docs = documents(out)
    cfg, dep, spec, c, ports, services = common(docs, "egress", args)
    eg = cfg["egress"]
    check(eg["enabled"] is True and eg["listen"] == f"0.0.0.0:{ports['egress']}" and ports["egress"] == 3128,
          "[egress] listens on the pod's address, on the container's egress port, 3128")
    check(eg["sources"] == ["10.42.0.0/16"] and eg["auth"] == "none", "egress.sources and egress.auth are written as given")
    check(eg["allow"] == [{"host": ".pypi.org"}, {"host": "files.pythonhosted.org"},
                          {"host": "*.github.com", "ports": [443]},
                          {"cidr": "203.0.113.0/24", "ports": [443, 8443]}],
          "egress.allow is written entry by entry, ports where given")
    check(eg["ports"] == [443, 80] and eg["public_only"] is True and eg["parent"] == ""
          and eg["max_tunnels"] == 1024 and eg["connect_timeout"] == "10s" and eg["idle_timeout"] == "2m"
          and eg["max_tunnel_life"] == "12h",
          "the rest of [egress] from the values, the defaults where not given")
    check(dep["spec"]["replicas"] == 2, "two replicas")
    egress_svc = services.get(f"{RELEASE}-egress")
    check(egress_svc is not None and egress_svc["spec"]["type"] == "ClusterIP"
          and egress_svc["spec"]["ports"] == [{"name": "egress", "port": 3128, "targetPort": "egress", "protocol": "TCP"}]
          and egress_svc["spec"]["selector"] == dep["spec"]["selector"]["matchLabels"],
          "a ClusterIP Service <release>-egress, 3128 to the egress port, over both replicas")
    sleep = c.get("lifecycle", {}).get("preStop", {}).get("sleep", {}).get("seconds")
    check(sleep == 5, f"a preStop sleep of 5 s, the kubelet's own action (the image has no shell): {sleep}")
    grace = spec["terminationGracePeriodSeconds"]
    check(grace == 5 + 10 + 15 + 2 + 10 + 5 + 10,
          f"terminationGracePeriodSeconds {grace} = preStop 5 + drain_delay 10 + drain_timeout 15 + cut 2 + flush 10 + usage report 5 + margin 10")
    kubeconform(args.kubeconform, out, "egress")
    # A longer drain for long downloads, no preStop, and auth: the grace period follows.
    rc, out, err = render(args.helm, ["ci/default.yaml", "ci/egress.yaml"],
                          ["drain.timeoutSeconds=120", "egress.preStopSeconds=0", "egress.auth=basic",
                           "egress.sources={0.0.0.0/0,::/0}"])
    check(rc == 0, f"renders with a 120 s drain, no preStop and auth basic: {err.strip()}")
    if rc == 0:
        docs = documents(out)
        [d] = kind(docs, "Deployment")
        [cc] = d["spec"]["template"]["spec"]["containers"]
        check("lifecycle" not in cc and d["spec"]["template"]["spec"]["terminationGracePeriodSeconds"] == 10 + 120 + 2 + 10 + 5 + 10,
              "egress.preStopSeconds=0: no preStop hook, and a grace period of 157 s for a 120 s drain")
        kubeconform(args.kubeconform, out, "egress-long-drain")
    # Off again, the same values otherwise: nothing of it is left.
    rc, out, _ = render(args.helm, ["ci/default.yaml", "ci/egress.yaml"], ["egress.enabled=false"])
    docs = documents(out)
    [cm] = kind(docs, "ConfigMap")
    check("egress" not in tomllib.loads(cm["data"]["edgeguard.toml"]) and f"{RELEASE}-egress" not in {s["metadata"]["name"] for s in kind(docs, "Service")},
          "egress.enabled=false with the rest of ci/egress.yaml: no [egress] and no egress Service")
    # [[egress.principal]] goes in config beside the chart's [egress].
    rc, out, err = render(args.helm, ["ci/default.yaml", "ci/egress.yaml"],
                          ["egress.auth=basic",
                           "config=[[egress.principal]]\nname = \"agent\"\nallow = [{ host = \".wikipedia.org\" }]\n"])
    check(rc == 0, f"[[egress.principal]] in config renders: {err.strip()}")
    if rc == 0:
        [cm] = kind(documents(out), "ConfigMap")
        principal = tomllib.loads(cm["data"]["edgeguard.toml"])["egress"].get("principal")
        check(principal == [{"name": "agent", "allow": [{"host": ".wikipedia.org"}]}],
              "and joins the chart's [egress] as egress.principal")
    # The same on CRLF lines, with spaces in the brackets: an array of tables, not [egress].
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "principal-crlf.yaml")
        with open(path, "w", newline="") as f:
            f.write("config: " + json.dumps("[[ egress.principal ]]\r\nname = \"agent\"\r\nallow = [{ host = \".wikipedia.org\" }]\r\n") + "\n")
        rc, out, err = render(args.helm, ["ci/default.yaml", "ci/egress.yaml", path], ["egress.auth=basic"])
    check(rc == 0, f"[[ egress.principal ]] on CRLF lines in config renders: {err.strip()}")
    if rc == 0:
        [cm] = kind(documents(out), "ConfigMap")
        principal = tomllib.loads(cm["data"]["edgeguard.toml"])["egress"].get("principal")
        check(principal == [{"name": "agent", "allow": [{"host": ".wikipedia.org"}]}],
              "and joins the chart's [egress] as egress.principal")

    def egress_render(sets=(), extra_values=()):
        rc, out, err = render(args.helm, ["ci/default.yaml", "ci/egress.yaml", *extra_values], sets)
        docs = documents(out) if rc == 0 else []
        cfg = tomllib.loads(kind(docs, "ConfigMap")[0]["data"]["edgeguard.toml"]) if docs else {}
        return rc, out, err, docs, cfg

    # Narrow enough sources with auth none, and a single address, render.
    rc, _, err, _, cfg = egress_render(["egress.sources={10.0.0.0/8,fd00::/16,10.42.0.5}"])
    check(rc == 0 and cfg["egress"]["sources"] == ["10.0.0.0/8", "fd00::/16", "10.42.0.5"],
          f"sources of /8 (IPv4), /16 (IPv6) and a bare address render with auth none: {err.strip()}")
    # A null parent is "" (no parent), not "<nil>"; an @ in a parent's path is not a credential.
    rc, _, err, _, cfg = egress_render(["egress.parent=null"])
    check(rc == 0 and cfg["egress"]["parent"] == "", f"egress.parent=null writes parent = \"\": {err.strip()}")
    rc, _, err, _, cfg = egress_render(["egress.parent=http://proxy.corp:3128/a@b"])
    check(rc == 0 and cfg["egress"]["parent"] == "http://proxy.corp:3128/a@b",
          f"an @ in the parent's path is not a credential: {err.strip()}")
    # Managed mode's last usage report: its 5 s is in the stop whatever config holds, since TOML
    # spells a [control_plane] header too many ways for the chart to tell. At drain.marginSeconds 1,
    # 48 s with no [control_plane] in config, and still 48 s with one.
    rc, _, err, docs, _ = egress_render(["drain.marginSeconds=1"])
    grace = kind(docs, "Deployment")[0]["spec"]["template"]["spec"]["terminationGracePeriodSeconds"] if rc == 0 else None
    check(grace == 5 + 10 + 15 + 2 + 10 + 5 + 1,
          f"egress, no [control_plane], marginSeconds 1: terminationGracePeriodSeconds {grace} = 48, the usage report's 5 s in ({err.strip()})")
    rc, _, err, docs, _ = egress_render(["drain.marginSeconds=1", "config=[control_plane]\nenabled = false\n"])
    grace = kind(docs, "Deployment")[0]["spec"]["template"]["spec"]["terminationGracePeriodSeconds"] if rc == 0 else None
    check(grace == 5 + 10 + 15 + 2 + 10 + 5 + 1,
          f"egress, config opens [control_plane], marginSeconds 1: terminationGracePeriodSeconds {grace} = 48, unchanged ({err.strip()})")
    rc, out, _ = render(args.helm, ["ci/default.yaml"], ["config=[control_plane]\nenabled = false\n"])
    grace = kind(documents(out), "Deployment")[0]["spec"]["template"]["spec"]["terminationGracePeriodSeconds"]
    check(grace == 10 + 15 + 10, f"without egress [control_plane] leaves the grace period as it was, 35 s: {grace}")
    # The chart's NetworkPolicy with egress on admits the egress port from egress.networkPolicyFrom.
    peer = {"namespaceSelector": {"matchLabels": {"egress-proxy": "allowed"}}}
    rc, out, err, docs, _ = egress_render(["networkPolicy.enabled=true",
                                           "egress.networkPolicyFrom[0].namespaceSelector.matchLabels.egress-proxy=allowed"])
    check(rc == 0, f"networkPolicy.enabled with egress.networkPolicyFrom renders: {err.strip()}")
    if rc == 0:
        [np] = kind(docs, "NetworkPolicy")
        rules = [r for r in np["spec"]["ingress"] if r["ports"] == [{"port": 3128, "protocol": "TCP"}]]
        check(len(rules) == 1 and rules[0].get("from") == [peer],
              "the NetworkPolicy admits the egress port, 3128, from egress.networkPolicyFrom only")
        check(sum({"port": 3128, "protocol": "TCP"} in r["ports"] for r in np["spec"]["ingress"]) == 1,
              "and no other rule carries the egress port")
        kubeconform(args.kubeconform, out, "egress-networkpolicy")
    # The workloads' policy in examples/ (a manifest, not values): egress to DNS and to the chart's
    # pods on the egress port in the pod, nothing else; and it validates.
    with open(os.path.join(CHART, "examples", "networkpolicy-egress-only-way-out.yaml")) as f:
        text = f.read()
    [wl] = documents(text)
    problems = workloads_policy_problems(wl)
    check(not problems,
          "examples/networkpolicy-egress-only-way-out.yaml: every pod's egress, exactly DNS (UDP and "
          f"TCP 53, kube-dns in kube-system) and the chart's pods in {NAMESPACE} on the egress port "
          f"in the pod {problems or ''}")
    # The comparison itself: an edited namespace, an extra peer, or a DNS protocol left out fail.
    edits = {
        "another namespace": lambda p: p["spec"]["egress"][1]["to"][0].update(
            {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "elsewhere"}}}),
        "an extra peer": lambda p: p["spec"]["egress"][1]["to"].append({"ipBlock": {"cidr": "0.0.0.0/0"}}),
        "DNS over UDP only": lambda p: p["spec"]["egress"][0]["ports"].pop(),
        "no namespaceSelector": lambda p: p["spec"]["egress"][0]["to"][0].pop("namespaceSelector"),
    }
    caught = []
    for name, edit in edits.items():
        edited = copy.deepcopy(wl)
        edit(edited)
        if workloads_policy_problems(edited):
            caught.append(name)
    check(caught == list(edits), f"and the check refuses an edited copy: {', '.join(edits)}")
    kubeconform(args.kubeconform, text, "examples/networkpolicy-egress-only-way-out.yaml")

    print("refusals")
    refusals = [
        ([], [], "upstream is required"),
        (["ci/default.yaml"], ["tls.mode=strict"], "tls.mode must be"),
        (["ci/default.yaml"], ["ports.https=443"], "the pod runs as a non-root user"),
        (["ci/default.yaml"], ["ports.http=80"], "0 (no redirect listener) or 1024-65535"),
        (["ci/default.yaml"], ["ports.admin=8443"], "must differ"),
        (["ci/default.yaml"], ["forwarding.trustForwardedFor=true"], "needs forwarding.trustedForwarders"),
        (["ci/default.yaml", "ci/names.yaml"], ["tls.mode=off"], "trustedForwarderNames needs TLS on the pod"),
        (["ci/default.yaml", "ci/names.yaml"], ["config=[waf]\nmode = \"report\"\n"], "and a [tls.client_auth] table in config"),
        (["ci/default.yaml", "ci/names.yaml"], ["config=[tls.client_auth]\nmode = \"off\"\nca_path = \"/c.pem\"\n"], "table in config with mode"),
        (["ci/default.yaml", "ci/names.yaml"], ["config=[tls.client_auth]\nca_path = \"/c.pem\"\n[waf]\nmode = \"required\"\n"], "table in config with mode"),
        (["ci/default.yaml"], ["forwarding.proxyProtocol=true"], "needs forwarding.proxyProtocolTrusted"),
        (["ci/default.yaml"], ["serverExtra.port=1"], "serverExtra.port is written by the chart"),
        (["ci/default.yaml"], ["tlsExtra.redirect_to_port=443"], "tlsExtra.redirect_to_port is written by the chart"),
        (["ci/default.yaml"], ["serverExtra.limits.a=1"], "is a table, not a value"),
        (["ci/default.yaml"], ["config=[server]\nport = 1\n"], "config must not open [server] or [tls]"),
        (["ci/default.yaml"], ["config=# a comment\nrate = \"1/min\"\n[waf]\n"], "config must start with a table header"),
        (["ci/default.yaml"], ["drain.marginSeconds=0"], "drain.marginSeconds must be at least 1"),
        (["ci/default.yaml"], ["replicaCount=0"], "replicaCount must be at least 1"),
        (["ci/default.yaml"], ["egress.enabled=true"], "egress.sources is required"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources={0.0.0.0/0}"], "is an open proxy"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources={10.0.0.0/8,::/0}"], "is an open proxy"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.port=80"], "egress.port = 80"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.port=9090"], "egress.port (9090) must differ"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.port=8080"], "egress.port (8080) must differ"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.auth=digest"], "egress.auth must be none or basic"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.parent=http://u:p@proxy.corp:3128"], "egress.parent must not carry credentials"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.preStopSeconds=-1"], "egress.preStopSeconds must not be negative"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.allow[0].port=443"], "egress.allow[0].port: an allow entry"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.allow[0].cidr=10.0.0.0/8"], "egress.allow[0] needs exactly one of host and cidr"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.allow[0]=pypi.org"], "egress.allow[0] must be a map"),
        (["ci/default.yaml"], ["config=[egress]\nenabled = true\n"], "config must not open [egress]"),
        (["ci/default.yaml", "ci/egress.yaml"], ["drain.marginSeconds=0"], "drain.marginSeconds must be at least 1"),
        # Every address however spelled, and ranges near it, with auth none.
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources={0.0.0.0/00}"], "is an open proxy"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources={::0/0}"], "is an open proxy"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources={0::/0}"], "is an open proxy"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources={0.0.0.0/1,128.0.0.0/1}"], "near an open proxy"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources={10.0.0.0/7}"], "wider than /8"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources={fd00::/15}"], "wider than /16"),
        # A prefix that is not digits only ("+0" is 0 to Rust's integer parse), with or without auth.
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources={10.42.0.1/+0}"], "must be digits only"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources={::/+0}"], "must be digits only"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources={10.0.0.0/+7}"], "must be digits only"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources={fd00::/-1}"], "must be digits only"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources={10.0.0.0/}"], "must be digits only"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.auth=basic", "egress.sources={10.0.0.0/+8}"], "must be digits only"),
        # Mistyped values fail the render, not the pod.
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources=10.42.0.0/16"], "egress.sources must be a list"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.sources={10.42.0.0/16,1}"], "egress.sources[1] must be an address"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.publicOnly=yes"], "egress.publicOnly must be true or false"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.service.port=0"], "egress.service.port = 0"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.service.port=70000"], "egress.service.port = 70000"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.connectTimeout=10"], "egress.connectTimeout must be a duration string"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.idleTimeout=300"], "egress.idleTimeout must be a duration string"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.maxTunnelLife=43200"], "egress.maxTunnelLife must be a duration string"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.parent=8080"], "egress.parent must be a URL string"),
        # Credentials in the authority, with a scheme or without one.
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.parent=https://user@proxy.corp:3128/x"], "egress.parent must not carry credentials"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.parent=u:p@proxy.corp:3128"], "egress.parent must not carry credentials"),
        # The chart's NetworkPolicy would admit no one to the proxy.
        (["ci/default.yaml", "ci/egress.yaml"], ["networkPolicy.enabled=true"], "needs egress.networkPolicyFrom"),
        (["ci/default.yaml", "ci/egress.yaml"], ["egress.networkPolicyFrom=x"], "egress.networkPolicyFrom must be a list"),
    ]
    with tempfile.TemporaryDirectory() as d:
        # Spaces around every address: --set cannot carry them, a values file can.
        spaced = os.path.join(d, "spaced.yaml")
        with open(spaced, "w") as f:
            f.write('egress: { sources: ["10.42.0.0/16", " 0.0.0.0/0 "] }\n')
        refusals.append((["ci/default.yaml", "ci/egress.yaml", spaced], [], "is an open proxy"))
        # [egress] however spelled: on CRLF lines, quoted, spaced. Each would define the table a
        # second time beside the chart's, which fails the TOML at load. --set cannot carry a CR.
        for name, config in [
            ("egress-crlf", "[egress]\r\nenabled = true\r\n"),
            ("egress-crlf-later", "[waf]\r\nmode = \"report\"\r\n[egress]\r\nenabled = true\r\n"),
            ("egress-double-quoted", "[\"egress\"]\nenabled = true\n"),
            ("egress-single-quoted", "['egress']\nenabled = true\n"),
            ("egress-spaced", "[ egress ]\nenabled = true\n"),
            ("egress-quoted-spaced", "[ \"egress\" ]  # the proxy\nenabled = true\n"),
        ]:
            path = os.path.join(d, f"{name}.yaml")
            with open(path, "w", newline="") as f:
                f.write("config: " + json.dumps(config) + "\n")
            refusals.append((["ci/default.yaml", path], [], "config must not open [egress]"))
        for values, sets, message in refusals:
            rc, _, err = render(args.helm, values, sets)
            what = " ".join(repr(s) for s in sets) or ("no upstream" if not values else os.path.basename(values[-1]))
            check(rc != 0 and message in err, f"refuses {what}: {message!r}")
    # The preStop sleep action is Kubernetes 1.30's; an older cluster would drop or refuse it.
    rc, _, err = render(args.helm, ["ci/default.yaml", "ci/egress.yaml"], extra=["--kube-version", "1.29.0"])
    check(rc != 0 and "Kubernetes 1.30 or later" in err, "refuses egress with a preStop sleep on Kubernetes 1.29")
    rc, _, err = render(args.helm, ["ci/default.yaml", "ci/egress.yaml"], ["egress.preStopSeconds=0"], extra=["--kube-version", "1.29.0"])
    check(rc == 0, f"and renders there with egress.preStopSeconds=0: {err.strip()}")

    if FAILURES:
        print(f"\n{len(FAILURES)} check(s) failed")
        sys.exit(1)
    print("\nevery check passed")


if __name__ == "__main__":
    main()
