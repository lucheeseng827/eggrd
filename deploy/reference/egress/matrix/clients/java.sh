#!/bin/sh
# Java 21 HttpClient: HttpClient.Builder.proxy(ProxySelector.of(edge:3128)), and the system
# properties -Dhttps.proxyHost/-Dhttps.proxyPort read by ProxySelector.getDefault(). The JDK
# does not read HTTPS_PROXY. The CA goes into a PKCS#12 trust store (keytool), named by
# -Djavax.net.ssl.trustStore. Fetch.java is compiled once, so the JVM's start is all a case pays
# before its request (Fetch times the request itself).
. /clients/lib.sh
store=/tmp/trust.p12
keytool -importcert -noprompt -alias eggrd-matrix -file /fixtures/pki/ca.pem \
  -keystore "$store" -storetype PKCS12 -storepass changeit >/dev/null
javac -d /tmp/classes /clients/Fetch.java
run() { # Fetch's arguments, after the JVM's
  java -XX:-UsePerfData -XX:TieredStopAtLevel=1 -Djavax.net.ssl.trustStore="$store" \
    -Djavax.net.ssl.trustStorePassword=changeit -cp /tmp/classes "$@"
}
# The pass's eggrd as a host and a port.
host="${PROXY#http://}"
port="${host##*:}"
host="${host%:*}"
attempt "HttpClient.Builder.proxy, listed" ok '^200 eggrd-matrix listed' \
  run Fetch https://listed.example/hello.txt builder "$host" "$port"
attempt "-Dhttps.proxyHost, listed" ok '^200 eggrd-matrix listed' \
  run -Dhttps.proxyHost="$host" -Dhttps.proxyPort="$port" Fetch https://listed.example/hello.txt default
attempt "HttpClient.Builder.proxy, unlisted" refused '403' \
  run Fetch https://unlisted.example/hello.txt builder "$host" "$port"
