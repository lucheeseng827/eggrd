#!/bin/sh
# A throwaway CA and the origins' certificate, made fresh on every run (TEST ONLY: the key is
# world-readable so the origin can read it whatever user it runs as; nothing here is committed).
#   /fixtures/pki/ca.pem                    "eggrd matrix test CA": what each client is told to trust
#   /fixtures/pki/origin.pem, origin.key    listed.example and unlisted.example (serverAuth)
set -eu
mkdir -p /fixtures/pki
cd /fixtures/pki
rm -f ./*
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 \
  -subj "/CN=eggrd matrix test CA" -keyout ca.key -out ca.pem \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=listed.example" \
  -keyout origin.key -out origin.csr 2>/dev/null
cat > origin.ext <<'EOF'
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:listed.example, DNS:unlisted.example
EOF
openssl x509 -req -in origin.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 7 \
  -extfile origin.ext -out origin.pem 2>/dev/null
rm -f origin.csr origin.ext ca.srl ca.key
chmod 0644 ./*
openssl x509 -in origin.pem -noout -subject -ext subjectAltName | tr '\n' ' '
echo
