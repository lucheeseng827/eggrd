"""Python requests through the proxy: `fetch_requests.py <url>`.

requests takes the proxy from https_proxy/HTTPS_PROXY (and http_proxy, no_proxy) in the
environment, through urllib's getproxies(), and the CA from REQUESTS_CA_BUNDLE.
"""
import sys

import requests

try:
    r = requests.get(sys.argv[1], timeout=20)
    print(r.status_code, r.text.strip())
    sys.exit(0 if r.status_code == 200 else 1)
except requests.RequestException as e:
    print(type(e).__name__, e)
    sys.exit(1)
