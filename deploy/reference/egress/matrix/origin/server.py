"""A test origin: HTTPS on 443 and HTTP on 80, serving /fixtures/www.

`/` (an HTML page) and `/hello.txt` say which origin answered (ORIGIN_NAME), so a client's output
shows it reached the listed one. Everything else is the fixtures (setup/): a dumb-HTTP git
repository, a pip simple index, an npm registry and a GOPROXY. Every request is logged on stdout.
"""
import http.server
import os
import socket
import ssl
import sys
import threading

NAME = os.environ.get("ORIGIN_NAME", "origin")
WWW = "/fixtures/www"
PKI = "/fixtures/pki"
# The address to listen on: "::" for the IPv6 origin (compose.ipv6.yaml).
BIND = os.environ.get("BIND", "0.0.0.0")
# A connection that sends nothing for this long (no TLS handshake, no request) is closed.
IDLE = 10


class Handler(http.server.SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "eggrd-matrix-origin"
    sys_version = ""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=WWW, **kwargs)

    def _own(self):
        """Answers `/` and `/hello.txt` (no body to a HEAD); False for any other path."""
        path = self.path.split("?", 1)[0]
        if path == "/":
            body = (
                f"<!DOCTYPE html><html><head><title>eggrd-matrix {NAME}</title></head>"
                f"<body><p>eggrd-matrix {NAME}: reached through the proxy</p></body></html>\n"
            )
            ctype = "text/html; charset=utf-8"
        elif path == "/hello.txt":
            body, ctype = f"eggrd-matrix {NAME}\n", "text/plain; charset=utf-8"
        else:
            return False
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        return True

    def do_GET(self):
        if not self._own():
            super().do_GET()

    # The fixtures' HEAD is the library's: headers only, so a kept-alive connection's next
    # answer is not read out of a body the client never asked for.
    def do_HEAD(self):
        if not self._own():
            super().do_HEAD()

    def guess_type(self, path):
        # An npm packument has no extension; npm wants JSON.
        if "/npm/" in path and "." not in os.path.basename(path):
            return "application/json"
        return super().guess_type(path)

    def log_message(self, fmt, *args):
        sys.stdout.write(f"{NAME} {self.address_string()} {fmt % args}\n")
        sys.stdout.flush()


class Server(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6 if ":" in BIND else socket.AF_INET


class TLSServer(Server):
    """TLS on each accepted connection, its handshake in the connection's own thread.

    Wrapping the listening socket instead would handshake inside `accept()`, on the one thread
    that accepts: a peer that connects and says nothing (Chromium preconnects) would hold up every
    other client until it went away.
    """

    def __init__(self, addr, handler, ctx):
        self.ctx = ctx
        super().__init__(addr, handler)

    def get_request(self):
        sock, addr = self.socket.accept()
        sock.settimeout(IDLE)
        return self.ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def finish_request(self, request, client_address):
        # In the connection's thread (ThreadingMixIn.process_request_thread), which closes the
        # socket afterwards either way.
        try:
            request.do_handshake()
        except (OSError, ssl.SSLError) as e:
            sys.stdout.write(f"{NAME} {client_address[0]} TLS handshake failed: {e}\n")
            sys.stdout.flush()
            return
        super().finish_request(request, client_address)


def serve(port, tls):
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f"{PKI}/origin.pem", f"{PKI}/origin.key")
        srv = TLSServer((BIND, port), Handler, ctx)
    else:
        srv = Server((BIND, port), Handler)
    srv.serve_forever()


threading.Thread(target=serve, args=(80, False), daemon=True).start()
print(f"{NAME}: serving {WWW} on :443 (TLS) and :80", flush=True)
serve(443, True)
