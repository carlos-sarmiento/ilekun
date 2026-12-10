"""Stands in for the reverse proxy, auth gateway and identity provider in browser tests.

Forwards every request to Ilekun with the auth gateway's verified human headers
for a fixed operator in the admins group, dropping any managed identity or
credential header the browser sent, as the reverse proxy does.
Usage: python3 proxy.py <listen-port> <upstream-port> <issuer> <display-name>
"""
import http.client
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote

LISTEN, UPSTREAM, ISSUER, NAME = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
HOP = {"connection", "keep-alive", "transfer-encoding", "upgrade", "proxy-connection", "te", "trailer"}
# Headers the reverse proxy forwards from the auth gateway.
MANAGED = re.compile(
    r"(?i)^(X[-_.]Auth[-_.].*|X[-_.]Authenticated[-_.]User|X[-_.]Forwarded[-_.](User|Displayname|Tls[-_.]Client[-_.]Cert.*)|Agent[-_.]Session|Authorization|Cookie)$"
)
IDENTITY = {
    "X-Auth-Kind": "human",
    "X-Auth-Issuer": ISSUER,
    "X-Auth-Subject": "5d0b8e1c-2f3a-4b6c-8d9e-0a1b2c3d4e5f",
    "X-Auth-Session": "YnJvd3Nlci10ZXN0LXNlc3Npb24",
    "X-Auth-Groups": "admins",
    "X-Auth-Name": quote(NAME, safe=""),
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _forward(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP and not MANAGED.match(k)}
        headers.update(IDENTITY)
        conn = http.client.HTTPConnection("127.0.0.1", UPSTREAM, timeout=60)
        conn.request(self.command, self.path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        self.send_response(resp.status, resp.reason)
        for k, v in resp.getheaders():
            if k.lower() not in HOP and k.lower() != "content-length":
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        conn.close()

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = _forward

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("127.0.0.1", LISTEN), Handler).serve_forever()
