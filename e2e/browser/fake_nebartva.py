"""Stands in for Nebartva's GET /v1/agents in browser tests.

Ilekun reads its agents from Nebartva and keeps no list of its own. The
browser tests reach no real Nebartva, so this serves the agent registry over
HTTPS with a throwaway certificate whose CA Ilekun trusts via
nebartva.ca_file. Every other path answers 503, as an unreachable authority
would. Usage: python3 fake_nebartva.py <port> <cert.pem> <key.pem> <token>
"""
import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT, CERT, KEY, TOKEN = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
AGENTS = [
    {"id": "hazel", "enabled": True},
    {"id": "kappa", "enabled": True},
    {"id": "agent-b", "enabled": True},
]


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/v1/agents":
            return self._send(503, {"error": "authority_unavailable"})
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            return self._send(401, {"error": "service_token_invalid"})
        return self._send(200, {"agents": AGENTS})

    def do_POST(self):
        self._send(503, {"error": "authority_unavailable"})

    def log_message(self, *args):
        pass


server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(CERT, KEY)
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
