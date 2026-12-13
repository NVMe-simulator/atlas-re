"""Loopback transport for the cold-start Docker loader bridge."""

import hmac
import json
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from ..common import write_json
from ..mcp_bridge import Bridge


def serve(pointer):
    bridge = Bridge(pointer, False, loader=True)
    token = secrets.token_hex(32)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            if not hmac.compare_digest(
                self.headers.get("Authorization", ""), "Bearer " + token
            ):
                self.send_error(403)
                return
            try:
                size = int(self.headers.get("Content-Length", 0))
                if not 0 < size <= 65536:
                    raise ValueError("invalid request length")
                request = json.loads(self.rfile.read(size))
                value = {"result": bridge.call(request["method"], request["params"])}
            except (ValueError, KeyError, TypeError, OSError, RuntimeError) as exc:
                value = {"error": str(exc)}
            payload = json.dumps(value).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        endpoint = Path(pointer).absolute().parent / "loader-session.json"
        import os

        os.umask(0o077)
        write_json(
            endpoint, dict(url=f"http://127.0.0.1:{server.server_port}", token=token)
        )
        server.serve_forever()
