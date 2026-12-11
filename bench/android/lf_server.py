#!/usr/bin/env python3
"""Local feed server for the test app's "http" scenario (bench/android/probe).

    python lf_server.py --status 200    # good runs
    python lf_server.py --status 503    # bad runs: every request fails

Any path with `flaky=1` is answered 503 whatever --status says (the
"flow" mode's retry-storm scenario, bench/android/lf_dual.ps1).

Listens on 127.0.0.1:18080 only; the phone reaches it through
`adb reverse tcp:18080 tcp:18080`. Serves made-up data.
"""

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--status", type=int, default=200)
    ap.add_argument("--port", type=int, default=18080)
    a = ap.parse_args()

    class Feed(BaseHTTPRequestHandler):
        def do_GET(self):
            if "flaky=1" in self.path:
                code = 503
                body = json.dumps({"error": "busy", "retry_after": 1}).encode()
            elif a.status >= 500:
                code = a.status
                body = json.dumps({"error": "upstream timeout", "retry_after": 30}).encode()
            else:
                items = [{"id": i, "title": f"item {i}"} for i in range(20)]
                code = a.status
                body = json.dumps({"items": items}).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    ThreadingHTTPServer(("127.0.0.1", a.port), Feed).serve_forever()


if __name__ == "__main__":
    main()
