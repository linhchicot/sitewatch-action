import sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, __file__.rsplit("/tests/",1)[0])
from check import check, normalize
import hashlib

PAGE = {"body": b"<h1>Hello</h1> updated 2026-12-19T19:00"}
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        code = 404 if self.path == "/missing" else 200
        self.send_response(code); self.end_headers(); self.wfile.write(PAGE["body"])
    def log_message(self, *a): pass

srv = HTTPServer(("127.0.0.1", 0), H); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{port}"

r = check(base + "/", 200, "Hello")
assert r["status"] == 200 and not r["problems"], r
r2 = check(base + "/", 200, "Hello", baseline_hash=r["hash"])
assert not r2["changed"] and not r2["problems"], r2
PAGE["body"] = b"<h1>Hello</h1> updated 2026-12-19T20:00"
r3 = check(base + "/", 200, "Hello", baseline_hash=r["hash"])
assert r3["changed"] and r3["problems"], r3
# ignore-pattern strips the timestamp -> hash back to a stable value across times
h1 = check(base + "/", ignore_patterns=[r"updated \S+"])["hash"]
PAGE["body"] = b"<h1>Hello</h1> updated 2027-01-01T00:00"
h2 = check(base + "/", ignore_patterns=[r"updated \S+"])["hash"]
assert h1 == h2, (h1, h2)
r4 = check(base + "/missing", 200)
assert r4["status"] == 404 and r4["problems"], r4
r5 = check(base + "/", 200, "Nope")
assert r5["problems"], r5
# SSL expiry threshold logic (injected cert lookup, no network)
r6 = check(base + "/", min_cert_days=14, cert_days_fn=lambda u, t: 30)
assert r6["cert_days"] == 30 and not r6["problems"], r6
r7 = check(base + "/", min_cert_days=14, cert_days_fn=lambda u, t: 3)
assert r7["cert_days"] == 3 and any("certificate" in x for x in r7["problems"]), r7
r8 = check(base + "/", min_cert_days=14, cert_days_fn=lambda u, t: None)
assert any("not https" in x for x in r8["problems"]), r8
from check import cert_days_remaining
assert cert_days_remaining("http://127.0.0.1/") is None
srv.shutdown()
print("ALL PASS (10 checks)")
