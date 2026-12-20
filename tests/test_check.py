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

# --- Gen265: main(), real TLS cert paths, IncompleteRead, normalize edges ---
import os, ssl, subprocess, tempfile, urllib.request, http.client
import check as checkmod
from check import main

assert normalize(b"a\xffb   c\n d", []) == "a\ufffdb c d"
srv2 = HTTPServer(("127.0.0.1", 0), H); port2 = srv2.server_address[1]
threading.Thread(target=srv2.serve_forever, daemon=True).start()
base2 = f"http://127.0.0.1:{port2}"
PAGE["body"] = b"<h1>Hello</h1>"
# baseline hash is case/whitespace-insensitive; expected 404 passes
h = check(base2 + "/")["hash"]
assert not check(base2 + "/", baseline_hash="  " + h.upper())["changed"]
assert not check(base2 + "/missing", 404)["problems"]

with tempfile.TemporaryDirectory() as td:
    out, summ = os.path.join(td, "out"), os.path.join(td, "summ")
    os.environ["GITHUB_OUTPUT"], os.environ["GITHUB_STEP_SUMMARY"] = out, summ
    sys.argv = ["check.py", "--url", base2 + "/", "--expected-text", "Hello"]
    assert main() == 0
    assert f"hash={h}" in open(out).read() and "changed=false" in open(out).read()
    assert "### SiteWatch" in open(summ).read()
    sys.argv = ["check.py", "--url", base2 + "/missing"]
    assert main() == 1  # problems -> 1
    sys.argv = ["check.py", "--url", "http://127.0.0.1:1/"]
    assert main() == 1  # request failure -> 1, no traceback
    del os.environ["GITHUB_OUTPUT"], os.environ["GITHUB_STEP_SUMMARY"]
    sys.argv = ["check.py", "--url", base2 + "/"]
    assert main() == 0  # no GITHUB_* env: stdout only

# IncompleteRead: partial body is used; empty partial re-raises
class FakeResp:
    status = 200
    def __init__(self, partial): self.partial = partial
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def geturl(self): return base2 + "/"
    def read(self, n): raise http.client.IncompleteRead(self.partial)
real_urlopen = urllib.request.urlopen
try:
    urllib.request.urlopen = lambda req, timeout=0: FakeResp(b"<h1>Hello</h1>")
    assert not check(base2 + "/", 200, "Hello")["problems"]
    urllib.request.urlopen = lambda req, timeout=0: FakeResp(b"")
    try:
        check(base2 + "/"); raise AssertionError("should re-raise")
    except http.client.IncompleteRead:
        pass
finally:
    urllib.request.urlopen = real_urlopen
srv2.shutdown()

# Real TLS: self-signed cert -> unverified fallback reports days;
# with SSL_CERT_FILE trusting it, verified path (fallback disabled) works.
with tempfile.TemporaryDirectory() as td:
    key, cert = os.path.join(td, "k.pem"), os.path.join(td, "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", key, "-out", cert, "-days", "365", "-nodes",
                    "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1"],
                   capture_output=True, check=True)
    tls_srv = HTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    tls_srv.socket = ctx.wrap_socket(tls_srv.socket, server_side=True)
    threading.Thread(target=tls_srv.serve_forever, daemon=True).start()
    tls_url = f"https://127.0.0.1:{tls_srv.server_address[1]}/"
    assert 363 <= cert_days_remaining(tls_url, timeout=5) <= 365
    os.environ["SSL_CERT_FILE"] = cert
    real_unverified = ssl._create_unverified_context
    ssl._create_unverified_context = lambda: (_ for _ in ()).throw(
        AssertionError("fallback must not run when cert verifies"))
    try:
        assert 363 <= cert_days_remaining(tls_url, timeout=5) <= 365
    finally:
        ssl._create_unverified_context = real_unverified
        del os.environ["SSL_CERT_FILE"]
    tls_srv.shutdown()
print("ALL PASS gen265 (main+TLS+IncompleteRead edges)")

# --- Gen422: HTTPError with truncated/unreadable body keeps the status ---
import io, urllib.error
class _BadFP(io.BytesIO):
    def __init__(self, exc): super().__init__(); self.exc = exc
    def read(self, n=-1): raise self.exc
_real_urlopen = urllib.request.urlopen
try:
    urllib.request.urlopen = lambda req, timeout=0: (_ for _ in ()).throw(
        urllib.error.HTTPError(req.full_url, 500, "ISE", {},
                               _BadFP(http.client.IncompleteRead(b"<h1>err"))))
    r = check("http://x.test/", 200, "err")
    assert r["status"] == 500 and any("status 500" in x for x in r["problems"]), r
    assert not any("expected text" in x for x in r["problems"]), r  # partial body used
    urllib.request.urlopen = lambda req, timeout=0: (_ for _ in ()).throw(
        urllib.error.HTTPError("http://x.test/final", 404, "NF", {},
                               _BadFP(ConnectionResetError("reset"))))
    r = check("http://x.test/")
    assert r["status"] == 404 and r["final_url"] == "http://x.test/final", r
    assert any("status 404" in x for x in r["problems"]), r
finally:
    urllib.request.urlopen = _real_urlopen
print("ALL PASS gen422 (HTTPError truncated body keeps status)")

# --- Gen423: cert lookup failure keeps status/hash; cert checked on final URL ---
srv3 = HTTPServer(("127.0.0.1", 0), H); port3 = srv3.server_address[1]
threading.Thread(target=srv3.serve_forever, daemon=True).start()
base3 = f"http://127.0.0.1:{port3}"
PAGE["body"] = b"<h1>Hello</h1>"
plain_hash = check(base3 + "/")["hash"]
def _boom(u, t): raise OSError("connect\nrefused")
r = check(base3 + "/", 200, "Hello", min_cert_days=14, cert_days_fn=_boom)
assert r["status"] == 200 and r["hash"] == plain_hash and not r["changed"], r
assert r["cert_days"] is None and r["cert_error"] == "OSError: connect refused", r
assert any("certificate check failed" in x for x in r["problems"]), r
assert not any("expires in" in x or "not https" in x for x in r["problems"]), r
# empty-message exception still named; min_cert_days=0 never calls lookup
r = check(base3 + "/", min_cert_days=14, cert_days_fn=lambda u, t: (_ for _ in ()).throw(TimeoutError()))
assert r["cert_error"] == "TimeoutError" and r["hash"] == plain_hash, r
assert check(base3 + "/", min_cert_days=0, cert_days_fn=_boom)["cert_error"] == ""
# final (post-redirect) URL is the cert target, incl. http->https upgrade
class RedirResp(FakeResp):
    def __init__(self, final): self.final = final
    def geturl(self): return self.final
    def read(self, n): return b"<h1>Hello</h1>"
seen = []
_real_urlopen = urllib.request.urlopen
try:
    urllib.request.urlopen = lambda req, timeout=0: RedirResp("https://final.test/pricing")
    r = check("http://orig.test/", 200, "Hello", min_cert_days=14,
              cert_days_fn=lambda u, t: seen.append(u) or 90)
    assert seen == ["https://final.test/pricing"] and r["cert_days"] == 90 and not r["problems"], r
    # https->http downgrade: real lookup returns None for final http URL
    urllib.request.urlopen = lambda req, timeout=0: RedirResp("http://final.test/")
    r = check("https://orig.test/", 200, "Hello", min_cert_days=14)
    assert any("final URL is not https" in x for x in r["problems"]), r
finally:
    urllib.request.urlopen = _real_urlopen
# main(): cert failure -> exit 1 but GITHUB_OUTPUT/summary keep status+hash
_real_cert = checkmod.cert_days_remaining
try:
    checkmod.cert_days_remaining = _boom
    with tempfile.TemporaryDirectory() as td:
        out, summ = os.path.join(td, "out"), os.path.join(td, "summ")
        os.environ["GITHUB_OUTPUT"], os.environ["GITHUB_STEP_SUMMARY"] = out, summ
        sys.argv = ["check.py", "--url", base3 + "/", "--min-cert-days", "14"]
        assert main() == 1
        o, s = open(out).read(), open(summ).read()
        assert "status=200" in o and f"hash={plain_hash}" in o, o
        assert "cert-days-remaining=\n" in o and "cert-error=OSError: connect refused" in o, o
        assert "TLS certificate check failed: OSError: connect refused" in s and plain_hash in s, s
        del os.environ["GITHUB_OUTPUT"], os.environ["GITHUB_STEP_SUMMARY"]
finally:
    checkmod.cert_days_remaining = _real_cert
srv3.shutdown()
print("ALL PASS gen423 (cert guard + final-host cert check)")

# --- Gen424: Content-Encoding ignored-identity + charset handling ---
import gzip, zlib
from check import decode_content, decode_text, MAX_BODY
PAGE_BYTES = b"<h1>Hello</h1>"
class EncResp(FakeResp):
    def __init__(self, body, headers, status=200):
        self.body, self.headers, self.status = body, headers, status
    def read(self, n): return self.body[:n]
def fake_check(body, headers, status=200, **kw):
    seen = {}
    def opener(req, timeout=0):
        seen["ae"] = req.get_header("Accept-encoding")
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, "E", headers, io.BytesIO(body))
        return EncResp(body, headers, status)
    _r = urllib.request.urlopen
    try:
        urllib.request.urlopen = opener
        return check("http://x.test/", **kw), seen
    finally:
        urllib.request.urlopen = _r
r_plain, seen = fake_check(PAGE_BYTES, {"Content-Type": "text/html; charset=utf-8"}, expected_text="Hello")
assert seen["ae"] == "identity" and not r_plain["problems"], (seen, r_plain)
# server gzips anyway: text found, hash identical to plain (stable baseline)
r, _ = fake_check(gzip.compress(PAGE_BYTES), {"Content-Encoding": "gzip"},
                  expected_text="Hello", baseline_hash=r_plain["hash"])
assert not r["problems"] and not r["changed"] and r["hash"] == r_plain["hash"], r
# deflate, zlib-wrapped and raw; multi-member gzip; stacked encodings
for payload in (zlib.compress(PAGE_BYTES),
                (lambda c: c.compress(PAGE_BYTES) + c.flush())(
                    zlib.compressobj(wbits=-zlib.MAX_WBITS))):
    r, _ = fake_check(payload, {"Content-Encoding": "deflate"}, expected_text="Hello")
    assert not r["problems"] and r["hash"] == r_plain["hash"], r
body, err = decode_content(gzip.compress(b"ab") + gzip.compress(b"cd"), {"Content-Encoding": "gzip"})
assert (body, err) == (b"abcd", ""), (body, err)
body, err = decode_content(gzip.compress(zlib.compress(PAGE_BYTES)),
                           {"Content-Encoding": "deflate, gzip"})
assert (body, err) == (PAGE_BYTES, ""), (body, err)
# zip bomb: decompression capped at MAX_BODY, no error, bounded output
body, err = decode_content(gzip.compress(b"A" * (MAX_BODY * 3)), {"Content-Encoding": "gzip"})
assert len(body) == MAX_BODY and err == "", (len(body), err)
# corrupt gzip + unsupported br: status kept, one clear problem, no text/hash noise
for payload, enc, needle in ((b"not gzip at all", "gzip", "could not decode gzip"),
                             (gzip.compress(PAGE_BYTES)[:12], "gzip", "could not decode gzip"),
                             (b"\x1b\x03br-bytes", "br", "unsupported Content-Encoding: br")):
    r, _ = fake_check(payload, {"Content-Encoding": enc}, expected_text="Hello",
                      baseline_hash=r_plain["hash"])
    assert r["status"] == 200 and not r["changed"], r
    assert any(needle in x for x in r["problems"]), r
    assert not any("expected text" in x or "content changed" in x for x in r["problems"]), r
# gzipped error page: expected text read from decoded body, only status problem
r, _ = fake_check(gzip.compress(b"<h1>err</h1>"), {"Content-Encoding": "gzip"},
                  status=500, expected_text="err")
assert r["status"] == 500 and len(r["problems"]) == 1 and "status 500" in r["problems"][0], r
# charset: ISO-8859-1 page matches non-ASCII text and hashes like its UTF-8 twin
latin = "<h1>café</h1>".encode("iso-8859-1")
r, _ = fake_check(latin, {"Content-Type": "text/html; charset=ISO-8859-1"}, expected_text="café")
r_utf8, _ = fake_check("<h1>café</h1>".encode(), {"Content-Type": "text/html; charset=utf-8"},
                       expected_text="café")
assert not r["problems"] and r["hash"] == r_utf8["hash"], (r, r_utf8)
# invalid/unknown charset falls back to UTF-8; BOM stripped, hash unchanged
assert decode_text("café".encode(), {"Content-Type": "text/html; charset=no-such-codec"}) == "café"
r, _ = fake_check(b"\xef\xbb\xbf" + PAGE_BYTES, {"Content-Type": "text/html; charset=utf-8"},
                  expected_text="Hello", baseline_hash=r_plain["hash"])
assert not r["problems"] and r["hash"] == r_plain["hash"], r
print("ALL PASS gen424 (gzip/deflate capped decode, unsupported/corrupt, charset)")
