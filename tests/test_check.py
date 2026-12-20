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

# IncompleteRead: partial body kept as evidence but fails distinctly (gen427)
class FakeResp:
    status = 200
    def __init__(self, partial): self.partial = partial
    def __enter__(self): return self
    def __exit__(self, *a): pass
    def geturl(self): return base2 + "/"
    def read(self, n): raise http.client.IncompleteRead(self.partial)
real_open = checkmod._open
try:
    checkmod._open = lambda req, timeout=0: FakeResp(b"<h1>Hello</h1>")
    r = check(base2 + "/", 200, "Hello")
    assert r["status"] == 200 and "truncated" in r["fetch_error"], r
    assert r["problems"] == [r["fetch_error"]] and r["hash"], r
    checkmod._open = lambda req, timeout=0: FakeResp(b"")
    r = check(base2 + "/")
    assert r["status"] == 200 and "truncated" in r["fetch_error"], r
finally:
    checkmod._open = real_open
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
_real_open = checkmod._open
try:
    checkmod._open = lambda req, timeout=0: (_ for _ in ()).throw(
        urllib.error.HTTPError(req.full_url, 500, "ISE", {},
                               _BadFP(http.client.IncompleteRead(b"<h1>err"))))
    r = check("http://x.test/", 200, "err")
    assert r["status"] == 500 and any("status 500" in x for x in r["problems"]), r
    assert not any("expected text" in x for x in r["problems"]), r  # partial body used
    checkmod._open = lambda req, timeout=0: (_ for _ in ()).throw(
        urllib.error.HTTPError("http://x.test/final", 404, "NF", {},
                               _BadFP(ConnectionResetError("reset"))))
    r = check("http://x.test/")
    assert r["status"] == 404 and r["final_url"] == "http://x.test/final", r
    assert any("status 404" in x for x in r["problems"]), r
finally:
    checkmod._open = _real_open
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
    def __init__(self, final): self.final = final; self.done = False
    def geturl(self): return self.final
    def read(self, n):
        if self.done: return b""
        self.done = True; return b"<h1>Hello</h1>"
seen = []
_real_open = checkmod._open
try:
    checkmod._open = lambda req, timeout=0: RedirResp("https://final.test/pricing")
    r = check("http://orig.test/", 200, "Hello", min_cert_days=14,
              cert_days_fn=lambda u, t: seen.append(u) or 90)
    assert seen == ["https://final.test/pricing"] and r["cert_days"] == 90 and not r["problems"], r
    # https->http downgrade: real lookup returns None for final http URL
    checkmod._open = lambda req, timeout=0: RedirResp("http://final.test/")
    r = check("https://orig.test/", 200, "Hello", min_cert_days=14)
    assert any("final URL is not https" in x for x in r["problems"]), r
finally:
    checkmod._open = _real_open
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
        self.body, self.headers, self.status, self.off = body, headers, status, 0
    def read(self, n):
        chunk = self.body[self.off:self.off + n]; self.off += len(chunk); return chunk
def fake_check(body, headers, status=200, **kw):
    seen = {}
    def opener(req, timeout=0):
        seen["ae"] = req.get_header("Accept-encoding")
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, "E", headers, io.BytesIO(body))
        return EncResp(body, headers, status)
    _r = checkmod._open
    try:
        checkmod._open = opener
        return check("http://x.test/", **kw), seen
    finally:
        checkmod._open = _r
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
# zip bomb: decompression bounded at MAX_BODY and over-cap signalled (gen427)
body, err = decode_content(gzip.compress(b"A" * (MAX_BODY * 3)), {"Content-Encoding": "gzip"})
assert len(body) == MAX_BODY and "exceeds" in err, (len(body), err)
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

# --- Gen425: redirect loops / non-http(s) Location fail distinctly ---
class RH(BaseHTTPRequestHandler):
    def do_GET(self):
        routes = {"/loop": (302, "/loop"), "/a": (302, "/b"), "/b": (302, "/a"),
                  "/ftp": (302, "ftp://127.0.0.1:9/x"), "/file": (301, "file:///etc/passwd"),
                  "/js": (308, "javascript:alert(1)"), "/data": (303, "data:text/html,hi"),
                  "/rel": (302, "/ok"), "/abs": (307, None), "/plain302": (302, None)}
        if self.path.startswith("/hop"):
            n = int(self.path[4:] or 0)
            self.send_response(302); self.send_header("Location", f"/hop{n+1}")
            self.end_headers(); self.wfile.write(b"redir-body"); return
        if self.path == "/ok":
            self.send_response(200); self.end_headers(); self.wfile.write(b"<h1>Hello</h1>"); return
        code, loc = routes[self.path]
        if self.path == "/abs": loc = f"http://127.0.0.1:{self.server.server_address[1]}/ok"
        self.send_response(code)
        if loc: self.send_header("Location", loc)
        self.end_headers(); self.wfile.write(b"redir-body")
    def log_message(self, *a): pass
srv4 = HTTPServer(("127.0.0.1", 0), RH); port4 = srv4.server_address[1]
threading.Thread(target=srv4.serve_forever, daemon=True).start()
base4 = f"http://127.0.0.1:{port4}"
stub_hash = hashlib.sha256(b"redir-body").hexdigest()
# normal relative/absolute http redirects still pass, no redirect_error
for p in ("/rel", "/abs"):
    r = check(base4 + p, 200, "Hello")
    assert r["status"] == 200 and r["final_url"] == base4 + "/ok" and r["redirect_error"] == "" and not r["problems"], r
# plain 302 without Location is not a redirect failure: expected 302 passes
r = check(base4 + "/plain302", 302)
assert r["redirect_error"] == "" and not r["problems"], r
# self-loop, two-cycle, endless distinct chain: distinct failure even when
# 302 was expected; status/hash/final kept, no text/baseline noise
for p in ("/loop", "/a", "/hop0"):
    r = check(base4 + p, 302, "Hello", baseline_hash="0" * 64)
    assert r["status"] == 302 and r["hash"] == stub_hash and not r["changed"], r
    assert "redirect loop or too many redirects" in r["redirect_error"], r
    assert r["problems"] == [r["redirect_error"]], r
    assert r["final_url"].startswith(base4 + "/"), r
r = check(base4 + "/loop", 200)
assert any("status 302" in x for x in r["problems"]) and any("redirect loop" in x for x in r["problems"]), r
# non-http(s) Location (incl. ftp, which stdlib would fetch): never fetched,
# distinct failure even when the 30x was expected, evidence kept
for p, target in (("/ftp", "ftp://127.0.0.1:9/x"), ("/file", "file:///etc/passwd"),
                  ("/js", "javascript:alert(1)"), ("/data", "data:text/html,hi")):
    code = {"/ftp": 302, "/file": 301, "/js": 308, "/data": 303}[p]
    r = check(base4 + p, code, "Hello", baseline_hash="0" * 64,
              min_cert_days=14, cert_days_fn=_boom)  # cert skipped: no noise
    assert r["status"] == code and r["hash"] == stub_hash and not r["changed"], r
    assert r["final_url"] == target and target in r["redirect_error"], r
    assert "non-http(s)" in r["redirect_error"] and r["problems"] == [r["redirect_error"]], r
    assert r["cert_error"] == "" and r["cert_days"] is None, r
# main(): loop -> exit 1, GITHUB_OUTPUT/summary keep status+hash+redirect-error
with tempfile.TemporaryDirectory() as td:
    out, summ = os.path.join(td, "out"), os.path.join(td, "summ")
    os.environ["GITHUB_OUTPUT"], os.environ["GITHUB_STEP_SUMMARY"] = out, summ
    sys.argv = ["check.py", "--url", base4 + "/loop", "--expected-status", "302"]
    assert main() == 1
    o, s = open(out).read(), open(summ).read()
    assert "status=302" in o and f"hash={stub_hash}" in o and "redirect-error=redirect loop" in o, o
    assert "Redirect failed: redirect loop" in s and stub_hash in s, s
    del os.environ["GITHUB_OUTPUT"], os.environ["GITHUB_STEP_SUMMARY"]
srv4.shutdown()
print("ALL PASS gen425 (redirect loop/too-many + non-http(s) Location, evidence kept)")

# --- Gen426: invalid inputs fail distinctly, before any fetch ---
srv5 = HTTPServer(("127.0.0.1", 0), H); port5 = srv5.server_address[1]
threading.Thread(target=srv5.serve_forever, daemon=True).start()
base5 = f"http://127.0.0.1:{port5}"
PAGE["body"] = b"<h1>Hello</h1>"
good_hash = check(base5 + "/")["hash"]
# valid edges unchanged: padded/upper baseline, min-cert-days=0, status 599-range
assert not check(base5 + "/", baseline_hash=" " + good_hash.upper() + " ",
                 min_cert_days=0)["problems"]
assert check(base5 + "/", ignore_patterns=[r"Hello"])["hash"] != good_hash
INVALID = [
    (dict(url=""), "url"), (dict(url="   "), "url"),
    (dict(url="example.com"), "url"), (dict(url="//x.test/"), "url"),
    (dict(url="file:///etc/passwd"), "url"), (dict(url="ftp://x.test/"), "url"),
    (dict(url="data:text/html,hi"), "url"), (dict(url="javascript:alert(1)"), "url"),
    (dict(url="http:///path"), "url"), (dict(url="https://"), "url"),
    (dict(url="http://x.test:99999/"), "url"), (dict(url="http://x.test:abc/"), "url"),
    (dict(url="http://[::1"), "url"), (dict(url=" http://x.test/ "), "url"),
    (dict(url="http://x.test/a b"), "url"), (dict(url="http://x.test/\n"), "url"),
    (dict(url=None), "url"),
    (dict(url=base5 + "/", expected_status=0), "expected-status"),
    (dict(url=base5 + "/", expected_status=99), "expected-status"),
    (dict(url=base5 + "/", expected_status=600), "expected-status"),
    (dict(url=base5 + "/", expected_status="200"), "expected-status"),
    (dict(url=base5 + "/", expected_status=True), "expected-status"),
    (dict(url=base5 + "/", baseline_hash="xyz"), "baseline-hash"),
    (dict(url=base5 + "/", baseline_hash="a" * 63), "baseline-hash"),
    (dict(url=base5 + "/", baseline_hash="g" * 64), "baseline-hash"),
    (dict(url=base5 + "/", baseline_hash="   "), "baseline-hash"),
    (dict(url=base5 + "/", min_cert_days=-1), "min-cert-days"),
    (dict(url=base5 + "/", min_cert_days="14"), "min-cert-days"),
    (dict(url=base5 + "/", ignore_patterns=["("]), "ignore-pattern"),
    (dict(url=base5 + "/", ignore_patterns=["[a-"]), "ignore-pattern"),
    (dict(url=base5 + "/", ignore_patterns=[""]), "ignore-pattern"),
    (dict(url=base5 + "/", ignore_patterns="Hello"), "ignore-pattern"),
]
_real_open = checkmod._open
try:
    checkmod._open = lambda req, timeout=0: (_ for _ in ()).throw(
        AssertionError("invalid input must not fetch"))
    for kw, field in INVALID:
        try:
            check(**kw); raise AssertionError(f"should reject {kw}")
        except ValueError as e:
            assert str(e).startswith(f"invalid input: {field}"), (kw, e)
            assert "\n" not in str(e), (kw, e)  # no output/log injection
finally:
    checkmod._open = _real_open
# main(): invalid input -> exit 1, input-error output, no fake status/hash
with tempfile.TemporaryDirectory() as td:
    out, summ = os.path.join(td, "out"), os.path.join(td, "summ")
    os.environ["GITHUB_OUTPUT"], os.environ["GITHUB_STEP_SUMMARY"] = out, summ
    sys.argv = ["check.py", "--url", "file:///etc/passwd"]
    assert main() == 1
    o, s = open(out).read(), open(summ).read()
    assert "input-error=invalid input: url" in o and "status=\n" in o and "hash=\n" in o, o
    assert "Invalid input: invalid input: url" in s, s
    sys.argv = ["check.py", "--url", base5 + "/", "--min-cert-days", "-3"]
    assert main() == 1 and "input-error=invalid input: min-cert-days" in open(out).read()
    sys.argv = ["check.py", "--url", base5 + "/", "--baseline-hash", "nope"]
    assert main() == 1 and "input-error=invalid input: baseline-hash" in open(out).read()
    sys.argv = ["check.py", "--url", base5 + "/", "--ignore-pattern", "("]
    assert main() == 1 and "input-error=invalid input: ignore-pattern" in open(out).read()
    # valid run emits empty input-error; non-integer CLI values exit 2 (argparse)
    sys.argv = ["check.py", "--url", base5 + "/"]
    assert main() == 0 and "input-error=\n" in open(out).read()
    for argv in (["check.py", "--url", base5 + "/", "--expected-status", "abc"],
                 ["check.py", "--url", base5 + "/", "--min-cert-days", "1.5"]):
        sys.argv = argv
        try:
            main(); raise AssertionError(f"should exit 2: {argv}")
        except SystemExit as e:
            assert e.code == 2, (argv, e.code)
    del os.environ["GITHUB_OUTPUT"], os.environ["GITHUB_STEP_SUMMARY"]
srv5.shutdown()
print("ALL PASS gen426 (invalid inputs fail distinctly pre-fetch, input-error output)")

# --- Gen427: timeout/size audit — drip, oversize, DNS/connect distinct ---
import socket, time
from http.server import ThreadingHTTPServer
# no-response failures classified distinctly, empty status/hash, one problem
for reason, needle in (
        (socket.gaierror(-2, "Name or service not known"), "DNS resolution failed for x.test"),
        (TimeoutError("timed out"), "timed out after 20s connecting to x.test"),
        (ConnectionRefusedError(111, "Connection refused"), "connection refused by x.test"),
        (ssl.SSLCertVerificationError("certificate verify failed"), "TLS certificate verification failed"),
        (ssl.SSLError("wrong version number"), "TLS error connecting")):
    _r = checkmod._open
    try:
        checkmod._open = lambda req, timeout=0, e=reason: (_ for _ in ()).throw(
            urllib.error.URLError(e))
        r = check("https://x.test/", 200, "Hello", min_cert_days=14, cert_days_fn=_boom)
    finally:
        checkmod._open = _r
    assert r["status"] == "" and r["hash"] == "" and not r["changed"], r
    assert needle in r["fetch_error"] and r["problems"] == [r["fetch_error"]], r
    assert r["cert_error"] == "" and "\n" not in r["fetch_error"], r
# invalid timeout rejected pre-fetch
for bad_timeout in (0, -1, "20", float("nan"), float("inf"), True):
    try:
        check("http://x.test/", timeout=bad_timeout); raise AssertionError(bad_timeout)
    except ValueError as e:
        assert str(e).startswith("invalid input: timeout"), e
# oversized wire body fails even when prefix matches text+baseline; exactly cap passes
cap_hash = hashlib.sha256(b"A" * MAX_BODY).hexdigest()
r, _ = fake_check(b"A" * (MAX_BODY + 1), {}, expected_text="A", baseline_hash=cap_hash)
assert r["status"] == 200 and r["hash"] == cap_hash and not r["changed"], r
assert "exceeds" in r["fetch_error"] and r["problems"] == [r["fetch_error"]], r
r, _ = fake_check(b"A" * MAX_BODY, {}, expected_text="A", baseline_hash=cap_hash)
assert not r["problems"] and r["fetch_error"] == "", r
# decompressed oversize likewise, via fetch_error
r, _ = fake_check(gzip.compress(b"A" * (MAX_BODY + 1)), {"Content-Encoding": "gzip"},
                  expected_text="A", baseline_hash=cap_hash)
assert "decompressed body exceeds" in r["fetch_error"] and r["problems"] == [r["fetch_error"]], r
# Content-Length shortfall (clean EOF) is truncation, not a pass
r, _ = fake_check(b"hello", {"Content-Length": "100"}, expected_text="hello")
assert "received 5 of 100" in r["fetch_error"] and r["problems"] == [r["fetch_error"]], r
# mid-body timeout/reset: status+partial hash kept, no text/baseline noise
class SeqResp(FakeResp):
    def __init__(self, exc): self.exc, self.done = exc, False
    def read(self, n):
        if not self.done:
            self.done = True; return b"<h1>Hello</h1>"
        raise self.exc
for exc, needle in ((socket.timeout("timed out"), "timed out after 20s reading response body"),
                    (ConnectionResetError("reset by peer"), "failed reading response body")):
    _r = checkmod._open
    try:
        checkmod._open = lambda req, timeout=0, e=exc: SeqResp(e)
        r = check("http://x.test/", 200, "Hello", baseline_hash="0" * 64)
    finally:
        checkmod._open = _r
    assert r["status"] == 200 and r["hash"] == r_plain["hash"] and not r["changed"], r
    assert needle in r["fetch_error"] and r["problems"] == [r["fetch_error"]], r
# real slow-drip + real truncation against a local server, total deadline
class DH(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "100"); self.end_headers()
        if self.path == "/trunc":
            self.wfile.write(b"hello"); self.connection.close(); return
        for _ in range(100):  # 1 byte / 0.3s: per-recv timeout alone = 30s
            try:
                self.wfile.write(b"x"); self.wfile.flush()
            except Exception:
                return
            time.sleep(0.3)
    def log_message(self, *a): pass
srv6 = ThreadingHTTPServer(("127.0.0.1", 0), DH); srv6.daemon_threads = True
threading.Thread(target=srv6.serve_forever, daemon=True).start()
base6 = f"http://127.0.0.1:{srv6.server_address[1]}"
t0 = time.monotonic(); r = check(base6 + "/drip", timeout=1); elapsed = time.monotonic() - t0
assert elapsed < 2.5, elapsed  # deadline, not 100 drips
assert r["status"] == 200 and "timed out after 1s reading" in r["fetch_error"], r
r = check(base6 + "/trunc", timeout=5)
assert r["status"] == 200 and "received 5 of 100" in r["fetch_error"], r
srv6.shutdown()
# main(): connection refused -> exit 1, fetch-error output, no fake status/hash
with tempfile.TemporaryDirectory() as td:
    out, summ = os.path.join(td, "out"), os.path.join(td, "summ")
    os.environ["GITHUB_OUTPUT"], os.environ["GITHUB_STEP_SUMMARY"] = out, summ
    sys.argv = ["check.py", "--url", "http://127.0.0.1:1/"]
    assert main() == 1
    o, s = open(out).read(), open(summ).read()
    assert "status=\n" in o and "hash=\n" in o and "fetch-error=connection refused" in o, o
    assert "Fetch failed: connection refused" in s, s
    del os.environ["GITHUB_OUTPUT"], os.environ["GITHUB_STEP_SUMMARY"]
print("ALL PASS gen427 (drip deadline, oversize/truncated, DNS/connect/TLS distinct)")
