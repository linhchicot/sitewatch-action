#!/usr/bin/env python3
"""Zero-dependency site check for GitHub Actions. Stdlib only."""
import argparse, codecs, hashlib, http.client, math, os, re, socket, ssl, sys, time, urllib.request, urllib.error, zlib
from datetime import datetime, timezone
from urllib.parse import urlparse

MAX_BODY = 2_000_000  # cap for both wire bytes read and decompressed bytes

def _header(headers, name):
    if headers is None:
        return ""
    try:
        value = headers.get(name)
    except AttributeError:
        value = None
    if value is None and isinstance(headers, dict):  # plain dict: case-insensitive
        value = next((v for k, v in headers.items() if k.lower() == name.lower()), None)
    return value or ""

def _inflate(body, wbits):
    """Decompress one stream, output capped at MAX_BODY. Returns (bytes, error).
    A stream cut short only by the wire-read cap (len(body) >= MAX_BODY) or by
    the output cap yields its partial output, mirroring truncated plain reads;
    a complete-but-corrupt/truncated stream is an error."""
    # Cap at MAX_BODY+1 so the caller can tell "exactly at cap" from
    # "over cap" and fail distinctly instead of silently truncating.
    limit = MAX_BODY + 1
    out, data = bytearray(), body
    while data and len(out) < limit:  # loop restarts for multi-member gzip
        d = zlib.decompressobj(wbits)
        try:
            chunk = data
            while chunk and len(out) < limit:
                out += d.decompress(chunk, limit - len(out))
                chunk = d.unconsumed_tail
        except zlib.error as e:
            if len(body) >= MAX_BODY and out:
                return bytes(out), ""
            return bytes(out), f"{type(e).__name__}: {e}"
        if len(out) >= limit:
            break
        if not d.eof:  # input exhausted mid-stream
            if len(body) >= MAX_BODY and out:
                return bytes(out), ""
            return bytes(out), "truncated compressed body"
        data = d.unused_data
    return bytes(out), ""

def decode_content(body, headers):
    """Undo Content-Encoding despite our `Accept-Encoding: identity` request:
    some servers/CDNs gzip anyway, and raw compressed bytes would break the
    expected-text check and make the hash meaningless. Returns (body, error);
    on error the caller fails closed with that reason instead of guessing."""
    encodings = [e.strip().lower() for e in _header(headers, "Content-Encoding").split(",") if e.strip()]
    for enc in reversed(encodings):  # listed in the order they were applied
        if enc in ("identity", "none"):
            continue
        if enc in ("gzip", "x-gzip"):
            body, err = _inflate(body, 31)
        elif enc == "deflate":
            raw = body
            body, err = _inflate(raw, zlib.MAX_WBITS)
            if err and not body:  # some servers send raw deflate, not zlib-wrapped
                body, err = _inflate(raw, -zlib.MAX_WBITS)
        else:  # e.g. br/zstd: stdlib cannot decode; never hash compressed bytes
            return body, f"unsupported Content-Encoding: {enc}"
        if err:
            return body, f"could not decode {enc} body: {err}"
        if len(body) > MAX_BODY:
            return body[:MAX_BODY], f"decompressed body exceeds {MAX_BODY} byte cap"
    return body, ""

def decode_text(body, headers=None):
    """Decode using the Content-Type charset when it names a real codec,
    else UTF-8. utf-8-sig also strips a BOM; plain UTF-8/ASCII is unchanged,
    so existing baseline hashes stay valid."""
    m = re.search(r'charset=["\']?([\w.:-]+)', _header(headers, "Content-Type"), re.I)
    charset = m.group(1) if m else "utf-8"
    try:
        codecs.lookup(charset)
    except (LookupError, ValueError):
        charset = "utf-8"
    if charset.lower().replace("_", "-") in ("utf-8", "utf8"):
        charset = "utf-8-sig"
    return body.decode(charset, "replace")

def normalize_text(text, ignore_patterns):
    for pat in ignore_patterns:
        text = re.sub(pat, "", text)
    return re.sub(r"\s+", " ", text).strip()

def normalize(body: bytes, ignore_patterns):
    return normalize_text(decode_text(body), ignore_patterns)

def _one_line(value, limit=120):
    """Evidence-safe rendering of a bad input: one line, truncated, so a
    newline in it cannot inject extra ::error::/GITHUB_OUTPUT lines."""
    text = " ".join(str(value).split())
    return text if len(text) <= limit else text[:limit - 3] + "..."

def validate_inputs(url, expected_status, baseline_hash, ignore_patterns, min_cert_days):
    """Reject malformed configuration before any fetch, distinctly from a
    site failure. Without this: file:// URLs were fetched (and hashed),
    negative min-cert-days silently meant off, a malformed baseline-hash
    read as 'content changed', and a bad ignore-pattern crashed post-fetch.
    Raises ValueError('invalid input: <field> ...')."""
    def bad(field, detail):
        raise ValueError(f"invalid input: {field} {detail}")
    if not isinstance(url, str) or not url or url != url.strip() or \
            any(ord(c) <= 32 or ord(c) == 127 for c in url):
        bad("url", f"must be a non-empty http(s) URL without whitespace, got {_one_line(repr(url))}")
    try:
        u = urlparse(url)
        port = u.port  # raises ValueError on out-of-range/non-numeric port
    except ValueError as e:
        bad("url", f"{_one_line(repr(url))} is malformed ({_one_line(e)})")
    if u.scheme.lower() not in ("http", "https"):
        bad("url", f"scheme must be http or https, got {_one_line(repr(url))}")
    if not u.hostname:
        bad("url", f"has no host: {_one_line(repr(url))}")
    if isinstance(expected_status, bool) or not isinstance(expected_status, int) \
            or not 100 <= expected_status <= 599:
        bad("expected-status", f"must be an integer 100-599, got {_one_line(repr(expected_status))}")
    if not isinstance(baseline_hash, str):
        bad("baseline-hash", f"must be a 64-character hex SHA-256 or empty, got {_one_line(repr(baseline_hash))}")
    baseline = baseline_hash.strip()
    if baseline_hash and not baseline:
        bad("baseline-hash", "is whitespace only; give a 64-character hex SHA-256 or leave it empty")
    if baseline and not re.fullmatch(r"[0-9a-fA-F]{64}", baseline):
        bad("baseline-hash", f"must be a 64-character hex SHA-256 or empty, got {_one_line(repr(baseline_hash))}")
    if isinstance(min_cert_days, bool) or not isinstance(min_cert_days, int) or min_cert_days < 0:
        bad("min-cert-days", f"must be an integer >= 0 (0 = off), got {_one_line(repr(min_cert_days))}")
    if isinstance(ignore_patterns, str) or not isinstance(ignore_patterns, (list, tuple)):
        bad("ignore-pattern", f"must be a list of regexes, got {_one_line(repr(ignore_patterns))}")
    for pat in ignore_patterns:
        if not isinstance(pat, str) or not pat:
            bad("ignore-pattern", f"must be a non-empty regex, got {_one_line(repr(pat))}")
        try:
            re.compile(pat)
        except re.error as e:
            bad("ignore-pattern", f"{_one_line(repr(pat))} is not a valid regex ({_one_line(e)})")

def cert_days_remaining(url, timeout=20):
    """Days until the TLS cert for an https URL expires; None for http."""
    u = urlparse(url)
    if u.scheme != "https" or not u.hostname:
        return None
    def fetch(ctx):
        with socket.create_connection((u.hostname, u.port or 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=u.hostname) as tls:
                return tls.getpeercert()["notAfter"]
    try:
        not_after = fetch(ssl.create_default_context())
    except ssl.SSLCertVerificationError:
        # Expired/self-signed cert: re-read unverified only to report days left.
        ctx = ssl._create_unverified_context()
        with socket.create_connection((u.hostname, u.port or 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=u.hostname) as tls:
                der = tls.getpeercert(binary_form=True)
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(ssl.DER_cert_to_PEM_cert(der)); path = f.name
        try:
            not_after = ssl._ssl._test_decode_cert(path)["notAfter"]
        finally:
            os.unlink(path)
    expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    return (expires - datetime.now(timezone.utc)).days

class _RedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow only http(s) redirects. Stdlib also follows ftp://, so a
    Location: ftp://... would actually be fetched (and its failure would
    discard the 30x evidence); reject every non-http(s) scheme up front
    as an HTTPError carrying the redirect response, so check() can fail
    distinctly while keeping status/body/final-url. Relative Locations
    (no scheme) pass through to stdlib handling, as do loop limits."""
    def http_error_302(self, req, fp, code, msg, headers):
        location = _header(headers, "Location") or _header(headers, "URI")
        scheme = urlparse(location.strip()).scheme.lower() if location else ""
        if scheme and scheme not in ("http", "https"):
            raise urllib.error.HTTPError(
                location, code,
                f"Redirection to non-http(s) url '{location}' is not allowed",
                headers, fp)
        return super().http_error_302(req, fp, code, msg, headers)
    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

def _open(req, timeout):
    return urllib.request.build_opener(_RedirectHandler()).open(req, timeout=timeout)

def _classify_fetch_error(e, url, timeout):
    """Distinct one-line reason for a failure before any response:
    DNS vs timeout vs refused vs TLS must not collapse into one
    generic 'request failed' with no outputs. (A hanging DNS resolver
    itself is not bounded by the socket timeout — stdlib limit.)"""
    host = urlparse(url).hostname or url
    reason = getattr(e, "reason", e) if isinstance(e, urllib.error.URLError) else e
    detail = _one_line(f"{type(reason).__name__}: {reason}") if str(reason) else type(reason).__name__
    if isinstance(reason, socket.gaierror):
        return f"DNS resolution failed for {host}: {detail}"
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return f"timed out after {timeout}s connecting to {host} or waiting for response headers: {detail}"
    if isinstance(reason, ssl.SSLCertVerificationError):
        return f"TLS certificate verification failed for {host}: {detail}"
    if isinstance(reason, ssl.SSLError):
        return f"TLS error connecting to {host}: {detail}"
    if isinstance(reason, ConnectionRefusedError):
        return f"connection refused by {host}: {detail}"
    return f"request to {host} failed before a response: {detail}"

def _read_body(resp, headers, status, deadline, timeout):
    """Read at most MAX_BODY+1 bytes under a total deadline.
    The socket timeout alone is per-recv, so a slow-drip server (1 byte
    every <timeout) would hold a plain read() open indefinitely; here
    each chunk read gets only the time remaining, and read1 returns
    after one recv so the deadline is re-checked between drips.
    Returns (body capped at MAX_BODY, error): oversized, truncated
    (incl. Content-Length shortfall, which read1 hides as clean EOF),
    timed-out and reset bodies fail distinctly, partial bytes kept."""
    fp = getattr(resp, "fp", None)
    if isinstance(resp, http.client.HTTPResponse):
        reader, raw = resp.read1, getattr(fp, "raw", None)
    elif isinstance(fp, http.client.HTTPResponse):  # HTTPError wraps it
        reader, raw = fp.read1, getattr(getattr(fp, "fp", None), "raw", None)
    else:
        reader, raw = resp.read, None
    sock = getattr(raw, "_sock", None)
    chunks, error = bytearray(), ""
    while len(chunks) <= MAX_BODY:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            error = f"timed out after {timeout}s reading response body ({len(chunks)} bytes received)"
            break
        if sock is not None:
            try:
                sock.settimeout(remaining)
            except Exception:
                sock = None
        try:
            chunk = reader(min(65536, MAX_BODY + 1 - len(chunks)))
        except http.client.IncompleteRead as e:
            chunks += (getattr(e, "partial", b"") or b"")[:MAX_BODY + 1 - len(chunks)]
            error = f"truncated response body after {len(chunks)} bytes: {_one_line(e)}"
            break
        except (TimeoutError, socket.timeout):
            error = f"timed out after {timeout}s reading response body ({len(chunks)} bytes received)"
            break
        except Exception as e:
            error = f"failed reading response body after {len(chunks)} bytes: {_one_line(f'{type(e).__name__}: {e}')}"
            break
        if not chunk:
            break
        chunks += chunk
    if not error and len(chunks) > MAX_BODY:
        error = f"response body exceeds {MAX_BODY} byte cap (truncated at cap)"
    if not error and isinstance(status, int) and not (100 <= status < 200 or status in (204, 304)) \
            and not _header(headers, "Transfer-Encoding"):
        try:
            declared = int(_header(headers, "Content-Length"))
        except ValueError:
            declared = None
        if declared is not None and len(chunks) < declared:
            error = f"truncated response body: received {len(chunks)} of {declared} bytes (Content-Length)"
    return bytes(chunks[:MAX_BODY]), error

def check(url, expected_status=200, expected_text="", baseline_hash="", ignore_patterns=(), timeout=20, min_cert_days=0, cert_days_fn=cert_days_remaining):
    validate_inputs(url, expected_status, baseline_hash, ignore_patterns, min_cert_days)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
            or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"invalid input: timeout must be a positive number of seconds, got {_one_line(repr(timeout))}")
    req = urllib.request.Request(url, headers={"Accept-Encoding": "identity", "User-Agent": "sitewatch-action/1.0 (+https://csv.mybug.dev/sitewatch.html)"})
    redirect_error = ""
    status, final, headers, body, fetch_error = "", url, None, b"", ""
    deadline = time.monotonic() + timeout
    try:
        with _open(req, timeout=timeout) as r:
            status, final, headers = r.status, r.geturl(), getattr(r, "headers", None)
            body, fetch_error = _read_body(r, headers, status, deadline, timeout)
    except urllib.error.HTTPError as e:
        status, final, headers = e.code, e.geturl() or url, getattr(e, "headers", None)
        # Redirect failures arrive as HTTPError with the 30x response
        # attached: name them distinctly (they must fail even when the
        # user expected that 30x status) without dropping the evidence.
        msg = " ".join(str(getattr(e, "msg", "") or "").split())  # one line
        if "infinite loop" in msg:  # stdlib loop / max-redirections limit
            redirect_error = f"redirect loop or too many redirects (last status {status} at {final})"
        elif "Redirection" in msg and "is not allowed" in msg:
            redirect_error = msg
        body, fetch_error = _read_body(e, headers, status, deadline, timeout)
    except Exception as e:  # DNS/connect/TLS/timeout: no response at all
        fetch_error = _classify_fetch_error(e, url, timeout)
    if fetch_error and status == "":
        # No response: empty status/hash (never a fake hash of nothing),
        # one distinct problem, cert check skipped (nothing to check).
        return {"status": "", "hash": "", "changed": False, "final_url": final,
                "cert_days": None, "cert_error": "", "redirect_error": "",
                "fetch_error": fetch_error, "problems": [fetch_error]}
    if not redirect_error and urlparse(final).scheme.lower() not in ("http", "https"):
        # Belt-and-braces: a non-http(s) final URL (however reached) is
        # never a passing site check, even with the expected status.
        redirect_error = f"redirected to non-http(s) url '{final}'"
    body, encoding_error = decode_content(body, headers)
    if encoding_error.startswith("decompressed body exceeds") and not fetch_error:
        fetch_error, encoding_error = encoding_error, ""  # size failure, not encoding
    text = decode_text(body, headers)
    digest = hashlib.sha256(normalize_text(text, ignore_patterns).encode()).hexdigest()
    problems = []
    if status != expected_status:
        problems.append(f"status {status} != expected {expected_status}")
    if redirect_error:
        # Always a failure, even if status matches expected_status; the
        # body is a redirect stub, so text/baseline checks on it would
        # only add misleading problems (hash is still reported).
        problems.append(redirect_error)
    if fetch_error:
        # Oversized/truncated/timed-out body: status/final-url/hash of
        # the preserved partial are reported, but text/baseline verdicts
        # on an incomplete body would mislead, so they are suppressed.
        problems.append(fetch_error)
    if encoding_error:
        # Status is still reported; text/hash of undecodable bytes would only
        # add misleading problems, so the encoding failure stands alone.
        problems.append(encoding_error)
    elif expected_text and not redirect_error and not fetch_error and expected_text not in text:
        problems.append(f"expected text not found: {expected_text!r}")
    changed = not encoding_error and not redirect_error and not fetch_error and bool(baseline_hash) and digest != baseline_hash.strip().lower()
    if changed:
        problems.append(f"content changed: hash {digest} != baseline {baseline_hash}")
    cert_days, cert_error = None, ""
    # Skip cert when the body fetch already failed (that failure stands;
    # also bounds total time) or a redirect failure left a non-https URL
    # (that failure already stands; "not https" would be duplicate noise).
    # A loop ending on https still gets its cert checked.
    if min_cert_days > 0 and not fetch_error and not (redirect_error and urlparse(final).scheme.lower() != "https"):
        # Check the final (post-redirect) URL: that host serves the content
        # hashed above. This also handles http->https upgrades (checkable)
        # and https->http downgrades (flagged as not https). Intermediate
        # redirect hops' certs are not checked (documented limitation).
        # A lookup failure (DNS/connect/TLS/parse) must not discard the
        # status/hash already obtained: record it as its own problem so
        # the run still fails closed (exit 1) with outputs intact.
        try:
            cert_days = cert_days_fn(final, timeout)
        except Exception as e:
            cert_error = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
            cert_error = " ".join(cert_error.split())  # one line: safe for GITHUB_OUTPUT
            problems.append(f"TLS certificate check failed for {final}: {cert_error}")
        else:
            if cert_days is None:
                problems.append("min-cert-days set but final URL is not https")
            elif cert_days < min_cert_days:
                problems.append(f"TLS certificate expires in {cert_days} days (< {min_cert_days})")
    return {"status": status, "hash": digest, "changed": changed, "final_url": final, "cert_days": cert_days, "cert_error": cert_error, "redirect_error": redirect_error, "fetch_error": fetch_error, "problems": problems}

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--url", required=True)
    p.add_argument("--expected-status", type=int, default=200)
    p.add_argument("--expected-text", default="")
    p.add_argument("--baseline-hash", default="")
    p.add_argument("--min-cert-days", type=int, default=0,
                   help="fail when the https TLS certificate expires in fewer days (0 = off)")
    p.add_argument("--ignore-pattern", action="append", default=[],
                   help="regex removed before hashing, e.g. a timestamp; repeatable")
    a = p.parse_args()
    try:
        r = check(a.url, a.expected_status, a.expected_text, a.baseline_hash, a.ignore_pattern, min_cert_days=a.min_cert_days, cert_days_fn=cert_days_remaining)
    except ValueError as e:
        if not str(e).startswith("invalid input:"):
            print(f"::error::sitewatch: request failed: {e}")
            return 1
        # Config error, not a site failure: fail distinctly, still emit
        # outputs (empty status/hash, input-error set) for downstream steps.
        out = os.environ.get("GITHUB_OUTPUT")
        if out:
            with open(out, "a") as f:
                f.write(f"status=\nhash=\nchanged=false\nfinal-url=\ncert-days-remaining=\ncert-error=\nredirect-error=\nfetch-error=\ninput-error={e}\n")
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a") as f:
                f.write(f"### SiteWatch\n\n- Invalid input: {e}\n")
        print(f"::error::sitewatch: {e}")
        return 1
    except Exception as e:
        print(f"::error::sitewatch: request failed: {e}")
        return 1
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"status={r['status']}\nhash={r['hash']}\nchanged={str(r['changed']).lower()}\nfinal-url={r['final_url']}\ncert-days-remaining={'' if r['cert_days'] is None else r['cert_days']}\ncert-error={r['cert_error']}\nredirect-error={r['redirect_error']}\nfetch-error={r['fetch_error']}\ninput-error=\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(f"### SiteWatch\n\n- URL: {a.url}\n- Final URL: {r['final_url']}\n- Status: {r['status']}\n- Content hash: `{r['hash']}`\n- Changed vs baseline: {r['changed']}\n")
            if r["cert_days"] is not None:
                f.write(f"- TLS certificate days remaining: {r['cert_days']}\n")
            if r["cert_error"]:
                f.write(f"- TLS certificate check failed: {r['cert_error']}\n")
            if r["redirect_error"]:
                f.write(f"- Redirect failed: {r['redirect_error']}\n")
            if r["fetch_error"]:
                f.write(f"- Fetch failed: {r['fetch_error']}\n")
    print(f"status={r['status']} hash={r['hash']} changed={r['changed']} final={r['final_url']} cert_days={r['cert_days']} cert_error={r['cert_error']!r} redirect_error={r['redirect_error']!r} fetch_error={r['fetch_error']!r}")
    for prob in r["problems"]:
        print(f"::error::sitewatch: {prob}")
    return 1 if r["problems"] else 0

if __name__ == "__main__":
    sys.exit(main())
