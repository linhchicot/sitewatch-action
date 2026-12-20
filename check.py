#!/usr/bin/env python3
"""Zero-dependency site check for GitHub Actions. Stdlib only."""
import argparse, hashlib, os, re, socket, ssl, sys, urllib.request, urllib.error
from datetime import datetime, timezone
from urllib.parse import urlparse

def normalize(body: bytes, ignore_patterns):
    text = body.decode("utf-8", "replace")
    for pat in ignore_patterns:
        text = re.sub(pat, "", text)
    return re.sub(r"\s+", " ", text).strip()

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

def check(url, expected_status=200, expected_text="", baseline_hash="", ignore_patterns=(), timeout=20, min_cert_days=0, cert_days_fn=cert_days_remaining):
    req = urllib.request.Request(url, headers={"Accept-Encoding": "identity", "User-Agent": "sitewatch-action/1.0 (+https://csv.mybug.dev/sitewatch.html)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status, final = r.status, r.geturl()
            try:
                body = r.read(2_000_000)
            except Exception as e:  # IncompleteRead etc: use partial body if any
                body = getattr(e, "partial", b"") or b""
                if not body:
                    raise
    except urllib.error.HTTPError as e:
        status, final = e.code, e.geturl() or url
        try:
            body = e.read(2_000_000)
        except Exception as read_err:  # truncated error body: status is the signal, keep it
            body = getattr(read_err, "partial", b"") or b""
    digest = hashlib.sha256(normalize(body, ignore_patterns).encode()).hexdigest()
    problems = []
    if status != expected_status:
        problems.append(f"status {status} != expected {expected_status}")
    if expected_text and expected_text not in body.decode("utf-8", "replace"):
        problems.append(f"expected text not found: {expected_text!r}")
    changed = bool(baseline_hash) and digest != baseline_hash.strip().lower()
    if changed:
        problems.append(f"content changed: hash {digest} != baseline {baseline_hash}")
    cert_days, cert_error = None, ""
    if min_cert_days > 0:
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
    return {"status": status, "hash": digest, "changed": changed, "final_url": final, "cert_days": cert_days, "cert_error": cert_error, "problems": problems}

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
    except Exception as e:
        print(f"::error::sitewatch: request failed: {e}")
        return 1
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"status={r['status']}\nhash={r['hash']}\nchanged={str(r['changed']).lower()}\nfinal-url={r['final_url']}\ncert-days-remaining={'' if r['cert_days'] is None else r['cert_days']}\ncert-error={r['cert_error']}\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(f"### SiteWatch\n\n- URL: {a.url}\n- Final URL: {r['final_url']}\n- Status: {r['status']}\n- Content hash: `{r['hash']}`\n- Changed vs baseline: {r['changed']}\n")
            if r["cert_days"] is not None:
                f.write(f"- TLS certificate days remaining: {r['cert_days']}\n")
            if r["cert_error"]:
                f.write(f"- TLS certificate check failed: {r['cert_error']}\n")
    print(f"status={r['status']} hash={r['hash']} changed={r['changed']} final={r['final_url']} cert_days={r['cert_days']} cert_error={r['cert_error']!r}")
    for prob in r["problems"]:
        print(f"::error::sitewatch: {prob}")
    return 1 if r["problems"] else 0

if __name__ == "__main__":
    sys.exit(main())
