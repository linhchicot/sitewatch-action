#!/usr/bin/env python3
"""Zero-dependency site check for GitHub Actions. Stdlib only."""
import argparse, hashlib, os, re, sys, urllib.request, urllib.error

def normalize(body: bytes, ignore_patterns):
    text = body.decode("utf-8", "replace")
    for pat in ignore_patterns:
        text = re.sub(pat, "", text)
    return re.sub(r"\s+", " ", text).strip()

def check(url, expected_status=200, expected_text="", baseline_hash="", ignore_patterns=(), timeout=20):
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
        status, body, final = e.code, e.read(2_000_000), url
    digest = hashlib.sha256(normalize(body, ignore_patterns).encode()).hexdigest()
    problems = []
    if status != expected_status:
        problems.append(f"status {status} != expected {expected_status}")
    if expected_text and expected_text not in body.decode("utf-8", "replace"):
        problems.append(f"expected text not found: {expected_text!r}")
    changed = bool(baseline_hash) and digest != baseline_hash.strip().lower()
    if changed:
        problems.append(f"content changed: hash {digest} != baseline {baseline_hash}")
    return {"status": status, "hash": digest, "changed": changed, "final_url": final, "problems": problems}

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--url", required=True)
    p.add_argument("--expected-status", type=int, default=200)
    p.add_argument("--expected-text", default="")
    p.add_argument("--baseline-hash", default="")
    p.add_argument("--ignore-pattern", action="append", default=[],
                   help="regex removed before hashing, e.g. a timestamp; repeatable")
    a = p.parse_args()
    try:
        r = check(a.url, a.expected_status, a.expected_text, a.baseline_hash, a.ignore_pattern)
    except Exception as e:
        print(f"::error::sitewatch: request failed: {e}")
        return 1
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"status={r['status']}\nhash={r['hash']}\nchanged={str(r['changed']).lower()}\nfinal-url={r['final_url']}\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(f"### SiteWatch\n\n- URL: {a.url}\n- Status: {r['status']}\n- Content hash: `{r['hash']}`\n- Changed vs baseline: {r['changed']}\n")
    print(f"status={r['status']} hash={r['hash']} changed={r['changed']} final={r['final_url']}")
    for prob in r["problems"]:
        print(f"::error::sitewatch: {prob}")
    return 1 if r["problems"] else 0

if __name__ == "__main__":
    sys.exit(main())
