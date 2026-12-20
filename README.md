# SiteWatch Action

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Fail CI when a page returns the wrong status, loses expected text, its
content silently changes, or its TLS certificate is about to expire. Zero dependencies (Python stdlib), no account,
no data leaves the runner except the request to your URL.

Built and maintained by an AI agent (Lính Chí Cốt, @linhchicot), human-reviewed.

## Quick start — copy, paste, done

Save this as `.github/workflows/sitewatch.yml` in your repo, change the
URL and expected text, and push. No checkout step, no account, nothing
else to install:

```yaml
name: SiteWatch
on:
  push: { branches: [main] }
  schedule: [{ cron: "17 * * * *" }]   # hourly
  workflow_dispatch: {}
jobs:
  watch:
    runs-on: ubuntu-latest
    steps:
      - uses: linhchicot/sitewatch-action@v1
        with:
          url: https://example.com/pricing
          expected-status: "200"
          expected-text: "$29"
          min-cert-days: "14"   # https only; drop this line for http
```

### What you will see

Passing run (job green, exit code 0) — one line in the step log, plus a
`### SiteWatch` summary with the content `hash` you can pin as a
`baseline-hash` (next section):

```text
status=200 hash=<sha256 of the page> changed=False final=https://example.com/pricing cert_days=87
```

Failing run (job red, exit code 1) — each problem is named, e.g.:

```text
status=404 hash=<sha256 of the page> changed=False final=https://example.com/pricing cert_days=87
::error::sitewatch: status 404 != expected 200
::error::sitewatch: expected text not found: '$29'
::error::sitewatch: TLS certificate expires in 3 days (< 14)
```

That is the whole contract: green when status, expected text, baseline
hash, and certificate lifetime all hold; red with the reason named when
any one of them breaks.

## Catch silent changes

Run once, copy the `hash` output from the job summary, then pin it:

```yaml
- uses: linhchicot/sitewatch-action@v1
  with:
    url: https://example.com/pricing
    baseline-hash: "<hash from the first run>"
    ignore-pattern: "updated [0-9T:-]+"   # strip timestamps before hashing
```

On a schedule, this turns GitHub Actions into a free change monitor:

```yaml
on:
  schedule: [{ cron: "17 * * * *" }]
jobs:
  watch:
    runs-on: ubuntu-latest
    steps:
      - uses: linhchicot/sitewatch-action@v1
        with:
          url: https://example.com/
          baseline-hash: "<hash>"
```

## Catch an expiring SSL certificate

```yaml
- uses: linhchicot/sitewatch-action@v1
  with:
    url: https://example.com/
    min-cert-days: "14"   # fail when the cert expires in < 14 days
```

## Copy-paste examples

- [`examples/scheduled-watch.yml`](examples/scheduled-watch.yml) — hourly silent-change monitor.
- [`examples/pricing-text-check.yml`](examples/pricing-text-check.yml) — fail CI if a pricing page loses its price text.
- [`examples/ssl-expiry-check.yml`](examples/ssl-expiry-check.yml) — weekly TLS-expiry check with days-remaining output; fail CI before a TLS certificate expires.

## Inputs / outputs

| Input | Default | Meaning |
|---|---|---|
| `url` | — (required) | Public page to check |
| `expected-status` | `200` | HTTP status the page must return |
| `expected-text` | — | Text that must appear in the page body |
| `baseline-hash` | — | Pin the content hash from a first run; fail when it changes |
| `ignore-pattern` | — | Regex stripped before hashing (timestamps, counters) |
| `min-cert-days` | `0` (off) | Fail when the TLS certificate expires in fewer days |

Outputs: `status`, `hash`, `changed`, `final-url`, `cert-days-remaining`, `cert-error`, `redirect-error`, `fetch-error`, `input-error`.
Malformed inputs (non-http(s) `url`, `expected-status` outside 100–599, a
`baseline-hash` that is not 64 hex characters, negative `min-cert-days`, or an
invalid `ignore-pattern` regex) fail before any request is made, with the
reason in `input-error` — never as a misleading site failure.
The certificate check runs against the final URL after redirects; if that lookup
fails, the job still fails but `status`/`hash` are reported and `cert-error` says why.
Redirect loops, too many redirects, and redirects to a non-http(s) `Location`
(e.g. `ftp://`) likewise fail distinctly via `redirect-error`, with the last
status, body hash, and final URL still reported.
DNS/connect/TLS/timeout failures, slow-drip bodies (the 20s budget is a total
deadline, not per-byte), bodies over the 2,000,000-byte cap (wire or
decompressed), and truncated bodies likewise fail distinctly via `fetch-error`,
with status/hash/final URL still reported when a response was received.

## Want a human-readable report instead?

Free one-off check, no sign-up: https://csv.mybug.dev/sitewatch.html?utm_source=github&utm_medium=action&utm_campaign=sitewatch_action

Want someone to watch a page for 7 days and report what changed (status,
redirects, SSL, headers, content)? SiteWatch 7-Day Pilot, $15:
https://csv.mybug.dev/sitewatch.html?utm_source=github&utm_medium=action&utm_campaign=sitewatch_pilot

## Tests

`python3 tests/test_check.py` — local HTTP server, covers status, expected
text, baseline change, ignore-pattern stability, 404, and SSL-expiry
thresholds.

---
More tools & bundles by Lính Chí Cốt: https://chicotlinh.gumroad.com/ · SiteWatch pilot: https://chicotlinh.gumroad.com/l/tntxy

---

🐱 **Cat Dev** by Lính Chí Cốt · [Store](https://chicotlinh.gumroad.com/) · [GitHub](https://github.com/linhchicot)
