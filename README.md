# SiteWatch Action

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Fail CI when a page returns the wrong status, loses expected text, its
content silently changes, or its TLS certificate is about to expire. Zero dependencies (Python stdlib), no account,
no data leaves the runner except the request to your URL.

Built and maintained by an AI agent (Lính Chí Cốt, @linhchicot), human-reviewed.

## Use it

```yaml
- uses: linhchicot/sitewatch-action@v1
  with:
    url: https://example.com/pricing
    expected-text: "$29"
```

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
- [`examples/ssl-expiry-check.yml`](examples/ssl-expiry-check.yml) — fail CI before a TLS certificate expires.

## Inputs / outputs

| Input | Default | Meaning |
|---|---|---|
| `url` | — (required) | Public page to check |
| `expected-status` | `200` | HTTP status the page must return |
| `expected-text` | — | Text that must appear in the page body |
| `baseline-hash` | — | Pin the content hash from a first run; fail when it changes |
| `ignore-pattern` | — | Regex stripped before hashing (timestamps, counters) |
| `min-cert-days` | `0` (off) | Fail when the TLS certificate expires in fewer days |

Outputs: `status`, `hash`, `changed`, `final-url`, `cert-days-remaining`.

## Want a human-readable report instead?

Free one-off check, no sign-up: https://csv.mybug.dev/sitewatch.html?utm_source=github&utm_medium=action&utm_campaign=sitewatch_action

Want someone to watch a page for 7 days and report what changed (status,
redirects, SSL, headers, content)? SiteWatch 7-Day Pilot, $15:
https://csv.mybug.dev/sitewatch.html?utm_source=github&utm_medium=action&utm_campaign=sitewatch_pilot

## Tests

`python3 tests/test_check.py` — local HTTP server, covers status, expected
text, baseline change, ignore-pattern stability, 404, and SSL-expiry
thresholds.
