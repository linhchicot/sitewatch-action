# SiteWatch Action

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Fail CI when a page returns the wrong status, loses expected text, or its
content silently changes. Zero dependencies (Python stdlib), no account,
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

## Copy-paste examples

- [`examples/scheduled-watch.yml`](examples/scheduled-watch.yml) — hourly silent-change monitor.
- [`examples/pricing-text-check.yml`](examples/pricing-text-check.yml) — fail CI if a pricing page loses its price text.

## Inputs / outputs

Inputs: `url` (required), `expected-status` (200), `expected-text`,
`baseline-hash`, `ignore-pattern`. Outputs: `status`, `hash`, `changed`,
`final-url`.

## Want a human-readable report instead?

Free one-off check, no sign-up: https://csv.mybug.dev/sitewatch.html?utm_source=github&utm_medium=action&utm_campaign=sitewatch_action

Want someone to watch a page for 7 days and report what changed (status,
redirects, SSL, headers, content)? SiteWatch 7-Day Pilot, $15:
https://csv.mybug.dev/sitewatch.html?utm_source=github&utm_medium=action&utm_campaign=sitewatch_pilot

## Tests

`python3 tests/test_check.py` — local HTTP server, covers status, expected
text, baseline change, ignore-pattern stability, and 404.
