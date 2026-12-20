# NXSS

XSS scanner for reflected params, GET/POST forms and the usual DOM sink/source pairs.
Wrote it to stop juggling three tools for a first pass on a target.

No fuzzing. One probe per parameter first, payloads only fire where the probe comes back.

## Install

Python 3.8+ and two libs.

```
python3 -m venv .venv
.venv/bin/pip install requests beautifulsoup4
.venv/bin/python nxss.py -u https://target.tld
```

Or on the box this was built on, the venv is already in the folder:

```
./bin/python nxss.py -u https://target.tld
```

## Usage

```
python3 nxss.py -u https://target.tld -d 2
python3 nxss.py -l urls.txt -t 20 -o report.json
python3 nxss.py -u "https://target.tld/search?q=1" --no-crawl --no-dom
python3 nxss.py -u https://target.tld -c "session=abc" -H "X-Forwarded-For: 127.0.0.1"
```

| flag | what it does |
|---|---|
| `-u, --url` | single target |
| `-l, --list` | file with urls, one per line, `#` comments skipped |
| `-d, --depth` | crawl depth, default 1 |
| `--no-crawl` | test only the urls you gave it |
| `--no-dom` | skip the DOM pass |
| `-c, --cookie` | Cookie header |
| `-H, --header` | extra header, repeatable |
| `--timeout` | per request, default 10s |
| `-t, --threads` | worker count, default 10 |
| `-o, --output` | report path, default `nxss_report.json` |
| `--proxy` | e.g. `http://127.0.0.1:8080` for Burp |
| `--verify` | check TLS certs. off by default because half the targets use self-signed |
| `--user-agent` | override UA |
| `-p, --payloads` | Input JSON file with payloads, default - payloads.json |

## JSON Input format 
```json 
{
    "key":"payloads"
}
```

## How it decides

For every parameter it sends `nxss` + 10 random chars. If that string doesn't show up in the response body, the parameter is skipped. No marker, no payloads.

When the marker does come back, it tries 21 payloads with `alert(1)` swapped for `alert('<marker>')`, so a hit can be tied to a specific request even in a big page.

Verdicts:

- `confirmed` — the payload string is in the response byte for byte. Something will execute if the context is right.
- `partial` — the marker came back and the payload's opening syntax (`<img src=x onerror=`, `<script>`, etc.) is sitting next to it unescaped, but the full string didn't survive. Worth a manual look, usually means a filter is mangling one part.
- no verdict — reflection was HTML-encoded (`&lt;script&gt;`), or the marker came back without any of the payload around it. Skipped.

Encoded reflections are checked against `html.escape(payload)` before anything else, so `<img src=x onerror=...>` echoed as entities doesn't get flagged.

The DOM pass is a regex, not a browser. It pulls inline scripts and any `<script src>` it can fetch, then looks for a source (`location.search`, `location.hash`, `document.referrer`, `window.name`, ...) and a sink (`innerHTML`, `document.write`, `eval(`, `setTimeout(`, ...) in the same code. Heuristic. It finds candidates, it doesn't prove execution.

## Crawl

Same origin only, fragment stripped, depth limited. Pulls `<a href>` and every `<form>` with a named input. GET and POST forms both get tested; hidden fields and tokens are left in place so the form still submits. Duplicate urls and forms are dropped.

## Report

```json
{
  "reflected": [
    {
      "method": "GET",
      "url": "https://target.tld/search?q=%3Cscript%3E...",
      "parameter": "q",
      "payload": "<script>alert('nxss...')</script>",
      "verdict": "confirmed",
      "context": "<html><body>results for <script>alert('nxss...')</script>..."
    }
  ],
  "dom": [
    {
      "sink": "innerHTML",
      "source": "location.search",
      "url": "https://target.tld/dom?q=1"
    }
  ]
}
```

`context` is the response text around the marker, whitespace collapsed. Usually enough to tell whether you're in an attribute, a text node or a script block without opening the response.

## Exit codes

- `0` — findings, reflected or DOM
- `1` — bad args or unreadable list file
- `2` — clean

Makes it usable in a loop or a CI step without parsing output.

## Known limits

- Reflected and heuristic only. No stored XSS, no headless browser, nothing that proves execution.
- POST forms go out as `application/x-www-form-urlencoded`. Multipart uploads and JSON bodies aren't handled.
- The marker probe means params that only reflect on the second request, or behind a redirect that drops the query, get missed.
- A WAF will rate-limit or block you at default threads. Drop `-t` to 2-3, add `--proxy`, and expect some payloads to die in the filter.
- DOM pass reads scripts as text. Minified bundles produce noisy sink/source pairs.

## todo

- headless pass for actual execution confirmation
- per-host rate limit instead of one global thread count
- JSON body support
- better multipart handling

---

made by Nul1Ro0ts
