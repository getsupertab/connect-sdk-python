# Supertab Connect SDK

Python SDK for [Supertab Connect](https://www.supertab.co/supertab-connect).

[![PyPI](https://img.shields.io/pypi/v/supertab-connect-sdk.svg)](https://pypi.org/project/supertab-connect-sdk/)
[![License](https://img.shields.io/pypi/l/supertab-connect-sdk.svg)](https://github.com/getsupertab/connect-sdk-python/blob/main/LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/getsupertab/connect-sdk-python/ci.yml)](https://github.com/getsupertab/connect-sdk-python/actions/workflows/ci.yml)
[![Python Versions](https://img.shields.io/pypi/pyversions/supertab-connect-sdk.svg)](https://pypi.org/project/supertab-connect-sdk/)
[![Ruff](https://img.shields.io/badge/lint-ruff-46a2f1.svg)](https://docs.astral.sh/ruff/)

Use this package to obtain Supertab license tokens on the customer side and verify
or enforce them on the merchant side.

## Installation

```bash
pip install supertab-connect-sdk
```

Requires Python 3.12 or newer.

## Customer Usage

Obtain a license token for a resource URL:

```python
import asyncio

from supertab_connect import obtain_license_token


async def main() -> None:
    token = await obtain_license_token(
        client_id="your_client_id",
        client_secret="your_client_secret",
        resource_url="https://example.com/premium/article",
    )

    if token is None:
        print("No token required for this usage")
        return

    print(token)


asyncio.run(main())
```

The SDK fetches `license.xml` from the resource origin, finds the best matching
`<content>` entry, and exchanges the client credentials for a license token.

## Merchant Usage

Verify and record license-token usage:

```python
import asyncio

from supertab_connect import SupertabConnect, SupertabConnectConfig


async def main() -> None:
    client = SupertabConnect(
        SupertabConnectConfig(
            api_key="your_api_key",
        )
    )

    async with client:
        result = await client.verify_and_record(
            token="your.jwt.token",
            resource_url="https://example.com/premium/article",
            user_agent="Mozilla/5.0",
            request_headers={"Accept": "text/html"},
        )

    if not result.valid:
        print(f"DENY access: {result.error}")
        return

    print("ALLOW access")


asyncio.run(main())
```

For request-level enforcement, use `SupertabConnect.handle_request()` with an
`httpx.Request`. It extracts the license token from the `Authorization` header,
verifies it, optionally emits a relay analytics event, and applies bot detection
and enforcement mode when no token is present. It returns either
`{"action": HandlerAction.ALLOW, ...}`,
`{"action": HandlerAction.BLOCK, "status": ..., "body": ..., "headers": ...}`, or
`{"action": HandlerAction.RESPOND, "status": ..., "body": ..., "headers": ...}`
(see [Self-report status endpoint](#self-report-status-endpoint) below).

`handle_request()` accepts an optional second argument, a `HandleRequestContext`,
which carries per-request signals supplied by an upstream CDN/proxy
(`source_cdn`, `client_ip`, `request_id`, `request_country`, `request_asn`,
`tls_fingerprint`, and `cdn_signals`). These are recorded on the analytics event
when present; for direct SDK use the context can be omitted. It also takes an
optional `raw_path`, which `/robots.txt` and `/license.xml` need in order to be
always readable; see
[`robots.txt` and `license.xml`](#robotstxt-and-licensexml) below.

`cdn_signals` is a `CdnRequestSignals` object carrying the richer
spoof-detection signals that cannot be read from the portable request — TLS
fingerprinting fields, the verified-bot category, the negotiated protocol, and
so on. These are platform-specific (for example, Cloudflare exposes them on
`request.cf`), so the SDK takes them from the caller rather than extracting them
itself. Everything left unset stays `null` on the event.

### `robots.txt` and `license.xml`

`GET` and `HEAD` requests for `/robots.txt` and `/license.xml` can be allowed
in every enforcement mode, with or without a license token, so crawlers can read
both files before they hold a license. **This applies only when you pass the
request's raw path as `HandleRequestContext(raw_path=...)`.** Without it, or with
`raw_path=None`, these requests go through normal enforcement exactly like any
other path, as in earlier releases.

When it applies, the result is a bare `{"action": HandlerAction.ALLOW}` with no
RSL headers (also in observe mode), the bot detector is not called, and when
analytics is enabled the decision is recorded with `final_action: "allow"`. A
license token sent with the request is not verified and not billed, whatever the
`Authorization` header says; the event records `token_outcome: "not_validated"`
when one is present (as in disabled mode) and `"absent"` otherwise.

`raw_path` is required because the SDK cannot trust the `httpx.Request` URL on
its own: you build that URL, usually from the client's `Host` header and often
from a path your framework has already decoded, and `httpx` removes literal dot
segments when it parses it. So the URL can read as `/robots.txt` while your
application serves another path, for example `Host: example.com/robots.txt?`
with a request for `/article`, or `/robots.txt%3F/archive` once a framework has
decoded the `%3F` into a real `?`.

Pass `raw_path` only when it is the original site-root path of the request as
received, and your application serves the corresponding public file for that
request after its own routing and rewrites. Otherwise leave it unset, and the
request is handled as before. It is a `str`, or `bytes` as ASGI supplies it,
with no query string, nothing percent-decoded and no dot segments removed. The
exemption applies only when `raw_path` is exactly `/robots.txt` or
`/license.xml` and the URL's path is that same path (case-sensitive, at the
site root, no trailing slash, query string ignored, never a URL with a
fragment), and the method is exactly `GET` or `HEAD`. Anything else, including
bytes that are not ASCII, is simply not exempt. The SDK has no framework
adapters and cannot fill `raw_path` in for you. What servers provide:

- **ASGI**: `scope["raw_path"]`, which the ASGI spec defines as the path bytes
  as received, without the query string. It is optional; when it is missing
  the exemption does not apply. Uvicorn prefixes its configured `root_path` to
  it, and Starlette's `Mount` passes it to a mounted sub-app unchanged, so
  under a `root_path` or a mount prefix it is not `/robots.txt` and the
  exemption does not apply. Do not use `scope["path"]` or anything built from
  it, such as Starlette's `request.url.path`: it is decoded.

  ```python
  context = HandleRequestContext(raw_path=request.scope.get("raw_path"))
  result = await client.handle_request(httpx_request, context)
  ```

- **WSGI**: PEP 3333 has no raw path. gunicorn sets `environ["RAW_URI"]`, and
  Werkzeug's development server sets `RAW_URI` and `REQUEST_URI`, to the
  request target including its query string, so cut it at the `?`. Werkzeug
  fills both after CPython's `http.server` has collapsed leading slashes, so
  `//robots.txt` arrives there as `/robots.txt` and, with the snippet below, is
  exempt even though the request target was not exactly `/robots.txt`. If you
  need the exact target under Werkzeug's development server, leave `raw_path`
  unset. An absolute-form target
  (`GET https://example.com/robots.txt HTTP/1.1`) keeps its scheme and
  authority in these values; the snippet below passes nothing for it, so it
  is not exempt. Do not use `PATH_INFO`, which gunicorn and Werkzeug
  percent-decode.

  ```python
  raw_uri = environ.get("RAW_URI") or environ.get("REQUEST_URI")
  raw_path = raw_uri.split("?", 1)[0] if raw_uri and raw_uri.startswith("/") else None
  context = HandleRequestContext(raw_path=raw_path)
  ```

`httpx.Request` uppercases the method, so a request received as `get` or `head`
is seen as `GET` or `HEAD` and can be exempt. If that matters for your server,
reject such methods before calling `handle_request()`.

See the `examples` directory for complete merchant and customer examples.

## Self-report status endpoint

`handle_request()` also answers the platform's self-report probe at
`GET /.well-known/supertab/status`, which powers the portal's live-health view.
When the request carries a valid backend-signed challenge
(`Authorization: Bearer <challenge>`, an ES256 JWT scoped to the site origin with
`purpose: status-probe`), the SDK returns a `RESPOND` result reporting its live
config:

```json
{
  "runtime": "cloudflare",
  "component": { "kind": "python-sdk", "version": "1.1.0" },
  "enforcement": "observe",
  "eventReporting": false
}
```

`runtime` comes from `HandleRequestContext.source_cdn` (or `null` for direct
invocation). Without a valid challenge the SDK returns a minimal
`{"supertab": true}` with a `404` status, disclosing nothing about the
deployment. The probe short-circuits ahead of token verification, bot detection,
and analytics — no event is emitted. Both responses set `Cache-Control:
no-store`.

A `RESPOND` result must be served to the caller **verbatim** (status, body, and
headers) without forwarding to origin; it is distinguished from `ALLOW` / `BLOCK`
by `result["action"] == HandlerAction.RESPOND`.

## Analytics

The SDK can emit one analytics event per request to the Supertab Connect
**relay** endpoint at `/ingest/events`, served by the dedicated ingest service
(`https://ingest-connect.supertab.co`) — separate from the API host used for
token acquisition / JWKS / verification. This is **off by default** — enable it
by passing `analytics_enabled=True`:

```python
from supertab_connect import SupertabConnect, SupertabConnectConfig

client = SupertabConnect(
    SupertabConnectConfig(
        api_key="stc_live_your_api_key",
        analytics_enabled=True,
    )
)
```

**No extra credentials are required.** Analytics requests are authenticated with
your configured merchant `api_key` using `Authorization: Bearer <api_key>`. The
backend derives merchant identity from the API key, so the SDK sends **no
merchant identifier** in the analytics payload.

Each `AnalyticsEvent` captures the request id, source CDN, a normalized client
IP, the request path (with percent-encoding preserved), method, and selected
headers — plus, when an upstream CDN exposes them via `HandleRequestContext`, the
request country, ASN, TLS fingerprint, and HTTP Message Signature headers — along
with the verification/enforcement decision for the request.

Events emit at **`schema_version: 2`** ("capture v2"), which adds raw
spoof-detection signals for query-time classification in the warehouse (the SDK
never classifies — it emits raw signals only):

- **Portable header signals**, read directly from the request: `sec_fetch_*`,
  the `sec_ch_ua*` client hints, `accept`, `host`, `has_cookies`, and
  `header_names` — the lowercased, deduped, sorted set of request-header names
  with edge-injected headers (`cf-*`, `fastly-*`, `cloudfront-*`,
  `x-forwarded-*`, `x-real-ip`, the synthesized `Host`, …) stripped so it
  reflects only what the client sent.
- **Query-string derived signals**: `query_length`, `query_param_count`, and
  `query_suspicious` (a coarse exploit-marker heuristic). The raw query string
  is **never** stored.
- **CDN plumbing** supplied via `HandleRequestContext.cdn_signals`:
  `accept_encoding`, `http_protocol`, `tls_version`, `tls_cipher`,
  `tls_client_hello_length`, `tls_client_extensions_sha1`, `as_organization`,
  `client_tcp_rtt`, `cdn_verified_bot_category`, `request_priority`, and
  `tls_fingerprint_ja4`.

`accept`, `sec_ch_ua`, and `as_organization` are truncated to 512 characters.
Every capture-v2 field is fail-open: anything unavailable is emitted as `null`.

**Fail-open:** analytics emission is fire-and-forget and can never block, slow,
or alter request handling. If emission fails, the error is swallowed and the
request proceeds exactly as it would with analytics disabled. Analytics is sent
only to the relay at `/ingest/events`, independent of billing event recording.

Because emission is fire-and-forget, close the client when you are done so
in-flight events are not lost: `await client.aclose()` (or an `async with
SupertabConnect(...) as client:` block) drains outstanding emits — bounded by a
short timeout — and releases the underlying HTTP client. The drain never blocks
request handling; it only applies at teardown.

Point analytics at another environment with the `analytics_base_url` config
option (or `SupertabConnect.set_analytics_base_url(...)`) — precedence is
per-instance `analytics_base_url` > `set_analytics_base_url()` > the ingest
default. This is independent of `supertab_base_url` / `set_base_url(...)`, which
control the API host for token acquisition / JWKS / verification; changing that
no longer moves analytics traffic.

For advanced use, the `AnalyticsTransport` protocol lets you inject a custom
transport (for example, an in-memory recorder in tests) via the internal
`analytics_transport` config field; `AnalyticsEvent` and `HandleRequestContext`
are exported from the package root.

### Native Fastly logging (not applicable to the Python SDK)

The TypeScript SDK can deliver analytics through a **native Fastly Compute
logging endpoint** (`FastlyLogTransport` / the `logEndpoint` option on
`fastlyHandleRequests`) instead of the HTTP relay, letting Fastly ship events
off-path to S3. That path is intentionally **not ported here**: Python does not
run on Fastly Compute (the `fastly:logger` built-in has no Python equivalent),
and — consistent with this SDK's design — the Python SDK does not embed CDN edge
handlers, receiving CDN-derived signals through `HandleRequestContext` instead.

If you need to deliver analytics somewhere other than the relay (for example, to
a log shipper that forwards to S3/Tinybird), implement the `AnalyticsTransport`
protocol and pass it via the `analytics_transport` config field.

## Error Handling

Customer-side token retrieval raises `SupertabConnectError` when `license.xml`
cannot be fetched or parsed, no matching content block exists, or the token
endpoint fails.

Merchant-side token verification returns typed result objects instead of raising
for normal invalid-token cases. Invalid tokens include a reason and a human
readable error.

## Typing

This package ships inline type hints and includes a `py.typed` marker for type
checkers.

## Documentation

See the [Supertab Connect Python SDK docs](https://connect-docs.supertab.co/reference/sdk/python)
for the full API reference.

## Development

This project uses `hatchling` as the build backend.

See [DEVELOPMENT.md](DEVELOPMENT.md) for local setup, Git hooks, and CI-aligned development commands.

## Links

- [Documentation](https://connect-docs.supertab.co/reference/sdk/python)
- [Repository](https://github.com/getsupertab/connect-sdk-python)
- [Issues](https://github.com/getsupertab/connect-sdk-python/issues)
- [License](LICENSE)
