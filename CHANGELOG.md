# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] — 2026-12-31

### Upgrading

- **Sandbox and staging customers: set the API base URL.** Call `SupertabConnect.set_base_url()`,
  or pass `supertab_base_url`, before `obtain_license_token()`. Tokens are now requested only
  from the configured Connect API, which is production by default.

### Changed

- **`obtain_license_token()` requests tokens only from the configured Connect API.** A
  `<content>` block whose `server` is on another origin is not selected; the request takes the
  Agreement path instead.

## [1.1.0] — 2026-12-16

### Added

- **`supertab_base_url`** on `obtain_license_token()` — overrides the API host for a single
  call. Defaults to `SupertabConnect.get_base_url()`.
- **`HandleRequestContext.raw_path`** (optional, keyword-only, defaults to `None`): the path
  of the request target as the server received it, without the query string and without any
  decoding or normalising, as `str` or `bytes` (ASGI `scope["raw_path"]` can be passed as
  is). The `robots.txt` / `license.xml` exemption below applies only when it is set. The SDK
  never sets it itself.

### Changed

- **`robots.txt` and `license.xml` are always readable when `raw_path` is passed.**
  `handle_request()` now allows `GET` and `HEAD` requests for `/robots.txt` and
  `/license.xml`, with or without a license token, in every enforcement mode, provided the
  context's `raw_path` is exactly that path and the request URL's path is the same, so a
  site no longer has to skip `handle_request()` for those two files. Without `raw_path` they
  are enforced as before: the URL alone is assembled by the caller (often from the client's
  `Host` header or an already decoded path) and `httpx` removes dot segments from it, so it
  can read as `/robots.txt` while another path is served. Pass `raw_path` only when it is the
  original site-root path as received and the application serves the corresponding public
  file after its own routing or rewrites; otherwise leave it unset. The result is a bare
  allow with no RSL headers, the bot detector is not called, and when analytics is enabled
  the request is recorded with `final_action: "allow"`. A token sent with such a request is
  not verified and not billed, and is recorded as `token_outcome: "not_validated"` (as in
  disabled mode); without one it is `"absent"`. Only the exact, case-sensitive path at the
  site root matches (query string ignored, nothing percent-decoded, no fragment). See the README for what ASGI and
  WSGI servers provide and when it differs from the path as received. The TypeScript and PHP SDKs exempt the same two files;
  the `raw_path` requirement is specific to this SDK, whose callers build the URL. (STC-1190)
- **License-less mint on the Agreement path.** `obtain_license_token()` no longer raises when
  no `<content>` block path-matches the resource. It mints license-less against
  `{supertab_base_url}/token` and lets the backend resolve the merchant system from the
  resource URL and the customer's single Active Agreement, so a `license.xml` that has drifted
  cannot veto a mint backed by a valid Agreement. A matching block still mints against that
  block's own `{server}/token` with the `<license>` chunk attached.
- **`resource` carries the raw resource URL** on both lanes, no longer the matched block's
  `url_pattern`.
- **Supertab-hosted blocks win.** When several `<content>` blocks match, one whose `server`
  is on the `supertab_base_url` host is chosen over a more specific match from another
  provider, so client credentials never go to a third party when a Supertab block also
  matches. Matches the TypeScript and PHP SDKs.

### Internal

- The conformance runner passes a scenario's `request.method` to the SDK (default `GET`), and
  the path of its `request.url` as `raw_path` (the part after the authority, cut at the `?`
  and `#`, nothing decoded; left unset when the URL has no scheme and authority).

## [1.0.0] — 2026-07-15

First stable release. The SDK is now aligned with the TypeScript SDK's feature
set (relay analytics, capture-v2 signals, the self-report status endpoint) and
its public surface is considered stable under semantic versioning.

### Added

- **Self-report status endpoint.** `handle_request()` answers the platform probe
  at `GET /.well-known/supertab/status`. On a valid backend-signed challenge
  (an ES256 JWT scoped to the site origin with `purpose: status-probe`) it
  returns a `HandlerAction.RESPOND` result with the live SDK config —
  `runtime`, `component: {"kind": "python-sdk", version}`, `enforcement`, and
  `eventReporting`. Without a valid challenge it returns a minimal
  `{"supertab": true}` `404`. The probe short-circuits ahead of token
  verification, bot detection, and analytics — no event is emitted.
- **`HandlerAction.RESPOND`** and the `RespondHandlerResult` type — a fully
  formed response the caller serves verbatim without contacting origin.
- **Relay analytics** (off by default; `analytics_enabled=True`). One event per
  request to `/ingest/events`, authenticated with the merchant `api_key`; the
  backend derives merchant identity, so no merchant identifier is sent. Emits
  `schema_version: 2` capture-v2 spoof-detection signals. Fire-and-forget and
  fail-open — analytics can never block, slow, or alter request handling.
- **`analytics_base_url` config option, plus `SupertabConnect.set_analytics_base_url()` /
  `get_analytics_base_url()`.** Points the analytics ingest relay at a specific
  host, independent of `set_base_url` (which stays the base for token
  acquisition / JWKS / verification). Mirrors the existing `base_url` pattern.
- **`HandleRequestContext`** for passing CDN-supplied per-request signals
  (`source_cdn`, `client_ip`, `request_id`, `request_country`, `request_asn`,
  `tls_fingerprint`, `cdn_signals`) onto the analytics event.
- **`User-Agent` header** (`supertab-connect-sdk-python/<version>`) on all
  outbound calls to the Connect backend.

### Changed

- **Analytics defaults to the dedicated ingest service
  (`https://ingest-connect.supertab.co`)** rather than the API host. Only
  affects deployments with `analytics_enabled=True`; the `/ingest/events` path
  and payload are unchanged — traffic just moves to the standalone service.
  Non-prod / local setups should call `set_analytics_base_url()` to avoid
  emitting to prod.
- **`EnforcementMode` values renamed** to match the backend and the TS SDK:
  `SOFT` → `OBSERVE`, `STRICT` → `ENFORCE` (enum members and string values).
  The default was already observe-only — a rename, not a behavior change.

### Fixed

- **Throttled JWKS refresh on key-rotation misses.** When a token's `kid` is absent
  from the cached key set, the SDK refreshes the platform JWKS at most once per minute
  per base URL (single-flight, per-base-URL) instead of clearing the whole cache and
  refetching on every miss. Because `kid` is read from an unverified JWT header, the
  previous behavior let an unauthenticated caller — e.g. via the public
  `/.well-known/supertab/status` endpoint — submit tokens with rotating unknown `kid`s
  to bypass the 48h cache and force a backend fetch per request (and evict cached keys
  used by license verification). Genuine rotations still recover on the first miss;
  signature verification was never bypassed. Applies to both the status-probe and
  license-verification paths.
- **Analytics emits are drained on close.** The HTTP analytics transport now owns
  its own client and in-flight emit tasks; `await client.aclose()` (or exiting an
  `async with` block) flushes outstanding emits within a bounded timeout before
  closing the client. Previously a fire-and-forget emit scheduled just before
  `aclose()` could run afterwards, lazily recreate a fresh HTTP client that was
  never closed (a leak), and race process shutdown. Emission remains fire-and-forget
  and fail-open on the request path.
