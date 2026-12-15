"""robots.txt and license.xml are readable without a license token in every enforcement mode.

STC-1190. Mirrors connect-sdk-typescript ``tests/public-files.test.ts`` and connect-sdk-php
``tests/SupertabConnectPublicFilesTest.php`` so the three SDKs are tested on the same inputs.
"""

import copy
import pickle
from dataclasses import dataclass, fields, replace
from urllib.parse import unquote

import httpx
import pytest

from supertab_connect.analytics.types import AnalyticsEvent
from supertab_connect.merchant.client import SupertabConnect
from supertab_connect.types import (
    EnforcementMode,
    HandleRequestContext,
    HandlerAction,
    InvalidLicenseToken,
    LicenseTokenInvalidReason,
    SupertabConnectConfig,
    ValidLicenseToken,
)

from tests.merchant.constants import SUPERTAB_BASE_URL

ORIGIN = "https://example.com"
PUBLIC_PATHS = ["/robots.txt", "/license.xml"]
MODES = [EnforcementMode.ENFORCE, EnforcementMode.OBSERVE, EnforcementMode.DISABLED]


class RecordingTransport:
    def __init__(self) -> None:
        self.events: list[AnalyticsEvent] = []

    def emit(self, event: AnalyticsEvent) -> None:
        self.events.append(event)


class Harness:
    """One SDK instance whose bot detector counts every request as a bot.

    The outcome therefore never rests on the detector's heuristics, and any token verification
    that does run goes through a stub that records the call (so no billing event is sent).
    """

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._monkeypatch = monkeypatch
        self.transport = RecordingTransport()
        self.bot_detector_calls = 0
        self.verify_calls: list[dict] = []
        # Any verification that does run rejects, so an ALLOW can only mean it was skipped.
        self.verification: ValidLicenseToken | InvalidLicenseToken = InvalidLicenseToken(
            reason=LicenseTokenInvalidReason.EXPIRED,
            error="expired",
        )

        async def stub_verify_and_record_event(**kwargs):
            self.verify_calls.append(kwargs)
            return self.verification

        monkeypatch.setattr("supertab_connect.merchant.client.verify_and_record_event", stub_verify_and_record_event)

    def sdk(self, enforcement: EnforcementMode = EnforcementMode.ENFORCE) -> SupertabConnect:
        def bot_detector(request: httpx.Request) -> bool:
            self.bot_detector_calls += 1
            return True

        return SupertabConnect(
            SupertabConnectConfig(
                api_key="merchant-key",
                enforcement=enforcement,
                bot_detector=bot_detector,
                analytics_transport=self.transport,
            ),
            reset=True,
        )


@pytest.fixture(autouse=True)
def _reset_singleton():
    SupertabConnect.reset_instance()
    SupertabConnect.set_base_url(SUPERTAB_BASE_URL)
    yield
    SupertabConnect.reset_instance()
    SupertabConnect.set_base_url(SUPERTAB_BASE_URL)


@pytest.fixture()
def harness(monkeypatch: pytest.MonkeyPatch) -> Harness:
    return Harness(monkeypatch)


def _target(path: str) -> HandleRequestContext:
    """The context a caller passes: the request target's path, cut at the "?", nothing decoded.

    A fragment is never part of a request target, so it is cut off as well.
    """
    return HandleRequestContext(raw_path=path.split("?", 1)[0].split("#", 1)[0])


def _request(
    path_and_query: str,
    *,
    method: str = "GET",
    authorization: str | None = None,
) -> httpx.Request:
    headers = {"User-Agent": "SupertabBot/1.0"}
    if authorization is not None:
        headers["Authorization"] = authorization
    return httpx.Request(method, f"{ORIGIN}{path_and_query}", headers=headers)


# --- No token: GET and HEAD on the two files are always allowed ---


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_allows_a_bot_without_a_token(harness: Harness, path: str, method: str, mode: EnforcementMode):
    result = await harness.sdk(mode).handle_request(_request(path, method=method), _target(path))

    # A bare allow: no block, and no RSL signal headers even in observe mode.
    assert result == {"action": HandlerAction.ALLOW}
    assert harness.bot_detector_calls == 0

    # Analytics still records the request, as an allowed one.
    assert len(harness.transport.events) == 1
    event = harness.transport.events[0]
    assert event.path == path
    assert event.method == method
    assert event.has_token is False
    assert event.token_outcome == "absent"
    assert event.final_action == "allow"
    assert event.enforcement_mode == mode.value

    # No token, so no verification and no billing event.
    assert harness.verify_calls == []


@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_ignores_the_query_string(harness: Harness, path: str):
    result = await harness.sdk().handle_request(_request(f"{path}?v=1"), _target(path))

    assert result == {"action": HandlerAction.ALLOW}
    assert harness.bot_detector_calls == 0


@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_a_non_license_authorization_header_is_not_a_token(harness: Harness, path: str):
    # The SDK only treats "License <token>" as a token; a Bearer header is "no token"
    # everywhere, so the request is still exempt here.
    result = await harness.sdk().handle_request(_request(path, authorization="Bearer something"), _target(path))

    assert result == {"action": HandlerAction.ALLOW}
    assert harness.verify_calls == []


# --- No token: everything else is unchanged ---


async def test_another_path_still_blocks_in_enforce_mode(harness: Harness):
    result = await harness.sdk().handle_request(_request("/article"))

    assert result["action"] is HandlerAction.BLOCK
    assert result.get("status") == 401
    assert harness.bot_detector_calls == 1
    assert harness.transport.events[0].final_action == "block"
    assert harness.transport.events[0].token_outcome == "absent"


async def test_another_path_still_signals_in_observe_mode(harness: Harness):
    result = await harness.sdk(EnforcementMode.OBSERVE).handle_request(_request("/article"))

    assert result["action"] is HandlerAction.ALLOW
    assert result["headers"]["X-RSL-Status"] == "token_required"
    assert harness.transport.events[0].final_action == "observe"


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", ""])
@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_other_methods_on_the_public_paths_keep_the_old_behaviour(harness: Harness, path: str, method: str):
    blocked = await harness.sdk().handle_request(_request(path, method=method), _target(path))

    assert blocked["action"] is HandlerAction.BLOCK
    assert blocked.get("status") == 401
    assert harness.bot_detector_calls == 1
    assert harness.transport.events[0].final_action == "block"
    assert harness.transport.events[0].token_outcome == "absent"

    signalled = await harness.sdk(EnforcementMode.OBSERVE).handle_request(_request(path, method=method), _target(path))

    assert signalled["action"] is HandlerAction.ALLOW
    assert signalled["headers"]["X-RSL-Status"] == "token_required"


@pytest.mark.parametrize("method", ["get", "head", "Get", None])
@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_a_method_that_is_not_exactly_get_or_head_is_not_exempt(harness: Harness, path: str, method: str | None):
    # httpx.Request uppercases the method it is constructed with, so a request can only carry
    # one of these if the caller set it afterwards. The SDK compares it as it finds it:
    # lowercase is a different method on the wire, and None means the caller did not say.
    request = _request(path)
    request.method = method

    result = await harness.sdk().handle_request(request, _target(path))

    assert result["action"] is HandlerAction.BLOCK
    assert harness.bot_detector_calls == 1


# Only the exact, case-sensitive path at the site root counts. Nothing is decoded.
NOT_PUBLIC = [
    "",
    "/",
    "/article",
    "/blog/robots.txt",
    "/blog/license.xml",
    "/a/license.xml",
    "/robots.txt/",
    "/license.xml/",
    "/Robots.txt",
    "/ROBOTS.TXT",
    "/License.xml",
    "/robots.txt.bak",
    "/license.xml.gz",
    "/xrobots.txt",
    "//robots.txt",
    "/robots%2Etxt",
    "/robots.tx%74",
    "/license%2Exml",
    "/%2e%2e/robots.txt",
    "/a/%2E%2E/robots.txt",
    "/static/.%2e/license.xml",
    "/robots.txt;v=1",
    "/robots.txt%00",
    "/robots.txt%3Fv=1",
    "/robots.txt#top",
    "/robots.txt#",
    "/article?next=/robots.txt",
    "/article?file=/license.xml",
    "/article?/robots.txt",
    "/article#/robots.txt",
    "?next=/robots.txt",
]


@pytest.mark.parametrize("path", NOT_PUBLIC)
async def test_similar_paths_are_not_exempt(harness: Harness, path: str):
    # The raw path is what the application received, so the URL and it agree; still not exempt.
    result = await harness.sdk().handle_request(_request(path), _target(path))

    assert result["action"] is HandlerAction.BLOCK
    assert result.get("status") == 401
    assert harness.bot_detector_calls == 1
    assert len(harness.transport.events) == 1
    assert harness.transport.events[0].final_action == "block"


# httpx removes literal dot segments when it parses a URL, so an httpx.Request for one of
# these already carries the public file's path. Only the raw path shows what was requested.
# (Percent-encoded dot segments are kept, and are in NOT_PUBLIC.)
NORMALISED_TO_PUBLIC = [
    "/static/../robots.txt",
    "/./robots.txt",
    "/./license.xml",
]


@pytest.mark.parametrize("path", NORMALISED_TO_PUBLIC)
async def test_a_url_httpx_has_already_normalised_is_not_exempt_without_a_raw_path(harness: Harness, path: str):
    request = _request(path)
    assert request.url.raw_path.decode() in PUBLIC_PATHS

    assert (await harness.sdk().handle_request(request))["action"] is HandlerAction.BLOCK


@pytest.mark.parametrize("path", NORMALISED_TO_PUBLIC)
async def test_a_normalised_url_is_not_exempt_when_the_raw_path_says_otherwise(harness: Harness, path: str):
    result = await harness.sdk().handle_request(_request(path), HandleRequestContext(raw_path=path))

    assert result["action"] is HandlerAction.BLOCK


# --- No raw path: the exemption does not apply, and nothing changes from before it existed ---


async def _handle_without_token(harness: Harness, mode: EnforcementMode, request: httpx.Request, context):
    """Run one token-less request through a fresh SDK instance; return what compares across paths."""
    harness.transport.events.clear()
    harness.verify_calls.clear()
    harness.bot_detector_calls = 0

    result = await harness.sdk(mode).handle_request(request, context)

    assert len(harness.transport.events) == 1
    comparable_event = replace(harness.transport.events[0], path="", timestamp="", request_id="")
    return result, comparable_event, len(harness.verify_calls), harness.bot_detector_calls


@pytest.mark.parametrize("context", [None, HandleRequestContext(), HandleRequestContext(source_cdn="cloudflare")])
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_without_a_raw_path_the_public_files_are_handled_as_any_other_path(
    harness: Harness, path: str, method: str, mode: EnforcementMode, context: HandleRequestContext | None
):
    # The URL alone is assembled by the caller and may not be the path that is served, so it
    # never grants the exemption on its own.
    expected = await _handle_without_token(harness, mode, _request("/article", method=method), context)
    actual = await _handle_without_token(harness, mode, _request(path, method=method), context)

    assert actual == expected
    assert actual[3] == 1, "handled by the bot detector, as before"
    if mode is EnforcementMode.ENFORCE:
        assert actual[0]["action"] is HandlerAction.BLOCK
        assert actual[0].get("status") == 401
    if mode is EnforcementMode.OBSERVE:
        assert actual[0]["headers"]["X-RSL-Status"] == "token_required"


def _request_from_decoded_path(raw_target: bytes) -> tuple[httpx.Request, dict]:
    """An ``httpx.Request`` that a caller assembles by hand from the decoded ASGI path.

    The server percent-decodes the path into ``scope["path"]`` and keeps the bytes it received
    in ``scope["raw_path"]``. A caller that builds the URL as ``f"https://{host}{scope['path']}"``
    plus the query string turns an encoded "?" in the path into a real one.
    """
    raw_path, _, query_string = raw_target.partition(b"?")
    scope = {
        "type": "http",
        "method": "GET",
        "scheme": "https",
        "server": ("example.com", 443),
        "path": unquote(raw_path.decode("ascii")),
        "raw_path": raw_path,
        "query_string": query_string,
        "headers": [(b"host", b"example.com"), (b"user-agent", b"SupertabBot/1.0")],
    }
    url = f"https://example.com{scope['path']}"
    if query_string:
        url += "?" + query_string.decode("latin-1")
    return httpx.Request("GET", url, headers={"User-Agent": "SupertabBot/1.0"}), scope


async def test_an_encoded_question_mark_in_a_url_built_from_the_decoded_path_is_not_exempt(harness: Harness):
    # GET /robots.txt%3F/archive: the app routes /robots.txt?/archive, while httpx reads
    # "?/archive" as the query and sees the path /robots.txt.
    request, scope = _request_from_decoded_path(b"/robots.txt%3F/archive")
    assert request.url.raw_path == b"/robots.txt?/archive"
    assert scope["raw_path"] == b"/robots.txt%3F/archive"

    without_raw_path = await harness.sdk().handle_request(request)
    with_raw_path = await harness.sdk().handle_request(request, HandleRequestContext(raw_path=scope["raw_path"]))

    assert without_raw_path["action"] is HandlerAction.BLOCK
    assert without_raw_path.get("status") == 401
    assert with_raw_path["action"] is HandlerAction.BLOCK
    assert harness.bot_detector_calls == 2


async def test_a_path_injected_through_the_host_header_is_not_exempt_without_a_raw_path(harness: Harness):
    # GET /article with "Host: example.com/robots.txt?", and a caller that builds
    # f"https://{host}{path}".
    host, target = "example.com/robots.txt?", "/article"
    request = httpx.Request("GET", f"https://{host}{target}", headers={"User-Agent": "SupertabBot/1.0"})
    assert request.url.raw_path.split(b"?", 1)[0] == b"/robots.txt"

    result = await harness.sdk().handle_request(request)

    assert result["action"] is HandlerAction.BLOCK
    assert result.get("status") == 401
    assert harness.bot_detector_calls == 1


# --- Token present: identical to any other path ---


async def _handle_with_token(harness: Harness, mode: EnforcementMode, path: str, authorization: str):
    """Run one request through a fresh SDK instance and return what can be compared across paths.

    The context carries a matching raw path, so on the public files the exemption would apply
    if it were not for the token: what is compared is the token path winning over it.
    """
    harness.transport.events.clear()
    harness.verify_calls.clear()
    harness.bot_detector_calls = 0

    result = await harness.sdk(mode).handle_request(_request(path, authorization=authorization), _target(path))

    assert len(harness.transport.events) == 1
    event = harness.transport.events[0]
    assert event.path == path
    comparable_event = replace(event, path="", timestamp="", request_id="")
    return result, comparable_event, len(harness.verify_calls), harness.bot_detector_calls


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_an_invalid_token_is_handled_as_on_any_other_path(harness: Harness, path: str, mode: EnforcementMode):
    expected = await _handle_with_token(harness, mode, "/article", "License any-token")
    result, event, verify_calls, bot_detector_calls = await _handle_with_token(
        harness, mode, path, "License any-token"
    )

    assert bot_detector_calls == 0
    assert (event, verify_calls, bot_detector_calls) == expected[1:]
    assert event.has_token is True
    assert event.enforcement_mode == mode.value

    if mode is EnforcementMode.DISABLED:
        # DISABLED never verifies: allowed, reported as not validated.
        assert result == {"action": HandlerAction.ALLOW}
        assert verify_calls == 0
        assert event.token_outcome == "not_validated"
        return

    assert verify_calls == 1
    assert harness.verify_calls[0]["token"] == "any-token"
    assert harness.verify_calls[0]["url"] == f"{ORIGIN}{path}"
    assert result["action"] is HandlerAction.BLOCK
    assert result.get("status") == 401
    assert event.token_outcome == "expired"
    assert event.final_action == "block"


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_a_valid_token_is_handled_as_on_any_other_path(harness: Harness, path: str, mode: EnforcementMode):
    harness.verification = ValidLicenseToken(license_id="lic_123", payload={})

    expected = await _handle_with_token(harness, mode, "/article", "License any-token")
    actual = await _handle_with_token(harness, mode, path, "License any-token")
    result, event, verify_calls, bot_detector_calls = actual

    assert actual == expected
    assert result == {"action": HandlerAction.ALLOW}
    assert bot_detector_calls == 0
    assert event.has_token is True
    assert event.final_action == "allow"

    if mode is EnforcementMode.DISABLED:
        assert verify_calls == 0
        assert event.token_outcome == "not_validated"
        return

    # Verified, and the usage is recorded, exactly as on /article.
    assert verify_calls == 1
    assert event.token_outcome == "valid"


@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_a_token_is_still_verified_on_other_methods(harness: Harness, path: str):
    result = await harness.sdk().handle_request(
        _request(path, method="POST", authorization="License any-token"), _target(path)
    )

    assert len(harness.verify_calls) == 1
    assert result["action"] is HandlerAction.BLOCK


@pytest.mark.parametrize("authorization", ["license any-token", "LICENSE\tany-token"])
@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_a_token_with_a_lowercase_scheme_or_other_whitespace_is_still_verified(
    harness: Harness, path: str, authorization: str
):
    # This SDK reads the scheme case-insensitively and splits on any whitespace.
    result = await harness.sdk().handle_request(_request(path, authorization=authorization), _target(path))

    assert len(harness.verify_calls) == 1
    assert result["action"] is HandlerAction.BLOCK


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("authorization", ["License ", "License", "license  "])
@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_an_empty_license_token_is_handled_as_on_any_other_path(
    harness: Harness, path: str, authorization: str, mode: EnforcementMode
):
    # A License header with nothing after it is not a bare read of the file: the client tried
    # to present a token. It gets whatever any other path gets, not the exemption.
    expected = await _handle_with_token(harness, mode, "/article", authorization)
    actual = await _handle_with_token(harness, mode, path, authorization)

    assert actual == expected
    assert actual[3] == 1, "handled by the bot detector, as before"
    if mode is EnforcementMode.ENFORCE:
        assert actual[0]["action"] is HandlerAction.BLOCK
        assert actual[0].get("status") == 401


def _request_with_authorization_fields(path: str, *values: str) -> httpx.Request:
    """A request that carries each value as its own Authorization field, as sent on the wire."""
    headers = [("User-Agent", "SupertabBot/1.0")] + [("Authorization", value) for value in values]
    return httpx.Request("GET", f"{ORIGIN}{path}", headers=headers)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "values",
    [
        pytest.param(("License", "Bearer x"), id="empty License field first"),
        pytest.param(("Bearer x", "License"), id="empty License field last"),
        pytest.param(("License any-token", "Bearer x"), id="License token first"),
        pytest.param(("Bearer x", "License any-token"), id="License token last"),
        pytest.param(("Bearer x", "license\tany-token"), id="lowercase License scheme"),
    ],
)
@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_a_license_scheme_in_any_of_several_authorization_fields_is_not_exempt(
    harness: Harness, path: str, values: tuple[str, ...], mode: EnforcementMode
):
    # httpx joins repeated fields into one value ("License, Bearer x"), which the token parser
    # does not read as a License token. The client still presented the License scheme, so the
    # request is handled as on any other path, not as a bare read of the file.
    request = _request_with_authorization_fields(path, *values)
    assert request.headers["authorization"] == ", ".join(values)

    expected = await _handle_without_token(
        harness, mode, _request_with_authorization_fields("/article", *values), _target("/article")
    )
    actual = await _handle_without_token(harness, mode, request, _target(path))

    # Whatever the joined value amounts to (no token, or a token that fails verification), the
    # public file gets exactly what /article gets.
    assert actual == expected
    if mode is EnforcementMode.ENFORCE:
        assert actual[0]["action"] is HandlerAction.BLOCK
        assert actual[0].get("status") == 401


@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_several_authorization_fields_without_a_license_scheme_are_still_exempt(harness: Harness, path: str):
    request = _request_with_authorization_fields(path, "Bearer x", "Basic eA==")

    result = await harness.sdk().handle_request(request, _target(path))

    assert result == {"action": HandlerAction.ALLOW}
    assert harness.bot_detector_calls == 0
    assert harness.verify_calls == []


# --- Raw path: the decision is made on the path the application really serves ---


@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_allows_when_the_url_and_the_raw_path_agree(harness: Harness, path: str):
    result = await harness.sdk().handle_request(_request(f"{path}?v=1"), HandleRequestContext(raw_path=path))

    assert result == {"action": HandlerAction.ALLOW}
    assert harness.bot_detector_calls == 0


@pytest.mark.parametrize(
    "raw_path",
    [
        "/article",
        "/static/../robots.txt",
        "/%2e%2e/robots.txt",
        # Compared as given: no query stripping, decoding or normalising.
        "/robots.txt?v=1",
        "/robots%2Etxt",
        "/x/../robots.txt",
        "/robots.txt/",
        "/Robots.txt",
        "robots.txt",
        "",
    ],
)
async def test_the_raw_path_must_match_as_well_as_the_url(harness: Harness, raw_path: str):
    result = await harness.sdk().handle_request(_request("/robots.txt"), HandleRequestContext(raw_path=raw_path))

    assert result["action"] is HandlerAction.BLOCK
    assert harness.transport.events[0].final_action == "block"


async def test_the_raw_path_cannot_exempt_a_url_that_does_not_match(harness: Harness):
    result = await harness.sdk().handle_request(_request("/article"), HandleRequestContext(raw_path="/robots.txt"))

    assert result["action"] is HandlerAction.BLOCK


@pytest.mark.parametrize("raw_path", ["/license.xml", b"/license.xml"])
async def test_a_robots_txt_url_with_the_license_xml_raw_path_is_not_exempt(harness: Harness, raw_path: str | bytes):
    # Each is a public path on its own, but they name different files.
    result = await harness.sdk().handle_request(_request("/robots.txt"), HandleRequestContext(raw_path=raw_path))

    assert result["action"] is HandlerAction.BLOCK
    assert harness.bot_detector_calls == 1


@pytest.mark.parametrize("raw_path", ["/robots.txt", b"/robots.txt"])
async def test_a_license_xml_url_with_the_robots_txt_raw_path_is_not_exempt(harness: Harness, raw_path: str | bytes):
    result = await harness.sdk().handle_request(_request("/license.xml"), HandleRequestContext(raw_path=raw_path))

    assert result["action"] is HandlerAction.BLOCK
    assert harness.bot_detector_calls == 1


@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize("path", PUBLIC_PATHS)
async def test_a_raw_path_given_as_bytes_is_accepted(harness: Harness, path: str, method: str):
    # ASGI servers hand over scope["raw_path"] as bytes.
    result = await harness.sdk().handle_request(
        _request(f"{path}?v=1", method=method), HandleRequestContext(raw_path=path.encode())
    )

    assert result == {"action": HandlerAction.ALLOW}
    assert harness.bot_detector_calls == 0
    assert harness.transport.events[0].final_action == "allow"


@pytest.mark.parametrize(
    "raw_path",
    [
        b"/article",
        b"/robots.txt?v=1",
        b"/robots%2Etxt",
        b"/static/../robots.txt",
        b"/Robots.txt",
        b"robots.txt",
        b"",
        # Not ASCII: never a public path, and never an error.
        b"/robots.txt\xff",
        b"\xff/robots.txt",
        "/robots.txt\u00e9".encode(),
        b"\x80",
    ],
)
async def test_a_raw_path_given_as_bytes_must_match_exactly(harness: Harness, raw_path: bytes):
    result = await harness.sdk().handle_request(_request("/robots.txt"), HandleRequestContext(raw_path=raw_path))

    assert result["action"] is HandlerAction.BLOCK
    assert result.get("status") == 401
    assert harness.bot_detector_calls == 1


@pytest.mark.parametrize("raw_path", ["/robots.txt\u00e9", "/r\u00f6bots.txt", "/robots.txt\x00"])
async def test_a_raw_path_string_that_is_not_ascii_is_not_exempt(harness: Harness, raw_path: str):
    result = await harness.sdk().handle_request(_request("/robots.txt"), HandleRequestContext(raw_path=raw_path))

    assert result["action"] is HandlerAction.BLOCK


# A caller that assembles the URL from the client's Host header and the request target, and
# passes the request target's path as raw_path (what a WSGI/ASGI integration has to hand).
SPOOFED = [
    # (Host header, request target)
    pytest.param("example.com/robots.txt?", "/article", id="path injected through the Host header"),
    pytest.param("example.com/robots.txt#", "/article", id="path injected through the Host header, as a fragment"),
    pytest.param("example.com/license.xml?", "/article", id="license.xml injected through the Host header"),
    pytest.param("example.com", "/static/../robots.txt", id="dot segments in the request target"),
    pytest.param("example.com", "/%2e%2e/robots.txt", id="encoded dot segments in the request target"),
    pytest.param("example.com", "/article?/robots.txt", id="public path only in the query string"),
]


@pytest.mark.parametrize(("host", "target"), SPOOFED)
async def test_a_request_that_only_looks_like_a_public_file_is_not_exempt(harness: Harness, host: str, target: str):
    request = httpx.Request("GET", f"https://{host}{target}", headers={"User-Agent": "SupertabBot/1.0"})
    context = HandleRequestContext(raw_path=target.split("?", 1)[0])

    result = await harness.sdk().handle_request(request, context)

    assert result["action"] is HandlerAction.BLOCK
    assert result.get("status") == 401
    assert harness.bot_detector_calls == 1


async def test_a_fragment_in_the_url_is_never_exempt_even_without_a_raw_path(harness: Harness):
    # A request target cannot carry a fragment, so a URL that has one was not built from one.
    request = httpx.Request(
        "GET", "https://example.com/robots.txt#/article", headers={"User-Agent": "SupertabBot/1.0"}
    )

    assert (await harness.sdk().handle_request(request))["action"] is HandlerAction.BLOCK


# --- HandleRequestContext built or stored before raw_path existed ---


def test_raw_path_is_keyword_only_and_defaults_to_none():
    raw_path_field = [f for f in fields(HandleRequestContext) if f.name == "raw_path"][0]
    assert raw_path_field.kw_only is True
    assert HandleRequestContext().raw_path is None
    assert HandleRequestContext(None, raw_path="/robots.txt").raw_path == "/robots.txt"
    with pytest.raises(TypeError):
        HandleRequestContext(None, None, None, None, None, None, None, "/robots.txt")  # ty: ignore[too-many-positional-arguments]

    # Positional construction with the seven fields that existed before.
    positional = HandleRequestContext("cloudflare", "203.0.113.7", "req-1", "DE", 64496, "ja3", None)
    assert positional.raw_path is None
    assert positional == HandleRequestContext(
        source_cdn="cloudflare",
        client_ip="203.0.113.7",
        request_id="req-1",
        request_country="DE",
        request_asn=64496,
        tls_fingerprint="ja3",
    )


@dataclass(frozen=True)
class _ContextWithOwnField(HandleRequestContext):
    """A caller's subclass that adds its own defaulted field, as was possible before raw_path."""

    tenant: str | None = None


def test_a_subclass_with_its_own_field_still_takes_it_positionally():
    context = _ContextWithOwnField("cloudflare", "203.0.113.7", "req-1", "DE", 64496, "ja3", None, "tenant-a")

    assert context.tenant == "tenant-a"
    assert context.raw_path is None
    assert _ContextWithOwnField(tenant="tenant-a", raw_path="/robots.txt").raw_path == "/robots.txt"


@pytest.mark.parametrize(
    "context",
    [
        HandleRequestContext(source_cdn="cloudflare", raw_path="/robots.txt"),
        HandleRequestContext(raw_path=b"/license.xml"),
        _ContextWithOwnField("cloudflare", tenant="tenant-a", raw_path="/robots.txt"),
    ],
)
def test_a_context_with_a_raw_path_survives_pickling_and_copying(context: HandleRequestContext):
    assert pickle.loads(pickle.dumps(context)) == context
    assert copy.copy(context) == context
    assert copy.deepcopy(context) == context
    assert replace(context, client_ip="203.0.113.7").raw_path == context.raw_path


@pytest.mark.parametrize("path", ["/robots.txt", "/article"])
async def test_a_context_pickled_before_raw_path_existed_is_handled_as_without_one(harness: Harness, path: str):
    current = HandleRequestContext(source_cdn="cloudflare", request_id="req-1")
    # An instance pickled by the previous release: its state has no raw_path entry.
    old = object.__new__(HandleRequestContext)
    old.__dict__.update({k: v for k, v in current.__dict__.items() if k != "raw_path"})
    assert "raw_path" not in old.__dict__

    restored = pickle.loads(pickle.dumps(old))

    assert "raw_path" not in restored.__dict__
    assert restored.raw_path is None
    assert restored == current
    assert replace(restored, client_ip="203.0.113.7").raw_path is None

    expected = await harness.sdk().handle_request(_request(path), current)
    actual = await harness.sdk().handle_request(_request(path), restored)

    assert actual == expected
    # Without a raw path neither is exempt.
    assert [e.final_action for e in harness.transport.events] == ["block", "block"]
    assert harness.transport.events[1].source_cdn == "cloudflare"
