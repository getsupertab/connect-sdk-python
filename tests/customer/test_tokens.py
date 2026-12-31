import asyncio
import base64
import time
from collections.abc import Callable, Coroutine
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from supertab_connect.customer.token import _create_async_client, _generate_license_token, obtain_license_token
from supertab_connect.exceptions import SupertabConnectError
from supertab_connect.merchant.client import SupertabConnect
from supertab_connect.types import UsageType

from tests.customer.conftest import SAMPLE_XML

AsyncHandler = Callable[[httpx.Request], Coroutine[Any, Any, httpx.Response]]


def _install_mock_transport(
    monkeypatch: pytest.MonkeyPatch,
    handler: AsyncHandler,
) -> None:
    def create_mock_client(**kwargs: Any) -> httpx.AsyncClient:
        kwargs.setdefault("follow_redirects", True)
        kwargs.setdefault("timeout", httpx.Timeout(10.0))
        return httpx.AsyncClient(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(
        "supertab_connect.customer.token._create_async_client",
        create_mock_client,
    )


async def test_create_async_client_sets_sdk_user_agent() -> None:
    """The customer HTTP client (license.xml + token calls) carries the SDK User-Agent."""
    from supertab_connect._version import _get_sdk_user_agent

    async with _create_async_client() as client:
        assert client.headers["User-Agent"] == _get_sdk_user_agent()


def test_obtain_license_token_fetches_and_caches_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fetches license.xml, exchanges credentials for a token, and caches it."""
    exp = int(time.time()) + 3600
    access_token = jwt.encode({"exp": exp}, "x" * 32, algorithm="HS256")
    calls = {"license_xml": 0, "token": 0}
    client_id = "client"
    client_secret = "secret"
    resource_url = "http://127.0.0.1:7676/article/foo"
    license_xml_url = "http://127.0.0.1:7676/license.xml"
    token_endpoint = "http://127.0.0.1:8787/token"
    expected_basic_auth = base64.b64encode(f"{client_id}:{client_secret}".encode("utf-8")).decode("ascii")

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == license_xml_url:
            calls["license_xml"] += 1
            return httpx.Response(200, text=SAMPLE_XML, request=request)

        if str(request.url) == token_endpoint:
            calls["token"] += 1
            assert request.headers["Authorization"] == f"Basic {expected_basic_auth}"
            body = dict(httpx.QueryParams(request.content.decode("utf-8")).multi_items())
            assert body["grant_type"] == "client_credentials"
            assert body["resource"] == resource_url
            assert "<license" in body["license"]
            return httpx.Response(200, json={"access_token": access_token}, request=request)

        raise AssertionError(f"Unexpected URL: {request.url!s}")

    _install_mock_transport(monkeypatch, handler)
    monkeypatch.setattr(SupertabConnect, "_base_url", "http://127.0.0.1:8787")

    token = asyncio.run(
        obtain_license_token(
            client_id=client_id,
            client_secret=client_secret,
            resource_url=resource_url,
        )
    )
    cached = asyncio.run(
        obtain_license_token(
            client_id=client_id,
            client_secret=client_secret,
            resource_url=resource_url,
        )
    )

    assert token == access_token
    assert cached == access_token
    assert calls == {"license_xml": 1, "token": 1}


def test_create_async_client_uses_safe_defaults() -> None:
    async def run() -> None:
        async with _create_async_client() as client:
            assert client.follow_redirects is True
            assert client.timeout.connect == 10.0
            assert client.timeout.read == 10.0
            assert client.timeout.write == 10.0
            assert client.timeout.pool == 10.0

    asyncio.run(run())


def test_obtain_license_token_fetches_license_xml_once_per_origin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Caches license.xml by origin while still fetching tokens per matched pattern."""
    exp = int(time.time()) + 3600
    access_token = jwt.encode({"exp": exp}, "x" * 32, algorithm="HS256")
    origin = "http://cachetest.example"
    token_endpoint = "https://api-connect.supertab.co/merchant/token"
    calls = {"license_xml": 0, "token": 0}
    xml = f"""
    <rsl>
      <content url="{origin}/articles/*" server="https://api-connect.supertab.co/merchant">
        <license type="test"><link rel="self" /></license>
      </content>
      <content url="{origin}/news/*" server="https://api-connect.supertab.co/merchant">
        <license type="test"><link rel="self" /></license>
      </content>
    </rsl>
    """

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == f"{origin}/license.xml":
            calls["license_xml"] += 1
            return httpx.Response(200, text=xml, request=request)

        if str(request.url) == token_endpoint:
            calls["token"] += 1
            return httpx.Response(200, json={"access_token": access_token}, request=request)

        raise AssertionError(f"Unexpected URL: {request.url!s}")

    _install_mock_transport(monkeypatch, handler)

    asyncio.run(
        obtain_license_token(
            client_id="client",
            client_secret="secret",
            resource_url=f"{origin}/articles/foo",
        )
    )
    asyncio.run(
        obtain_license_token(
            client_id="client",
            client_secret="secret",
            resource_url=f"{origin}/news/bar",
        )
    )

    assert calls == {"license_xml": 1, "token": 2}


def test_obtain_license_token_reuses_token_for_same_matched_pattern(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Caches license tokens by client, token server, and matched URL pattern."""
    exp = int(time.time()) + 3600
    access_token = jwt.encode({"exp": exp}, "x" * 32, algorithm="HS256")
    origin = "http://pattern-cache.example"
    calls = {"license_xml": 0, "token": 0}
    xml = f"""
    <rsl>
      <content url="{origin}/articles/*" server="https://api-connect.supertab.co/merchant">
        <license type="test"><link rel="self" /></license>
      </content>
    </rsl>
    """

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == f"{origin}/license.xml":
            calls["license_xml"] += 1
            return httpx.Response(200, text=xml, request=request)

        if str(request.url) == "https://api-connect.supertab.co/merchant/token":
            calls["token"] += 1
            return httpx.Response(200, json={"access_token": access_token}, request=request)

        raise AssertionError(f"Unexpected URL: {request.url!s}")

    _install_mock_transport(monkeypatch, handler)

    first = asyncio.run(
        obtain_license_token(
            client_id="client",
            client_secret="secret",
            resource_url=f"{origin}/articles/foo",
        )
    )
    second = asyncio.run(
        obtain_license_token(
            client_id="client",
            client_secret="secret",
            resource_url=f"{origin}/articles/bar",
        )
    )

    assert first == access_token
    assert second == access_token
    assert calls == {"license_xml": 1, "token": 1}


def test_obtain_license_token_follows_license_xml_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exp = int(time.time()) + 3600
    access_token = jwt.encode({"exp": exp}, "x" * 32, algorithm="HS256")
    resource_url = "http://127.0.0.1:7676/article/foo"
    initial_license_xml_url = "http://127.0.0.1:7676/license.xml"
    redirected_license_xml_url = "http://127.0.0.1:7676/redirected-license.xml"
    token_endpoint = "http://127.0.0.1:8787/token"
    calls = {"license_redirect": 0, "license_final": 0, "token": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == initial_license_xml_url:
            calls["license_redirect"] += 1
            return httpx.Response(
                307,
                headers={"Location": redirected_license_xml_url},
                request=request,
            )
        if url == redirected_license_xml_url:
            calls["license_final"] += 1
            return httpx.Response(200, text=SAMPLE_XML, request=request)
        if url == token_endpoint:
            calls["token"] += 1
            return httpx.Response(200, json={"access_token": access_token}, request=request)

        raise AssertionError(f"Unexpected URL: {url}")

    _install_mock_transport(monkeypatch, handler)
    monkeypatch.setattr(SupertabConnect, "_base_url", "http://127.0.0.1:8787")

    token = asyncio.run(
        obtain_license_token(
            client_id="client",
            client_secret="secret",
            resource_url=resource_url,
        )
    )

    assert token == access_token
    assert calls == {"license_redirect": 1, "license_final": 1, "token": 1}


def test_obtain_license_token_does_not_follow_token_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/license.xml"):
            return httpx.Response(200, text=SAMPLE_XML, request=request)
        if str(request.url) == "http://127.0.0.1:8787/token":
            return httpx.Response(307, headers={"Location": "http://127.0.0.1:8787/other"}, request=request)

        raise AssertionError(f"Unexpected URL: {request.url!s}")

    _install_mock_transport(monkeypatch, handler)
    monkeypatch.setattr(SupertabConnect, "_base_url", "http://127.0.0.1:8787")

    with pytest.raises(SupertabConnectError, match="307"):
        asyncio.run(
            obtain_license_token(
                client_id="client",
                client_secret="secret",
                resource_url="http://127.0.0.1:7676/article/foo",
            )
        )


def test_obtain_license_token_returns_none_for_matching_serverless_usage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Skips token exchange when serverless content permits the requested usage."""
    origin = "http://search-serverless-match.example"
    xml = """
    <rsl>
      <content url="/articles/*">
        <license type="test">
          <permits type="usage">search</permits>
        </license>
      </content>
      <content url="/*" server="https://api-connect.supertab.co/merchant">
        <license type="test"><link rel="self" /></license>
      </content>
    </rsl>
    """
    calls = {"license_xml": 0, "token": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == f"{origin}/license.xml":
            calls["license_xml"] += 1
            return httpx.Response(200, text=xml, request=request)

        if str(request.url) == "https://api-connect.supertab.co/merchant/token":
            calls["token"] += 1
            return httpx.Response(200, json={"access_token": "unused"}, request=request)

        raise AssertionError(f"Unexpected URL: {request.url!s}")

    _install_mock_transport(monkeypatch, handler)

    token = asyncio.run(
        obtain_license_token(
            client_id="client",
            client_secret="secret",
            resource_url=f"{origin}/articles/foo",
            usage=UsageType.SEARCH,
        )
    )

    assert token is None
    assert calls == {"license_xml": 1, "token": 0}


def test_obtain_license_token_requests_token_when_serverless_usage_does_not_match(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Falls back to token exchange if the serverless usage grant matches a different resource."""
    exp = int(time.time()) + 3600
    access_token = jwt.encode({"exp": exp}, "x" * 32, algorithm="HS256")
    origin = "http://search-serverless-miss.example"
    xml = """
    <rsl>
      <content url="/news/*">
        <license type="test">
          <permits type="usage">search</permits>
        </license>
      </content>
      <content url="/articles/*" server="https://api-connect.supertab.co/merchant">
        <license type="test"><link rel="self" /></license>
      </content>
    </rsl>
    """
    calls = {"license_xml": 0, "token": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == f"{origin}/license.xml":
            calls["license_xml"] += 1
            return httpx.Response(200, text=xml, request=request)

        if str(request.url) == "https://api-connect.supertab.co/merchant/token":
            calls["token"] += 1
            return httpx.Response(200, json={"access_token": access_token}, request=request)

        raise AssertionError(f"Unexpected URL: {request.url!s}")

    _install_mock_transport(monkeypatch, handler)

    token = asyncio.run(
        obtain_license_token(
            client_id="client",
            client_secret="secret",
            resource_url=f"{origin}/articles/foo",
            usage=UsageType.SEARCH,
        )
    )

    assert token == access_token
    assert calls == {"license_xml": 1, "token": 1}


def test_obtain_license_token_requests_token_when_usage_is_prohibited(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A matching prohibit entry wins over permits and forces token exchange."""
    exp = int(time.time()) + 3600
    access_token = jwt.encode({"exp": exp}, "x" * 32, algorithm="HS256")
    origin = "http://usage-prohibited.example"
    xml = """
    <rsl>
      <content url="/articles/*">
        <license type="test">
          <permits type="usage">ai-train search</permits>
          <prohibits type="usage">ai-train</prohibits>
        </license>
      </content>
      <content url="/*" server="https://api-connect.supertab.co/merchant">
        <license type="test"><link rel="self" /></license>
      </content>
    </rsl>
    """
    calls = {"license_xml": 0, "token": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == f"{origin}/license.xml":
            calls["license_xml"] += 1
            return httpx.Response(200, text=xml, request=request)

        if str(request.url) == "https://api-connect.supertab.co/merchant/token":
            calls["token"] += 1
            return httpx.Response(200, json={"access_token": access_token}, request=request)

        raise AssertionError(f"Unexpected URL: {request.url!s}")

    _install_mock_transport(monkeypatch, handler)

    token = asyncio.run(
        obtain_license_token(
            client_id="client",
            client_secret="secret",
            resource_url=f"{origin}/articles/foo",
            usage=UsageType.AI_TRAIN,
        )
    )

    assert token == access_token
    assert calls == {"license_xml": 1, "token": 1}


def test_obtain_license_token_accepts_all_usage_grant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The all usage grant permits any specific usage type."""
    origin = "http://usage-all.example"
    xml = """
    <rsl>
      <content url="/articles/*">
        <license type="test">
          <permits type="usage">all</permits>
        </license>
      </content>
      <content url="/*" server="https://api-connect.supertab.co/merchant">
        <license type="test"><link rel="self" /></license>
      </content>
    </rsl>
    """

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == f"{origin}/license.xml":
            return httpx.Response(200, text=xml, request=request)

        raise AssertionError(f"Unexpected URL: {request.url!s}")

    _install_mock_transport(monkeypatch, handler)

    token = asyncio.run(
        obtain_license_token(
            client_id="client",
            client_secret="secret",
            resource_url=f"{origin}/articles/foo",
            usage=UsageType.AI_INPUT,
        )
    )

    assert token is None


@pytest.mark.parametrize(
    ("algorithm", "key_factory"),
    [
        (
            "RS256",
            lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
        ),
        ("ES256", lambda: ec.generate_private_key(ec.SECP256R1())),
    ],
)
def test_generate_license_token_builds_client_assertion_with_matching_alg(
    monkeypatch: pytest.MonkeyPatch,
    algorithm: str,
    key_factory,
) -> None:
    """Client assertion JWT uses the correct algorithm for the given key type."""
    client_id = "client-123"
    kid = "kid-123"
    token_endpoint = "https://license.example/token"
    resource_url = "https://publisher.example/content/item"
    license_xml = "<license/>"
    issued_token = "issued-token"
    private_key = key_factory()
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    async def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == token_endpoint
        body = dict(httpx.QueryParams(request.content.decode("utf-8")).multi_items())
        assert body["grant_type"] == "rsl"
        assert body["resource"] == resource_url
        assert body["license"] == license_xml

        assertion = body["client_assertion"]
        header = jwt.get_unverified_header(assertion)
        claims = jwt.decode(
            assertion,
            options={
                "verify_signature": False,
                "verify_exp": False,
                "verify_aud": False,
                "verify_iss": False,
            },
            algorithms=[algorithm],
        )

        assert header["alg"] == algorithm
        assert header["kid"] == kid
        assert claims["iss"] == client_id
        assert claims["sub"] == client_id
        assert claims["aud"] == token_endpoint

        return httpx.Response(200, json={"access_token": issued_token}, request=request)

    _install_mock_transport(monkeypatch, handler)

    token = asyncio.run(
        _generate_license_token(
            client_id=client_id,
            kid=kid,
            private_key_pem=pem,
            token_endpoint=token_endpoint,
            resource_url=resource_url,
            license_xml=license_xml,
        )
    )

    assert token == issued_token


def test_obtain_license_token_raises_on_invalid_resource_url() -> None:
    """Raises on a resource URL without scheme or host."""
    with pytest.raises(SupertabConnectError, match="Invalid resource URL"):
        asyncio.run(
            obtain_license_token(
                client_id="client",
                client_secret="secret",
                resource_url="not-a-url",
            )
        )


def test_obtain_license_token_raises_on_license_xml_http_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Raises when license.xml fetch returns an HTTP error."""

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="Not Found", request=request)

    _install_mock_transport(monkeypatch, handler)

    with pytest.raises(SupertabConnectError, match="Failed to fetch license.xml"):
        asyncio.run(
            obtain_license_token(
                client_id="client",
                client_secret="secret",
                resource_url="http://127.0.0.1:7676/article/foo",
            )
        )


def test_obtain_license_token_raises_when_no_content_elements(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Raises when license.xml has no valid content elements."""

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<rsl></rsl>", request=request)

    _install_mock_transport(monkeypatch, handler)

    with pytest.raises(
        SupertabConnectError,
        match="No valid <content> elements with <license> found in license.xml",
    ):
        asyncio.run(
            obtain_license_token(
                client_id="client",
                client_secret="secret",
                resource_url="http://127.0.0.1:7676/article/foo",
            )
        )


NON_MATCHING_XML = """
<rsl>
  <content url="http://other-host.com/*" server="http://token.other.com">
    <license type="test"><link rel="self" /></license>
  </content>
</rsl>
"""


def test_obtain_license_token_mints_license_less_when_no_content_matches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No matching block takes the Agreement lane: generic /token, no license, raw resource URL."""
    exp = int(time.time()) + 3600
    access_token = jwt.encode({"exp": exp}, "x" * 32, algorithm="HS256")
    resource_url = "http://127.0.0.1:7676/article/foo"
    base_url = "http://api-connect.test"
    seen: dict[str, Any] = {}

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/license.xml"):
            return httpx.Response(200, text=NON_MATCHING_XML, request=request)

        seen["url"] = str(request.url)
        seen["body"] = dict(httpx.QueryParams(request.content.decode("utf-8")).multi_items())
        return httpx.Response(200, json={"access_token": access_token}, request=request)

    _install_mock_transport(monkeypatch, handler)

    token = asyncio.run(
        obtain_license_token(
            client_id="client",
            client_secret="secret",
            resource_url=resource_url,
            supertab_base_url=base_url,
        )
    )

    assert token == access_token
    assert seen["url"] == f"{base_url}/token"
    assert seen["body"]["resource"] == resource_url
    assert "license" not in seen["body"]


def test_obtain_license_token_defaults_the_agreement_lane_to_the_configured_base_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without an override, the Agreement lane mints against SupertabConnect.get_base_url()."""
    access_token = jwt.encode({"exp": int(time.time()) + 3600}, "x" * 32, algorithm="HS256")
    seen: dict[str, str] = {}

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/license.xml"):
            return httpx.Response(200, text=NON_MATCHING_XML, request=request)

        seen["url"] = str(request.url)
        return httpx.Response(200, json={"access_token": access_token}, request=request)

    _install_mock_transport(monkeypatch, handler)
    monkeypatch.setattr(SupertabConnect, "_base_url", "http://configured.test")

    asyncio.run(
        obtain_license_token(
            client_id="client",
            client_secret="secret",
            resource_url="http://127.0.0.1:7676/article/foo",
        )
    )

    assert seen["url"] == "http://configured.test/token"


def test_obtain_license_token_does_not_share_agreement_tokens_across_origins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Agreement-lane tokens are scoped per origin, so two origins mint separately."""
    access_token = jwt.encode({"exp": int(time.time()) + 3600}, "x" * 32, algorithm="HS256")
    base_url = "http://api-connect.test"
    token_calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_calls
        if str(request.url).endswith("/license.xml"):
            return httpx.Response(200, text=NON_MATCHING_XML, request=request)

        token_calls += 1
        return httpx.Response(200, json={"access_token": access_token}, request=request)

    _install_mock_transport(monkeypatch, handler)

    async def obtain(resource_url: str) -> str | None:
        return await obtain_license_token(
            client_id="client",
            client_secret="secret",
            resource_url=resource_url,
            supertab_base_url=base_url,
        )

    asyncio.run(obtain("http://site-a.example/article/foo"))
    asyncio.run(obtain("http://site-a.example/article/bar"))
    asyncio.run(obtain("http://site-b.example/article/foo"))

    # Two origins, so two mints; the second call on site-a is served from cache.
    assert token_calls == 2


MULTI_PROVIDER_XML = """
<rsl xmlns="https://rslstandard.org/rsl">
  <content url="/news/premium/*" server="http://third-party.test/issuer">
    <license type="test"><link rel="self" /></license>
  </content>
  <content url="/news/*" server="http://api-connect.test/merchant">
    <license type="test"><link rel="self" /></license>
  </content>
</rsl>
"""


@pytest.mark.parametrize(
    ("license_xml", "base_url", "expected_url"),
    [
        (MULTI_PROVIDER_XML, "http://api-connect.test", "http://api-connect.test/merchant/token"),
        (MULTI_PROVIDER_XML, "http://other-api.test", "http://other-api.test/token"),
        (MULTI_PROVIDER_XML, "https://api-connect.test", "https://api-connect.test/token"),
        (MULTI_PROVIDER_XML, "http://api-connect.test:8080", "http://api-connect.test:8080/token"),
        (
            MULTI_PROVIDER_XML.replace("//api-connect.test/", "//api-connect.test@third-party.test/"),
            "http://api-connect.test",
            "http://api-connect.test/token",
        ),
        (
            MULTI_PROVIDER_XML.replace("http://api-connect.test/merchant", "http://API-Connect.test:80/merchant"),
            "http://api-connect.test",
            "http://api-connect.test/merchant/token",
        ),
        (
            MULTI_PROVIDER_XML.replace("http://third-party.test/issuer", "http://[broken"),
            "http://api-connect.test",
            "http://api-connect.test/merchant/token",
        ),
    ],
    ids=[
        "supertab-block-wins",
        "no-supertab-block",
        "other-scheme",
        "other-port",
        "api-host-as-userinfo",
        "explicit-default-port",
        "malformed-unrelated-server",
    ],
)
def test_obtain_license_token_uses_only_supertab_hosted_blocks(
    monkeypatch: pytest.MonkeyPatch, license_xml: str, base_url: str, expected_url: str
) -> None:
    """Only a Supertab-hosted block picks the token server; without one, the Agreement lane is used."""
    access_token = jwt.encode({"exp": int(time.time()) + 3600}, "x" * 32, algorithm="HS256")
    seen: dict[str, str] = {}

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/license.xml"):
            return httpx.Response(200, text=license_xml, request=request)

        seen["url"] = str(request.url)
        return httpx.Response(200, json={"access_token": access_token}, request=request)

    _install_mock_transport(monkeypatch, handler)

    asyncio.run(
        obtain_license_token(
            client_id="client",
            client_secret="secret",
            resource_url="http://127.0.0.1:7676/news/premium/story",
            supertab_base_url=base_url,
        )
    )

    assert seen["url"] == expected_url


def test_obtain_license_token_raises_on_token_endpoint_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Raises when the token endpoint returns an HTTP error."""
    token_endpoint = "http://127.0.0.1:8787/token"

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/license.xml"):
            return httpx.Response(200, text=SAMPLE_XML, request=request)
        if str(request.url) == token_endpoint:
            return httpx.Response(500, text="Internal Server Error", request=request)
        raise AssertionError(f"Unexpected URL: {request.url!s}")

    _install_mock_transport(monkeypatch, handler)
    monkeypatch.setattr(SupertabConnect, "_base_url", "http://127.0.0.1:8787")

    with pytest.raises(SupertabConnectError, match="Failed to obtain license token: 500"):
        asyncio.run(
            obtain_license_token(
                client_id="client",
                client_secret="secret",
                resource_url="http://127.0.0.1:7676/article/foo",
            )
        )


def test_obtain_license_token_raises_on_invalid_json_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Raises when the token endpoint returns non-JSON."""

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/license.xml"):
            return httpx.Response(200, text=SAMPLE_XML, request=request)
        if str(request.url).endswith("/token"):
            return httpx.Response(200, text="not json", request=request)
        raise AssertionError(f"Unexpected URL: {request.url!s}")

    _install_mock_transport(monkeypatch, handler)
    monkeypatch.setattr(SupertabConnect, "_base_url", "http://127.0.0.1:8787")

    with pytest.raises(SupertabConnectError, match="Failed to parse license token response as JSON"):
        asyncio.run(
            obtain_license_token(
                client_id="client",
                client_secret="secret",
                resource_url="http://127.0.0.1:7676/article/foo",
            )
        )


def test_obtain_license_token_raises_when_access_token_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Raises when the token response JSON has no access_token field."""

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/license.xml"):
            return httpx.Response(200, text=SAMPLE_XML, request=request)
        if str(request.url).endswith("/token"):
            return httpx.Response(200, json={"token_type": "bearer"}, request=request)
        raise AssertionError(f"Unexpected URL: {request.url!s}")

    _install_mock_transport(monkeypatch, handler)
    monkeypatch.setattr(SupertabConnect, "_base_url", "http://127.0.0.1:8787")

    with pytest.raises(SupertabConnectError, match="License token response missing access_token"):
        asyncio.run(
            obtain_license_token(
                client_id="client",
                client_secret="secret",
                resource_url="http://127.0.0.1:7676/article/foo",
            )
        )


def test_obtain_license_token_raises_on_license_xml_transport_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom", request=request)

    _install_mock_transport(monkeypatch, handler)

    with pytest.raises(SupertabConnectError, match="Failed to fetch license.xml"):
        asyncio.run(
            obtain_license_token(
                client_id="client",
                client_secret="secret",
                resource_url="http://127.0.0.1:7676/article/foo",
            )
        )
