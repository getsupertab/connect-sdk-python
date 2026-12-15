"""Conformance runner for the Python SDK.

Reads one scenario JSON on stdin, drives the REAL SDK entrypoint for the
scenario's surface, and prints the normalized decision as JSON on stdout.
Mirrors connect-sdk-typescript/conformance/run.ts. The private selection
helpers imported below are exactly the ones obtain_license_token uses; the
customer-match surface has no single public entrypoint (same limitation the
spec notes for the TypeScript runner).
"""

import asyncio
import json
import re
import sys

import httpx

from supertab_connect import (
    EnforcementMode,
    SupertabConnect,
    SupertabConnectConfig,
    default_bot_detector,
    obtain_license_token,
    verify_license_token,
)
from supertab_connect.customer.content_parser import _parse_content_elements
from supertab_connect.customer.token import _find_serverless_usage_content, _select_token_endpoint
from supertab_connect.types import HandleRequestContext, InvalidLicenseToken

MOCK_ORIGIN = "http://localhost:9999"


def _rsl_headers(headers: dict[str, str]) -> dict[str, str | None]:
    lower = {k.lower(): v for k, v in headers.items()}
    wa = re.search(r'error="([^"]+)"', lower.get("www-authenticate", ""))
    link = re.search(r"<([^>]+)>", lower.get("link", ""))
    return {
        "www_authenticate_error": wa.group(1) if wa else None,
        "link_license_url": link.group(1) if link else None,
        "x_rsl_status": lower.get("x-rsl-status"),
        "x_rsl_reason": lower.get("x-rsl-reason"),
    }


async def _verify(inp: dict) -> dict:
    res = await verify_license_token(
        inp.get("token", ""),
        request_url=inp["resource_url"],
        supertab_base_url=MOCK_ORIGIN,
        debug=False,
    )
    if isinstance(res, InvalidLicenseToken):
        return {"valid": False, "reason": str(res.reason)}
    return {"valid": True, "reason": None}


# Scheme and authority of an absolute URL, which end at the first "/", "?" or "#".
_URL_ORIGIN = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^/?#]*")


def _raw_path(url: str) -> str | None:
    """The path of a scenario URL as a server would receive it, or None if there is none.

    Everything after the authority, cut at the "?" (and the "#", which never reaches a
    server), with nothing decoded and no dot segments removed, unlike the httpx URL. Plain
    string slicing, so it cannot raise on a URL that httpx accepts.
    """
    origin = _URL_ORIGIN.match(url)
    if origin is None:
        return None
    return re.split(r"[?#]", url[origin.end() :], maxsplit=1)[0]


async def _enforce(inp: dict) -> dict:
    inst = SupertabConnect(
        SupertabConnectConfig(
            api_key="test",
            enforcement=EnforcementMode(inp["enforcement"]),
            supertab_base_url=MOCK_ORIGIN,
            bot_detector=default_bot_detector if inp.get("use_default_bot_detector") else None,
        ),
        reset=True,
    )
    req = inp["request"]
    # The corpus omits the method on plain reads.
    request = httpx.Request(req.get("method", "GET"), req["url"], headers=req.get("headers", {}))
    context = HandleRequestContext(raw_path=_raw_path(req["url"]))
    res = await inst.handle_request(request, context)
    return {
        "action": str(res["action"]),
        "status": res.get("status"),
        "headers": _rsl_headers(res.get("headers", {})),
    }


def _customer_match(inp: dict) -> dict:
    blocks = _parse_content_elements(inp["license_xml"], False)
    usage = inp.get("usage")
    if usage is not None:
        serverless = _find_serverless_usage_content(blocks, inp["resource_url"], usage, False)
        if serverless is not None:
            return {
                "matched": True,
                "matched_url_pattern": serverless.url_pattern,
                "token_server": None,
                "requires_token": False,
            }
    endpoint = _select_token_endpoint(blocks, inp["resource_url"], MOCK_ORIGIN)
    return {
        "matched": endpoint.matched,
        "matched_url_pattern": endpoint.scope if endpoint.matched else None,
        "token_server": endpoint.server,
        "requires_token": True,
    }


async def _customer_obtain(inp: dict) -> dict:
    try:
        token = await obtain_license_token(
            client_id=inp["client_id"],
            client_secret=inp["client_secret"],
            resource_url=inp["resource_url"],
            usage=inp.get("usage"),
            supertab_base_url=MOCK_ORIGIN,
        )
    except Exception:
        return {"outcome": "error"}
    return {"outcome": "mint" if token else "no_token"}


async def _main() -> None:
    scn = json.loads(sys.stdin.read())
    surface = scn["surface"]
    inp = scn["input"]
    if surface == "verify":
        out = await _verify(inp)
    elif surface == "enforce":
        out = await _enforce(inp)
    elif surface == "customer-match":
        out = _customer_match(inp)
    elif surface == "customer-obtain":
        out = await _customer_obtain(inp)
    else:
        raise SystemExit(f"unhandled surface: {surface}")
    sys.stdout.write(json.dumps(out))


if __name__ == "__main__":
    asyncio.run(_main())
