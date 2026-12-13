"""Synthetic ZAP-style JSON for the slice 4 tests. Nothing here came from a real ZAP run: every
structural assumption (key names, nesting, string-typed numbers) is from memory and unverified.
Names use .test and the documentation ranges only."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:  # ``devpath`` lives at the repository root
    sys.path.append(str(ROOT))

# Unique tokens planted in every field the parser must never read or keep.
CANARIES: dict[str, str] = {
    "attack": "CANARYATTACK7f3a9",
    "evidence": "CANARYEVIDENCE41c2",
    "otherinfo": "CANARYOTHERINFO88d1",
    "param": "CANARYPARAM5e07",
    "desc": "CANARYDESC19ab",
    "solution": "CANARYSOLUTION6c33",
    "reference": "CANARYREFERENCE02ef",
    "request_header": "CANARYREQHDR73b8",
    "request_body": "CANARYREQBODY0d4e",
    "response_header": "CANARYRESPHDR9a61",
    "response_body": "CANARYRESPBODY35c7",
    "cookie": "session=CANARYCOOKIEa1b2c3d4",
    "key": "AKIACANARYKEY12345678",
    "path": "CANARYURIPATH2b9f",
    "query": "CANARYQUERY6d10",
    "fragment": "CANARYFRAGMENT4a7e",
    "userinfo": "CANARYUSERPW3c58",
    "dropped_host": "canary-dropped-host.test",
    "extra_key": "CANARYEXTRAKEY91f0",
    "extra_value": "CANARYEXTRAVALUE17d2",
    "riskdesc": "CANARYRISKDESC52a9",
    "site_name": "CANARYSITENAME08c4",
}


def instance(uri: str = "http://app.corp.test/", **extra: Any) -> dict[str, Any]:
    return {"uri": uri, "method": "GET", **extra}


def alert(
    name: str = "Missing Anti-clickjacking Header",
    *,
    pluginid: Any = "10020",
    riskcode: Any = "2",
    confidence: Any = "2",
    cweid: Any = "1021",
    wascid: Any = "15",
    instances: list[Any] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "pluginid": pluginid,
        "alert": name,
        "riskcode": riskcode,
        "confidence": confidence,
        "cweid": cweid,
        "wascid": wascid,
        "instances": [instance()] if instances is None else instances,
    }
    body.update(extra)
    return {k: v for k, v in body.items() if v is not ...}


def site(host: str = "app.corp.test", alerts: Any = None, **extra: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "@name": f"http://{host}",
        "@host": host,
        "@port": "80",
        "@ssl": "false",
        "alerts": [alert()] if alerts is None else alerts,
    }
    body.update(extra)
    return body


def report(sites: Any = None, **extra: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "@programName": "SYNTHETIC",
        "@version": "0",
        "site": [site()] if sites is None else sites,
    }
    body.update(extra)
    return body


def dumps(document: Any) -> bytes:
    return json.dumps(document).encode("utf-8")


def canary_document() -> dict[str, Any]:
    """One valid alert on one in-scope host, with a canary in every forbidden field."""
    c = CANARIES
    request = {
        "requestheader": (
            f"GET /x HTTP/1.1\r\nX-Hdr: {c["request_header"]}\r\n"
            f"Cookie: {c["cookie"]}\r\nX-Key: {c["key"]}"
        ),
        "requestbody": c["request_body"],
        "responseheader": f"HTTP/1.1 200\r\nSet-Cookie: {c['response_header']}",
        "responsebody": c["response_body"],
    }
    good = instance(
        f"http://app.corp.test/{c['path']}?token={c['query']}#{c['fragment']}",
        param=c["param"],
        attack=c["attack"],
        evidence=c["evidence"],
        otherinfo=c["otherinfo"],
        **request,
    )
    dropped = instance(f"http://u:{c['userinfo']}@{c['dropped_host']}/{c['path']}")
    return report(
        [
            site(
                "app.corp.test",
                [
                    alert(
                        "Cookie Without Secure Flag",
                        instances=[good, dropped],
                        desc=c["desc"],
                        solution=c["solution"],
                        reference=c["reference"],
                        otherinfo=c["otherinfo"],
                        riskdesc=c["riskdesc"],
                        **{c["extra_key"]: c["extra_value"]},
                    )
                ],
                **{"@name": c["site_name"]},
            )
        ],
        **{c["extra_key"] + "2": c["extra_value"]},
    )


def canary_variants(token: str) -> list[str]:
    """The token as written, lower-cased and percent-encoded (hex digits of each character)."""
    return [token, token.lower(), "".join(f"%{ord(ch):02x}" for ch in token)]


def leaks(haystack: str) -> bool:
    """True if any canary (or a variant) occurs in ``haystack``. A boolean only, so a failing
    assertion never prints the token or the text."""
    from urllib.parse import unquote

    text = haystack + "\n" + unquote(haystack)
    lowered = text.lower()
    for token in CANARIES.values():
        for variant in canary_variants(token):
            if variant in text or variant.lower() in lowered:
                return True
    return False
