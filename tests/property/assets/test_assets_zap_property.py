"""Property tests for the ZAP import: nothing but the closed refusal codes leaves the parser,
only canonical hosts leave a URI, and any accepted result renders and checks cleanly."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "unit" / "assets"))
import zap_support as z  # noqa: E402

from vulnscope.adapters.common import ImportRejected, canonical_host  # noqa: E402
from vulnscope.adapters.zap_json import (  # noqa: E402
    REFUSAL_CODES,
    REJECT_CODES,
    parse_zap_json,
    uri_host,
)
from vulnscope.assets.model import AssetRow, Inventory, SourceInfo  # noqa: E402
from vulnscope.report import zap_report as zr  # noqa: E402

FAST = settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])


@FAST
@given(st.binary(max_size=400))
def test_arbitrary_bytes_raise_only_closed_codes(data: bytes) -> None:
    try:
        result = parse_zap_json(data)
    except ImportRejected as exc:
        assert exc.code in REFUSAL_CODES
    else:
        assert {c for c, _n in result.rejected} <= REJECT_CODES


json_leaf = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(10**12), max_value=10**12),
    st.floats(allow_nan=False, allow_infinity=False),
    st.text(max_size=30),
)
json_value = st.recursive(
    json_leaf,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(max_size=8), children, max_size=4),
    ),
    max_leaves=25,
)


@FAST
@given(json_value)
def test_arbitrary_json_raises_only_closed_codes(value: Any) -> None:
    try:
        result = parse_zap_json(json.dumps(value).encode())
    except ImportRejected as exc:
        assert exc.code in REFUSAL_CODES
    else:
        assert {c for c, _n in result.rejected} <= REJECT_CODES


@FAST
@given(st.text(max_size=80))
def test_a_uri_only_ever_yields_a_canonical_host(uri: str) -> None:
    host = uri_host(uri)
    assert host is None or canonical_host(host) == host


@FAST
@given(
    st.text(alphabet="abc.-:/@\\?#[]%0123456789 \t\r\n\x00", max_size=40),
    st.sampled_from(["http://", "https://", "HTTP://", "//", "ftp://", ""]),
)
def test_url_shaped_text_never_yields_a_host_with_userinfo_or_separators(
    tail: str, scheme: str
) -> None:
    host = uri_host(scheme + tail)
    if host is not None:
        assert not set(host) & set("@\\/?# \t\r\n\x00[]%")
        assert canonical_host(host) == host


text_or_junk = st.one_of(st.text(max_size=300), st.integers(), st.none(), st.booleans())


@FAST
@given(
    name=text_or_junk,
    pluginid=text_or_junk,
    risk=text_or_junk,
    confidence=text_or_junk,
    cwe=text_or_junk,
    path=st.text(max_size=60),
)
def test_any_accepted_result_renders_and_checks_with_no_markup(
    name: Any, pluginid: Any, risk: Any, confidence: Any, cwe: Any, path: str
) -> None:
    doc = z.report(
        [
            z.site(
                alerts=[
                    z.alert(
                        name,
                        pluginid=pluginid,
                        riskcode=risk,
                        confidence=confidence,
                        cweid=cwe,
                        instances=[z.instance("http://app.corp.test/" + path)],
                    )
                ]
            )
        ]
    )
    result = parse_zap_json(z.dumps(doc))
    if not result.alerts:
        return
    rows = tuple(
        AssetRow(
            host=r.host,
            kind="name",
            addresses=(),
            ports=(),
            adapters=("import.zap_json",),
            provenance="imported",
            label="unknown",
            rule_id="RESOLUTION_FAILED",
            decision_seq=i,
        )
        for i, r in enumerate(result.records)
    )
    inv = Inventory(
        sources=(SourceInfo("import.zap_json", result.sha256, result.size_bytes, 1, 0),),
        assets=rows,
        ledger_note="test ledger",
    )
    page = zr.render_zap_document(inv, result.alerts)
    text = zr.build_zap_json(inv, result.alerts)
    assert zr.check_zap_json(inv, result.alerts, text, page) == ()
    assert "<script" not in page.lower() and text.isascii()
    assert "confirmed" not in (page + text).lower().replace(" ", "")
    assert "<" not in text and ">" not in text and "&" not in text


@FAST
@given(
    st.sampled_from(["site", "alerts", "instances", "pad"]),
    st.sampled_from(["dup", "deep", "nan", "ok"]),
)
def test_mutating_a_valid_fixture_stays_inside_the_closed_codes(where: str, how: str) -> None:
    base = json.dumps(z.report())
    key = f'"{where}"'
    if how == "dup":
        raw = base.replace(key, f"{key}: [], {key}", 1) if key in base else base
    elif how == "deep":
        raw = base.replace("[", "[[[[[[[[[", 1)
    elif how == "nan":
        raw = base.replace('"0"', "NaN", 1).replace('"x"', "NaN", 1) + " NaN"
    else:
        raw = base
    try:
        result = parse_zap_json(raw.encode())
    except ImportRejected as exc:
        assert exc.code in REFUSAL_CODES
    else:
        assert {c for c, _n in result.rejected} <= REJECT_CODES
